import sys
from pyinfra import host, logger
from pyinfra.facts.server import Command
from pyinfra.operations import files, server, python

# ==========================================
# SSH 安全加固脚本
# ==========================================
# 默认的 SSH 端口（22）和默认的 root 登录是黑客扫描和暴力破解的首要目标。
# 更改默认端口并禁止 root 登录可以极大地提升服务器的安全性。

# 您想更改为的新 SSH 端口（建议选择 1024 - 65535 之间的非常用端口）
NEW_SSH_PORT = "12233"

# ==========================================
# 🛡️ 防锁死检查（前置安全检查）
# ==========================================
# 以下所有检查都在【任何服务器操作之前】执行。
# 任意一项检查未通过：打印失败原因 → 立即中止脚本 → 服务器上不会发生任何修改。

def abort_precheck(reason_lines):
    """打印统一格式的检查失败信息并中止脚本（不执行任何服务器操作）。"""
    logger.error("=" * 60)
    logger.error("❌ 防锁死检查未通过！")
    logger.error("=" * 60)
    for reason in reason_lines:
        logger.error(reason)
    logger.error("-" * 60)
    logger.error("🛑 脚本已中止，未对服务器进行任何修改。")
    logger.error("👉 请先解决上述问题，然后重新运行本脚本。")
    logger.error("=" * 60)
    sys.exit(1)


# 检查 1/2：确保当前连接用户已配置 SSH 公钥
# 如果 authorized_keys 不存在或为空，禁用密码登录后将无法再登录
# 匹配 ssh-/ecdsa-/sk- 前缀，覆盖 RSA、Ed25519、ECDSA 及硬件安全密钥等所有公钥类型。
# 文件不存在时 grep 报错（被 || true 吞掉）输出为空；无匹配时输出 "0"，两种情况都会被拦截。
# ⚠️ 注意：这里检查的是“当前连接用户”的公钥。如果您现在是用 root 连接的，
#    请确保之后实际用来登录的普通用户（sudo 用户）也已配置好公钥。
auth_keys = host.get_fact(
    Command,
    "grep -cE '^(ssh-|ecdsa-|sk-)' ~/.ssh/authorized_keys 2>/dev/null || true",
)

if not auth_keys or int(auth_keys.strip() or 0) == 0:
    abort_precheck([
        "检查项：SSH 公钥 (authorized_keys)",
        "结  果：当前连接用户没有配置任何 SSH 公钥！",
        "风  险：如果服务器已禁用密码登录 (PasswordAuthentication no)，",
        "        没有公钥将导致您完全无法通过 SSH 登录服务器。",
        "解决办法：先将您的公钥添加到服务器：",
        "        ssh-copy-id -i ~/.ssh/id_ed25519.pub user@server",
    ])

# 检查 2/2：确保系统里至少有一个拥有 sudo 权限的普通用户
# （否则禁用 root 登录后将没有任何账户能执行管理员操作）
# 通过检查 /etc/group 里面 sudo 组或 wheel 组（CentOS）的成员列表
sudo_users = host.get_fact(
    Command,
    "grep -E '^sudo:|^wheel:' /etc/group | cut -d: -f4 | tr -d '\n' || true",
)

if not sudo_users or sudo_users.strip() == "":
    abort_precheck([
        "检查项：sudo 普通用户",
        "结  果：未检测到任何具备 sudo 权限的普通用户！",
        "风  险：如果现在禁用 root 登录，您将被彻底锁死在服务器外。",
        "解决办法：先执行 `setup/create_sudo_user.py` 创建一个具有 sudo 权限的账户。",
    ])

# 两项检查全部通过，明确告知用户后才开始实际操作
logger.warning("=" * 60)
logger.warning("🛡️ 防锁死检查全部通过（2/2），开始执行配置：")
logger.warning(f"   ✅ 检查 1/2 SSH 公钥：   已配置 {auth_keys.strip()} 个公钥")
logger.warning(f"   ✅ 检查 2/2 sudo 用户：  {sudo_users.strip()}")
logger.warning("=" * 60)


# 0. 备份原始 sshd_config（仅在备份不存在时创建，避免覆盖首次备份）
server.shell(
    name="Backup sshd_config before modification",
    commands=[
        "cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.bak",
    ],
    _sudo=True,
)

# 1. 更改 SSH 端口
# 用单个 files.line 直接把 Port 行（无论当前是注释状态还是其他端口值）改写为新端口。
# 相比“先注释再插入”的两步操作，这样做是完全幂等的：重复运行不会产生任何多余改动。
# 如果配置文件中不存在 Port 行，files.line 会自动追加一行。
files.line(
    name=f"Set SSH port to {NEW_SSH_PORT}",
    path="/etc/ssh/sshd_config",
    line=r"^#?\s*Port\s+\d+.*",
    replace=f"Port {NEW_SSH_PORT}",
    _sudo=True,
)

# 2. 禁止 Root 用户通过 SSH 直接登录
# （前置的防锁死检查已确认系统中存在 sudo 用户，可以安全禁用 root 登录）
# 直接把 PermitRootLogin 行（无论是注释状态还是 yes/prohibit-password）改写为 no
files.line(
    name="Disable root login over SSH",
    path="/etc/ssh/sshd_config",
    line=r"^#?\s*PermitRootLogin\s+.*",
    replace="PermitRootLogin no",
    _sudo=True,
)

# 3. 自动检测 UFW 防火墙并放行新端口
# 提前放行新端口，防止之后重启 SSH 服务时因为防火墙没开洞而被锁在外面
server.shell(
    name=f"Allow new SSH port {NEW_SSH_PORT} in UFW (if installed)",
    commands=[
        # 检测系统中是否有 ufw 命令，如果有则自动放行新端口，如果没有则跳过（返回 true 不中断脚本）
        f"command -v ufw >/dev/null 2>&1 && ufw allow {NEW_SSH_PORT}/tcp || true"
    ],
    _sudo=True,
)

# 4. 打印执行结果汇总，并提示用户手动重启 SSH 服务
# 鉴于修改 SSH 配置具有较高风险，现将重启步骤交由用户手动确认并执行
def print_manual_restart_reminder():
    # 从服务器实际读取写入后的配置值进行验证
    effective_config = host.get_fact(
        Command,
        "grep -E '^(Port|PermitRootLogin) ' /etc/ssh/sshd_config || true",
        _sudo=True,
    )

    logger.warning("\n" + "=" * 60)
    logger.warning("📋 执行结果汇总")
    logger.warning("=" * 60)
    logger.warning(f"✅ SSH 端口：        已设置为 {NEW_SSH_PORT}（原值可在 sshd_config.bak 中查看）")
    logger.warning("✅ root 直接登录：   已禁止（PermitRootLogin no，已写入配置）")
    logger.warning(f"✅ 防火墙：          UFW 已放行新端口 {NEW_SSH_PORT}/tcp（如已安装 UFW）")
    logger.warning("✅ 配置备份：        /etc/ssh/sshd_config.bak（仅首次运行时创建）")
    if effective_config:
        logger.warning("-" * 60)
        logger.warning("🔍 服务器上 sshd_config 当前实际内容：")
        for line in effective_config.splitlines():
            logger.warning(f"   {line}")
    logger.warning("=" * 60)
    logger.warning("⚠️ 以上配置已写入目标服务器，但【尚未生效】（sshd 服务未重启）。")
    logger.warning("在您重启 SSH 服务之前，请务必再次确认：")
    logger.warning(f"1. 您已经记住了新端口号。[{NEW_SSH_PORT}]")
    logger.warning("2. 如果您使用的是云服务器（如阿里云、AWS），网页控制台的安全组已放行该端口。")
    logger.warning("3. Debian 12 / Ubuntu 22+ 会加载 /etc/ssh/sshd_config.d/*.conf 且其优先级更高，")
    logger.warning("   请确认该目录下没有配置文件覆盖 Port 或 PermitRootLogin。")
    logger.warning("   （可用 `sudo sshd -T | grep -E 'port|permitrootlogin'` 验证最终生效值）")
    logger.warning("\n确认无误后，请在目标服务器上【手动运行】以下命令应用配置：")
    logger.warning("sudo systemctl restart sshd")
    logger.warning("   (Debian/Ubuntu 系统如果提示找不到服务，请尝试 sudo systemctl restart ssh)")
    logger.warning("=" * 60 + "\n")

python.call(
    name="Reminder to manually restart SSH service",
    function=print_manual_restart_reminder,
)

# ==========================================
# 🎉 脚本执行完毕！
# 请按照上方黄色提示框中的说明，登录服务器手动完成最后一步操作。
# ==========================================

# sshd -T | grep -E "permitrootlogin|passwordauthentication|port"