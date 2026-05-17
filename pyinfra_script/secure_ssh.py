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

# 0. 备份原始 sshd_config（仅在备份不存在时创建，避免覆盖首次备份）
server.shell(
    name="Backup sshd_config before modification",
    commands=[
        "cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.bak",
    ],
    _sudo=True,
)

# 1. 更改 SSH 端口
# 先注释掉原来的 Port 行（保留原始值作为参考），然后在其后插入新端口
files.replace(
    name="Comment out existing Port line",
    path="/etc/ssh/sshd_config",
    text="^Port ",
    replace="#Port ",
    _sudo=True,
)

files.block(
    name=f"Set SSH port to {NEW_SSH_PORT}",
    path="/etc/ssh/sshd_config",
    content=f"Port {NEW_SSH_PORT}",
    after=True,
    line="#Port ",
    marker="# {mark} PYINFRA SSH PORT",
    _sudo=True,
)

# 2. 禁止 Root 用户通过 SSH 直接登录
# 🔴 安全检查：确保在禁用 root 登录前，系统里至少有一个拥有 sudo 权限的普通用户
# 通过检查 /etc/group 里面 sudo 组或 wheel 组（CentOS）的成员列表
sudo_users = host.get_fact(Command, "grep -E '^sudo:|^wheel:' /etc/group | cut -d: -f4 | tr -d '\n' || true")

if not sudo_users or sudo_users.strip() == "":
    logger.error("❌ 严重安全拦截：未检测到任何具备 sudo 权限的普通用户！")
    logger.error("⚠️ 如果现在禁用 root 登录，您将被彻底锁死在服务器外。")
    logger.error("👉 请先执行 `create_sudo_user.py` 创建一个具有 sudo 权限的账户。")
    sys.exit(1)

# 先注释掉原来的 PermitRootLogin 行（无论是 yes/no/prohibit-password）
files.replace(
    name="Comment out existing PermitRootLogin line",
    path="/etc/ssh/sshd_config",
    text="^PermitRootLogin ",
    replace="#PermitRootLogin ",
    _sudo=True,
)

files.block(
    name="Disable root login over SSH",
    path="/etc/ssh/sshd_config",
    content="PermitRootLogin no",
    after=True,
    line="#PermitRootLogin ",
    marker="# {mark} PYINFRA SSH ROOT LOGIN",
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

# 4. 提示用户手动重启 SSH 服务
# 鉴于修改 SSH 配置具有较高风险，现将重启步骤交由用户手动确认并执行
def print_manual_restart_reminder():
    logger.warning("\n" + "=" * 60)
    logger.warning("新端口和禁止 root 登录的配置已经写入目标服务器，但尚未生效。")
    logger.warning("在您重启 SSH 服务之前，请务必再次确认：")
    logger.warning(f"1. 您已经记住了新端口号。[{NEW_SSH_PORT}]")
    logger.warning("2. 如果您使用的是云服务器（如阿里云、AWS），网页控制台的安全组已放行该端口。")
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