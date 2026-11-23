import sys
from pyinfra import host, logger
from pyinfra.facts.server import Command
from pyinfra.operations import apt, server, python

# ==========================================
# 配置基础防火墙 (UFW) 脚本
# ==========================================
# 防火墙是服务器的第一道防线。UFW (Uncomplicated Firewall)
# 是一个非常易于使用的防火墙管理工具，使用系统底层的iptables进行设置。

# 是否放行 Web 端口（80/443）。如果这台服务器不打算部署网站，请改为 False。
ALLOW_WEB = True

# ==========================================
# 🛡️ 防锁死检查（前置安全检查）
# ==========================================
# UFW 的默认策略是拒绝所有入站连接。如果在【不知道 SSH 实际端口】的情况下
# 启用防火墙，SSH 端口没有被放行，您将被立即锁死在服务器外。
# 因此：必须成功检测到 SSH 端口，脚本才允许继续执行。

# 动态获取 SSH 端口：使用 `sshd -T` 输出 sshd 实际生效的最终配置，
# 这比手动解析 sshd_config 更可靠——它会把 /etc/ssh/sshd_config.d/*.conf
# 等 Include 文件也一并计算在内。
# 注意：sudo 权限通过 _sudo=True 参数交给 pyinfra 统一处理，
# 不要把 sudo 写在命令字符串里（passwordless sudo 未配置时会卡住等待输入密码）。
sshd_port_output = host.get_fact(
    Command,
    "sshd -T 2>/dev/null | awk '/^port /{print $2}' || true",
    _sudo=True,
)

if not sshd_port_output or not sshd_port_output.split() or not sshd_port_output.split()[0].isdigit():
    logger.error("=" * 60)
    logger.error("❌ 防锁死检查未通过！")
    logger.error("=" * 60)
    logger.error("检查项：SSH 端口自动检测（sshd -T）")
    logger.error("结  果：未能检测到 sshd 正在使用的端口！")
    logger.error("风  险：UFW 默认拒绝所有入站连接。在不确定 SSH 端口的情况下")
    logger.error("        启用防火墙，会导致您被立即锁死在服务器外。")
    logger.error("解决办法：登录服务器执行以下命令排查 sshd 配置是否正常：")
    logger.error("        sudo sshd -T | grep '^port '")
    logger.error("-" * 60)
    logger.error("🛑 脚本已中止，未对服务器进行任何修改（防火墙未启用）。")
    logger.error("👉 请先解决上述问题，然后重新运行本脚本。")
    logger.error("=" * 60)
    sys.exit(1)

# sshd 支持监听多个端口，这里取第一个
SSH_PORT = sshd_port_output.split()[0]

logger.warning("=" * 60)
logger.warning("🛡️ 防锁死检查通过，开始配置防火墙：")
logger.warning(f"   ✅ 已检测到 SSH 实际端口：{SSH_PORT}（该端口将被放行）")
logger.warning("=" * 60)

# 1. 安装 UFW (通常已预装，但为了确保安全我们再声明一次)
apt.packages(
    name="Install UFW",
    packages=["ufw"],
    update=True,
    _sudo=True,
)

# 2. 配置并启用 UFW
# 在非交互式脚本中，执行 `ufw enable` 时会提示“可能会中断现有连接”并要求输入 y 确认。
# 这里我们使用 `ufw --force enable` 来跳过这个交互式确认。
ufw_commands = [
    # 仅在 UFW 尚未启用的情况下（即首次运行）设置默认规则
    # 这样如果在以后您修改了默认策略，再次执行脚本时就不会覆盖您的自定义设置
    "if ufw status | grep -qw inactive; then ufw default deny incoming; ufw default allow outgoing; fi",

    # 放行检测到的 SSH 端口
    f"ufw allow {SSH_PORT}/tcp",
]

if SSH_PORT != "22":
    # SSH 已迁移到非默认端口：迁移期间临时保留 22 端口，防止新端口
    # 尚未验证可登录时被锁在门外。确认新端口可用后请手动关闭
    # （脚本结尾会输出对应的提醒和命令）。
    ufw_commands.append("ufw allow 22/tcp")

if ALLOW_WEB:
    # 如果你计划部署网站，需要允许 HTTP 和 HTTPS
    ufw_commands.append("ufw allow http")   # 允许 80 端口
    ufw_commands.append("ufw allow https")  # 允许 443 端口

# 启用防火墙
ufw_commands.append("ufw --force enable")

server.shell(
    name="Configure UFW rules and enable firewall",
    commands=ufw_commands,
    _sudo=True,
)

# 3. 输出当前放行的端口列表
def show_ufw_status():
    ufw_output = host.get_fact(Command, "ufw status numbered", _sudo=True)
    logger.warning("\n" + "=" * 50)
    logger.warning("📋 执行结果汇总")
    logger.warning("=" * 50)
    logger.warning("✅ 防火墙状态：   UFW 已启用（开机自动生效）")
    logger.warning("✅ 默认策略：     拒绝所有入站连接，允许所有出站连接")
    logger.warning("                  （即：除下方明确放行的端口外，其余端口全部关闭）")
    logger.warning(f"✅ 已放行端口：   {SSH_PORT}/tcp （SSH，自动检测自 sshd 配置）")
    if SSH_PORT != "22":
        logger.warning("✅ 已放行端口：   22/tcp   （旧 SSH 端口，迁移期临时保留）")
    if ALLOW_WEB:
        logger.warning("✅ 已放行端口：   80/tcp   （HTTP）")
        logger.warning("✅ 已放行端口：   443/tcp  （HTTPS）")
    else:
        logger.warning("🚫 未放行 Web 端口：80/443 保持关闭（ALLOW_WEB = False）")
    logger.warning("-" * 50)
    logger.warning("🔍 服务器上 UFW 当前实际规则：")
    for line in ufw_output.splitlines():
        logger.warning(line)
    if SSH_PORT != "22":
        logger.warning("-" * 50)
        logger.warning(f"⚠️ 为防止锁死，22 端口目前仍保持放行（SSH 实际端口为 {SSH_PORT}）。")
        logger.warning("👉 确认可以通过新端口正常登录后，请手动执行以下命令关闭旧端口：")
        logger.warning("   sudo ufw delete allow 22/tcp")
    logger.warning("=" * 50 + "\n")

python.call(
    name="Show UFW allowed ports",
    function=show_ufw_status,
)
