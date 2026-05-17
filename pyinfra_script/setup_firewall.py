import re
from pyinfra import host, logger
from pyinfra.facts.server import Command
from pyinfra.operations import apt, server, python

# ==========================================
# 配置基础防火墙 (UFW) 脚本
# ==========================================
# 防火墙是服务器的第一道防线。UFW (Uncomplicated Firewall) 
# 是一个非常易于使用的防火墙管理工具，使用系统底层的iptables进行设置。

# 动态获取服务器端口：在 Python 控制端获取并解析远程配置
# 使用 sudo cat 来确保即便文件权限较严也能读取
sshd_config_content = host.get_fact(Command, "sudo cat /etc/ssh/sshd_config 2>/dev/null || true")

SSH_PORT = "22"
if sshd_config_content:
    # 使用 Python 正则表达式匹配端口号 (?m 表示多行模式匹配 ^)
    match = re.search(r'(?m)^Port\s+(\d+)', sshd_config_content)
    if match:
        SSH_PORT = match.group(1)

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
server.shell(
    name="Configure UFW rules and enable firewall",
    commands=[
        # 仅在 UFW 尚未启用的情况下（即首次运行）设置默认规则
        # 这样如果在以后您修改了默认策略，再次执行脚本时就不会覆盖您的自定义设置
        "if ufw status | grep -qw inactive; then ufw default deny incoming; ufw default allow outgoing; fi",
        
        # 先放行 22 端口，防止断开连接
        "ufw allow 22/tcp",
        # 允许必要的连接
        # 使用 Python 解析到的端口号进行放行
        f"ufw allow {SSH_PORT}/tcp",
        
        # 如果你计划部署网站，也需要允许 HTTP 和 HTTPS：
        "ufw allow http",   # 允许 80 端口
        "ufw allow https",  # 允许 443 端口
        
        # 启用防火墙
        "ufw --force enable",
    ],
    _sudo=True,
)

# 3. 输出当前放行的端口列表
def show_ufw_status():
    ufw_output = host.get_fact(Command, "sudo ufw status numbered")
    logger.warning("\n" + "=" * 50)
    logger.warning("当前 UFW 防火墙放行端口：")
    logger.warning("=" * 50)
    for line in ufw_output.splitlines():
        logger.warning(line)
    logger.warning("=" * 50 + "\n")

python.call(
    name="Show UFW allowed ports",
    function=show_ufw_status,
)
