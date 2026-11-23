import io
from pyinfra import host, logger
from pyinfra.facts.server import Command
from pyinfra.operations import apt, files, python, server

# 在 Debian 系统中安装 fail2ban
# python3-systemd：Debian 12 默认没有安装 rsyslog（因此没有 /var/log/auth.log），
# fail2ban 需要通过 systemd journal 读取 sshd 日志（配合下方 backend = systemd）
apt.packages(
    name="Install fail2ban",
    packages=["fail2ban", "python3-systemd"],
    update=True,
    _sudo=True,
)

# 白名单：这些 IP 永不封禁。可以把你自己的固定 IP 加进来，防止输错密码把自己封掉，
# 例如：ignoreip_list = ["127.0.0.1", "203.0.113.10"]
# ⚠️ 这是你的真实来源地址，属于隐私信息——如果本仓库是公开的，不要把填好的值提交上去。
ignoreip_list = ["127.0.0.1"]

# 封禁策略（修改这里即可，配置文件和结尾的汇总输出都会同步使用这些值）
BANTIME = 86400   # 封禁时长（秒）：24 小时
FINDTIME = 600    # 观察窗口（秒）：10 分钟
MAXRETRY = 5      # 窗口内最大失败次数，超过即封禁

# fail2ban 官方推荐做法：不要整份复制 jail.conf，
# 而是只把需要覆盖的配置写入 jail.local（fail2ban 会先读 jail.conf，再用 jail.local 覆盖同名配置）。
# 使用 files.put 声明式管理整个文件，天然幂等：内容没有变化时不会产生任何操作，
# 也避免了之前“每次运行都重新复制 jail.conf”导致配置被反复重置的问题。
jail_local_content = f"""[DEFAULT]
# 使用 systemd journal 作为日志后端（适配 Debian 12+ 没有 /var/log/auth.log 的情况）
backend = systemd

# 白名单 IP（这些地址永远不会被封禁）
ignoreip = {" ".join(ignoreip_list)}

# 封禁时长（秒）
bantime = {BANTIME}

# 观察窗口（秒）
findtime = {FINDTIME}

# 窗口内最大失败次数，超过即触发封禁
maxretry = {MAXRETRY}

[sshd]
enabled = true
"""

files.put(
    name="Write fail2ban overrides to jail.local",
    src=io.StringIO(jail_local_content),
    dest="/etc/fail2ban/jail.local",
    _sudo=True,
)

# 确保 fail2ban 服务启动并在系统启动时自动运行，重启服务以应用最新配置
server.service(
    name="Enable and start fail2ban service",
    service="fail2ban",
    running=True,
    enabled=True,
    restarted=True,
    _sudo=True,
)

# 打印执行结果汇总，并从服务器实际读取 fail2ban 运行状态进行验证
def print_summary():
    jail_status = host.get_fact(
        Command,
        "fail2ban-client status sshd 2>/dev/null || echo '__NOT_RUNNING__'",
        _sudo=True,
    )

    logger.warning("\n" + "=" * 60)
    logger.warning("📋 执行结果汇总")
    logger.warning("=" * 60)
    logger.warning("✅ fail2ban：       已安装并设为开机自启")
    logger.warning("✅ 监控目标：       SSH 登录（sshd jail，日志来源：systemd journal）")
    logger.warning(
        f"✅ 封禁策略：       {FINDTIME // 60} 分钟内失败 {MAXRETRY} 次"
        f" → 封禁该 IP {BANTIME // 3600} 小时"
    )
    logger.warning(f"✅ 白名单 IP：      {', '.join(ignoreip_list)}")
    logger.warning("                    （以上地址永远不会被封禁）")
    logger.warning("-" * 60)
    if not jail_status or "__NOT_RUNNING__" in jail_status:
        logger.warning("❌ 验证失败：sshd jail 未在运行！请登录服务器排查：")
        logger.warning("   sudo systemctl status fail2ban")
        logger.warning("   sudo fail2ban-client status")
    else:
        logger.warning("🔍 服务器上 sshd jail 当前实际状态：")
        for line in jail_status.splitlines():
            logger.warning(f"   {line}")
    logger.warning("-" * 60)
    logger.warning("👉 常用命令：查看封禁 sudo fail2ban-client status sshd")
    logger.warning("            手动解封 sudo fail2ban-client set sshd unbanip <IP>")
    logger.warning("=" * 60 + "\n")

python.call(
    name="Print fail2ban summary",
    function=print_summary,
)
