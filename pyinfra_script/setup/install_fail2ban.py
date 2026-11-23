import io
import ipaddress
import os
import sys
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

# （推荐）把你自己的 IP 写在本机的一个文本文件里，脚本会读取并【追加】到上面的白名单中。
# 好处：真实 IP 不用写进脚本，也就不会被提交到仓库（该文件已加入 .gitignore）。
# 文件与本脚本放在同一目录，可参考 fail2ban_ignoreip.example.txt：
#   - 每行一个 IP 或网段（CIDR），支持 IPv4 / IPv6，例如 203.0.113.10 或 198.51.100.0/24
#   - 空行会被忽略；# 之后的内容是注释
# 文件不存在时直接跳过，只使用上面的 ignoreip_list。
IGNOREIP_FILE = "fail2ban_ignoreip.txt"

# 定位文件：优先按“脚本所在目录”查找，这样从别的目录执行 pyinfra 也能找到；
# 取不到脚本路径时退回到当前工作目录。
_script_dir = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
ignoreip_file_path = os.path.join(_script_dir, IGNOREIP_FILE)
ignoreip_from_file = []

if os.path.isfile(ignoreip_file_path):
    invalid_entries = []
    # utf-8-sig：兼容 Windows 记事本保存时自动加上的 BOM
    with open(ignoreip_file_path, encoding="utf-8-sig") as f:
        for line_no, raw_line in enumerate(f, start=1):
            entry = raw_line.split("#", 1)[0].strip()
            if not entry:
                continue
            # 严格校验：白名单内容会原样写进服务器上的 jail.local，
            # 写错的内容轻则让白名单失效，重则让 fail2ban 无法启动，所以只接受合法的 IP / 网段。
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                invalid_entries.append((line_no, entry))
                continue
            if entry not in ignoreip_list and entry not in ignoreip_from_file:
                ignoreip_from_file.append(entry)

    if invalid_entries:
        logger.error("=" * 60)
        logger.error("❌ 前置检查未通过！")
        logger.error("=" * 60)
        logger.error(f"检查项：白名单文件内容校验（{ignoreip_file_path}）")
        logger.error("结  果：以下内容不是合法的 IP 或网段：")
        for line_no, entry in invalid_entries:
            logger.error(f"        第 {line_no} 行：{entry[:60]}")
        logger.error("解决办法：每行只写一个 IP 或网段，例如 203.0.113.10 或 198.51.100.0/24")
        logger.error("-" * 60)
        logger.error("🛑 脚本已中止，未对服务器进行任何修改。")
        logger.error("=" * 60)
        sys.exit(1)

    ignoreip_list = ignoreip_list + ignoreip_from_file

# 封禁策略（修改这里即可，配置文件和结尾的汇总输出都会同步使用这些值）
BANTIME = 86400   # 封禁时长（秒）：24 小时
FINDTIME = 600    # 观察窗口（秒）：10 分钟
MAXRETRY = 5      # 窗口内最大失败次数，超过即封禁

# 检测 SSH 端口，写入 [sshd] 的 port 设置。
# 为什么需要：fail2ban 自带的默认值是 port = ssh（即 22）。SSH 改到其他端口后如果不同步，
# fail2ban 虽然能识别出攻击者，但封禁规则只作用在 22 端口上，对新端口的爆破起不到拦截作用。
# 与 setup/setup_firewall.py 相同，使用 `sshd -T` 读取最终生效的配置（含 sshd_config.d/*.conf）；
# sshd 可以同时监听多个端口，这里全部写入。
# 注意：`sshd -T` 读的是【配置文件】中的端口，而不是 sshd 当前实际监听的端口。
# 如果 setup/secure_ssh.py 已写入新端口但 sshd 还没重启，这里拿到的是新端口——
# 重启之前旧端口暂时不在封禁范围内，重启后即一致。改过 SSH 端口后请重新运行本脚本。
sshd_port_output = host.get_fact(
    Command,
    "sshd -T 2>/dev/null | awk '/^port /{print $2}' || true",
    _sudo=True,
)
SSH_PORTS = []
for _port in str(sshd_port_output or "").split():
    if _port.isdigit() and _port not in SSH_PORTS:
        SSH_PORTS.append(_port)

if SSH_PORTS:
    SSHD_JAIL_PORT = ",".join(SSH_PORTS)
else:
    # 检测失败时退回 fail2ban 的默认值，不中断安装（结尾汇总会给出提醒）
    SSHD_JAIL_PORT = "ssh"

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
# 封禁规则作用的端口（自动检测自 sshd 配置；改过 SSH 端口后请重新运行本脚本）
port = {SSHD_JAIL_PORT}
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
    # fail2ban 重启后需要一两秒才能加载完 jail 并开始响应 fail2ban-client。
    # 上一步刚刚重启了服务，如果立刻查询会得到“未运行”的误报，
    # 所以这里最多等待 15 秒，每秒重试一次，查询成功就立即返回。
    jail_status = host.get_fact(
        Command,
        "i=0; while [ $i -lt 15 ]; do "
        "out=$(fail2ban-client status sshd 2>/dev/null) && break; "
        "out='__NOT_RUNNING__'; i=$((i+1)); sleep 1; done; "
        'echo "$out"',
        _sudo=True,
    )

    logger.warning("\n" + "=" * 60)
    logger.warning("📋 执行结果汇总")
    logger.warning("=" * 60)
    logger.warning("✅ fail2ban：       已安装并设为开机自启")
    logger.warning("✅ 监控目标：       SSH 登录（sshd jail，日志来源：systemd journal）")
    if SSH_PORTS:
        logger.warning(f"✅ 封禁端口：       {SSHD_JAIL_PORT}（自动检测自 sshd 配置）")
        logger.warning("                    改过 SSH 端口后请重新运行本脚本，使封禁端口保持一致")
    else:
        logger.warning("⚠️  封禁端口：       未能检测到 SSH 端口，已使用默认值 ssh（22）")
        logger.warning("                    如果 SSH 不在 22 端口，封禁将不起作用！请排查：sudo sshd -T | grep '^port '")
    logger.warning(
        f"✅ 封禁策略：       {FINDTIME // 60} 分钟内失败 {MAXRETRY} 次"
        f" → 封禁该 IP {BANTIME // 3600} 小时"
    )
    logger.warning(f"✅ 白名单 IP：      {', '.join(ignoreip_list)}")
    logger.warning("                    （以上地址永远不会被封禁）")
    if os.path.isfile(ignoreip_file_path):
        logger.warning(f"                    其中 {len(ignoreip_from_file)} 个读取自 {IGNOREIP_FILE}")
    else:
        logger.warning(f"                    未找到 {IGNOREIP_FILE}，仅使用脚本内的白名单")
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
