from pyinfra.operations import apt, files, server

# 在 Debian 系统中安装 fail2ban
apt.packages(
    name="Install fail2ban",
    packages=["fail2ban"],
    update=True,
    _sudo=True,
)

# 可以修改变量来设置ignoreip
ignoreip_list = ["127.0.0.1"]

# 第一步：复制默认配置文件
server.shell(
    name="Copy default jail.conf to jail.local",
    commands=["cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local"],
    _sudo=True,
)

# 第二步：修改配置，主要是 ignoreip_list
# 查找对应注释掉的内容并做修改
ignoreip_str = " ".join(ignoreip_list)
files.line(
    name="Update ignoreip in jail.local",
    path="/etc/fail2ban/jail.local",
    line=r"^#?ignoreip\s*=.*",
    replace=f"ignoreip = {ignoreip_str}",
    _sudo=True,
)

files.line(
    name="Update bantime in jail.local",
    path="/etc/fail2ban/jail.local",
    line=r"^bantime\s*=.*",
    replace="bantime = 86400",
    _sudo=True,
)

files.line(
    name="Update findtime in jail.local",
    path="/etc/fail2ban/jail.local",
    line=r"^findtime\s*=.*",
    replace="findtime = 600",
    _sudo=True,
)

files.line(
    name="Update maxretry in jail.local",
    path="/etc/fail2ban/jail.local",
    line=r"^maxretry\s*=.*",
    replace="maxretry = 5",
    _sudo=True,
)

files.replace(
    name="Enable sshd jail",
    path="/etc/fail2ban/jail.local",
    text=r"^\[sshd\]",
    replace=r"[sshd]\nenabled = true",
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

# sudo fail2ban-client status sshd
# sudo fail2ban-client status （这会列出所有当前运行的 Jail 名称）。