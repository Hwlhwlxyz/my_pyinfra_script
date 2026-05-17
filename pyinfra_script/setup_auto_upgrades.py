import io
from pyinfra.operations import apt, files, server

# ==========================================
# 自动更新配置脚本 (Debian 系)
# ==========================================
# 使用 Unattended Upgrades 来自动安装安全更新和普通软件更新。


# 1. 安装自动更新核心软件
apt.packages(
    name="Install unattended-upgrades",
    packages=["unattended-upgrades"],
    update=True,
    _sudo=True,
)

# 1.1 如果配置文件被删除过，dpkg 不会自动恢复，需要用 --force-confmiss 强制恢复
server.shell(
    name="Restore missing config file if deleted",
    commands=[
        "test -f /etc/apt/apt.conf.d/50unattended-upgrades || "
        "apt-get -o Dpkg::Options::='--force-confmiss' install --reinstall -y unattended-upgrades",
    ],
    _sudo=True,
)

# 2. 生成配置文件 20auto-upgrades
# 相当于非交互式地运行 `dpkg-reconfigure -plow unattended-upgrades`
# 我们直接将配置写入文件，确保系统的 Update-Package-Lists 和 Unattended-Upgrade 周期设为 1（每天执行）
auto_upgrades_content = """APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
"""
files.put(
    name="Enable automatic upgrades (Write to 20auto-upgrades)",
    src=io.StringIO(auto_upgrades_content),
    dest="/etc/apt/apt.conf.d/20auto-upgrades",
    _sudo=True,
)

# 3. 配置 50unattended-upgrades (包含普通软件更新和自动清理未使用包)

# 备份原始配置文件（仅在备份不存在时创建，避免覆盖首次备份）
server.shell(
    name="Backup 50unattended-upgrades before modification",
    commands=[
        "cp -n /etc/apt/apt.conf.d/50unattended-upgrades /etc/apt/apt.conf.d/50unattended-upgrades.bak",
    ],
    _sudo=True,
)

# 开启普通软件更新 ("origin=Debian,codename=${distro_codename}-updates")
# files.line: line=搜索正则, replace=替换文本
UPDATES_PATTERN = r'"origin=Debian,codename=\${distro_codename}-updates"'
files.line(
    name="Enable normal software updates",
    path="/etc/apt/apt.conf.d/50unattended-upgrades",
    line=UPDATES_PATTERN,
    replace='        "origin=Debian,codename=${distro_codename}-updates";',
    _sudo=True,
)

# 开启删除不再需要的旧内核 (Remove-Unused-Kernel-Packages)
# files.line(
#     name="Enable automatic removal of unused kernel packages",
#     path="/etc/apt/apt.conf.d/50unattended-upgrades",
#     line=r'Unattended-Upgrade::Remove-Unused-Kernel-Packages',
#     replace='Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";',
#     _sudo=True,
# )

# 开启如果软件包更新后不再需要，则删除未使用的依赖 (Remove-New-Unused-Dependencies)
# files.line(
#     name="Enable automatic removal of new unused dependencies",
#     path="/etc/apt/apt.conf.d/50unattended-upgrades",
#     line=r'Unattended-Upgrade::Remove-New-Unused-Dependencies',
#     replace='Unattended-Upgrade::Remove-New-Unused-Dependencies "true";',
#     _sudo=True,
# )

# 开启删除未使用的依赖 (Remove-Unused-Dependencies)
# files.line(
#     name="Enable automatic removal of unused dependencies",
#     path="/etc/apt/apt.conf.d/50unattended-upgrades",
#     line=r'Unattended-Upgrade::Remove-Unused-Dependencies',
#     replace='Unattended-Upgrade::Remove-Unused-Dependencies "true";',
#     _sudo=True,
# )

# 4. 检测配置
# 打印配置以确保自动更新已经被正确设置（预期回馈有 "1"）
server.shell(
    name="Check APT auto-upgrade configuration",
    commands=[
        "apt-config dump APT::Periodic::Unattended-Upgrade"
    ],
    _sudo=True,
)
