import io
from pyinfra import host, logger
from pyinfra.facts.server import Command
from pyinfra.operations import apt, files, python, server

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

# 自动清理相关的可选项：把想启用的项改为 True 即可，无需再复制粘贴操作代码
CLEANUP_OPTIONS = {
    # 删除不再需要的旧内核
    "Remove-Unused-Kernel-Packages": False,
    # 软件包更新后不再需要时，删除新产生的未使用依赖
    "Remove-New-Unused-Dependencies": False,
    # 删除未使用的依赖
    "Remove-Unused-Dependencies": False,
}

for option, enabled in CLEANUP_OPTIONS.items():
    if enabled:
        files.line(
            name=f"Enable Unattended-Upgrade::{option}",
            path="/etc/apt/apt.conf.d/50unattended-upgrades",
            line=rf"Unattended-Upgrade::{option}",
            replace=f'Unattended-Upgrade::{option} "true";',
            _sudo=True,
        )

# 4. 打印执行结果汇总，并从服务器实际读取配置进行验证（预期值为 "1"）
def print_summary():
    result = host.get_fact(
        Command,
        "apt-config dump APT::Periodic::Unattended-Upgrade",
        _sudo=True,
    )

    logger.warning("\n" + "=" * 60)
    logger.warning("📋 执行结果汇总")
    logger.warning("=" * 60)
    logger.warning("✅ unattended-upgrades： 已安装")
    logger.warning("✅ 更新频率：            每天自动检查并安装一次")
    logger.warning("✅ 更新范围：            安全更新 + Debian 常规更新源 (-updates)")
    for option, enabled in CLEANUP_OPTIONS.items():
        state = "已开启" if enabled else "未开启（默认）"
        logger.warning(f"{'✅' if enabled else '➖'} 自动清理 {option}： {state}")
    logger.warning("-" * 60)
    if result and '"1"' in result:
        logger.warning(f"🔍 服务器配置验证通过： {result.strip()}")
    else:
        logger.warning("❌ 验证失败：未读取到预期配置（应为 \"1\"），请登录服务器检查：")
        logger.warning("   apt-config dump APT::Periodic")
        if result:
            logger.warning(f"   当前实际值：{result.strip()}")
    logger.warning("-" * 60)
    logger.warning("👉 模拟运行一次自动更新： sudo unattended-upgrade --dry-run --debug")
    logger.warning("👉 更新日志： /var/log/unattended-upgrades/unattended-upgrades.log")
    logger.warning("=" * 60 + "\n")

python.call(
    name="Print auto-upgrade summary",
    function=print_summary,
)
