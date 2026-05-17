from pyinfra import logger
from pyinfra.operations import python, server

# ==========================================
# 创建新用户并授予管理员权限的脚本
# ==========================================
# 说明：一直使用root用户操作服务器是一个非常危险的习惯。
# 任何误操作都可能对系统造成毁灭性打击，并且它也是黑客们最喜欢攻击的目标。
# 因此，我们需要创建一个新的日常使用账户，并赋予它sudo权限（即在需要时临时获取管理员权限）。

# 将 your_username 替换为你想要的用户名
TARGET_USERNAME = "i"

# 1. 创建一个新用户 & 2. 授予sudo权限
# 在 pyinfra 中，我们可以通过 server.user 操作一次性完成用户的创建和用户组的分配。
# ensure_home=True 确保为其创建家目录。
# groups=["sudo"] 相当于执行了 `usermod -aG sudo your_username`，使其能够执行管理员命令。
server.user(
    name=f"Create new user '{TARGET_USERNAME}' and grant sudo privileges",
    user=TARGET_USERNAME,
    ensure_home=True,     # 创建 /home/your_username
    shell="/bin/bash",    # 设置默认 Shell
    groups=["sudo"],      # 将新创建的用户添加到 sudo 用户组
    _sudo=True,           # 必须使用管理员权限来创建新用户
)

# 【关于密码设置的重要提示】
# 由于原生的 `adduser` 是交互式命令（会提示输入密码和个人信息），
# 而 pyinfra 这种自动化工具通常是非交互式运行的（底层使用的是 useradd），
# 因此用户创建后默认可能没有设置密码（或者被锁定）。
#
# 你有以下两种方式来让新用户能够登录：
# 1. 运行完本脚本后，用 root 登录服务器，手动执行 `passwd your_username` 来设置强密码。
# 2. （更安全、更推荐的做法）在脚本中继续添加 `ssh.keys` 操作，直接把你的公钥放进新用户的 authorized_keys 中，通过密钥登录。

# 【验证新用户】
# 设置好密码或密钥后，退出 root 登录，然后用你的新用户名重新登录：
# ssh your_username@你的服务器IP地址
# 
# 登录后，尝试执行一个需要 sudo 的命令来验证权限是否生效，比如：
# sudo apt update
# 系统会要求你输入你自己的密码。如果命令成功执行，说明权限配置正确。

def print_reminder():
    logger.warning("=" * 60)
    logger.warning(f"✅ 用户 '{TARGET_USERNAME}' 已成功创建并加入 sudo 组！")
    logger.warning("⚠️  重要提示：自动化创建并未设置密码。")
    logger.warning(f"👉 请务必在服务器上执行此命令设置密码： passwd {TARGET_USERNAME}")
    logger.warning("=" * 60)

python.call(
    name="Print password setting reminder",
    function=print_reminder,
)

# 