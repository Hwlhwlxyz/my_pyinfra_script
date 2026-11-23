import sys
from pyinfra import host, logger
from pyinfra.facts.server import Command
from pyinfra.operations import python, server

# ==========================================
# 创建新用户并授予管理员权限的脚本
# ==========================================
# 说明：一直使用root用户操作服务器是一个非常危险的习惯。
# 任何误操作都可能对系统造成毁灭性打击，并且它也是黑客们最喜欢攻击的目标。
# 因此，我们需要创建一个新的日常使用账户，并赋予它sudo权限（即在需要时临时获取管理员权限）。

# 将 your_username 替换为你想要的用户名
TARGET_USERNAME = "i"

# （推荐）在这里填入你的 SSH 公钥，创建用户时会自动写入其 authorized_keys，
# 这样无需设置密码即可直接通过密钥登录（也就是下方“方式 2”的自动化实现）。
# 留空 [] 则跳过，之后需按提示手动设置密码。
# 例如：PUBLIC_KEYS = ["ssh-ed25519 AAAAC3... you@example.com"]
PUBLIC_KEYS = []

# ==========================================
# 🛡️ 前置安全检查：校验 PUBLIC_KEYS 内容
# ==========================================
# 检查未通过时：打印失败原因 → 立即中止脚本 → 服务器上不会发生任何修改。
# 主要防止两类错误：
# 1. 误粘贴了【私钥】（id_ed25519 而不是 id_ed25519.pub）——私钥绝不能上传到服务器！
# 2. 粘贴了格式错误的内容——会导致新用户创建后无法用密钥登录。
for key in PUBLIC_KEYS:
    if "PRIVATE KEY" in key:
        logger.error("=" * 60)
        logger.error("❌ 前置安全检查未通过！")
        logger.error("=" * 60)
        logger.error("检查项：PUBLIC_KEYS 内容校验")
        logger.error("结  果：检测到您粘贴的是【私钥】(PRIVATE KEY)，不是公钥！")
        logger.error("风  险：私钥等同于您的登录密码，绝对不能上传到服务器。")
        logger.error("解决办法：请改为粘贴对应的 .pub 公钥文件内容，例如：")
        logger.error("        cat ~/.ssh/id_ed25519.pub")
        logger.error("-" * 60)
        logger.error("🛑 脚本已中止，未对服务器进行任何修改。")
        logger.error("=" * 60)
        sys.exit(1)
    if not key.strip().startswith(("ssh-", "ecdsa-", "sk-")):
        logger.error("=" * 60)
        logger.error("❌ 前置安全检查未通过！")
        logger.error("=" * 60)
        logger.error("检查项：PUBLIC_KEYS 内容校验")
        logger.error(f"结  果：以下内容不是有效的 SSH 公钥格式：")
        logger.error(f"        {key[:60]}...")
        logger.error("风  险：写入无效公钥会导致新用户无法通过密钥登录。")
        logger.error("解决办法：公钥应以 ssh-/ecdsa-/sk- 开头，可通过以下命令查看：")
        logger.error("        cat ~/.ssh/id_ed25519.pub")
        logger.error("-" * 60)
        logger.error("🛑 脚本已中止，未对服务器进行任何修改。")
        logger.error("=" * 60)
        sys.exit(1)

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
    public_keys=PUBLIC_KEYS or None,  # 如已配置公钥，直接写入 authorized_keys
    _sudo=True,           # 必须使用管理员权限来创建新用户
)

# 【关于密码设置的重要提示】
# 由于原生的 `adduser` 是交互式命令（会提示输入密码和个人信息），
# 而 pyinfra 这种自动化工具通常是非交互式运行的（底层使用的是 useradd），
# 因此用户创建后默认可能没有设置密码（或者被锁定）。
#
# 你有以下两种方式来让新用户能够登录：
# 1. 运行完本脚本后，用 root 登录服务器，手动执行 `passwd your_username` 来设置强密码。
# 2. （更安全、更推荐的做法）在顶部的 PUBLIC_KEYS 中填入你的公钥，
#    server.user 的 public_keys 参数会直接把公钥写进新用户的 authorized_keys 中，通过密钥登录。

# 【验证新用户】
# 设置好密码或密钥后，退出 root 登录，然后用你的新用户名重新登录：
# ssh your_username@你的服务器IP地址
# 
# 登录后，尝试执行一个需要 sudo 的命令来验证权限是否生效，比如：
# sudo apt update
# 系统会要求你输入你自己的密码。如果命令成功执行，说明权限配置正确。

def print_summary():
    # 从服务器实际读取用户信息进行验证，而不是只打印“应该已创建”
    user_info = host.get_fact(
        Command,
        f"id {TARGET_USERNAME} 2>/dev/null || echo '__NOT_FOUND__'",
    )

    logger.warning("=" * 60)
    logger.warning("📋 执行结果汇总")
    logger.warning("=" * 60)

    if not user_info or "__NOT_FOUND__" in user_info:
        logger.warning(f"❌ 验证失败：系统中未找到用户 '{TARGET_USERNAME}'，请检查上方报错！")
        logger.warning("=" * 60)
        return

    logger.warning(f"✅ 账户已创建：      {TARGET_USERNAME}")
    logger.warning(f"   服务器验证 (id)： {user_info.strip()}")
    logger.warning(f"✅ 家目录：          /home/{TARGET_USERNAME}")
    logger.warning("✅ 默认 Shell：      /bin/bash")
    logger.warning("✅ sudo 权限：       已加入 sudo 组（可执行管理员命令）")
    if PUBLIC_KEYS:
        logger.warning(f"✅ SSH 公钥：        已写入 {len(PUBLIC_KEYS)} 个公钥到 authorized_keys")
        logger.warning("-" * 60)
        logger.warning("🔑 可直接使用密钥登录：")
        logger.warning(f"👉 ssh {TARGET_USERNAME}@你的服务器IP")
    else:
        logger.warning("⚠️  SSH 公钥：        未配置（PUBLIC_KEYS 为空）")
        logger.warning("⚠️  登录密码：        未设置（自动化创建不设置密码）")
        logger.warning("-" * 60)
        logger.warning(f"👉 请务必在服务器上执行此命令设置密码： passwd {TARGET_USERNAME}")
        logger.warning("   （或在本脚本顶部填写 PUBLIC_KEYS 后重新运行，改用更安全的密钥登录）")
    logger.warning("=" * 60)

python.call(
    name="Print user creation summary",
    function=print_summary,
)

# 