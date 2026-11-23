import re
import sys
from pyinfra import host, logger
from pyinfra.facts.server import Command
from pyinfra.operations import apt, files, python, server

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

# 是否把【当前运行脚本的账户】（通常是 root）已有的公钥，一并复制给新用户。
# True  = 读取当前账户 ~/.ssh/authorized_keys 中的公钥，写入新用户的 authorized_keys，
#         这样你现在用来登录 root 的那把密钥，可以直接用来登录新用户，无需手动填写 PUBLIC_KEYS。
# False = 只使用上面 PUBLIC_KEYS 中填写的公钥。
# 说明：公钥是按账户分开存放的，root 能用密钥登录并不代表新用户也能，所以需要复制这一步。
#      只会追加，不会删除新用户已有的公钥；带选项前缀的行（如 from="..." / command="..."）
#      不会被复制，避免把针对 root 的限制条件原样带给新用户。
COPY_CURRENT_USER_KEYS = True

# sudo 密码的“记住时长”（单位：分钟）。
# 背景：密钥只负责【登录】，sudo 提权验证的是该用户【自己的密码】，两者互相独立。
# sudo 验证通过后会把结果缓存一段时间，缓存按“终端会话”区分（timestamp_type=tty）：
#   -1   = 每次 SSH 连接只需输入一次密码，之后这个连接里的 sudo 都不再询问；
#          断开重连（或新开一个终端窗口）后，第一次 sudo 会重新要求输入。
#   15   = 输入一次后 15 分钟内免输（数字可自行调整）。
#   None = 不做任何配置，保持系统默认（Debian 默认 15 分钟），并移除本脚本之前写入的配置。
# 安全提示：-1 意味着一个已经 sudo 过的终端在断开前一直拥有管理员权限，
# 离开电脑时请锁屏或退出登录；随时可以执行 `sudo -k` 让当前终端立即失效。
SUDO_TIMESTAMP_TIMEOUT = -1

# ==========================================
# 🛡️ 前置安全检查：校验用户名格式
# ==========================================
# 用户名会被用于 /etc/sudoers.d/ 下的文件名和规则内容。sudoers 一旦写坏，
# 所有用户的 sudo 都会失效，所以这里只接受标准的 Linux 用户名。
# （sudo 还会忽略 sudoers.d 中文件名含 "." 的文件，因此也不允许出现点号。）
if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", TARGET_USERNAME):
    logger.error("=" * 60)
    logger.error("❌ 前置安全检查未通过！")
    logger.error("=" * 60)
    logger.error("检查项：TARGET_USERNAME 格式校验")
    logger.error(f"结  果：'{TARGET_USERNAME}' 不是合法的 Linux 用户名。")
    logger.error("解决办法：使用小写字母或下划线开头，只包含小写字母、数字、下划线、连字符。")
    logger.error("-" * 60)
    logger.error("🛑 脚本已中止，未对服务器进行任何修改。")
    logger.error("=" * 60)
    sys.exit(1)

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

# ==========================================
# 🛡️ 前置依赖检查：提权方式 & sudo 是否已安装
# ==========================================
# 精简版 Debian（很多云厂商的最小化镜像）默认【没有安装 sudo】。
# 如果此时仍然用 `sudo ...` 的方式执行命令，会直接报 "sudo: not found"。
# 因此这里先探测两件事（这两条探测命令本身都不使用 sudo）：
# 1. 当前连接用户是不是 root —— root 本身就是管理员，不需要也不应该再套一层 sudo；
# 2. 服务器上有没有 sudo 命令。
current_uid = host.get_fact(Command, "id -u")
IS_ROOT = str(current_uid or "").strip() == "0"

sudo_check = host.get_fact(
    Command,
    "command -v sudo >/dev/null 2>&1 && echo yes || echo no",
)
HAS_SUDO = str(sudo_check or "").strip() == "yes"

# 是否通过 sudo 提权：只取决于“是不是 root”，而不是“有没有 sudo”
# （root 连接时即使装了 sudo 也直接执行，少一层依赖）
USE_SUDO = not IS_ROOT

if not IS_ROOT and not HAS_SUDO:
    logger.error("=" * 60)
    logger.error("❌ 前置依赖检查未通过！")
    logger.error("=" * 60)
    logger.error("检查项：管理员权限 (root / sudo)")
    logger.error("结  果：当前连接用户不是 root，且服务器上没有安装 sudo！")
    logger.error("风  险：没有任何提权手段，无法创建用户。")
    logger.error("解决办法：改用 root 连接运行本脚本（会自动安装 sudo），例如：")
    logger.error("        pyinfra root@你的服务器IP setup/create_sudo_user.py")
    logger.error("-" * 60)
    logger.error("🛑 脚本已中止，未对服务器进行任何修改。")
    logger.error("=" * 60)
    sys.exit(1)

# 读取当前连接账户已有的公钥（见顶部 COPY_CURRENT_USER_KEYS 的说明）
# 读的是自己家目录下的文件，不需要提权；文件不存在时输出为空。
# 与 setup/secure_ssh.py 相同的匹配规则：只取 ssh-/ecdsa-/sk- 开头的有效公钥行。
MANUAL_KEYS = [key.strip() for key in PUBLIC_KEYS]
COPIED_KEYS = []
if COPY_CURRENT_USER_KEYS:
    current_keys = host.get_fact(
        Command,
        "grep -E '^(ssh-|ecdsa-|sk-)' ~/.ssh/authorized_keys 2>/dev/null || true",
    )
    for line in str(current_keys or "").splitlines():
        line = line.strip()
        if line and line not in MANUAL_KEYS and line not in COPIED_KEYS:
            COPIED_KEYS.append(line)

# 最终写入新用户的公钥 = 手动填写的 + 从当前账户复制的（已去重）
ALL_KEYS = MANUAL_KEYS + COPIED_KEYS

# 0. 确保 sudo 已安装（仅 root 连接时需要处理）
# 新用户之后要靠 sudo 提权，后续的 setup/secure_ssh.py 等脚本也都依赖 sudo，
# 所以必须在创建用户之前把它装好。apt.packages 是幂等的：已安装则不做任何事。
# （非 root 连接能走到这里，说明 sudo 已经存在，无需安装。）
if IS_ROOT:
    apt.packages(
        name="Ensure sudo is installed",
        packages=["sudo"],
        update=True,        # 新服务器的软件包索引往往是空的，先 apt update
        cache_time=3600,    # 一小时内更新过索引则跳过，保持重复运行时的速度
        _sudo=False,        # 此时可能还没有 sudo，root 直接执行
    )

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
    public_keys=ALL_KEYS or None,  # 有公钥则写入 authorized_keys（追加，不删除已有的）
    _sudo=USE_SUDO,       # 创建用户需要管理员权限：root 直接执行，普通用户通过 sudo 提权
)

# 3. 配置 sudo 密码的记住时长（见顶部 SUDO_TIMESTAMP_TIMEOUT 的说明）
# 规则写在 /etc/sudoers.d/ 下的独立文件里，且用 `Defaults:用户名` 只对这一个用户生效，
# 不改动 /etc/sudoers 主文件，也不影响其他用户。
SUDOERS_FILE = f"/etc/sudoers.d/90-session-{TARGET_USERNAME}"

if SUDO_TIMESTAMP_TIMEOUT is None:
    files.file(
        name="Remove sudo session timeout config (use system default)",
        path=SUDOERS_FILE,
        present=False,
        _sudo=USE_SUDO,
    )
else:
    # timestamp_type=tty：缓存按终端会话区分（记录终端和会话 ID），
    # 所以新的 SSH 连接即使分配到同一个终端编号，也必须重新输入密码。
    SUDOERS_LINE = (
        f"Defaults:{TARGET_USERNAME} "
        f"timestamp_timeout={int(SUDO_TIMESTAMP_TIMEOUT)}, timestamp_type=tty"
    )
    # 写入步骤（任何一步失败都不会留下损坏的配置）：
    # 1) 内容已一致则直接跳过；
    # 2) 先写到带 .tmp 后缀的临时文件——sudo 会忽略 sudoers.d 中文件名含 "." 的文件，
    #    所以临时文件即使内容有误也不会生效；
    # 3) 用 visudo -cf 校验语法，通过后才改名为正式文件，否则删除临时文件并报错。
    # umask 337 使文件权限为 0440（sudo 要求 sudoers 文件不可被其他人写入）。
    server.shell(
        name=f"Configure sudo password caching for '{TARGET_USERNAME}'",
        commands=[
            f"grep -qxF '{SUDOERS_LINE}' {SUDOERS_FILE} 2>/dev/null || "
            f"( umask 337 && printf '%s\\n' '{SUDOERS_LINE}' > {SUDOERS_FILE}.tmp "
            # visudo 位于 /usr/sbin，非交互式会话的 PATH 不一定包含它，所以写绝对路径
            f"&& /usr/sbin/visudo -cf {SUDOERS_FILE}.tmp >/dev/null "
            f"&& mv -f {SUDOERS_FILE}.tmp {SUDOERS_FILE} ) "
            f"|| {{ rm -f {SUDOERS_FILE}.tmp; exit 1; }}"
        ],
        _sudo=USE_SUDO,
    )

# 【关于密码设置的重要提示】
# 由于原生的 `adduser` 是交互式命令（会提示输入密码和个人信息），
# 而 pyinfra 这种自动化工具通常是非交互式运行的（底层使用的是 useradd），
# 因此用户创建后【没有可用密码】（密码处于锁定状态）。
#
# 登录和提权是两回事：
# - 登录：推荐在顶部的 PUBLIC_KEYS 中填入公钥，用密钥登录（无需密码）。
# - 提权：sudo 验证的是该用户自己的密码。只有密钥、没有密码的用户【无法使用 sudo】。
#
# 所以无论是否填写了公钥，都必须用 root 登录服务器执行一次 `passwd your_username`。
# 这个密码只在登录后给 sudo 使用，SSH 仍可保持仅密钥登录（PasswordAuthentication no）。
# ⚠️ 必须在运行 setup/secure_ssh.py 禁用 root 登录【之前】完成，否则将没有任何账户能提权。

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
    if IS_ROOT and not HAS_SUDO:
        logger.warning("✅ sudo 软件包：     服务器原本未安装，本次已自动安装")
    if SUDO_TIMESTAMP_TIMEOUT is None:
        logger.warning("✅ sudo 密码缓存：   系统默认（未写入自定义配置）")
    elif int(SUDO_TIMESTAMP_TIMEOUT) < 0:
        logger.warning("✅ sudo 密码缓存：   每次 SSH 连接只需输入一次，断开重连后重新询问")
    else:
        logger.warning(f"✅ sudo 密码缓存：   输入一次后 {int(SUDO_TIMESTAMP_TIMEOUT)} 分钟内免输")

    if ALL_KEYS:
        logger.warning(f"✅ SSH 公钥：        已写入 {len(ALL_KEYS)} 个公钥到 authorized_keys")
        logger.warning(f"                     （手动填写 {len(PUBLIC_KEYS)} 个，从当前账户复制 {len(COPIED_KEYS)} 个）")
    elif COPY_CURRENT_USER_KEYS:
        logger.warning("⚠️  SSH 公钥：        未配置（PUBLIC_KEYS 为空，当前账户也没有可复制的公钥）")
    else:
        logger.warning("⚠️  SSH 公钥：        未配置（PUBLIC_KEYS 为空）")

    # 从服务器实际读取密码状态：passwd -S 第 2 列，P = 已设置，L = 锁定，NP = 空密码
    # （读取其他用户的密码状态需要管理员权限）
    pw_status = host.get_fact(
        Command,
        f"passwd -S {TARGET_USERNAME} 2>/dev/null | awk '{{print $2}}' || true",
        _sudo=USE_SUDO,
    )
    has_password = str(pw_status or "").strip() in ("P", "PS")

    if has_password:
        logger.warning("✅ 用户密码：        已设置（sudo 可正常验证）")
    else:
        logger.warning("❌ 用户密码：        未设置 —— 该用户目前【无法使用 sudo】")

    logger.warning("-" * 60)
    if ALL_KEYS:
        logger.warning("🔑 可直接使用密钥登录：")
        logger.warning(f"👉 ssh {TARGET_USERNAME}@你的服务器IP")
    if not has_password:
        logger.warning("🔒 还差一步（必须做）：用 root 登录服务器，为该用户设置密码：")
        logger.warning(f"👉 passwd {TARGET_USERNAME}")
        logger.warning("   密钥只管登录，sudo 验证的是这个密码；没有密码就无法提权。")
        logger.warning("   ⚠️ 必须在运行 setup/secure_ssh.py 禁用 root 登录【之前】完成，否则会被锁死！")
        if not ALL_KEYS:
            logger.warning("   （建议同时在脚本顶部填写 PUBLIC_KEYS 后重新运行，改用更安全的密钥登录）")
    logger.warning("=" * 60)

python.call(
    name="Print user creation summary",
    function=print_summary,
)

# 