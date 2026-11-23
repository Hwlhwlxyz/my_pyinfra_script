import re
import shlex
import sys
from pyinfra import host, logger
from pyinfra.facts.server import Command

# ==========================================
# 服务器安全加固【只读】验证脚本
# ==========================================
# 用途：检查 setup/ 目录下各脚本（setup/create_sudo_user.py / setup/secure_ssh.py / setup/setup_firewall.py /
# setup/install_fail2ban.py / setup/setup_auto_upgrades.py）的加固结果是否真正生效，
# 并重点找出会导致“被锁死在服务器外”的配置问题。
#
# 用法（-y 用于跳过结尾的 Execute? 确认，见下方说明）：
#   pyinfra -y root@你的服务器IP verify_server.py
#   pyinfra -y 你的服务器IP --user 用户名 --port 端口 [--sudo-password '密码'] verify_server.py
#   pyinfra -y @local verify_server.py
#
# 关于结尾的 "Detected changes ... Execute? [y/n]"：
# 这是 pyinfra 固定会问的一句。本脚本没有任何操作，所以变更表格是空的，
# 报告在这个提示出现之前就已经打印完毕；输入 y 或 n 都不会改变服务器上的任何东西。
# 提示中的 "N warnings shown" 指的是报告本身的那些行（报告通过 logger.warning 输出）。
#
# 【只读保证】
# 本脚本没有使用 pyinfra.operations 中的任何操作，只通过 host.get_fact(Command, ...)
# 读取信息，因此不会对服务器做任何修改，可以放心反复运行。
#
# 【注意】
# 本脚本是通过【当前已建立的连接】运行的，它无法证明“一个全新的 SSH 登录”一定能成功。
# 关闭旧会话之前，请务必在另一台机器 / 另一个终端用 check_access.py 实测新登录。

# （可选）您日常使用的 sudo 用户名。
# 留空 "" 则检查 sudo 组中的【每一个】成员；填写后只检查这一个用户。
EXPECTED_USER = ""

# ==========================================
# 🛡️ 前置检查：提权方式（与 setup/create_sudo_user.py 相同的判断逻辑）
# ==========================================
# 精简版 Debian 可能根本没有安装 sudo，所以先用【不带 sudo】的命令探测：
# 1. 当前连接用户是不是 root —— root 直接执行命令，不再套一层 sudo；
# 2. 服务器上有没有 sudo 命令。
# 这里显式传 _sudo=False：即使命令行带了 --sudo，也要拿到“连接用户本身”的身份。
current_uid = host.get_fact(Command, "id -u", _sudo=False)
IS_ROOT = str(current_uid or "").strip() == "0"

current_user = host.get_fact(Command, "id -un 2>/dev/null || echo unknown", _sudo=False)
CURRENT_USER = str(current_user or "").strip() or "unknown"

sudo_check = host.get_fact(
    Command,
    "command -v sudo >/dev/null 2>&1 && echo yes || echo no",
    _sudo=False,
)
HAS_SUDO = str(sudo_check or "").strip() == "yes"

# 是否通过 sudo 提权：只取决于“是不是 root”，而不是“有没有 sudo”
USE_SUDO = not IS_ROOT

if not IS_ROOT and not HAS_SUDO:
    # 这不是“检查结果”，而是“根本无法检查”：很多探测（sshd -T、ufw status、
    # 读取其他用户的 authorized_keys 等）都需要管理员权限，继续执行只会得到误导性的结果。
    logger.error("=" * 60)
    logger.error("❌ 无法进行验证！")
    logger.error("=" * 60)
    logger.error("检查项：管理员权限 (root / sudo)")
    logger.error(f"结  果：当前连接用户 {CURRENT_USER} 不是 root，且服务器上没有安装 sudo！")
    logger.error("说  明：大部分检查项需要管理员权限才能读取，无法继续。")
    logger.error("解决办法：改用 root 连接运行本脚本，例如：")
    logger.error("        pyinfra root@你的服务器IP verify_server.py")
    logger.error("-" * 60)
    logger.error("🛑 脚本已中止（本脚本为只读脚本，服务器未发生任何修改）。")
    logger.error("=" * 60)
    sys.exit(1)


def probe(cmd):
    """在服务器上执行一条只读命令，返回去掉首尾空白的输出（永远是 str，不会是 None）。

    为什么要这样包装：
    - Command fact 在远程命令退出码非 0 时会直接报错，所以用 `( ... ) || true`
      保证整条命令永远以 0 退出（各探测命令内部仍可自行 `|| echo 标记` 区分情况）；
    - 输出为空时 Command fact 返回 None，这里统一转成 ""；
    - sshd / ufw / passwd 等命令位于 /usr/sbin，非交互式 SSH 会话的 PATH
      可能不包含它，因此先把 sbin 目录补进 PATH；
    - ufw / passwd / systemctl 的输出会随系统语言翻译（如中文环境下 ufw 输出“状态：激活”），
      统一设置 LC_ALL=C 得到英文输出，下面的文本匹配才可靠。
    """
    full_cmd = (
        'export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin" LC_ALL=C; '
        f"( {cmd} ) || true"
    )
    output = host.get_fact(Command, full_cmd, _sudo=USE_SUDO)
    return str(output or "").strip()


# ==========================================
# 结果收集
# ==========================================
# 每条结果为 (级别, 标题, 详情, 修复建议)，按检查类别分组，最后统一输出。
# 级别：PASS（通过）/ WARN（建议处理）/ FAIL（必须处理）
LOCK_MARK = "🔒 锁死风险"
ICONS = {"PASS": "✅", "WARN": "⚠️ ", "FAIL": "❌"}
SECTIONS = {}  # 类别名 -> [(level, title, detail, fix), ...]（dict 保持插入顺序）


def add(section, level, title, detail="", fix="", lockout=False):
    """记录一条检查结果。lockout=True 表示该问题可能导致无法再登录 / 无法再获得 root 权限。"""
    if lockout:
        title = f"{LOCK_MARK}｜{title}"
    SECTIONS.setdefault(section, []).append((level, title, detail, fix))


def parse_int(text):
    text = (text or "").strip()
    return int(text) if text.isdigit() else 0


# ==========================================
# 1. sudo 是否已安装
# ==========================================
SEC_SUDO = "1. sudo"
if HAS_SUDO:
    add(SEC_SUDO, "PASS", "sudo 已安装")
else:
    # 能走到这里说明当前是 root 连接（非 root 且无 sudo 已在上面中止）
    add(
        SEC_SUDO, "FAIL", "sudo 未安装",
        "普通用户无法提权。一旦禁用 root 登录，将没有任何账户能执行管理员操作。",
        "用 root 执行：apt install sudo（或重新运行 setup/create_sudo_user.py）",
        lockout=True,
    )

# ==========================================
# 2. sudo 用户：是否存在、是否有公钥、密码状态
# ==========================================
SEC_USERS = "2. sudo 用户"

# getent group sudo 输出形如：sudo:x:27:alice,bob
group_line = probe("getent group sudo")
group_fields = group_line.split(":")
SUDO_MEMBERS = []
if len(group_fields) >= 4:
    SUDO_MEMBERS = [u.strip() for u in group_fields[3].split(",") if u.strip()]

if SUDO_MEMBERS:
    add(SEC_USERS, "PASS", f"sudo 组成员：{', '.join(SUDO_MEMBERS)}")
else:
    add(
        SEC_USERS, "FAIL", "sudo 组中没有任何用户",
        "禁用 root 登录后，将没有任何账户能执行管理员操作。",
        "运行 setup/create_sudo_user.py 创建 sudo 用户",
        lockout=True,
    )

if EXPECTED_USER:
    USERS_TO_CHECK = [EXPECTED_USER]
    if EXPECTED_USER not in SUDO_MEMBERS:
        add(
            SEC_USERS, "FAIL", f"指定的用户 {EXPECTED_USER} 不在 sudo 组中",
            "该用户无法通过 sudo 执行管理员命令。",
            f"用 root 执行：usermod -aG sudo {EXPECTED_USER}",
        )
else:
    USERS_TO_CHECK = list(SUDO_MEMBERS)

# NOPASSWD 规则（尽力而为）：用户密码被锁定时，只有 NOPASSWD 规则能让 sudo 不问密码。
# sudoers 文件权限是 0440，只有 root 能读，所以这条探测需要提权。
NOPASSWD_LINES = [
    line.strip()
    for line in probe("grep -rhE 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null").splitlines()
    if line.strip() and not line.strip().startswith("#")
]


def has_nopasswd(user, groups):
    """判断是否有 NOPASSWD 规则覆盖该用户（直接写用户名、%用户所在组 或 ALL）。"""
    for line in NOPASSWD_LINES:
        who = line.split()[0]
        if who == user or who == "ALL":
            return True
        if who.startswith("%") and who[1:] in groups:
            return True
    return False


def password_status(user):
    """passwd -S 输出形如：alice P 2024-01-01 0 99999 7 -1，第 2 列为密码状态。"""
    fields = probe(f"passwd -S {shlex.quote(user)} 2>/dev/null").split()
    status = fields[1] if len(fields) >= 2 else "?"
    # Debian/Ubuntu 用 P / L / NP；部分发行版用 PS / LK，这里一并兼容
    return {"PS": "P", "LK": "L"}.get(status, status)


# root 是否设有密码：如果有，sudo 用户在 sudo 不可用时还能用 `su -` 兜底
ROOT_PW = password_status("root")

# 每个用户的检查结果，供后面的“SSH 登录通路”判断使用
USER_INFO = {}

for user in USERS_TO_CHECK:
    q_user = shlex.quote(user)

    id_out = probe(f"id {q_user} 2>/dev/null || echo __NO_USER__")
    if not id_out or "__NO_USER__" in id_out:
        add(
            SEC_USERS, "FAIL", f"用户 {user} 不存在",
            "",
            "检查 EXPECTED_USER 是否填写正确，或运行 setup/create_sudo_user.py 创建该用户",
        )
        continue

    # id 输出形如：uid=1000(alice) gid=1000(alice) groups=1000(alice),27(sudo)
    groups = re.findall(r"\(([^)]+)\)", id_out.split("groups=", 1)[1]) if "groups=" in id_out else []

    # 通过 getent passwd 获取真实家目录（不要假设一定是 /home/用户名）
    home = probe(f"getent passwd {q_user} | cut -d: -f6")
    key_count = 0
    if home:
        auth_file = shlex.quote(home.rstrip("/") + "/.ssh/authorized_keys")
        # 与 setup/secure_ssh.py 相同的匹配规则：ssh-/ecdsa-/sk- 开头的有效公钥行。
        # 无匹配时 grep -c 输出 "0"；文件不存在时输出为空，两种情况都按 0 处理。
        key_count = parse_int(probe(f"grep -cE '^(ssh-|ecdsa-|sk-)' {auth_file} 2>/dev/null"))

    pw = password_status(user)
    nopasswd = has_nopasswd(user, groups)
    USER_INFO[user] = {"keys": key_count, "pw": pw, "nopasswd": nopasswd}

    add(SEC_USERS, "PASS", f"用户 {user} 存在", id_out)

    if key_count > 0:
        add(SEC_USERS, "PASS", f"用户 {user} 已配置 {key_count} 个 SSH 公钥", f"{home}/.ssh/authorized_keys")
    else:
        add(
            SEC_USERS, "WARN", f"用户 {user} 没有配置 SSH 公钥",
            f"未在 {home or '(家目录未知)'}/.ssh/authorized_keys 中找到 ssh-/ecdsa-/sk- 开头的公钥行。",
            f"在本机执行：ssh-copy-id -i ~/.ssh/id_ed25519.pub {user}@服务器IP",
        )

    # 密码状态 —— 这是最容易被忽略的锁死原因：
    # setup/create_sudo_user.py 只写入公钥、不设置密码时，该用户的密码处于【锁定】状态。
    # 他能用密钥登录，但执行 sudo 时系统会要求输入“他自己的密码”——而他根本没有密码。
    # 此时一旦禁用了 root 登录，就再也没有人能获得 root 权限。
    if pw == "P":
        add(SEC_USERS, "PASS", f"用户 {user} 已设置密码（sudo 可正常验证）")
    elif pw == "L":
        if nopasswd:
            add(
                SEC_USERS, "PASS", f"用户 {user} 密码已锁定，但存在 NOPASSWD 规则",
                "sudo 不会询问密码，可以正常提权。",
            )
        else:
            detail = (
                "该用户没有可用密码（只配置了公钥时的默认状态），执行 sudo 时会要求输入密码而无法通过。\n"
                "一旦禁用 root 登录（或已经禁用），将没有任何人能获得 root 权限。"
            )
            if ROOT_PW == "P":
                detail += "\n（root 当前设有密码，可暂时用 `su -` 兜底，但不建议依赖这一点）"
            add(
                SEC_USERS, "FAIL", f"用户 {user} 的密码已锁定，无法使用 sudo",
                detail,
                f"趁 root 仍可登录时，用 root 执行：passwd {user}",
                lockout=True,
            )
    elif pw == "NP":
        add(
            SEC_USERS, "WARN", f"用户 {user} 的密码为空",
            "空密码存在安全风险；sudo 能否使用取决于 PAM 配置（nullok）。",
            f"用 root 执行：passwd {user}",
        )
    else:
        add(
            SEC_USERS, "WARN", f"无法读取用户 {user} 的密码状态",
            "passwd -S 没有返回可识别的结果。",
            f"手动执行：sudo passwd -S {user}",
        )

# ==========================================
# 3. sshd 配置：语法 + 实际生效值
# ==========================================
SEC_SSHD = "3. SSH 服务配置"

# sshd -t：检查配置文件语法。错误信息输出在 stderr，用 2>&1 收集进来。
# 语法错误时 sshd 重启会失败 —— 当前会话断开后将无法再登录。
sshd_t = probe("sshd -t 2>&1 && echo __SSHD_T_OK__ || echo __SSHD_T_FAIL__")
sshd_t_msgs = "\n".join(
    line for line in sshd_t.splitlines() if line.strip() not in ("__SSHD_T_OK__", "__SSHD_T_FAIL__")
).strip()
if "__SSHD_T_OK__" in sshd_t:
    if sshd_t_msgs:
        add(SEC_SSHD, "WARN", "sshd -t 语法检查通过，但有警告信息", sshd_t_msgs, "根据上述提示清理 sshd_config")
    else:
        add(SEC_SSHD, "PASS", "sshd -t 语法检查通过")
else:
    add(
        SEC_SSHD, "FAIL", "sshd -t 语法检查失败",
        (sshd_t_msgs or "（没有输出，可能未安装 openssh-server）")
        + "\n配置有误时 sshd 将无法重启，当前会话断开后将无法再登录！",
        "修复 /etc/ssh/sshd_config（或 sshd_config.d/*.conf）后再执行 sudo sshd -t 确认，修复前不要重启 sshd、不要断开当前会话",
        lockout=True,
    )

# sshd -T：输出 sshd 实际生效的最终配置（已合并 sshd_config.d/*.conf 等 Include 文件）
sshd_T = probe(
    "sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication) '"
)
SSHD_CFG = {}
for line in sshd_T.splitlines():
    key, _, value = line.strip().partition(" ")
    SSHD_CFG.setdefault(key.lower(), []).append(value.strip().lower())

CFG_PORTS = sorted({int(p) for p in SSHD_CFG.get("port", []) if p.isdigit()})
PERMIT_ROOT = (SSHD_CFG.get("permitrootlogin") or [""])[0]
PASSWORD_AUTH = (SSHD_CFG.get("passwordauthentication") or [""])[0]
PUBKEY_AUTH = (SSHD_CFG.get("pubkeyauthentication") or [""])[0]
CFG_PORTS_STR = ", ".join(str(p) for p in CFG_PORTS)

if not sshd_T:
    add(
        SEC_SSHD, "WARN", "无法读取 sshd 生效配置（sshd -T 无输出）",
        "以下与端口相关的检查（重启检测、防火墙放行）将无法进行。",
        "手动执行：sudo sshd -T | grep -E '^(port|permitrootlogin|passwordauthentication) '",
    )
else:
    # 端口
    if not CFG_PORTS:
        add(SEC_SSHD, "WARN", "未能解析 sshd 端口", sshd_T)
    elif CFG_PORTS == [22]:
        add(
            SEC_SSHD, "WARN", "SSH 端口仍为默认的 22",
            "默认端口是自动化扫描和暴力破解的首要目标。",
            "运行 setup/secure_ssh.py 更改端口",
        )
    else:
        add(SEC_SSHD, "PASS", f"SSH 端口（配置值）：{CFG_PORTS_STR}")

    # root 登录
    if PERMIT_ROOT == "no":
        add(SEC_SSHD, "PASS", "PermitRootLogin = no（已禁止 root 直接登录）")
    elif PERMIT_ROOT == "yes":
        add(
            SEC_SSHD, "WARN", "PermitRootLogin = yes（root 仍可用密码直接登录）",
            "root 是暴力破解的首要目标。",
            "确认 sudo 用户可以登录并能使用 sudo 后，运行 setup/secure_ssh.py",
        )
    else:
        # prohibit-password / without-password / forced-commands-only：root 仍可用密钥登录
        add(
            SEC_SSHD, "WARN", f"PermitRootLogin = {PERMIT_ROOT or '未知'}",
            "root 仍可通过密钥登录（setup/secure_ssh.py 的目标值为 no）。",
            "确认 sudo 用户可以登录并能使用 sudo 后，运行 setup/secure_ssh.py；"
            "并检查 /etc/ssh/sshd_config.d/*.conf 是否覆盖了该值",
        )

    # 密码登录（本目录脚本不会修改此项，仅报告）
    if PASSWORD_AUTH == "no":
        add(SEC_SSHD, "PASS", "PasswordAuthentication = no（仅允许密钥登录）")
    elif PASSWORD_AUTH == "yes":
        add(
            SEC_SSHD, "PASS", "PasswordAuthentication = yes（允许密码登录）",
            "可选加固：确认密钥登录正常后可改为 no，彻底杜绝密码爆破。",
        )
    else:
        add(SEC_SSHD, "WARN", f"PasswordAuthentication = {PASSWORD_AUTH or '未知'}")

    # 公钥登录
    if PUBKEY_AUTH == "no":
        add(
            SEC_SSHD, "WARN", "PubkeyAuthentication = no（已禁用公钥登录）",
            "已配置的 authorized_keys 将全部失效。",
            "在 sshd_config 中设置 PubkeyAuthentication yes",
        )
    else:
        add(SEC_SSHD, "PASS", f"PubkeyAuthentication = {PUBKEY_AUTH or '未知'}")

    # SSH 登录通路：综合判断是否还有 sudo 用户能登录进来
    if USER_INFO:
        loginable = []
        for user, info in USER_INFO.items():
            by_key = info["keys"] > 0 and PUBKEY_AUTH != "no"
            by_password = info["pw"] == "P" and PASSWORD_AUTH == "yes"
            if by_key or by_password:
                loginable.append(f"{user}（{'密钥' if by_key else '密码'}）")
        if loginable:
            add(SEC_SSHD, "PASS", f"可登录的 sudo 用户：{', '.join(loginable)}")
        else:
            if PASSWORD_AUTH == "no":
                reason = "已禁用密码登录，且没有任何 sudo 用户配置了可用的 SSH 公钥。"
            else:
                reason = "没有任何 sudo 用户配置了可用的 SSH 公钥或可用的登录密码。"
            if PERMIT_ROOT != "no":
                reason += "\n目前 root 仍可登录，但一旦禁用 root 登录就会被锁死。"
            add(
                SEC_SSHD, "FAIL", "没有任何 sudo 用户能通过 SSH 登录",
                reason,
                "为 sudo 用户添加公钥：ssh-copy-id -i ~/.ssh/id_ed25519.pub 用户名@服务器IP",
                lockout=True,
            )

# ==========================================
# 4. sshd 是否需要重启（配置端口 vs 实际监听端口）
# ==========================================
SEC_RESTART = "4. sshd 重启状态"

# 实际监听端口来源 1：ss 中进程名为 sshd 的监听套接字（-p 需要 root 才能看到进程名）
LISTEN_PORTS = set()
HAS_SS = probe("command -v ss >/dev/null 2>&1 && echo yes || echo no") == "yes"
if HAS_SS:
    for line in probe("ss -tlnp 2>/dev/null | grep sshd").splitlines():
        fields = line.split()
        # 列：State Recv-Q Send-Q Local-Address:Port Peer-Address:Port Process
        if len(fields) >= 4:
            port = fields[3].rsplit(":", 1)[-1]
            if port.isdigit():
                LISTEN_PORTS.add(int(port))

# 实际监听端口来源 2：Ubuntu 22.10+ 默认使用 systemd socket 激活（ssh.socket），
# 此时监听者是 systemd 而不是 sshd，ss 中看不到 sshd，需要读取 ssh.socket 的 Listen 属性。
SOCKET_ACTIVATED = probe("systemctl is-active ssh.socket 2>/dev/null") == "active"
if SOCKET_ACTIVATED:
    socket_listen = probe("systemctl show -p Listen ssh.socket 2>/dev/null")
    for port in re.findall(r":(\d+) \(Stream\)", socket_listen):
        LISTEN_PORTS.add(int(port))

if SOCKET_ACTIVATED:
    RESTART_CMD = "sudo systemctl daemon-reload && sudo systemctl restart ssh.socket"
else:
    RESTART_CMD = "sudo systemctl restart ssh   （或 sudo systemctl restart sshd）"

LISTEN_PORTS_STR = ", ".join(str(p) for p in sorted(LISTEN_PORTS))

if not CFG_PORTS:
    add(SEC_RESTART, "WARN", "无法判断：未能读取 sshd 配置端口")
elif not LISTEN_PORTS:
    add(
        SEC_RESTART, "WARN", "无法检测 sshd 实际监听端口",
        "服务器上没有 ss 命令，或未找到 sshd 的监听套接字。" if not HAS_SS
        else "ss 中未找到 sshd 的监听套接字。",
        "手动执行：sudo ss -tlnp | grep -E 'sshd|systemd'",
    )
elif set(CFG_PORTS) != LISTEN_PORTS:
    add(
        SEC_RESTART, "WARN",
        f"配置已写入但 sshd 未重启，当前仍监听 {LISTEN_PORTS_STR}；重启后将变为 {CFG_PORTS_STR}",
        "重启前请先确认防火墙（含云厂商安全组）已放行新端口。",
        f"重启命令：{RESTART_CMD}\n"
        "⚠️ 重启后【保持当前会话不要关闭】，另开一个新终端测试登录：\n"
        f"   ssh -p {CFG_PORTS[0]} 用户名@服务器IP\n"
        "   新登录成功后再关闭旧会话。",
    )
else:
    add(SEC_RESTART, "PASS", f"sshd 实际监听端口与配置一致：{LISTEN_PORTS_STR}")

# ==========================================
# 5. 防火墙 (UFW)
# ==========================================
SEC_UFW = "5. 防火墙 (UFW)"


def ufw_spec_covers(spec, port):
    """判断一条 UFW 规则的 To 字段（如 12233/tcp、22、1000:2000/tcp、OpenSSH）是否覆盖该端口。"""
    if spec == "OpenSSH":
        # OpenSSH 应用配置文件固定对应 22 端口
        return port == 22
    if spec == "Anywhere":
        # 形如 `ufw allow from 1.2.3.4` 的规则：对该来源放行全部端口。
        # 这里不区分来源 IP（带 from 限制的端口规则同样不区分），只避免把
        # “按来源 IP 白名单放行”的常见配置误报成锁死风险。
        return True
    ports_part, _, proto = spec.partition("/")
    if proto and proto != "tcp":
        return False
    for item in ports_part.split(","):
        if ":" in item:
            lo, _, hi = item.partition(":")
            if lo.isdigit() and hi.isdigit() and int(lo) <= port <= int(hi):
                return True
        elif item.isdigit() and int(item) == port:
            return True
    return False


HAS_UFW = probe("command -v ufw >/dev/null 2>&1 && echo yes || echo no") == "yes"

if not HAS_UFW:
    add(
        SEC_UFW, "WARN", "UFW 未安装",
        "服务器没有启用主机防火墙（如仅依赖云厂商安全组，可忽略）。",
        "运行 setup/setup_firewall.py",
    )
else:
    ufw_out = probe("ufw status verbose 2>/dev/null")
    if "Status: active" not in ufw_out:
        add(
            SEC_UFW, "WARN", "UFW 已安装但未启用",
            ufw_out.splitlines()[0] if ufw_out else "（ufw status 无输出）",
            "运行 setup/setup_firewall.py",
        )
    else:
        add(SEC_UFW, "PASS", "UFW 已启用")

        # 收集入站放行规则的 To 字段（ALLOW / LIMIT，排除 OUT / FWD 出站和转发规则）
        allow_specs = []
        for line in ufw_out.splitlines():
            m = re.match(r"^(.+?)\s+(ALLOW|LIMIT)(?:\s+(IN|OUT|FWD))?(?:\s|$)", line)
            if not m or m.group(3) in ("OUT", "FWD"):
                continue
            # 去掉 "(v6)"、"on eth0" 等后缀，只保留端口说明
            allow_specs.append(m.group(1).split()[0])

        default_m = re.search(r"Default:\s*(\w+) \(incoming\)", ufw_out)
        default_incoming = default_m.group(1) if default_m else ""

        def port_allowed(port):
            return default_incoming == "allow" or any(ufw_spec_covers(s, port) for s in allow_specs)

        if default_incoming == "allow":
            add(
                SEC_UFW, "WARN", "UFW 默认策略为允许所有入站连接",
                "防火墙虽已启用，但实际上没有拦截任何端口。",
                "sudo ufw default deny incoming（执行前务必确认 SSH 端口已放行）",
            )

        if not CFG_PORTS:
            add(SEC_UFW, "WARN", "无法确认 SSH 端口是否放行（未能读取 sshd 配置端口）")
        else:
            missing = [p for p in CFG_PORTS if not port_allowed(p)]
            if len(missing) == len(CFG_PORTS):
                add(
                    SEC_UFW, "FAIL", f"SSH 端口 {CFG_PORTS_STR} 未在 UFW 中放行",
                    "UFW 已启用且默认拒绝入站，sshd（重启后）使用的端口被拦截，新连接将无法建立！",
                    f"立即执行：sudo ufw allow {CFG_PORTS[0]}/tcp",
                    lockout=True,
                )
            elif missing:
                add(
                    SEC_UFW, "WARN", f"部分 SSH 端口未放行：{', '.join(str(p) for p in missing)}",
                    "",
                    f"sudo ufw allow {missing[0]}/tcp",
                )
            else:
                add(SEC_UFW, "PASS", f"SSH 端口 {CFG_PORTS_STR} 已放行")

        # sshd 尚未重启时，当前实际监听的端口也必须放行，否则在重启前无法建立新连接
        for port in sorted(LISTEN_PORTS - set(CFG_PORTS)):
            if not port_allowed(port):
                add(
                    SEC_UFW, "WARN", f"sshd 当前实际监听的端口 {port} 未放行",
                    "在 sshd 重启之前，新的 SSH 连接将无法建立（现有会话不受影响）。",
                    f"重启 sshd 使新端口生效，或临时执行：sudo ufw allow {port}/tcp",
                )

        # 已迁移到新端口，但 22 端口仍放行（setup/setup_firewall.py 迁移期会临时保留）
        if CFG_PORTS and 22 not in CFG_PORTS and any(ufw_spec_covers(s, 22) for s in allow_specs):
            add(
                SEC_UFW, "WARN", "22 端口仍在 UFW 中放行",
                f"SSH 已改用端口 {CFG_PORTS_STR}，22 端口是迁移期临时保留的。",
                f"sshd 重启且确认可以通过新端口 {CFG_PORTS[0]} 登录后，执行：\n"
                "sudo ufw delete allow 22/tcp",
            )

# ==========================================
# 6. fail2ban
# ==========================================
SEC_F2B = "6. fail2ban"


def parse_f2b_jail(text):
    """从 jail.d/*.conf、jail.local、jail.d/*.local（按 fail2ban 的读取顺序拼接）中
    找出 [sshd] 的 port 和 banaction 设置，后出现的覆盖先出现的。"""
    port_value = None
    banaction = None
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("##FILE"):
            section = None  # 每个文件重新开始
            continue
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if raw[:1] in (" ", "\t"):
            continue  # 多行值的续行，忽略
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip().lower()
        value = value.split(" #")[0].split(" ;")[0].strip()
        if section == "sshd" and key == "port":
            port_value = value
        if section in ("sshd", "DEFAULT") and key == "banaction":
            banaction = value
    return port_value, banaction


def f2b_port_ranges(value):
    """把 port 设置（如 "ssh"、"12233"、"ssh,12233"、"0:65535"）解析为端口区间列表。
    遇到无法识别的写法（其他服务名、%(变量)s 插值等）返回 None，表示无法判断。"""
    ranges = []
    for token in re.split(r"[,\s]+", value):
        if not token:
            continue
        if token.isdigit():
            ranges.append((int(token), int(token)))
        elif token == "ssh":
            ranges.append((22, 22))  # /etc/services 中 ssh = 22
        elif re.fullmatch(r"\d+:\d+", token):
            lo, hi = token.split(":")
            ranges.append((int(lo), int(hi)))
        else:
            return None
    return ranges


HAS_F2B = probe("command -v fail2ban-client >/dev/null 2>&1 && echo yes || echo no") == "yes"

if not HAS_F2B:
    add(SEC_F2B, "WARN", "fail2ban 未安装", "SSH 端口没有暴力破解防护。", "运行 setup/install_fail2ban.py")
else:
    f2b_active = probe("systemctl is-active fail2ban 2>/dev/null")
    if f2b_active == "active":
        add(SEC_F2B, "PASS", "fail2ban 服务正在运行")
    else:
        add(
            SEC_F2B, "WARN", f"fail2ban 服务未运行（状态：{f2b_active or '未知'}）",
            "",
            "sudo systemctl enable --now fail2ban；排查：sudo systemctl status fail2ban",
        )

    jail_status = probe("fail2ban-client status sshd 2>/dev/null || echo __NO_JAIL__")
    if not jail_status or "__NO_JAIL__" in jail_status:
        add(
            SEC_F2B, "WARN", "sshd jail 未运行",
            "",
            "运行 setup/install_fail2ban.py；排查：sudo fail2ban-client status",
        )
    else:
        banned = re.search(r"Currently banned:\s*(\d+)", jail_status)
        add(
            SEC_F2B, "PASS", "sshd jail 正在运行",
            f"当前封禁 IP 数：{banned.group(1)}" if banned else "",
        )

    # jail 监控的端口是否覆盖 sshd 实际端口：
    # jail.conf 中 [sshd] 默认 port = ssh（即 22）。SSH 改用其他端口后如果没有同步修改，
    # fail2ban 虽然能识别攻击者，但封禁规则只作用于 22 端口，对新端口的爆破起不到拦截作用。
    jail_text = probe(
        "for f in /etc/fail2ban/jail.d/*.conf /etc/fail2ban/jail.local /etc/fail2ban/jail.d/*.local; "
        'do if [ -f "$f" ]; then echo "##FILE $f"; cat "$f"; echo; fi; done'
    )
    port_value, banaction = parse_f2b_jail(jail_text)
    effective_port_value = port_value or "ssh"
    if banaction and "allports" in banaction:
        add(SEC_F2B, "PASS", f"封禁动作为 {banaction}（封禁全部端口，与 SSH 端口无关）")
    elif CFG_PORTS:
        ranges = f2b_port_ranges(effective_port_value)
        if ranges is None:
            add(
                SEC_F2B, "WARN", f"无法判断 sshd jail 的端口设置是否覆盖 SSH 端口（port = {effective_port_value}）",
                "",
                "手动确认 /etc/fail2ban/jail.local 中 [sshd] 的 port 包含实际 SSH 端口",
            )
        else:
            uncovered = [p for p in CFG_PORTS if not any(lo <= p <= hi for lo, hi in ranges)]
            source = "jail.local / jail.d" if port_value else "未设置，使用 jail.conf 默认值"
            if uncovered:
                add(
                    SEC_F2B, "WARN",
                    f"sshd jail 的端口（port = {effective_port_value}）未覆盖 SSH 端口 {', '.join(str(p) for p in uncovered)}",
                    f"端口设置来源：{source}。封禁规则只作用于上述端口，对实际 SSH 端口的爆破无拦截效果。",
                    f"在 /etc/fail2ban/jail.local 的 [sshd] 段中加入：port = {CFG_PORTS_STR}\n"
                    "然后执行：sudo systemctl restart fail2ban",
                )
            else:
                add(SEC_F2B, "PASS", f"sshd jail 端口覆盖 SSH 端口（port = {effective_port_value}）")

# ==========================================
# 7. 自动安全更新
# ==========================================
SEC_APT = "7. 自动更新"

uu_installed = probe(
    "dpkg -s unattended-upgrades 2>/dev/null | grep -q '^Status: install ok installed' && echo yes || echo no"
) == "yes"
if uu_installed:
    add(SEC_APT, "PASS", "unattended-upgrades 已安装")
else:
    add(SEC_APT, "WARN", "unattended-upgrades 未安装", "", "运行 setup/setup_auto_upgrades.py")

# 预期输出：APT::Periodic::Unattended-Upgrade "1";
# 用 grep 精确筛选这一项：旧版 apt-config 会忽略参数输出全部配置，直接匹配 "1" 可能误判
uu_config = probe("apt-config dump 2>/dev/null | grep -E '^APT::Periodic::Unattended-Upgrade '")
if '"1"' in uu_config:
    add(SEC_APT, "PASS", "自动更新已启用（APT::Periodic::Unattended-Upgrade = 1）")
else:
    add(
        SEC_APT, "WARN", "自动更新未启用",
        f"当前值：{uu_config or '（未设置）'}",
        "运行 setup/setup_auto_upgrades.py；手动查看：apt-config dump APT::Periodic",
    )

# ==========================================
# 📋 输出报告
# ==========================================
counts = {"PASS": 0, "WARN": 0, "FAIL": 0}
lockout_count = 0

logger.warning("\n" + "=" * 60)
logger.warning(f"📋 服务器安全加固验证报告：{host.name}")
if IS_ROOT:
    logger.warning("   连接身份：root（直接执行，未使用 sudo）")
else:
    logger.warning(f"   连接身份：{CURRENT_USER}（通过 sudo 提权读取）")
logger.warning("   本脚本只读取信息，未对服务器进行任何修改。")
logger.warning("=" * 60)

for section, items in SECTIONS.items():
    logger.warning(f"【{section}】")
    for level, title, detail, fix in items:
        counts[level] += 1
        if level == "FAIL" and title.startswith(LOCK_MARK):
            lockout_count += 1
        logger.warning(f"{ICONS[level]} {title}")
        for line in detail.splitlines():
            logger.warning(f"      {line}")
        if fix and level != "PASS":
            for i, line in enumerate(fix.splitlines()):
                logger.warning(f"   👉 {line}" if i == 0 else f"      {line}")
    logger.warning("-" * 60)

summary = f"✅ 通过 {counts['PASS']} 项 / ⚠️ 警告 {counts['WARN']} 项 / ❌ 失败 {counts['FAIL']} 项"
if counts["FAIL"]:
    if lockout_count:
        summary += f"（其中 {LOCK_MARK} {lockout_count} 项）"
    logger.warning(f"❌ 结论：存在必须处理的问题 —— {summary}")
    if lockout_count:
        logger.warning(f"   {LOCK_MARK}：请先修复带 🔒 的项目，修复前【不要关闭当前 SSH 会话】、不要重启 sshd！")
elif counts["WARN"]:
    logger.warning(f"⚠️ 结论：基本可用，有建议处理的项目 —— {summary}")
else:
    logger.warning(f"✅ 结论：全部检查通过 —— {summary}")
logger.warning("-" * 60)
logger.warning("ℹ️ 提醒：本脚本通过【当前已建立的连接】运行，无法证明“全新的 SSH 登录”一定能成功。")
logger.warning("   关闭当前会话前，请在另一台机器上运行：python check_access.py  实测新登录。")
logger.warning("=" * 60 + "\n")
