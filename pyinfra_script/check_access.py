#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SSH 加固后的“防锁死”登录验证脚本
==========================================
⚠️ 本脚本在【你自己的电脑】上运行（Windows / macOS / Linux 均可），不是在服务器上运行。

为什么需要它：
  setup/create_sudo_user.py / setup/secure_ssh.py 会创建 sudo 用户、把 SSH 换到新端口、
  禁止 root 登录、开启 ufw。setup/secure_ssh.py 故意【不】自动重启 sshd，由你手动重启。
  重启之后，必须先证明“一个全新的登录”能成功、而且登录后能用 sudo，
  才可以关闭手里那个已经登录的旧会话 —— 否则一旦关掉，就可能再也进不去了。
  本脚本用系统自带的 OpenSSH 客户端（ssh 命令）从外部真实地发起新连接，
  逐项检查，最后给出一个明确结论：能不能安全关闭旧会话。

什么时候运行：
  1. （主要场景）在服务器上执行 `sudo systemctl restart ssh` 之后，
     【保持旧会话不要关闭】，在另一台电脑 / 另一个终端运行本脚本；
     看到 “✅ 可以安全关闭旧会话” 之后，才关闭旧会话。
     （重启 sshd 不会断开已经建立的会话，所以旧会话就是你的“救生绳”。）
  2. 也可以在重启 sshd【之前】先跑一遍，让 --port 指向旧端口（例如 22），
     提前验证新用户的密钥登录和 sudo 是否正常。
     此时 root 仍能登录属于预期（配置还没生效），会以 ⚠️ 提示显示。

运行环境：
  Python 3.9+，只使用标准库；依赖系统自带的 ssh 命令
  （Windows 10/11、macOS、Linux 默认都有）。
  Windows 上如果没有：设置 → 应用 → 可选功能 → 添加功能 → “OpenSSH 客户端”。

用法示例：
  # 重启 sshd 之后，验证新端口 12233（旧端口 22 会顺带检查是否已关闭）
  python check_access.py 203.0.113.10 --user i --port 12233

  # 指定私钥；第一次连接新端口时，在【核对过主机指纹】后自动信任
  python check_access.py 203.0.113.10 --user i --port 12233 --identity ~/.ssh/id_ed25519 --accept-new

  # 重启 sshd 之前，先在旧端口 22 上验证新用户能登录、能 sudo
  python check_access.py 203.0.113.10 --user i --port 22

退出码：
  0 = 可以安全关闭旧会话；1 = 不要关闭旧会话（有问题需要先处理）。

关于 fail2ban（setup/install_fail2ban.py：10 分钟内失败 5 次即封禁 24 小时）：
  本脚本中“失败的登录尝试”（尤其是检查 4 故意尝试 root 登录，被拒绝才是正确结果）
  可能会被 fail2ban 计入失败次数（取决于其过滤模式）。请不要在短时间内反复运行；
  已经确认过 root 登录被禁止后，可加 --skip-root-check 跳过该项。
"""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ==========================================
# 常量与数据结构
# ==========================================

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"
SKIP = "SKIP"
INFO = "INFO"

LABELS = {
    PASS: "✅ PASS",
    WARN: "⚠️  WARN",
    FAIL: "❌ FAIL",
    SKIP: "⏭️  SKIP",
    INFO: "ℹ️  INFO",
}

OK_MARKER = "__OK__"
ROOT_OK_MARKER = "__ROOT_OK__"

# 子进程超时比 ssh 自身的 ConnectTimeout 多留一些余量：
# 让 ssh 自己先报出具体错误（比 Python 侧笼统的“超时”更有诊断价值）。
SUBPROCESS_GRACE = 15

# 检查 3 在服务器上执行的小脚本。
# - 写成一行、用 ; 连接，并且【不含任何引号】：
#   本地不经过 shell（argv 列表），Windows 上也不会被 cmd 的引号规则搞乱；
#   远端由登录 shell（setup/create_sudo_user.py 设置的是 /bin/bash）执行。
# - 每项结果都以 __KEY__=value 的“标记行”输出，解析时只认标记行，
#   这样即使 .bashrc 之类打印了杂讯也不影响判断；最后 exit 0，返回码不参与判断。
# - passwd -S 不带用户名 = 查看自己的密码状态（Debian 的 shadow 版 passwd 允许普通用户这样做）；
#   第 2 个字段：P/PS = 有可用密码，L/LK = 已锁定，NP = 无密码。失败时为空，按“未知”处理。
PRIV_SNIPPET = "; ".join([
    "echo __GROUPS__=$(id -nG 2>/dev/null)",
    "if command -v sudo >/dev/null 2>&1; then echo __HAS_SUDO__=yes; else echo __HAS_SUDO__=no; fi",
    "if sudo -n true >/dev/null 2>&1; then echo __SUDO_N__=ok; else echo __SUDO_N__=fail; fi",
    "set -- $(passwd -S 2>/dev/null); echo __PW__=$2",
    "exit 0",
])


@dataclass
class CheckResult:
    """单项检查的结果：状态 + 说明 + 具体的修复建议。"""
    key: str                 # 内部标识：prereq / tcp / login / sudo / root / oldport
    title: str               # 显示用标题
    status: str              # PASS / WARN / FAIL / SKIP / INFO
    detail: List[str] = field(default_factory=list)
    fixes: List[str] = field(default_factory=list)

    @property
    def summary_line(self) -> str:
        return self.detail[0] if self.detail else ""


@dataclass
class TcpProbe:
    """一次 TCP 探测的结果。"""
    state: str               # open / timeout / refused / dns / error
    banner: str = ""
    error: str = ""

    @property
    def is_ssh(self) -> bool:
        return self.banner.startswith("SSH-")


@dataclass
class SshRun:
    """一次 ssh 子进程调用的结果。"""
    rc: Optional[int]
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    exec_error: str = ""


# ==========================================
# 通用小工具
# ==========================================

def setup_console() -> None:
    """Windows 中文控制台默认是 cp936（GBK），输出 emoji 会直接抛 UnicodeEncodeError。
    这里尽量把 stdout/stderr 切换为 UTF-8；实在不支持就算了，用 replace 兜底。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def say(text: str = "") -> None:
    # flush=True：ssh 调用可能要等好几秒，先把“正在检查什么”打印出来
    print(text, flush=True)


def to_text(data) -> str:
    """TimeoutExpired 里的 stdout/stderr 即使指定了 encoding 也可能是 bytes，这里统一转成 str。"""
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def tail(text: str, n: int = 3) -> List[str]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-n:]


def current_username() -> str:
    """本机当前用户名（用于拼出可直接复制的 icacls 命令；PowerShell 不会展开 %USERNAME%）。"""
    try:
        return getpass.getuser()
    except Exception:
        return "你的用户名"


def known_hosts_name(host: str, port: int) -> str:
    """known_hosts 里的记录名：22 端口直接是主机名，其他端口是 [host]:port。
    这就是为什么“换了端口”对 ssh 来说相当于“一台从没见过的新主机”。"""
    return host if port == 22 else f"[{host}]:{port}"


def manual_ssh_cmd(args, user: str) -> str:
    parts = ["ssh", "-p", str(args.port)]
    if args.identity:
        parts += ["-i", args.identity]
    parts.append(f"{user}@{args.host}")
    return " ".join(parts)


def print_result(res: CheckResult) -> None:
    first = res.detail[0] if res.detail else ""
    say(f"   {LABELS[res.status]}  {first}")
    for line in res.detail[1:]:
        say(f"            {line}")
    for fix in res.fixes:
        say(f"      👉 {fix}")


# ==========================================
# 检查 0：本地环境
# ==========================================

def check_prerequisites(args) -> Tuple[Optional[str], List[CheckResult]]:
    results: List[CheckResult] = []
    title = "检查 0 本地环境"

    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        results.append(CheckResult(
            "prereq", title, FAIL,
            ["本机找不到 ssh 命令（OpenSSH 客户端）"],
            [
                "Windows 10/11：设置 → 应用 → 可选功能 → 添加功能 → 安装 “OpenSSH 客户端”，然后重新打开终端",
                "macOS：系统自带；如被删除可 `brew install openssh`",
                "Debian/Ubuntu：sudo apt install openssh-client；RHEL 系：sudo dnf install openssh-clients",
            ],
        ))
        return None, results

    results.append(CheckResult("prereq", title, PASS, [f"已找到 ssh：{ssh_bin}"]))

    # --identity 指定的私钥必须真实存在，否则 ssh 只会打印一条警告然后继续，
    # 最后报 Permission denied —— 会被误判成“服务器上没装公钥”。
    if args.identity:
        if args.identity.endswith(".pub"):
            results.append(CheckResult(
                "prereq", title, FAIL,
                [f"--identity 指向的是公钥文件：{args.identity}"],
                ["--identity 需要的是【私钥】（例如 ~/.ssh/id_ed25519，不带 .pub）"],
            ))
        elif not os.path.isfile(args.identity):
            results.append(CheckResult(
                "prereq", title, FAIL,
                [f"--identity 指定的私钥文件不存在：{args.identity}"],
                ["检查路径是否正确；不指定 --identity 时 ssh 会自动尝试 ~/.ssh/id_ed25519、id_rsa 等默认私钥"],
            ))

    # ~/.ssh 或 known_hosts 不存在时，部分 ssh 版本在保存主机指纹时会报错，这里提前创建好。
    ssh_dir = Path.home() / ".ssh"
    known_hosts = ssh_dir / "known_hosts"
    created = []
    try:
        if not ssh_dir.is_dir():
            ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            created.append(str(ssh_dir))
        if not known_hosts.exists():
            known_hosts.touch()
            created.append(str(known_hosts))
    except OSError as exc:
        results.append(CheckResult(
            "prereq", title, INFO,
            [f"无法创建 {known_hosts}（{exc}），ssh 可能无法保存主机指纹，不影响其余检查"],
        ))
    else:
        if created:
            results.append(CheckResult(
                "prereq", title, INFO,
                ["已创建（原本不存在）：" + "、".join(created)],
            ))

    return ssh_bin, results


# ==========================================
# 检查 1 / 5 共用：TCP 探测 + 读取 SSH 标识
# ==========================================

def probe_tcp(host: str, port: int, timeout: int) -> TcpProbe:
    # 注意 Python 3.9 中 socket.timeout 和 TimeoutError 还不是同一个类（3.10 起才合并），两个都要捕获；
    # 并且它们都是 OSError 的子类，所以必须排在 OSError 前面。
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except (socket.timeout, TimeoutError):
        return TcpProbe("timeout")
    except ConnectionRefusedError:
        return TcpProbe("refused")
    except socket.gaierror as exc:
        return TcpProbe("dns", error=str(exc))
    except OSError as exc:
        return TcpProbe("error", error=str(exc))

    # 连接已建立：SSH 服务端会主动先发送一行形如 “SSH-2.0-OpenSSH_9.2p1 ...” 的标识。
    # 读标识超时 ≠ 被防火墙过滤，而是“端口开着，但对方不像 SSH”。
    banner = ""
    try:
        with sock:
            sock.settimeout(timeout)
            data = sock.recv(512)
        text = data.decode("utf-8", errors="replace")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        # RFC 4253 允许版本行之前有其他文字行，所以找第一条以 SSH- 开头的
        banner = next((line for line in lines if line.startswith("SSH-")), lines[0] if lines else "")
    except (socket.timeout, TimeoutError, OSError):
        banner = ""
    return TcpProbe("open", banner=banner[:100])


# ==========================================
# 检查 1：新端口 TCP 连通性
# ==========================================

def check_tcp(args) -> Tuple[CheckResult, TcpProbe]:
    title = "检查 1 端口连通性"
    target = f"{args.host}:{args.port}"
    probe = probe_tcp(args.host, args.port, args.timeout)

    if probe.state == "open":
        if probe.is_ssh:
            return CheckResult("tcp", title, PASS,
                               [f"{target} 可连接，SSH 标识：{probe.banner}"]), probe
        shown = probe.banner or "（没有收到任何数据）"
        return CheckResult(
            "tcp", title, WARN,
            [f"{target} 端口是通的，但对方没有返回 SSH 标识：{shown}",
             "可能是该端口上跑着别的服务，或 sshd 因连接过多 / 被拦截而立即断开"],
            [f"在旧会话中执行 `sudo ss -tlnp | grep {args.port}` 看看是哪个程序在监听"],
        ), probe

    if probe.state == "timeout":
        return CheckResult(
            "tcp", title, FAIL,
            [f"连接 {target} 超时：数据包被丢弃，通常是防火墙没有放行该端口"],
            [
                f"在旧会话中执行 `sudo ufw status`，确认有 {args.port}/tcp ALLOW；没有就 `sudo ufw allow {args.port}/tcp`",
                f"云服务器：到网页控制台的【安全组 / 防火墙】入方向规则中放行 TCP {args.port}",
                "也可能是你当前所在的网络（公司 / 校园网）限制了出站端口，可换个网络（如手机热点）再试",
            ],
        ), probe

    if probe.state == "refused":
        return CheckResult(
            "tcp", title, FAIL,
            [f"连接 {target} 被拒绝：主机可达，但没有程序在该端口监听",
             "最常见原因：sshd 还没重启（新端口尚未生效），或 --port 填错了"],
            [
                "在旧会话中执行 `sudo sshd -t && sudo systemctl restart ssh`"
                "（其他发行版服务名为 sshd；重启不会断开已有会话）",
                "执行 `sudo ss -tlnp | grep sshd` 查看 sshd 实际监听的端口",
                "Ubuntu 22.10+ 使用 ssh.socket 套接字激活，端口由 socket 决定："
                "`sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`",
                "若服务器装了 fail2ban 且你的 IP 已被封禁，也可能表现为“拒绝”或“超时”：在旧会话中 `sudo fail2ban-client status sshd`",
            ],
        ), probe

    if probe.state == "dns":
        return CheckResult(
            "tcp", title, FAIL,
            [f"无法解析主机名 {args.host}：{probe.error}"],
            ["检查 HOST 是否拼写正确，或直接使用服务器 IP"],
        ), probe

    return CheckResult(
        "tcp", title, FAIL,
        [f"无法连接 {target}：{probe.error}"],
        ["检查本机网络是否正常、服务器 IP 是否正确、服务器是否开机"],
    ), probe


# ==========================================
# ssh 子进程调用与错误分类
# ==========================================

def run_ssh(ssh_bin: str, args, user: str, remote_cmd: str) -> SshRun:
    # 参数以列表形式传入（不使用 shell=True），避免任何本地 shell 转义问题。
    argv = [
        ssh_bin,
        "-o", "BatchMode=yes",                  # 绝不交互：不弹密码 / 口令 / 指纹确认
        "-o", f"ConnectTimeout={args.timeout}",
        "-p", str(args.port),
    ]
    if args.identity:
        argv += ["-i", args.identity, "-o", "IdentitiesOnly=yes"]
    if args.accept_new:
        # 只自动信任【从未见过】的主机指纹；指纹【变了】依然会拒绝。
        # 绝不使用 StrictHostKeyChecking=no（那等于对中间人攻击不设防）。
        argv += ["-o", "StrictHostKeyChecking=accept-new"]
    argv += ["-l", user, "--", args.host, remote_cmd]

    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            timeout=args.timeout + SUBPROCESS_GRACE,
        )
    except subprocess.TimeoutExpired as exc:
        return SshRun(rc=None, stdout=to_text(exc.stdout), stderr=to_text(exc.stderr), timed_out=True)
    except OSError as exc:
        return SshRun(rc=None, exec_error=str(exc))
    return SshRun(rc=proc.returncode, stdout=proc.stdout or "", stderr=proc.stderr or "")


def classify_ssh_error(run: SshRun) -> str:
    """根据 ssh 的 stderr 判断失败原因。顺序很重要：
    “主机指纹变了”的输出里同时也包含 “Host key verification failed”，所以必须先判断它。"""
    if run.exec_error:
        return "exec"
    if run.timed_out:
        return "timeout"
    err = run.stderr.lower()
    if "remote host identification has changed" in err or ("host key for" in err and "has changed" in err):
        return "hostkey_changed"
    if "host key verification failed" in err or "host key is known" in err:
        return "hostkey_unknown"
    if "unprotected private key file" in err or "bad permissions" in err:
        return "key_perms"
    if "too many authentication failures" in err:
        return "too_many"
    if "permission denied" in err:
        return "denied"
    if "could not resolve hostname" in err:
        return "dns"
    if "connection refused" in err:
        return "refused"
    if "timed out" in err:
        return "timeout"
    if "connection closed" in err or "connection reset" in err or "kex_exchange_identification" in err:
        return "closed"
    return "other"


def hostkey_unknown_fixes(args) -> List[str]:
    name = known_hosts_name(args.host, args.port)
    return [
        f"这是本机第一次连接 {name}：known_hosts 按“主机+端口”分别记录指纹，换了端口就相当于新主机",
        "先在【已登录的旧会话】中查看服务器真实指纹：`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`",
        "核对一致后，加 --accept-new 重新运行本脚本；"
        f"或手动连一次 `{manual_ssh_cmd(args, args.user)}`，核对指纹后输入 yes",
    ]


def hostkey_changed_fixes(args) -> List[str]:
    name = known_hosts_name(args.host, args.port)
    return [
        "主机指纹与本机 known_hosts 中的记录不一致：可能是服务器重装 / 重新生成了主机密钥，也可能是中间人攻击",
        "本脚本不会自动修复。先在旧会话中查看真实指纹：`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`",
        f"确认是合法变更后，删除旧记录：`ssh-keygen -R \"{name}\"`，再重新运行本脚本（可加 --accept-new）",
    ]


# ==========================================
# 检查 2：以新用户身份用密钥登录（最重要的一项）
# ==========================================

def check_key_login(ssh_bin: str, args) -> CheckResult:
    title = "检查 2 密钥登录"
    user = args.user
    run = run_ssh(ssh_bin, args, user, f"echo {OK_MARKER}")

    if run.rc == 0 and OK_MARKER in run.stdout:
        return CheckResult("login", title, PASS,
                           [f"以 {user} 身份用密钥登录 {args.host}:{args.port} 成功"])

    kind = classify_ssh_error(run)
    err_tail = tail(run.stderr)

    if kind == "hostkey_changed":
        return CheckResult("login", title, FAIL,
                           ["❗ 服务器主机密钥与本机记录不一致（REMOTE HOST IDENTIFICATION HAS CHANGED）"],
                           hostkey_changed_fixes(args))

    if kind == "hostkey_unknown":
        return CheckResult("login", title, FAIL,
                           ["主机指纹未被信任（Host key verification failed），连接在认证之前就被 ssh 中止了"],
                           hostkey_unknown_fixes(args))

    if kind == "key_perms":
        return CheckResult(
            "login", title, FAIL,
            ["本机私钥文件权限过于宽松，ssh 拒绝使用它（UNPROTECTED PRIVATE KEY FILE）"],
            [
                "macOS / Linux：`chmod 600 私钥路径`",
                "Windows：私钥文件 → 属性 → 安全 → 高级 → 禁用继承，只保留你自己的账户；"
                f"或 `icacls 私钥路径 /inheritance:r /grant:r {current_username()}:R`",
            ],
        )

    if kind in ("denied", "too_many"):
        reason = ("服务器拒绝了认证（Permission denied）" if kind == "denied"
                  else "尝试的密钥太多，被服务器断开（Too many authentication failures）")
        return CheckResult(
            "login", title, FAIL,
            [f"{reason}：服务器上 {user} 没有你这把公钥，或者本机没有用对私钥"],
            [
                f"在旧会话中检查：`sudo cat /home/{user}/.ssh/authorized_keys`，里面应有你的公钥（.pub 文件内容）",
                "没有的话：把公钥填进 setup/create_sudo_user.py 顶部的 PUBLIC_KEYS 后重新运行，或在旧会话中手动追加",
                "私钥不是默认文件名（id_ed25519 / id_rsa 等）时，用 --identity 指定正确的私钥",
                "私钥设置了密码短语（passphrase）时，BatchMode 无法交互输入，会表现得和“没装公钥”一样："
                "先执行 `ssh-add 私钥路径` 加入 ssh-agent 再运行",
                f"权限：/home/{user}/.ssh 应为 700、authorized_keys 应为 600，且属主都是 {user}",
                "sshd_config 中的 AllowUsers / DenyUsers 也可能把该用户挡住",
            ],
        )

    if kind == "timeout":
        return CheckResult(
            "login", title, FAIL,
            ["SSH 连接 / 认证超时"] + err_tail,
            [
                "检查 1 能连通但这里超时：可能是网络不稳定，或服务器负载过高，可稍后重试或加大 --timeout",
                "若服务器装了 fail2ban，你的 IP 可能已被封禁：在旧会话中 `sudo fail2ban-client status sshd`",
            ],
        )

    if kind == "closed":
        return CheckResult(
            "login", title, FAIL,
            ["连接被服务器中途关闭"] + err_tail,
            [
                "若服务器装了 fail2ban，你的 IP 可能已被封禁：在旧会话中 `sudo fail2ban-client status sshd`，"
                "必要时 `sudo fail2ban-client set sshd unbanip 你的IP`",
                f"手动查看详细过程：`{manual_ssh_cmd(args, user)} -v`",
            ],
        )

    if kind == "exec":
        return CheckResult("login", title, FAIL,
                           [f"无法启动 ssh：{run.exec_error}"],
                           ["确认 ssh 命令可以在当前终端中正常运行：`ssh -V`"])

    # refused / dns / other：直接展示 ssh 的原始报错
    return CheckResult(
        "login", title, FAIL,
        [f"登录失败（ssh 退出码 {run.rc}）"] + (err_tail or ["（ssh 没有输出错误信息）"]),
        [f"手动查看详细过程：`{manual_ssh_cmd(args, user)} -v`"],
    )


# ==========================================
# 检查 3：登录后能不能真正使用 sudo
# ==========================================

def parse_markers(stdout: str) -> Dict[str, str]:
    markers: Dict[str, str] = {}
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("__") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        if key.endswith("__"):
            markers[key.strip("_")] = value.strip()
    return markers


def check_privilege(ssh_bin: str, args) -> CheckResult:
    title = "检查 3 sudo 权限"
    user = args.user
    run = run_ssh(ssh_bin, args, user, PRIV_SNIPPET)
    m = parse_markers(run.stdout)

    # 保守处理：连检查本身都没能执行，就不能声称“sudo 可用”
    if "HAS_SUDO" not in m or "SUDO_N" not in m:
        return CheckResult(
            "sudo", title, FAIL,
            ["无法确认 sudo 是否可用（权限检查命令没有正常执行）"] + tail(run.stderr),
            [f"手动登录验证：`{manual_ssh_cmd(args, user)}`，登录后执行 `sudo -v`，能通过即可"],
        )

    groups = m.get("GROUPS", "").split()
    in_admin_group = bool({"sudo", "wheel"} & set(groups))
    pw_status = m.get("PW", "").upper()

    if m["HAS_SUDO"] != "yes":
        return CheckResult(
            "sudo", title, FAIL,
            ["服务器上没有安装 sudo：禁止 root 登录后将无法执行任何管理员操作"],
            ["在仍以 root 登录的旧会话中执行 `apt install sudo`（或重新运行 setup/create_sudo_user.py，它会自动安装）"],
        )

    if m["SUDO_N"] == "ok":
        return CheckResult("sudo", title, PASS,
                           [f"{user} 可以免密码使用 sudo（sudo -n true 成功）"])

    if not in_admin_group:
        return CheckResult(
            "sudo", title, FAIL,
            [f"{user} 不在 sudo / wheel 组中（所属组：{' '.join(groups) or '未知'}），无法使用 sudo"],
            [
                f"在旧会话中以 root 执行：`usermod -aG sudo {user}`（RHEL 系为 wheel 组），"
                "然后重新运行本脚本（组变更对新登录才生效）",
            ],
        )

    if pw_status in ("P", "PS"):
        return CheckResult(
            "sudo", title, WARN,
            [f"sudo 需要输入密码，请确认你记得该密码（{user} 已在管理员组，且设置了密码）"],
            [f"保险起见，在新会话中实际执行一次 `sudo -v`：`{manual_ssh_cmd(args, user)}`"],
        )

    if pw_status in ("L", "LK", "NP"):
        state = "已锁定（L）" if pw_status in ("L", "LK") else "没有密码（NP）"
        return CheckResult(
            "sudo", title, FAIL,
            [f"🔒 sudo 需要密码，但 {user} 的密码状态是：{state}",
             "该账户是以“仅密钥登录”的方式创建的，没有可用密码，sudo 永远无法通过验证；",
             "一旦禁止 root 登录，将没有任何人能管理这台服务器！"],
            [
                f"在【仍以 root 登录的旧会话】中执行：`passwd {user}`，设置一个你记得住的强密码，然后重新运行本脚本",
                "务必在重启 sshd / 关闭 root 会话【之前】完成；如果 sshd 已经重启，旧的 root 会话仍然有效，千万不要关闭它",
            ],
        )

    # 无法读取密码状态（例如部分发行版不允许普通用户执行 passwd -S）
    return CheckResult(
        "sudo", title, WARN,
        [f"sudo 需要输入密码，但无法读取 {user} 的密码状态，不能确认该密码是否可用"],
        [f"关闭旧会话前，务必手动验证：`{manual_ssh_cmd(args, user)}`，登录后执行 `sudo -v` 并输入密码"],
    )


# ==========================================
# 检查 4：root 是否已无法直接登录
# ==========================================

def check_root_login(ssh_bin: str, args, user_login_ok: bool) -> CheckResult:
    title = "检查 4 root 登录"
    run = run_ssh(ssh_bin, args, "root", f"echo {ROOT_OK_MARKER}")

    if run.rc == 0 and ROOT_OK_MARKER in run.stdout:
        return CheckResult(
            "root", title, WARN,
            ["root 仍可直接登录（PermitRootLogin 未生效：sshd 未重启，或被 /etc/ssh/sshd_config.d/*.conf 覆盖）",
             "如果这是重启 sshd 之前的预检，这是预期结果"],
            [
                "在旧会话中执行 `sudo sshd -T | grep -i permitrootlogin` 查看最终生效值（应为 no）",
                "检查 /etc/ssh/sshd_config.d/*.conf（如云厂商的 50-cloud-init.conf）中是否有 PermitRootLogin yes",
                "改好后 `sudo sshd -t && sudo systemctl restart ssh`（不会断开已有会话）",
            ],
        )

    kind = classify_ssh_error(run)
    if kind in ("denied", "too_many"):
        if not user_login_ok:
            # 连新用户都登录不上（多半是本机密钥问题），root 被拒绝就说明不了任何事
            return CheckResult("root", title, SKIP,
                               ["root 登录被拒绝，但检查 2 的新用户登录也失败了，本项结果不能说明问题"])
        return CheckResult(
            "root", title, PASS,
            ["root 登录被拒绝（符合预期）",
             "注：这只证明当前密钥无法登录 root；最终生效值可用 `sudo sshd -T | grep -i permitrootlogin` 确认"],
        )
    if kind in ("hostkey_unknown", "hostkey_changed"):
        return CheckResult("root", title, SKIP,
                           ["主机指纹问题导致无法判断（见检查 2 的处理建议），本项结果不确定"])
    return CheckResult(
        "root", title, SKIP,
        ["无法判断 root 是否能登录（结果不确定）"] + tail(run.stderr),
    )


# ==========================================
# 检查 5：旧端口是否还在监听
# ==========================================

def check_old_port(args) -> CheckResult:
    title = "检查 5 旧端口"
    old = args.old_port
    target = f"{args.host}:{old}"
    probe = probe_tcp(args.host, old, args.timeout)

    if probe.state == "open" and probe.is_ssh:
        return CheckResult(
            "oldport", title, WARN,
            [f"sshd 仍在旧端口 {old} 上监听（{probe.banner}）",
             "说明 sshd 还没重启，或旧端口被有意保留（sshd_config / sshd_config.d 中仍有 Port 行）"],
            [
                "如果还没重启：在旧会话中 `sudo sshd -t && sudo systemctl restart ssh`（不会断开已有会话）",
                "Ubuntu 22.10+ 使用 ssh.socket：`sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`",
                f"等新端口 {args.port} 的各项检查都通过之后，再关闭旧端口：`sudo ufw delete allow {old}/tcp`"
                "（云安全组中的对应规则也一并移除）",
            ],
        )
    if probe.state == "open":
        return CheckResult(
            "oldport", title, WARN,
            [f"旧端口 {target} 仍然开放，但不像是 SSH：{probe.banner or '（没有收到数据）'}"],
            [f"在旧会话中执行 `sudo ss -tlnp | grep {old}` 确认是哪个程序在监听"],
        )
    if probe.state == "timeout":
        return CheckResult("oldport", title, PASS,
                           [f"旧端口 {old} 已无法连接（被防火墙过滤）"])
    if probe.state == "refused":
        return CheckResult(
            "oldport", title, PASS,
            [f"旧端口 {old} 已无程序监听（sshd 已切换到新端口）",
             f"所有检查通过后，可执行 `sudo ufw delete allow {old}/tcp` 清理不再需要的防火墙规则"],
        )
    return CheckResult("oldport", title, SKIP,
                       [f"无法探测旧端口 {target}：{probe.error}"])


# ==========================================
# 汇总与结论
# ==========================================

def is_safe(results: List[CheckResult]) -> bool:
    """“可以安全关闭旧会话”必须是【正面证明】的：
    检查 1 端口可连、检查 2 密钥登录 PASS、检查 3 sudo 为 PASS 或 WARN（需要密码且有密码 / 需手动确认）。
    任何一项缺失（被跳过、或在检查 0 就中止了）都不算安全。"""
    by_key = {}
    for res in results:
        if res.key in ("tcp", "login", "sudo"):
            by_key[res.key] = res
    tcp = by_key.get("tcp")
    login = by_key.get("login")
    sudo = by_key.get("sudo")
    return (
        tcp is not None and tcp.status in (PASS, WARN)
        and login is not None and login.status == PASS
        and sudo is not None and sudo.status in (PASS, WARN)
    )


def print_summary(args, results: List[CheckResult]) -> bool:
    safe = is_safe(results)

    say("")
    say("=" * 60)
    say("📋 检查结果汇总")
    say(f"   目标：{args.user}@{args.host}  新端口 {args.port}  旧端口 {args.old_port}")
    say("=" * 60)
    for res in results:
        say(f"{LABELS[res.status]}  {res.title}：{res.summary_line}")
    say("-" * 60)

    fails = [r for r in results if r.status == FAIL]
    warns = [r for r in results if r.status == WARN]

    if safe:
        say("✅ 可以安全关闭旧会话")
        sudo_res = next((r for r in results if r.key == "sudo"), None)
        if sudo_res is not None and sudo_res.status == PASS:
            say(f"   新的密钥登录成功，并且 {args.user} 可以使用 sudo。")
        else:
            say("   新的密钥登录成功；但 sudo 需要输入密码，本脚本无法替你验证该密码。")
            say("   👉 关闭旧会话前，请先在新会话中执行一次 `sudo -v` 并确认密码正确。")
        if warns:
            say("   仍有以下提醒，建议处理（不影响你重新登录）：")
            for res in warns:
                say(f"   ⚠️  {res.title}：{res.summary_line}")
                for fix in res.fixes:
                    say(f"      👉 {fix}")
        say(f"   💡 最后再保险一次：另开一个终端手动登录 `{manual_ssh_cmd(args, args.user)}`，成功后再关闭旧会话。")
    else:
        say("🛑 不要关闭当前已登录的会话！")
        say("   请按顺序处理以下问题，处理后重新运行本脚本：")
        step = 1
        for res in fails:
            say(f"   {step}. {res.title}：{res.summary_line}")
            for fix in res.fixes:
                say(f"      👉 {fix}")
            step += 1
        if not fails:
            # 没有 FAIL 却不安全：说明关键检查被跳过 / 没有执行
            say(f"   {step}. 关键检查（端口连通 / 密钥登录 / sudo）未全部完成，无法证明可以重新登录")
        if warns:
            say("   其他提醒：")
            for res in warns:
                say(f"   ⚠️  {res.title}：{res.summary_line}")
                for fix in res.fixes:
                    say(f"      👉 {fix}")
        say("   💡 万一已经被锁在外面：使用云服务商网页控制台提供的 VNC / 串口控制台（Serial Console）登录修复。")
    say("=" * 60)
    return safe


# ==========================================
# 命令行参数
# ==========================================

def port_type(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"无效的端口号：{value}")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"端口号必须在 1-65535 之间：{value}")
    return port


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"必须是正整数：{value}")
    if number <= 0:
        raise argparse.ArgumentTypeError(f"必须是正整数：{value}")
    return number


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SSH 加固后的防锁死检查：在你自己的电脑上运行，验证新用户能否用密钥登录新端口并使用 sudo。"
                    "请在【不关闭旧会话】的前提下运行。",
    )
    parser.add_argument("host", metavar="HOST", help="服务器 IP 或域名")
    parser.add_argument("--user", "-u", required=True,
                        help="要验证的 sudo 用户名（setup/create_sudo_user.py 中的 TARGET_USERNAME）")
    parser.add_argument("--port", "-p", type=port_type, default=22,
                        help="要验证的 SSH 端口（setup/secure_ssh.py 中的 NEW_SSH_PORT，例如 12233），默认 22")
    parser.add_argument("--old-port", type=port_type, default=22,
                        help="加固前 SSH 使用的旧端口，用于检查是否已关闭；与 --port 相同时跳过，默认 22")
    parser.add_argument("--identity", "-i", default=None,
                        help="私钥路径（不是 .pub 公钥）；指定后只使用这把密钥（IdentitiesOnly=yes）")
    parser.add_argument("--accept-new", action="store_true",
                        help="自动信任【首次见到】的主机指纹（StrictHostKeyChecking=accept-new）；"
                             "请先在旧会话中核对指纹再使用。默认不信任")
    parser.add_argument("--timeout", type=positive_int, default=8,
                        help="每次连接的超时秒数，默认 8")
    parser.add_argument("--skip-root-check", action="store_true",
                        help="跳过检查 4（尝试以 root 登录）。服务器装了 fail2ban 时，被拒绝的 root 登录可能会计入失败次数")
    args = parser.parse_args(argv)
    if args.identity:
        args.identity = os.path.expanduser(args.identity)
    return args


# ==========================================
# 主流程
# ==========================================

def main(argv: Optional[List[str]] = None) -> int:
    setup_console()
    args = parse_args(argv)
    results: List[CheckResult] = []

    def record(res: CheckResult) -> None:
        results.append(res)
        print_result(res)

    say("=" * 60)
    say("🛡️ SSH 防锁死检查")
    say(f"   目标：{args.user}@{args.host}  端口 {args.port}")
    say("   ⚠️ 检查期间请保持旧会话处于登录状态，不要关闭！")
    say("=" * 60)

    # ---- 检查 0：本地环境 ----
    say("\n[0/5] 本地环境（ssh 客户端、私钥、known_hosts）...")
    ssh_bin, prereq = check_prerequisites(args)
    for res in prereq:
        record(res)
    if ssh_bin is None or any(r.status == FAIL for r in prereq):
        say("\n   本地环境不满足，后续检查无法进行。")
        return 0 if print_summary(args, results) else 1

    # ---- 检查 1：端口连通性 ----
    say(f"\n[1/5] 端口连通性：{args.host}:{args.port} ...")
    tcp_res, tcp_probe = check_tcp(args)
    record(tcp_res)
    tcp_ok = tcp_probe.state == "open"

    # ---- 检查 2：密钥登录 ----
    say(f"\n[2/5] 以 {args.user} 身份用密钥登录 ...")
    if tcp_ok:
        login_res = check_key_login(ssh_bin, args)
    else:
        login_res = CheckResult("login", "检查 2 密钥登录", SKIP, ["端口不可达，已跳过"])
    record(login_res)

    # ---- 检查 3：sudo 权限 ----
    say(f"\n[3/5] {args.user} 的 sudo 权限 ...")
    if login_res.status == PASS:
        sudo_res = check_privilege(ssh_bin, args)
    else:
        sudo_res = CheckResult("sudo", "检查 3 sudo 权限", SKIP, ["密钥登录未成功，已跳过"])
    record(sudo_res)

    # ---- 检查 4：root 登录 ----
    say(f"\n[4/5] root 是否已无法直接登录（端口 {args.port}）...")
    if args.user == "root":
        root_res = CheckResult("root", "检查 4 root 登录", SKIP,
                               ["--user 本身就是 root，跳过（加固后应使用普通 sudo 用户登录）"])
    elif args.skip_root_check:
        root_res = CheckResult("root", "检查 4 root 登录", SKIP, ["已按 --skip-root-check 跳过"])
    elif not tcp_ok:
        root_res = CheckResult("root", "检查 4 root 登录", SKIP, ["端口不可达，已跳过"])
    else:
        root_res = check_root_login(ssh_bin, args, login_res.status == PASS)
    record(root_res)

    # ---- 检查 5：旧端口 ----
    say(f"\n[5/5] 旧端口 {args.old_port} 是否已关闭 ...")
    if args.old_port == args.port:
        old_res = CheckResult("oldport", "检查 5 旧端口", SKIP, ["--old-port 与 --port 相同，跳过"])
    else:
        old_res = check_old_port(args)
    record(old_res)

    return 0 if print_summary(args, results) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断。请勿在未确认能重新登录之前关闭旧会话。", flush=True)
        sys.exit(130)
