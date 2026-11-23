# Debian 服务器安全初始化脚本（pyinfra）

一组基于 [pyinfra](https://pyinfra.com/) 的服务器安全加固脚本，适用于 Debian / Ubuntu 系统的新服务器初始化。所有脚本均为**幂等**设计：重复运行不会产生副作用，配置无变化时不会执行任何操作。

每个脚本运行结束时都会打印一份「📋 执行结果汇总」，明确列出本次做了什么（创建了哪个账户、打开/关闭了哪些端口、写入了哪些配置），并**从服务器实际读取状态进行验证**（如 `id 用户名`、`ufw status`、`fail2ban-client status sshd`），而不是只报告“应该已完成”。

## 脚本一览

| 脚本 | 作用 |
|------|------|
| `setup/create_sudo_user.py` | 创建日常使用的普通用户并授予 sudo 权限，可选写入 SSH 公钥 |
| `setup/secure_ssh.py` | 更改 SSH 端口、禁止 root 直接登录（含防锁死安全检查） |
| `setup/setup_firewall.py` | 安装并配置 UFW 防火墙，自动检测并放行 SSH 实际端口 |
| `setup/install_fail2ban.py` | 安装 fail2ban，自动封禁 SSH 暴力破解来源 IP |
| `setup/setup_auto_upgrades.py` | 配置 unattended-upgrades 自动安装安全更新 |
| `verify_server.py` | **只读体检**：通过 pyinfra 一次性核对以上各项在服务器上的实际状态，并找出相互矛盾的配置 |
| `check_access.py` | **防锁死验证**：在任意外部电脑上运行（不依赖 pyinfra），证明新端口 + 新用户真的能登录、能提权 |

## 目录结构

```
pyinfra_script/
├── README.md
├── verify_server.py          # 检查：通过 pyinfra 对服务器做只读体检
├── check_access.py           # 检查：在外部电脑上验证能否登录
├── group_data/
│   └── all.py                # 连接前自动补齐本机的 known_hosts
└── setup/                    # 安装 / 加固脚本（每台服务器通常只跑一遍）
    ├── create_sudo_user.py
    ├── secure_ssh.py
    ├── setup_firewall.py
    ├── install_fail2ban.py
    ├── setup_auto_upgrades.py
    └── fail2ban_ignoreip.example.txt
```

> 所有命令都在 `pyinfra_script` 目录下执行，安装脚本写作 `setup/脚本名.py`。不要 `cd setup` 再执行——那样 `group_data/all.py` 不会被加载。

## 前置条件

### 本地（控制端）：用 uv 安装 Python 和 pyinfra

推荐使用 [uv](https://docs.astral.sh/uv/)（一个极快的 Python 包与版本管理器）来搭建运行环境——它可以一并解决「系统没有合适的 Python」和「安装 pyinfra」两个问题，不会污染系统自带的 Python。

**第 1 步：安装 uv**

```bash
# Linux / macOS
curl -LsSf https://astral.sh/uv/install.sh | sh

# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

安装完成后重新打开终端（或按安装脚本提示 `source` 对应的环境文件），验证：

```bash
uv --version
```

**第 2 步：用 uv 安装 Python**

无需系统预装 Python，uv 可以直接下载管理独立的 Python 版本：

```bash
uv python install 3.12

# 查看已安装的 Python 版本
uv python list
```

**第 3 步：用 uv 安装 pyinfra**

方式 A（推荐）——安装为全局命令行工具，之后可直接使用 `pyinfra` 命令：

```bash
# --python 3.12 指定使用第 2 步安装的 Python 版本
uv tool install --python 3.12 pyinfra

# 验证
pyinfra --version
```

> 如果提示找不到 `pyinfra` 命令，执行 `uv tool update-shell` 把 uv 的工具目录加入 PATH，然后重开终端。

方式 B——不安装、即用即走，用 `uvx` 临时运行（每条命令前加 `uvx` 即可）：

```bash
uvx pyinfra --version
uvx pyinfra root@1.2.3.4 setup/create_sudo_user.py
```

方式 C——在本目录创建独立虚拟环境（适合想固定依赖版本的场景）：

```bash
cd pyinfra_script
uv venv --python 3.12        # 用第 2 步安装的 Python 创建 .venv 虚拟环境
uv pip install pyinfra       # 在虚拟环境中安装 pyinfra
uv run pyinfra --version     # 通过 uv run 使用虚拟环境中的 pyinfra
```

> 下文示例统一写作 `pyinfra ...`（方式 A）。使用方式 B 时替换为 `uvx pyinfra ...`，方式 C 时替换为 `uv run pyinfra ...`，其余参数完全相同。

**第 4 步：确认本机有 `~/.ssh/known_hosts`**

pyinfra 首次连接新服务器时，会把服务器的主机指纹追加写入本机的 `~/.ssh/known_hosts`。在一台从未用过 SSH 的机器上（新装系统、容器、CI）：如果只是缺 `known_hosts` 文件，通常只会看到一条 `Failed to load host keys` 警告；如果连 `~/.ssh` 目录都不存在，写入指纹时会报 `No such file or directory: .../.ssh/known_hosts` 并导致连接失败。

本目录下的 `group_data/all.py` 会在连接前自动创建该目录和空文件，所以**只要在 `pyinfra_script` 目录下执行 pyinfra 就无需手动处理**。如果在其他目录执行，或自动创建失败，手动执行一次即可：

```bash
# Linux / macOS
mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/known_hosts

# Windows (PowerShell)
New-Item -ItemType Directory -Force "$HOME\.ssh" | Out-Null
if (-not (Test-Path "$HOME\.ssh\known_hosts")) { New-Item -ItemType File "$HOME\.ssh\known_hosts" | Out-Null }
```

> 这只是补齐一个空文件，并没有关闭主机指纹校验：首次连接仍会询问是否信任该服务器，请核对指纹后输入 `y`。

### 远程（目标服务器）

- Debian 11/12 或 Ubuntu 20.04+；
- 能通过 SSH 连接（首次初始化通常用 root，之后建议改用 sudo 用户）；
- **sudo**：精简版 Debian 镜像默认不带 sudo。`setup/create_sudo_user.py` 用 root 连接时不依赖 sudo，并会自动安装它；其余四个脚本内部都使用 `_sudo=True`，要求服务器上已有 sudo——所以请**务必先运行 `setup/create_sudo_user.py`**（见下方「推荐执行顺序」）；
- 连接用户必须是 root 或具备 sudo 权限；
- **无需**在目标服务器上安装 uv / Python / pyinfra——pyinfra 从本地通过 SSH 下发命令。

## 基本用法

pyinfra 的命令格式为 `pyinfra <目标主机> <脚本>`：

```bash
# 用 root 直接连接（新服务器首次初始化）
pyinfra root@1.2.3.4 setup/create_sudo_user.py

# 用普通 sudo 用户连接
pyinfra 1.2.3.4 --user myuser setup/secure_ssh.py

# SSH 已经改过端口后，需要指定端口连接
pyinfra 1.2.3.4 --user myuser --port 12233 setup/install_fail2ban.py

# sudo 需要密码时（root 连接或 NOPASSWD 配置下可省略）
pyinfra 1.2.3.4 --user myuser --sudo-password '密码' setup/setup_firewall.py
```

**直接在服务器本机上执行**（不经过 SSH）：把目标主机写成 `@local`，pyinfra 就会在当前这台机器上直接运行命令。适合已经登录在服务器上、不想从另一台电脑远程操作的情况。此时 pyinfra 需要安装在服务器本机（见上方「用 uv 安装 Python 和 pyinfra」）。

```bash
cd pyinfra_script

# 当前就是 root（新服务器首次初始化；服务器上没有 sudo 也可以）
pyinfra @local setup/create_sudo_user.py

# 当前是普通 sudo 用户
pyinfra @local --sudo-password '密码' setup/setup_firewall.py

# 先试运行，只看将要做什么
pyinfra @local --dry setup/secure_ssh.py
```

> `@local` 不走 SSH，所以与 `known_hosts` 无关。但 `check_access.py` 仍然必须在**另一台电脑**上运行——在服务器本机上测不出“从外面能不能登录进来”。

常用参数：

- `--dry`：**试运行**，只显示将要执行的变更，不实际修改服务器（强烈建议每个脚本先 dry 一遍）；
- `-v` / `-vv`：显示更详细的执行输出；
- `-y`：跳过执行前的确认提示。

多台服务器可以写一个 `inventory.py`：

```python
# inventory.py
hosts = ["1.2.3.4", "5.6.7.8"]
```

然后 `pyinfra inventory.py setup/secure_ssh.py` 即可批量执行。

## 推荐执行顺序

按以下顺序执行，可保证每一步都不会把自己锁在服务器外面：

```
1. setup/create_sudo_user.py     创建 sudo 用户（并配置公钥）
2. setup/secure_ssh.py           改端口 + 禁 root（写入配置，不重启服务）
3. setup/setup_firewall.py       启用 UFW，放行新 SSH 端口
4. verify_server.py              重启前体检：确认没有「🔒 锁死风险」项再继续
5. 手动重启 sshd                 确认无误后：sudo systemctl restart sshd（不要关闭当前会话）
6. check_access.py               在外部电脑上验证新端口+新用户能登录、能 sudo，通过后才关闭旧会话
7. setup/install_fail2ban.py     安装 fail2ban
8. setup/setup_auto_upgrades.py  配置自动更新
9. verify_server.py              全部完成后再体检一次
```

> **第 2、3 步的顺序可以互换，两种顺序都不会锁死：**
>
> - 先 `setup/secure_ssh.py`（推荐）：此时还没装 UFW，它会跳过放行这一步；随后 `setup/setup_firewall.py` 通过 `sshd -T` 读到已写入的新端口，放行新端口，并临时保留 22，结尾会提醒你事后关闭 22。
> - 先 `setup/setup_firewall.py`：此时检测到的是 22，只放行 22；随后 `setup/secure_ssh.py` 发现 UFW 已安装，会自动放行新端口。这种顺序下不会有“记得关闭 22 端口”的提醒，需要自己记得执行 `sudo ufw delete allow 22/tcp`（`verify_server.py` 也会指出来）。

---

## 各脚本详细说明

### 1. `setup/create_sudo_user.py` — 创建 sudo 用户

**运行前修改脚本顶部的变量：**

```python
TARGET_USERNAME = "i"    # 改为你想要的用户名
PUBLIC_KEYS = []         # （强烈推荐）填入你的 SSH 公钥
# 例如：PUBLIC_KEYS = ["ssh-ed25519 AAAAC3... you@example.com"]
COPY_CURRENT_USER_KEYS = True # 把当前账户（如 root）已有的公钥复制给新用户
SUDO_TIMESTAMP_TIMEOUT = -1   # sudo 密码记住多久，见下方说明
```

- 填写了 `PUBLIC_KEYS`：公钥会自动写入新用户的 `authorized_keys`，运行后可直接密钥登录；
- `COPY_CURRENT_USER_KEYS = True`（默认）：把**当前运行脚本的账户**（通常是 root）已有的公钥一并复制给新用户——你现在登录 root 用的那把密钥可以直接登录新用户，`PUBLIC_KEYS` 留空也行。公钥是按账户分开存放的，所以需要这一步；只追加、不删除已有公钥，带 `from=` / `command=` 等选项前缀的行不会复制；
- 两者都没有公钥：只能靠密码登录，不推荐。

**无论是否填写公钥，都必须给新用户设置密码**：密钥只负责登录，`sudo` 验证的是用户自己的密码，只有密钥、没有密码的用户无法提权。脚本运行后请用 root 登录服务器执行一次 `passwd 用户名`（脚本结尾会读取实际密码状态并提醒）。这个密码只在登录后给 sudo 用，SSH 仍可保持仅密钥登录。

> ⚠️ 必须在运行 `setup/secure_ssh.py` 禁用 root 登录**之前**设好密码，否则将没有任何账户能提权。

**sudo 密码记住多久（`SUDO_TIMESTAMP_TIMEOUT`，单位分钟）**：

| 值 | 效果 |
|----|------|
| `-1`（默认） | 每次 SSH 连接只需输入一次密码，之后这个连接里的 sudo 不再询问；断开重连或新开终端窗口后重新询问 |
| `15` 等正数 | 输入一次后该分钟数内免输 |
| `None` | 不配置，保持系统默认（15 分钟），并移除脚本之前写入的配置 |

配置写在 `/etc/sudoers.d/90-session-用户名`，只对该用户生效，写入前会用 `visudo` 校验语法。`-1` 意味着已经 sudo 过的终端在断开前一直拥有管理员权限，离开电脑时请锁屏；随时可执行 `sudo -k` 让当前终端立即失效。

**sudo 依赖处理**：脚本会先探测连接用户和服务器上的 sudo——用 root 连接时直接执行（不套 sudo），并在创建用户前自动 `apt install sudo`；用普通用户连接而服务器又没有 sudo 时，会打印原因并中止。

**内置前置检查**：脚本会校验 `PUBLIC_KEYS` 的内容——如果误粘贴了**私钥**（`PRIVATE KEY`）或格式无效的内容，会打印失败原因并**立即中止，不对服务器做任何修改**（私钥绝不能上传到服务器）。

**验证**：用新用户登录后执行 `sudo apt update`，能提权即配置成功。

### 2. `setup/secure_ssh.py` — SSH 加固

**运行前修改：**

```python
NEW_SSH_PORT = "12233"   # 改为你想要的端口（建议 1024–65535 之间的非常用端口）
```

脚本会做三件事：把 `Port` 改为新端口、设置 `PermitRootLogin no`、如果装有 UFW 则提前放行新端口。

**内置两道防锁死检查**，在任何服务器操作之前执行：

1. 当前连接用户必须已配置 SSH 公钥（`authorized_keys` 中至少有一条）；
2. 系统中必须存在至少一个属于 `sudo`/`wheel` 组的普通用户。

任一检查未通过时，脚本会打印红色的「❌ 防锁死检查未通过」横幅，说明失败原因、风险和解决办法，然后**立即中止，不对服务器做任何修改**；全部通过时也会打印「🛡️ 防锁死检查全部通过（2/2）」确认后才开始执行。

**重要：脚本不会自动重启 sshd。** 配置写入后需要你确认以下事项，再手动执行 `sudo systemctl restart sshd`（Debian/Ubuntu 若提示找不到服务则用 `restart ssh`）：

- 记住了新端口号；
- 云服务器控制台的安全组已放行新端口；
- `/etc/ssh/sshd_config.d/*.conf` 下没有配置覆盖 Port / PermitRootLogin（该目录优先级更高，可用 `sudo sshd -T | grep -E 'port|permitrootlogin'` 验证最终生效值）。

重启后**不要关闭当前会话**，先另开一个终端用新端口登录验证成功，再退出旧会话。

### 3. `setup/setup_firewall.py` — UFW 防火墙

**运行前修改：**

```python
ALLOW_WEB = True   # 不部署网站的话改为 False（不放行 80/443）
```

**内置防锁死检查**：必须成功检测到 SSH 实际端口，脚本才会继续。检测失败（如 `sshd -T` 执行异常）时会打印「❌ 防锁死检查未通过」和排查命令，然后**立即中止，防火墙不会被启用**——绝不在不确定 SSH 端口的情况下开启“默认拒绝所有入站”的防火墙。

脚本行为：

- 通过 `sshd -T` 自动检测 SSH **实际生效**的端口并放行（包括 `sshd_config.d` 中的配置）；
- 默认策略为拒绝所有入站、允许所有出站（仅在 UFW 首次启用时设置，不会覆盖你之后的自定义策略）；
- 如果 SSH 已迁移到非 22 端口，会**临时保留 22 端口放行**作为迁移期保险，并在结尾提醒你：确认新端口可正常登录后，手动执行 `sudo ufw delete allow 22/tcp` 关闭旧端口；
- 结尾自动打印当前所有放行规则。

### 4. `setup/install_fail2ban.py` — 防暴力破解

**运行前修改：**

```python
ignoreip_list = ["127.0.0.1", "你的固定IP"]   # 白名单，这些 IP 永不封禁

BANTIME = 86400   # 封禁时长（秒）：24 小时
FINDTIME = 600    # 观察窗口（秒）：10 分钟
MAXRETRY = 5      # 窗口内最大失败次数，超过即封禁
```

**用文件追加白名单（推荐）**：不想把真实 IP 写进脚本的话，把 `setup/fail2ban_ignoreip.example.txt` 复制为 `fail2ban_ignoreip.txt`（同样放在 `setup/` 目录下），每行写一个 IP 或网段：

```text
203.0.113.10          # 家里的固定 IP
198.51.100.0/24       # 公司网段
```

- 文件里的地址会**追加**到脚本内的 `ignoreip_list`，自动去重；文件不存在时只用脚本内的列表；
- 支持 IPv4 / IPv6 和 CIDR 网段，空行和 `#` 注释会被忽略；
- 有不合法的内容时，脚本会指出是第几行并**中止，不修改服务器**；
- `fail2ban_ignoreip.txt` 已加入 `.gitignore`，不会被提交到仓库。

**封禁端口自动跟随 SSH 端口**：脚本用 `sshd -T` 读取 SSH 端口并写入 `[sshd]` 的 `port`（fail2ban 默认只封 22，SSH 换了端口不同步的话封禁不起作用）。读取的是配置文件中的端口，所以请在**重启 sshd 之后**运行本脚本（推荐顺序已是如此）；以后再改 SSH 端口，重新运行一次即可。

默认策略：10 分钟内失败 5 次，封禁 24 小时。调整以上变量即可，配置文件和结尾的汇总输出会同步更新。

> ⚠️ `/etc/fail2ban/jail.local` 由本脚本**完整托管**——在服务器上手动改动该文件会在下次运行时被覆盖，所有调整请写进脚本再执行。

已适配 Debian 12（使用 `backend = systemd` 读取日志，无需 rsyslog）。

**验证：**

```bash
sudo fail2ban-client status          # 列出所有运行中的 jail
sudo fail2ban-client status sshd     # 查看 sshd jail 的封禁情况
sudo fail2ban-client set sshd unbanip 1.2.3.4   # 手动解封某个 IP
```

### 5. `setup/setup_auto_upgrades.py` — 自动安全更新

安装 `unattended-upgrades`，设置每天自动检查并安装更新（安全更新 + Debian 常规更新源）。

**可选的自动清理项**（默认全部关闭，按需改为 `True`）：

```python
CLEANUP_OPTIONS = {
    "Remove-Unused-Kernel-Packages": False,   # 删除旧内核
    "Remove-New-Unused-Dependencies": False,  # 删除更新后新产生的无用依赖
    "Remove-Unused-Dependencies": False,      # 删除无用依赖
}
```

脚本结尾会自动打印 `APT::Periodic::Unattended-Upgrade` 的当前值，预期为 `"1"`。

**验证：**

```bash
sudo unattended-upgrade --dry-run --debug   # 模拟一次自动更新
cat /var/log/unattended-upgrades/unattended-upgrades.log
```

### 6. `verify_server.py` — 服务器只读体检

```bash
pyinfra -y root@1.2.3.4 verify_server.py
pyinfra -y 1.2.3.4 --user myuser --port 12233 --sudo-password '密码' verify_server.py
pyinfra -y @local verify_server.py      # 直接在服务器本机上执行
```

> 加 `-y` 是为了跳过 pyinfra 结尾的 `Execute? [y/n]` 确认。本脚本没有任何操作，「Detected changes」表格是空的，体检报告在这个提示出现**之前**就已经打印完了——不加 `-y` 时输入 y 或 n 都不会改变任何东西。提示里的「N warnings shown」指的就是报告的那些行，不是真的告警。

**不修改服务器上的任何东西**，只读取状态并输出 PASS / WARN / FAIL 报告。各脚本结尾的汇总只验证自己那一项，这个脚本补的是**跨脚本的一致性**：

- sudo 用户是否有公钥、**是否有可用密码**（只配了公钥的用户密码是锁定的，`sudo` 会要一个不存在的密码——禁用 root 后就没人能提权了）；
- `sshd -T` 的最终生效值（含 `sshd_config.d` 覆盖）与 sshd **当前实际监听**的端口是否一致（不一致说明还没重启）；
- UFW 是否放行了 SSH 的生效端口、fail2ban 的 jail 是否覆盖该端口；
- 自动更新是否启用。

可选：把脚本顶部的 `EXPECTED_USER` 改为你的日常用户名，只检查这一个用户。

> 它是通过**已有连接**执行的，证明不了“新开一个连接还能不能登录”——那是 `check_access.py` 的事。

### 7. `check_access.py` — 外部电脑上的防锁死验证

在**任意一台外部电脑**上运行，只需要 Python 3.9+ 和系统自带的 `ssh` 命令，不需要 pyinfra：

```bash
# 重启 sshd 之后、关闭旧会话之前
python check_access.py 1.2.3.4 --user myuser --port 12233

# 指定私钥；首次连接新端口时接受并记录主机指纹
python check_access.py 1.2.3.4 --user myuser --port 12233 --identity ~/.ssh/id_ed25519 --accept-new
```

依次检查：新端口能否连通 → 新用户能否用密钥登录 → 能否 sudo（及密码状态）→ root 是否已被拒绝 → 旧端口是否还开着。最后给出唯一结论：**「✅ 可以安全关闭旧会话」** 或 **「🛑 不要关闭当前已登录的会话！」**（退出码分别为 0 / 1）。

- 换端口后第一次连接，本机还不认识这个「主机 + 端口」的指纹，脚本默认会报失败并提示核对办法；核对后加 `--accept-new` 重跑。
- 如果 sudo 需要密码，脚本无法替你验证密码对不对，只能确认密码已设置；结论里会提醒你在新会话中手动执行一次 `sudo -v`。
- 「root 是否被拒绝」这一项会故意发起一次失败的 root 登录，可能被 fail2ban 计数。不要短时间内反复运行；确认过之后可加 `--skip-root-check` 跳过。

---

## 安全注意事项

- **每个脚本先用 `--dry` 试运行**，确认变更内容符合预期再正式执行；
- 修改 SSH 配置后，**在旧会话保持连接的情况下**另开终端验证新端口登录，验证通过前不要退出旧会话；
- 云服务器（阿里云、AWS 等）除了 UFW，还需在**控制台安全组**中放行新 SSH 端口；
- `setup/secure_ssh.py` 会自动备份原配置到 `/etc/ssh/sshd_config.bak`（仅首次运行时创建），出问题可通过云控制台的 VNC/串口终端恢复。
