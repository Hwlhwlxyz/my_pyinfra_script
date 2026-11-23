# Debian 服务器安全初始化脚本（pyinfra）

一组基于 [pyinfra](https://pyinfra.com/) 的服务器安全加固脚本，适用于 Debian / Ubuntu 系统的新服务器初始化。所有脚本均为**幂等**设计：重复运行不会产生副作用，配置无变化时不会执行任何操作。

每个脚本运行结束时都会打印一份「📋 执行结果汇总」，明确列出本次做了什么（创建了哪个账户、打开/关闭了哪些端口、写入了哪些配置），并**从服务器实际读取状态进行验证**（如 `id 用户名`、`ufw status`、`fail2ban-client status sshd`），而不是只报告“应该已完成”。

## 脚本一览

| 脚本 | 作用 |
|------|------|
| `create_sudo_user.py` | 创建日常使用的普通用户并授予 sudo 权限，可选写入 SSH 公钥 |
| `secure_ssh.py` | 更改 SSH 端口、禁止 root 直接登录（含防锁死安全检查） |
| `setup_firewall.py` | 安装并配置 UFW 防火墙，自动检测并放行 SSH 实际端口 |
| `install_fail2ban.py` | 安装 fail2ban，自动封禁 SSH 暴力破解来源 IP |
| `setup_auto_upgrades.py` | 配置 unattended-upgrades 自动安装安全更新 |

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
uvx pyinfra root@1.2.3.4 create_sudo_user.py
```

方式 C——在本目录创建独立虚拟环境（适合想固定依赖版本的场景）：

```bash
cd pyinfra_script
uv venv --python 3.12        # 用第 2 步安装的 Python 创建 .venv 虚拟环境
uv pip install pyinfra       # 在虚拟环境中安装 pyinfra
uv run pyinfra --version     # 通过 uv run 使用虚拟环境中的 pyinfra
```

> 下文示例统一写作 `pyinfra ...`（方式 A）。使用方式 B 时替换为 `uvx pyinfra ...`，方式 C 时替换为 `uv run pyinfra ...`，其余参数完全相同。

### 远程（目标服务器）

- Debian 11/12 或 Ubuntu 20.04+；
- 能通过 SSH 连接（首次初始化通常用 root，之后建议改用 sudo 用户）；
- 所有脚本内部都使用 `_sudo=True`，因此连接用户必须是 root 或具备 sudo 权限；
- **无需**在目标服务器上安装 uv / Python / pyinfra——pyinfra 从本地通过 SSH 下发命令，服务器侧零依赖。

## 基本用法

pyinfra 的命令格式为 `pyinfra <目标主机> <脚本>`：

```bash
# 用 root 直接连接（新服务器首次初始化）
pyinfra root@1.2.3.4 create_sudo_user.py

# 用普通 sudo 用户连接
pyinfra 1.2.3.4 --user myuser secure_ssh.py

# SSH 已经改过端口后，需要指定端口连接
pyinfra 1.2.3.4 --user myuser --port 12233 install_fail2ban.py

# sudo 需要密码时（root 连接或 NOPASSWD 配置下可省略）
pyinfra 1.2.3.4 --user myuser --sudo-password '密码' setup_firewall.py
```

常用参数：

- `--dry`：**试运行**，只显示将要执行的变更，不实际修改服务器（强烈建议每个脚本先 dry 一遍）；
- `-v` / `-vv`：显示更详细的执行输出；
- `-y`：跳过执行前的确认提示。

多台服务器可以写一个 `inventory.py`：

```python
# inventory.py
hosts = ["1.2.3.4", "5.6.7.8"]
```

然后 `pyinfra inventory.py secure_ssh.py` 即可批量执行。

## 推荐执行顺序

按以下顺序执行，可保证每一步都不会把自己锁在服务器外面：

```
1. create_sudo_user.py    创建 sudo 用户（并配置公钥）
2. secure_ssh.py          改端口 + 禁 root（写入配置，不重启服务）
3. setup_firewall.py      启用 UFW，放行新 SSH 端口
4. 手动重启 sshd           确认无误后：sudo systemctl restart sshd
5. 用新端口+新用户重新登录验证
6. install_fail2ban.py    安装 fail2ban
7. setup_auto_upgrades.py 配置自动更新
```

---

## 各脚本详细说明

### 1. `create_sudo_user.py` — 创建 sudo 用户

**运行前修改脚本顶部的变量：**

```python
TARGET_USERNAME = "i"    # 改为你想要的用户名
PUBLIC_KEYS = []         # （强烈推荐）填入你的 SSH 公钥
# 例如：PUBLIC_KEYS = ["ssh-ed25519 AAAAC3... you@example.com"]
```

- 填写了 `PUBLIC_KEYS`：公钥会自动写入新用户的 `authorized_keys`，运行后可直接密钥登录，无需设置密码；
- 留空 `[]`：需要之后在服务器上手动执行 `passwd 用户名` 设置密码（脚本结尾会打印提醒）。

**内置前置检查**：脚本会校验 `PUBLIC_KEYS` 的内容——如果误粘贴了**私钥**（`PRIVATE KEY`）或格式无效的内容，会打印失败原因并**立即中止，不对服务器做任何修改**（私钥绝不能上传到服务器）。

**验证**：用新用户登录后执行 `sudo apt update`，能提权即配置成功。

### 2. `secure_ssh.py` — SSH 加固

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

### 3. `setup_firewall.py` — UFW 防火墙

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

### 4. `install_fail2ban.py` — 防暴力破解

**运行前修改：**

```python
ignoreip_list = ["127.0.0.1", "你的固定IP"]   # 白名单，这些 IP 永不封禁

BANTIME = 86400   # 封禁时长（秒）：24 小时
FINDTIME = 600    # 观察窗口（秒）：10 分钟
MAXRETRY = 5      # 窗口内最大失败次数，超过即封禁
```

默认策略：10 分钟内失败 5 次，封禁 24 小时。调整以上变量即可，配置文件和结尾的汇总输出会同步更新。

> ⚠️ `/etc/fail2ban/jail.local` 由本脚本**完整托管**——在服务器上手动改动该文件会在下次运行时被覆盖，所有调整请写进脚本再执行。

已适配 Debian 12（使用 `backend = systemd` 读取日志，无需 rsyslog）。

**验证：**

```bash
sudo fail2ban-client status          # 列出所有运行中的 jail
sudo fail2ban-client status sshd     # 查看 sshd jail 的封禁情况
sudo fail2ban-client set sshd unbanip 1.2.3.4   # 手动解封某个 IP
```

### 5. `setup_auto_upgrades.py` — 自动安全更新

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

---

## 安全注意事项

- **每个脚本先用 `--dry` 试运行**，确认变更内容符合预期再正式执行；
- 修改 SSH 配置后，**在旧会话保持连接的情况下**另开终端验证新端口登录，验证通过前不要退出旧会话；
- 云服务器（阿里云、AWS 等）除了 UFW，还需在**控制台安全组**中放行新 SSH 端口；
- `secure_ssh.py` 会自动备份原配置到 `/etc/ssh/sshd_config.bak`（仅首次运行时创建），出问题可通过云控制台的 VNC/串口终端恢复。
