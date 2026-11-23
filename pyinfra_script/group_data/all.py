# ==========================================
# 控制端（本机）SSH 环境预检：确保 ~/.ssh/known_hosts 存在
# ==========================================
# 本文件由 pyinfra 在【建立 SSH 连接之前】自动加载（group_data/all.py 对所有主机生效），
# 因此适合放“连接前必须就绪”的本机准备工作。部署脚本（setup/create_sudo_user.py 等）是在
# 连接成功之后才执行的，在那里创建 known_hosts 已经来不及。
#
# 为什么需要：
# pyinfra 首次连接一台新服务器时，会把服务器的主机指纹【追加写入】~/.ssh/known_hosts。
# 在一台从未用过 SSH 的机器上（新装系统、容器、CI）分两种情况（按 pyinfra 3.x 源码）：
# - ~/.ssh 目录在、只缺 known_hosts 文件：读取失败只是一条 "Failed to load host keys" 警告；
# - ~/.ssh 目录本身不存在：追加写入指纹时没有目录可写，会报
#   "No such file or directory: .../.ssh/known_hosts"，连接失败。
# 不同 pyinfra 版本的表现可能不同，这里统一把目录和文件都补齐，两种情况都能覆盖。
#
# 注意：
# 1. 这里只创建空文件，不会关闭主机指纹校验——首次连接仍会询问是否信任该服务器。
# 2. 逻辑全部放在函数里并在调用后删除函数名，本文件不会留下任何顶层变量，
#    因此不会有多余内容被 pyinfra 当作主机数据（host.data）收集。
# 3. 需要在本目录（pyinfra_script）下执行 pyinfra，本文件才会被加载。


def _ensure_known_hosts():
    import os

    ssh_dir = os.path.expanduser("~/.ssh")
    known_hosts = os.path.join(ssh_dir, "known_hosts")

    try:
        # 0o700 / 0o600 是 OpenSSH 要求的权限（Windows 上 mode 参数会被忽略，不影响使用）
        os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
        if not os.path.exists(known_hosts):
            with open(known_hosts, "a", encoding="utf-8"):
                pass
            os.chmod(known_hosts, 0o600)
    except OSError as e:
        # 创建失败不在这里中断：把原因和手动解决办法打印出来，后续连接报错时便于定位
        print(f"⚠️  无法自动创建 {known_hosts}：{e}")
        print("   请手动执行：mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/known_hosts")


_ensure_known_hosts()
del _ensure_known_hosts
