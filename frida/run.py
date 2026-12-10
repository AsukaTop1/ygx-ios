#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
YGX iOS 注入器（Frida 主机侧）—— 零编译，一条命令跑完。

    pip install frida frida-tools

    # 1. 只探测：符号在不在、Python 版本、架构（不动游戏）
    python frida/run.py probe

    # 2. 注入：推载荷 + attach + 执行 + 装菜单
    python frida/run.py inject

    # 3. 冷启动注入（更可靠：在 Python 初始化前就进去）
    python frida/run.py inject --spawn

    # 4. 其他
    python frida/run.py config                     # 看当前开关
    python frida/run.py set wheel_clamp_enabled 1  # 改开关
    python frida/run.py menu                       # 重装菜单

前提：
  · iPad 已越狱（Dopamine / 15.1），frida-server 在跑
  · 或者用 TrollStore 版 frida-server（若能起）
"""
import argparse
import base64
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PAYLOAD_DIR = os.path.join(ROOT, "build", "ios_payload")
AGENT = os.path.join(HERE, "ygx_agent.js")

BUNDLE_ID = "com.netease.dwrg"
APP_NAME = "Identity V"


def die(msg):
    print("\n[错误] " + msg)
    sys.exit(1)


def load_frida():
    try:
        import frida
        return frida
    except ImportError:
        die("没有装 frida。执行：\n    pip install frida frida-tools")


def get_device(frida):
    try:
        dev = frida.get_usb_device(timeout=8)
        print("  设备: %s (%s)" % (dev.name, dev.id))
        return dev
    except Exception as e:
        die("连不上设备: %s\n"
            "  检查：\n"
            "    1. iPad 已越狱且 frida-server 在跑（frida-server &）\n"
            "    2. USB 已连接、信任此电脑\n"
            "    3. 端口转发: iproxy 27042 27042" % e)


def attach(frida, dev, spawn):
    if spawn:
        print("  spawn %s ..." % BUNDLE_ID)
        try:
            pid = dev.spawn([BUNDLE_ID])
        except Exception as e:
            die("spawn 失败: %s\n  改用 attach 模式试试（不带 --spawn）" % e)
        session = dev.attach(pid)
        print("  pid = %d (已挂起)" % pid)
        return session, pid, True

    print("  查找 %s ..." % APP_NAME)
    try:
        session = dev.attach(APP_NAME)
        return session, session.pid, False
    except Exception:
        pass
    try:
        session = dev.attach(BUNDLE_ID)
        return session, session.pid, False
    except Exception as e:
        die("attach 失败: %s\n  先把游戏打开，或改用 --spawn" % e)


def push_payloads(script):
    """
    载荷通过 RPC 以 base64 送进游戏进程，由 agent 在进程内写盘。

    为什么不用 dev.push:
      dev.push 走的是 frida-server 的文件权限（root），文件能落到
      /var/mobile/ygx，但游戏进程是沙盒进程，读那个路径会 EPERM。
      由进程自己写自己的 Documents 目录，路径天然合法。
    """
    if not os.path.isdir(PAYLOAD_DIR):
        die("找不到 %s\n  先跑：python tools/build.py --payload-dir build/ios_src" % PAYLOAD_DIR)

    files = sorted(f for f in os.listdir(PAYLOAD_DIR) if f.endswith(".py"))
    if not files:
        die("%s 里没有 .py" % PAYLOAD_DIR)

    # 顺序：先推载荷，最后推 _entry.py（保证入口出现时依赖已就位）
    files.sort(key=lambda f: (f == "_entry.py", f))

    total = 0
    ok = 0
    for fn in files:
        local = os.path.join(PAYLOAD_DIR, fn)
        raw = open(local, "rb").read()
        b64 = base64.b64encode(raw).decode("ascii")
        try:
            r = script.exports_sync.pushfile(fn, b64)
        except Exception as e:
            print("    %-44s 失败: %s" % (fn, e))
            continue
        if r and r.get("ok") and r.get("size") == len(raw):
            ok += 1
            total += len(raw)
            print("    %-44s %8d B" % (fn, len(raw)))
        else:
            print("    %-44s 失败: %s" % (fn, r))

    print("  共 %d/%d 个文件 / %.1f KB" % (ok, len(files), total / 1024.0))
    return ok == len(files)


def make_message_handler(verbose=True):
    def on_message(message, data):
        if message.get("type") == "send":
            print("  [agent] %s" % message.get("payload"))
        elif message.get("type") == "error":
            print("  [error] %s" % message.get("stack", message.get("description")))
        else:
            line = message.get("payload") or message.get("description") or str(message)
            print("  %s" % line)
    return on_message


def load_agent(session, verbose=True):
    if not os.path.isfile(AGENT):
        die("找不到 %s" % AGENT)
    src = open(AGENT, encoding="utf-8").read()
    script = session.create_script(src)
    script.on("message", make_message_handler(verbose))
    script.load()
    return script


def show_paths(script):
    try:
        p = script.exports_sync.paths()
    except Exception as e:
        print("  [!] 取路径失败: %s" % e)
        return None
    print("  沙盒根  : %s" % (p.get("sandbox") or "(未解析)"))
    print("  ygx 目录: %s" % p.get("home"))
    print("  载荷目录: %s" % p.get("payload"))
    if not p.get("sandbox"):
        print("  [!] 沙盒路径没解析出来 —— 载荷可能写不进去，先看下面的日志")
    return p


def cmd_probe(args):
    frida = load_frida()
    dev = get_device(frida)
    session, pid, spawned = attach(frida, dev, False)
    script = load_agent(session)
    time.sleep(1.5)
    try:
        r = script.exports_sync.probe()
    except Exception as e:
        die("probe 调用失败: %s" % e)

    print("\n" + "=" * 66)
    print(" 架构        : %s" % r.get("arch"))
    print(" 模块数      : %s" % r.get("modules"))
    print(" Python 版本 : %s" % (r.get("python") or "未检测到"))
    print(" 已初始化    : %s" % ("是" if r.get("ready") else "否"))
    print("-" * 66)
    try:
        pp = script.exports_sync.paths()
        print(" 沙盒根      : %s" % (pp.get("sandbox") or "(未解析，注入会失败)"))
        print(" 载荷目录    : %s" % pp.get("payload"))
    except Exception:
        pass
    print("-" * 66)
    syms = r.get("symbols") or {}
    ok = 0
    for name, info in syms.items():
        if info:
            ok += 1
            print("  ✓ %-26s %s  (%s)" % (name, info["addr"], info["from"]))
        else:
            print("  ✗ %-26s -" % name)
    print("-" * 66)
    need = ("PyRun_SimpleString", "PyGILState_Ensure", "PyGILState_Release")
    alt = ("PyRun_SimpleStringFlags",)
    has_run = syms.get("PyRun_SimpleString") or any(syms.get(k) for k in alt)
    if has_run and syms.get("PyGILState_Ensure") and syms.get("PyGILState_Release"):
        print(" ✅ 符号齐全，可以直接 inject")
    elif has_run:
        print(" ⚠ 缺 GIL 符号，只能裸调 PyRun_SimpleString（有风险）")
    else:
        print(" ✗ 关键符号缺失，需要偏移兜底（见 docs/部署手册.md §4）")
    print("=" * 66)
    if spawned:
        dev.resume(pid)


def cmd_inject(args):
    frida = load_frida()
    dev = get_device(frida)
    session, pid, spawned = attach(frida, dev, args.spawn)

    print("  加载 agent ...")
    script = load_agent(session)
    time.sleep(0.5)

    print("  路径:")
    show_paths(script)

    print("  推送载荷 ...")
    all_ok = push_payloads(script)
    if not all_ok:
        print("  [!] 有文件没写成功，注入大概率会失败，看上面的错误")

    print("  请求注入 ...")
    try:
        script.exports_sync.inject()
    except Exception as e:
        print("  [!] inject 调用失败: %s" % e)

    if spawned:
        print("  恢复进程 ...")
        dev.resume(pid)

    print("\n" + "=" * 66)
    print(" 已注入。日志如下（Ctrl+C 退出，游戏继续跑）")
    print(" 状态文件: <沙盒>/Documents/ygx/status.json")
    print("=" * 66 + "\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n  断开（游戏不受影响）")


def cmd_config(args):
    frida = load_frida()
    dev = get_device(frida)
    session, pid, spawned = attach(frida, dev, False)
    script = load_agent(session, verbose=False)
    time.sleep(1.0)
    cfg = script.exports_sync.config()
    print("\n当前 config.json:")
    for k, v in sorted(cfg.items()):
        print("  %-24s %s" % (k, v))
    if spawned:
        dev.resume(pid)


def cmd_set(args):
    frida = load_frida()
    dev = get_device(frida)
    session, pid, spawned = attach(frida, dev, False)
    script = load_agent(session, verbose=False)
    time.sleep(1.0)
    val = args.value.lower() in ("1", "true", "on", "yes")
    cfg = script.exports_sync.setconfig(args.key, val)
    print("\n%s = %s" % (args.key, cfg.get(args.key)))
    if spawned:
        dev.resume(pid)


def cmd_menu(args):
    frida = load_frida()
    dev = get_device(frida)
    session, pid, spawned = attach(frida, dev, False)
    script = load_agent(session)
    time.sleep(1.0)
    script.exports_sync.menu()
    print("  菜单已请求，看 iPad 屏幕右侧")
    if spawned:
        dev.resume(pid)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


def main():
    ap = argparse.ArgumentParser(description="YGX iOS 注入器（Frida）")
    sub = ap.add_subparsers(dest="cmd")

    p1 = sub.add_parser("probe", help="只探测符号与版本")
    p1.set_defaults(func=cmd_probe)

    p2 = sub.add_parser("inject", help="推载荷并注入")
    p2.add_argument("--spawn", action="store_true", help="冷启动注入（更可靠）")
    p2.set_defaults(func=cmd_inject)

    p3 = sub.add_parser("config", help="查看开关")
    p3.set_defaults(func=cmd_config)

    p4 = sub.add_parser("set", help="改开关")
    p4.add_argument("key")
    p4.add_argument("value")
    p4.set_defaults(func=cmd_set)

    p5 = sub.add_parser("menu", help="重装菜单")
    p5.set_defaults(func=cmd_menu)

    args = ap.parse_args()
    if not getattr(args, "func", None):
        ap.print_help()
        return
    args.func(args)


if __name__ == "__main__":
    main()
