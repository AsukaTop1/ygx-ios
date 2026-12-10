#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一条命令跑完「APK -> iOS 载荷 -> dylib 头文件」。

    python tools/build.py --apk "改包第五.apk"
    python tools/build.py --so-dir build/out/payload        # 已经解过就跳过第一步
    python tools/build.py --apk X --skip-port               # 只解不移植

产物:
    build/out/payload/*.py      解出来的原始 Python
    build/ios_payload/*.py      iOS 化之后的 Python
    dylib/YGXBlob.h             编进 dylib 的字节数组
"""
import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)


def run(cmd):
    print("\n$ " + " ".join(cmd))
    r = subprocess.run(cmd, cwd=ROOT)
    if r.returncode != 0:
        print("  !! 退出码 %d" % r.returncode)
    return r.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", help="改包后的第五人格 APK（2GB 那个）")
    ap.add_argument("--so", help="单个 .so（libload_smoke.so）")
    ap.add_argument("--payload-dir", help="已有解包结果的 payload 目录")
    ap.add_argument("--out", default="build")
    ap.add_argument("--skip-port", action="store_true")
    ap.add_argument("--skip-embed", action="store_true")
    args = ap.parse_args()

    out = os.path.join(ROOT, args.out)
    raw_dir = os.path.join(out, "out", "payload")
    ios_dir = os.path.join(out, "ios_payload")
    os.makedirs(out, exist_ok=True)

    # ---- 1. 解载荷 ----
    if args.payload_dir:
        print("== 使用已选载荷目录: %s" % args.payload_dir)
        raw_dir = args.payload_dir
    elif args.apk:
        print("== 1/3 从 APK 解载荷")
        run([sys.executable, os.path.join(TOOLS, "extract_payload.py"),
             "apk", args.apk, "-o", os.path.join(out, "out")])
    elif args.so:
        print("== 1/3 从 .so 解载荷")
        run([sys.executable, os.path.join(TOOLS, "extract_payload.py"),
             "so", args.so, "-o", raw_dir])
    else:
        print("需要 --apk / --so / --payload-dir 三者之一")
        return 1

    if not os.path.isdir(raw_dir) or not os.listdir(raw_dir):
        print("\n!! 没有解出任何载荷。可能原因：")
        print("   · APK 不是改包版（官方包里没有这些 so）")
        print("   · so 的压缩层算法与报告不符（用 tools/ygx_codec.py unpack 单独试）")
        return 2

    # ---- 2. iOS 化 ----
    if not args.skip_port:
        print("\n== 2/3 载荷 iOS 化")
        # 清掉上次的产物，避免把旧文件一起编进去
        if os.path.isdir(ios_dir):
            for fn in os.listdir(ios_dir):
                if fn.endswith(".py"):
                    os.remove(os.path.join(ios_dir, fn))
        os.makedirs(ios_dir, exist_ok=True)
        run([sys.executable, os.path.join(TOOLS, "port_payload.py"),
             raw_dir, "-o", ios_dir, "--batch"])
    else:
        ios_dir = raw_dir

    # ---- 3. 嵌入 dylib ----
    if not args.skip_embed:
        print("\n== 3/3 生成 dylib/YGXBlob.h")
        run([sys.executable, os.path.join(TOOLS, "embed_payload.py"),
             ios_dir, "-o", os.path.join(ROOT, "dylib", "YGXBlob.h")])

    print("\n" + "=" * 66)
    print("下一步：")
    print("  macOS : cd dylib && make")
    print("  Windows: push 到 GitHub，Actions 自动编（.github/workflows/build-dylib.yml）")
    print("  产物  : build/libygx.dylib  ->  TrollFools 注入 / 重签 IPA")
    print("=" * 66)
    return 0


if __name__ == "__main__":
    sys.exit(main())
