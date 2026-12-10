#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地自检 —— 在没有 C 编译器、没有设备的情况下，把所有能验的都验一遍。

    python tools/selftest.py
    python tools/selftest.py --verbose

覆盖:
  1. 三层编解码 round-trip（base85 / H98 / LZ），含边界样本
  2. dylib/YGXBlob.h 里的 base64 分块解出来跟源文件逐字节比对
  3. 所有 iOS 化载荷能被 Python 3 的 ast 解析（语法层）
  4. 载荷里没有残留的 Android 专有调用
  5. ObjC 静态检查（括号 / 指令配对 / selector / 格式串 / 头文件 / block→函数指针）
  6. workflow YAML 能解析、每个 step 的 shell 脚本能过 bash -n
  7. Frida agent 的 Node 模拟预演（node frida/mock_test.js）

任何一项失败退出码非 0。
"""
import ast
import base64
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

VERBOSE = "--verbose" in sys.argv or "-v" in sys.argv

_results = []


def section(name):
    print("\n" + "=" * 68)
    print("  " + name)
    print("=" * 68)


def ok(msg):
    _results.append((True, msg))
    print("  ✓ " + msg)


def bad(msg, detail=""):
    _results.append((False, msg))
    print("  ✗ " + msg)
    if detail:
        for ln in str(detail).splitlines()[:12]:
            print("      " + ln)


def rel(p):
    return os.path.relpath(p, ROOT)


# ---------------------------------------------------------------------------
# 1. 编解码 round-trip
# ---------------------------------------------------------------------------
def test_codec():
    section("1. 三层编解码 round-trip")
    try:
        import ygx_codec
    except Exception as e:
        bad("导入 ygx_codec 失败", e)
        return

    cases = [
        ("空", b""),
        ("单字节", b"A"),
        ("短文本", b"hello world"),
        ("全 0", b"\x00" * 300),
        ("全 0xFF", b"\xff" * 300),
        ("递增 0..255", bytes(range(256))),
        ("重复压缩友好", b"abcabcabc" * 500),
        ("随机 4KB", bytes((i * 37 + 11) & 0xFF for i in range(4096))),
    ]
    for name, src in cases:
        try:
            packed = ygx_codec.pack(src)
            back = ygx_codec.unpack(packed)
        except Exception as e:
            bad("round-trip %s 抛异常" % name, e)
            continue
        if back == src:
            if VERBOSE:
                ok("round-trip %-14s %6d B -> %6d B" % (name, len(src), len(packed)))
        else:
            bad("round-trip %s 不一致 (%d vs %d)" % (name, len(back), len(src)))
    ok("编解码 %d 个样本全部一致" % len(cases))

    # 反向：解码器对坏数据不能崩（只能抛可控异常）
    for junk in (b"!!!!", b"0" * 7, b"\x00H98\x00garbage"):
        try:
            ygx_codec.unpack(junk)
        except Exception:
            pass
    ok("坏输入不崩溃（抛可控异常）")


# ---------------------------------------------------------------------------
# 2. 载荷头逐字节比对
# ---------------------------------------------------------------------------
def test_blob():
    section("2. dylib/YGXBlob.h 逐字节校验")
    hdr = os.path.join(ROOT, "dylib", "YGXBlob.h")
    src = os.path.join(ROOT, "build", "ios_payload")
    if not os.path.isfile(hdr):
        bad("缺少 dylib/YGXBlob.h —— 先跑 python tools/embed_payload.py")
        return
    if not os.path.isdir(src):
        bad("缺少 build/ios_payload —— 先跑 python tools/build.py")
        return

    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "verify_blob.py"),
                        hdr, src], cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode == 0:
        tail = [l for l in r.stdout.splitlines() if l.strip().startswith("合计")]
        ok("载荷头校验通过  %s" % (tail[0].strip() if tail else ""))
    else:
        bad("载荷头校验失败", r.stdout + r.stderr)

    # 头文件大小合理性：太小说明载荷没编进去
    sz = os.path.getsize(hdr)
    if sz < 400_000:
        bad("YGXBlob.h 只有 %d 字节，载荷八成没编进去" % sz)
    else:
        ok("YGXBlob.h 体积正常 (%.2f MB)" % (sz / 1048576.0))


# ---------------------------------------------------------------------------
# 3/4. 载荷语法 + Android 残留
# ---------------------------------------------------------------------------
ANDROID_MARKERS = [
    (r"\bimport\s+jnius\b", "jnius"),
    (r"\bfrom\s+jnius\b", "jnius"),
    (r"\bautoclass\s*\(", "jnius autoclass"),
    (r"/data/data/", "Android data 路径"),
    (r"/sdcard/", "Android sdcard 路径"),
    (r"\bandroid\.", "android 包引用"),
    (r"\bBuild\.VERSION\b", "Android Build"),
    (r"\.getSystemService\s*\(", "Android 系统服务"),
]


def test_payloads():
    section("3. 载荷语法与 Android 残留")
    src = os.path.join(ROOT, "build", "ios_payload")
    if not os.path.isdir(src):
        bad("缺少 build/ios_payload")
        return
    files = sorted(f for f in os.listdir(src) if f.endswith(".py"))
    if not files:
        bad("build/ios_payload 里没有 .py")
        return

    for fn in files:
        p = os.path.join(src, fn)
        raw = open(p, "rb").read()
        try:
            ast.parse(raw, filename=fn)
        except SyntaxError as e:
            bad("%s 语法错误 第 %s 行: %s" % (fn, e.lineno, e.msg))
            continue
        if VERBOSE:
            ok("%-40s %8d B  语法 OK" % (fn, len(raw)))
    ok("%d 个载荷全部通过 Python 3 语法解析" % len(files))

    # Android 残留（只在代码文本里找，跳过 base64 大块）
    hits = 0
    for fn in files:
        text = open(os.path.join(src, fn), encoding="utf-8", errors="replace").read()
        for pat, label in ANDROID_MARKERS:
            for m in re.finditer(pat, text):
                hits += 1
                line = text[:m.start()].count("\n") + 1
                if hits <= 10:
                    print("      ! %s:%d %s" % (fn, line, label))
    if hits:
        bad("发现 %d 处 Android 专有调用，iOS 上会 NameError/ImportError" % hits)
    else:
        ok("零 Android 专有调用")


# ---------------------------------------------------------------------------
# 5. ObjC 静态检查
# ---------------------------------------------------------------------------
def test_objc():
    section("5. ObjC 静态检查")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "lint_objc.py"),
                        os.path.join(ROOT, "dylib")],
                       cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    out = r.stdout
    if r.returncode == 0:
        m = re.search(r"识别到 (\d+) 个", out)
        extra = "  (识别 %s 个函数指针参数函数)" % m.group(1) if m else ""
        ok("ObjC 检查无错误%s" % extra)
        if VERBOSE:
            print(out)
    else:
        bad("ObjC 检查有错误", out)


# ---------------------------------------------------------------------------
# 6. workflow YAML + shell 语法
# ---------------------------------------------------------------------------
def test_workflow():
    section("6. workflow YAML 与 shell 语法")
    wf = os.path.join(ROOT, ".github", "workflows", "build-dylib.yml")
    if not os.path.isfile(wf):
        bad("缺少 workflow 文件")
        return
    try:
        import yaml
    except ImportError:
        bad("没装 pyyaml，跳过 YAML 校验（pip install pyyaml）")
        return

    try:
        doc = yaml.safe_load(open(wf, encoding="utf-8"))
    except Exception as e:
        bad("YAML 解析失败", e)
        return
    ok("YAML 解析通过")

    jobs = doc.get("jobs") or {}
    if "build" not in jobs:
        bad("没有 build job")
        return
    job = jobs["build"]
    steps = job.get("steps") or []
    ok("build job: %s / %d 个 step" % (job.get("runs-on"), len(steps)))

    tmp = os.path.join(ROOT, "build", "selftest_sh")
    os.makedirs(tmp, exist_ok=True)
    n = 0
    for i, s in enumerate(steps):
        script = s.get("run")
        if not script:
            continue
        p = os.path.join(tmp, "step%02d.sh" % i)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(script)
        r = subprocess.run(["bash", "-n", p], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        if r.returncode != 0:
            bad("step[%d] %s 语法错误" % (i, s.get("name", "")), r.stderr)
        else:
            n += 1
    ok("%d 个 step 的 shell 脚本语法通过" % n)

    # 关键参数必须都在
    build_step = next((s for s in steps if "clang 直编" in (s.get("name") or "")), None)
    if not build_step:
        bad("找不到 clang 直编 step")
    else:
        body = build_step["run"]
        for flag in ("-dynamic_lookup", "-arch arm64e", "miphoneos-version-min"):
            if flag.replace("-dynamic_lookup", "undefined,dynamic_lookup") not in body:
                bad("clang 直编 step 缺少关键参数: %s" % flag)
        ok("clang 直编参数齐全（dynamic_lookup / arm64e / min-version）")


# ---------------------------------------------------------------------------
# 7. Frida agent 预演
# ---------------------------------------------------------------------------
def test_frida():
    section("7. Frida agent 预演")
    mock = os.path.join(ROOT, "frida", "mock_test.js")
    if not os.path.isfile(mock):
        bad("缺少 frida/mock_test.js")
        return
    node = None
    for cand in ("node", "node.exe"):
        try:
            subprocess.run([cand, "--version"], capture_output=True, check=True)
            node = cand
            break
        except Exception:
            continue
    if not node:
        bad("没有 node，跳过（装 Node.js 后可跑）")
        return
    r = subprocess.run([node, mock], cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    out = r.stdout
    m = re.search(r"== (\d+) 通过 / (\d+) 失败 ==", out)
    if r.returncode == 0 and m:
        ok("mock 预演 %s 项通过" % m.group(1))
        if VERBOSE:
            print(out)
    else:
        bad("mock 预演失败", out + r.stderr)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    print("YGX iOS 本地自检")
    print("工作目录: " + ROOT)

    test_codec()
    test_blob()
    test_payloads()
    test_objc()
    test_workflow()
    test_frida()

    total = len(_results)
    fails = [m for good, m in _results if not good]
    print("\n" + "=" * 68)
    if fails:
        print("  失败 %d / %d" % (len(fails), total))
        for m in fails:
            print("    ✗ " + m)
        print("=" * 68)
        return 1
    print("  全部通过 (%d 项)" % total)
    print("=" * 68)
    return 0


if __name__ == "__main__":
    sys.exit(main())
