#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从 APK / .so 里把 YGX 的 Python 载荷整条拉出来（不执行样本）。

用法:
    python extract_payload.py apk  <改包第五.apk> -o out/
    python extract_payload.py so   <libload_smoke.so> -o out/
    python extract_payload.py split <payload.py> -o out/nested/

原理:
    .so 的 __TEXT,__cstring 里有一段 base85 长串, 外层是
        exec(_ygx_unpack('<15万字符>'))
    直接把 so 当字节流扫, 用字母表白名单找 >=2000 字符的连续串, 逐个尝试解码,
    解码成功（能 compile / 含 def / 含 import）即为命中。
"""
import io
import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ygx_codec as C

ALPHA = re.escape(C.B85)
B85_RUN = re.compile(("[" + ALPHA + "]{2000,}").encode("ascii"))

# 要抽的 so（按报告 §2 的 8 个改动条目）
TARGET_SO = [
    "lib/arm64-v8a/libload_smoke.so",
    "lib/arm64-v8a/libcombat_bridge_v14.so",
    "lib/arm64-v8a/libcombat_bridge_v9.so",
    "lib/arm64-v8a/libdraw_entities.so",
]
TARGET_DEX = ["classes5.dex", "classes13.dex", "classes14.dex"]


def looks_like_python(b):
    if not b or len(b) < 64:
        return False
    head = b[:4096]
    if b"\x00" in head[:256]:
        return False
    score = 0
    for tok in (b"def ", b"import ", b"class ", b"return ", b"self.", b"# -*-"):
        if tok in head:
            score += 1
    try:
        head.decode("utf-8")
        score += 1
    except UnicodeDecodeError:
        pass
    return score >= 2


def unescape_c(s):
    """so 里的 C 字符串字面量 -> 真实字节。只处理 \\n \\t \\\\ \\' \\xNN 这几种。"""
    if isinstance(s, bytes):
        s = s.decode("latin-1")
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch != "\\" or i + 1 >= n:
            out += ch.encode("latin-1")
            i += 1
            continue
        nxt = s[i + 1]
        if nxt == "n":
            out.append(0x0A); i += 2
        elif nxt == "t":
            out.append(0x09); i += 2
        elif nxt == "r":
            out.append(0x0D); i += 2
        elif nxt == "\\":
            out.append(0x5C); i += 2
        elif nxt in "'\"":
            out.append(ord(nxt)); i += 2
        elif nxt == "x" and i + 3 < n:
            try:
                out.append(int(s[i + 2:i + 4], 16)); i += 4
            except ValueError:
                out.append(0x5C); i += 1
        else:
            out.append(0x5C); i += 1
    return bytes(out)


def scan_so(blob, name, outdir, verbose=True):
    """扫一个 so 里所有长 base85 串, 解码, 落盘"""
    hits = []
    for m in B85_RUN.finditer(blob):
        run = m.group(0)
        for cand in (run, unescape_c(run)):
            try:
                src = C.unpack(cand)
            except Exception:
                continue
            if looks_like_python(src):
                hits.append((m.start(), len(run), src))
                break
    hits.sort(key=lambda x: -len(x[2]))
    # 去重（v9/v14 完整版可能字节一致）
    seen = set()
    written = []
    base = os.path.basename(name).replace(".so", "")
    for idx, (off, rawlen, src) in enumerate(hits):
        import hashlib
        h = hashlib.sha256(src).hexdigest()
        if h in seen:
            if verbose:
                print("    [dup] %s @%d sha=%s.. 跳过" % (base, off, h[:12]))
            continue
        seen.add(h)
        dst = os.path.join(outdir, "%s_%02d_%d.py" % (base, idx, off))
        with open(dst, "wb") as f:
            f.write(src)
        lines = src.count(b"\n") + 1
        written.append(dst)
        if verbose:
            print("    [hit] @%-8d raw=%-8d -> %-8d B / %-5d 行  sha=%s"
                  % (off, rawlen, len(src), lines, h[:12]))
            print("          %s" % dst)
    if not hits:
        # 直扫失败 -> 试双层转义结构
        written = scan_escaped(blob, name, outdir, verbose)
    else:
        # 直扫命中的同时，转义上下文里可能还有完整版，一并收
        written += scan_escaped(blob, name, outdir, verbose)
    if not written and verbose:
        print("    [miss] %s 没有可解码的长串" % base)
    return written


def iter_unpack_args(text):
    """
    从引导源里取出所有 unpack 调用的字符串参数。
    兼容两种写法:
        exec(_ygx_unpack('<b85>'))
        exec(_ygx_decode99["_ygx_unpack"]('<b85>'))
    """
    out = []
    for m in re.finditer(r"_ygx_unpack", text):
        i = m.end()
        while i < len(text) and text[i] in '")]( \t\r\n':
            i += 1
        if i >= len(text) or text[i] not in "'\"":
            continue
        q = text[i]
        j = text.find(q, i + 1)
        if j < 0:
            continue
        arg = text[i + 1:j]
        if len(arg) >= 1000:
            out.append((m.start(), arg))
    return out


def scan_escaped(blob, name, outdir, verbose=True):
    """
    双层结构：__cstring 里是一段被转义过的 Python 引导源，
    引导源里才有 exec(..._ygx_unpack('<base85>'))。
    一个 so 里可能有多条（前置版 + 完整版）。
    """
    base = os.path.basename(name).replace(".so", "")
    starts = []
    for marker in (b"def _ygx_unpack", b"exec(_ygx_unpack(",
                   b'_ygx_decode99["_ygx_unpack"]'):
        i = blob.find(marker)
        if i >= 0:
            starts.append(i)
    if not starts:
        return []
    start = min(starts)

    end = blob.find(b"\x00", start)
    if end < 0:
        end = len(blob)
    raw = blob[start:end]
    while raw and raw[-1:] in (b'"', b"'"):
        raw = raw[:-1]

    text = unescape_c(raw).decode("latin-1")

    boot_path = os.path.join(outdir, "%s_00_bootstrap.py" % base)
    if not os.path.exists(boot_path):
        with open(boot_path, "wb") as f:
            f.write(text.encode("utf-8", "surrogateescape"))
        if verbose:
            print("    [引导] @%-8d %d B / %d 行 -> %s"
                  % (start, len(text), text.count("\n") + 1, os.path.basename(boot_path)))

    written = []
    seen = set()
    for idx, (pos, arg) in enumerate(iter_unpack_args(text)):
        try:
            src = C.unpack(arg)
        except Exception as e:
            if verbose:
                print("    [skip] 第 %d 条 %d 字符: %s" % (idx, len(arg), e))
            continue
        if not looks_like_python(src):
            if verbose:
                print("    [skip] 第 %d 条不像 Python (%d B)" % (idx, len(src)))
            continue
        import hashlib
        h = hashlib.sha256(src).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        dst = os.path.join(outdir, "%s_e%02d_%d.py" % (base, idx, len(src)))
        with open(dst, "wb") as f:
            f.write(src)
        written.append(dst)
        if verbose:
            print("    [命中] #%d base85 %d 字符 -> %d B / %d 行  sha=%s"
                  % (idx, len(arg), len(src), src.count(b"\n") + 1, h[:12]))
            print("           %s" % dst)
    return written


def do_apk(path, outdir):
    os.makedirs(outdir, exist_ok=True)
    so_dir = os.path.join(outdir, "so")
    dex_dir = os.path.join(outdir, "dex")
    pay_dir = os.path.join(outdir, "payload")
    for d in (so_dir, dex_dir, pay_dir):
        os.makedirs(d, exist_ok=True)

    print("== 打开 %s" % path)
    zf = zipfile.ZipFile(path)
    names = set(zf.namelist())
    print("   条目数 = %d" % len(names))

    for rel in TARGET_SO:
        if rel not in names:
            print("   [缺] %s" % rel)
            continue
        blob = zf.read(rel)
        dst = os.path.join(so_dir, os.path.basename(rel))
        with open(dst, "wb") as f:
            f.write(blob)
        import hashlib
        print("   取出 %-40s %9d B  sha256=%s" % (os.path.basename(rel), len(blob),
                                              hashlib.sha256(blob).hexdigest()[:16]))
        scan_so(blob, rel, pay_dir)

    for rel in TARGET_DEX:
        if rel in names:
            blob = zf.read(rel)
            with open(os.path.join(dex_dir, rel), "wb") as f:
                f.write(blob)
            print("   取出 %-40s %9d B" % (rel, len(blob)))

    # 顺带把 AndroidManifest / 签名信息留档
    for rel in ("AndroidManifest.xml", "resources.arsc"):
        if rel in names:
            with open(os.path.join(outdir, rel), "wb") as f:
                f.write(zf.read(rel))
    print("== 完成 -> %s" % outdir)


def do_so(path, outdir):
    os.makedirs(outdir, exist_ok=True)
    blob = open(path, "rb").read()
    print("== %s  %d B" % (path, len(blob)))
    return scan_so(blob, path, outdir)


def do_split(path, outdir):
    """从已解出的 Python 里抽内嵌大字符串子模块: 顶层 NAME = '<长串>'"""
    import ast
    os.makedirs(outdir, exist_ok=True)
    src = open(path, "rb").read()
    tree = ast.parse(src)
    n = 0
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            continue
        val = node.value
        if not isinstance(val, ast.Constant) or not isinstance(val.value, str):
            continue
        text = val.value
        if len(text) < 2000:
            continue
        name = node.targets[0].id
        dst = os.path.join(outdir, "%02d_%s.py" % (n, name))
        with open(dst, "wb") as f:
            f.write(text.encode("utf-8", "surrogateescape"))
        print("   [内嵌] %-28s %8d 字符 / %5d 行 -> %s"
              % (name, len(text), text.count("\n") + 1, os.path.basename(dst)))
        n += 1
    if n == 0:
        print("   没有找到 >=2000 字符的顶层字符串赋值")
    return n


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    mode = sys.argv[1]
    src = sys.argv[2]
    outdir = "out"
    if "-o" in sys.argv:
        outdir = sys.argv[sys.argv.index("-o") + 1]
    if mode == "apk":
        do_apk(src, outdir)
    elif mode == "so":
        do_so(src, outdir)
    elif mode == "split":
        do_split(src, outdir)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
