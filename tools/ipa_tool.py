#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IPA / Mach-O 预检工具 —— 在电脑上就能判断"这个 IPA 能不能注入"。

    python ipa_tool.py inspect  <IdentityV.ipa>
    python ipa_tool.py check-dylib <libygx.dylib>
    python ipa_tool.py pack     <app_dir> -o out.ipa [--ldid <ldid 路径>]

inspect 会回答三个决定性问题：
    1. 二进制是否已解密（LC_ENCRYPTION_INFO_64.cryptid 是否为 0）
    2. export trie 里有没有 PyRun_SimpleString / PyGILState_Ensure
       —— 有 = dylib 方案直接可行；没有 = 需要走偏移兜底
    3. 架构是不是 arm64/arm64e（A12Z 需要 arm64e 或 arm64 均可）
"""
import os
import plistlib
import struct
import sys
import zipfile

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_ENCRYPTION_INFO_64 = 0x2C
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_BUILD_VERSION = 0x32

CPU_ARM64 = 0x0100000C
CPU_ARM64E = 0x0100000C  # subtype 2

WANTED = [
    "PyRun_SimpleString",
    "PyRun_SimpleStringFlags",
    "PyGILState_Ensure",
    "PyGILState_Release",
    "Py_IsInitialized",
    "PyEval_GetBuiltins",
    "PyImport_ImportModule",
    "Py_Initialize",
    "Py_Finalize",
]


def uleb(data, pos):
    r = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        r |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
        if shift > 63:
            break
    return r, pos


def walk_trie(trie, out, node_off=0, path=b"", depth=0):
    if depth > 64 or node_off >= len(trie):
        return
    p = node_off
    term_size, p = uleb(trie, p)
    if term_size:
        term_end = p + term_size
        if term_end > len(trie):
            return
        flags, p = uleb(trie, p)
        if not (flags & 0x08):
            addr, p = uleb(trie, p)
            try:
                out[path.decode("utf-8", "replace")] = addr
            except Exception:
                pass
        p = term_end
    if p >= len(trie):
        return
    child_count = trie[p]
    p += 1
    for _ in range(child_count):
        z = trie.find(b"\x00", p)
        if z < 0:
            return
        edge = trie[p:z]
        p = z + 1
        off, p = uleb(trie, p)
        walk_trie(trie, out, off, path + edge, depth + 1)


def parse_thin(data, base=0):
    """返回 dict: 架构 / cryptid / exports / dylibs / minos"""
    if len(data) < 32:
        raise ValueError("too short")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MH_MAGIC_64:
        raise ValueError("not MH_MAGIC_64 (0x%08x)" % magic)

    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _res = \
        struct.unpack_from("<iiIIIII", data, 4)

    info = {
        "cputype": cputype,
        "cpusubtype": cpusubtype & 0x00FFFFFF,
        "filetype": filetype,
        "ncmds": ncmds,
        "cryptid": None,
        "cryptoff": 0,
        "dylibs": [],
        "exports": {},
        "trie": None,
        "minos": None,
    }

    lc_off = 32
    trie_off = trie_size = None
    for _ in range(ncmds):
        if lc_off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, lc_off)
        if cmdsize < 8 or lc_off + cmdsize > len(data):
            break

        if cmd == LC_ENCRYPTION_INFO_64:
            cryptoff, cryptsize, cryptid, _pad = struct.unpack_from("<IIII", data, lc_off + 8)
            info["cryptid"] = cryptid
            info["cryptoff"] = cryptoff
        elif cmd == LC_LOAD_DYLIB or cmd == LC_ID_DYLIB:
            name_off = struct.unpack_from("<I", data, lc_off + 8)[0]
            end = data.find(b"\x00", lc_off + name_off)
            if end > 0:
                info["dylibs"].append(data[lc_off + name_off:end].decode("utf-8", "replace"))
        elif cmd == LC_DYLD_INFO or cmd == LC_DYLD_INFO_ONLY:
            # cmd+cmdsize 之后是 10 个 uint32: rebase(2) bind(2) weak(2) lazy(2) export(2)
            vals = struct.unpack_from("<IIIIIIIIII", data, lc_off + 8)
            eo, es = vals[8], vals[9]
            if es:
                trie_off, trie_size = eo, es
        elif cmd == LC_DYLD_EXPORTS_TRIE:
            doff, dsize = struct.unpack_from("<II", data, lc_off + 8)
            if dsize:
                trie_off, trie_size = doff, dsize
        elif cmd == LC_BUILD_VERSION:
            platform, minos, _sdk, _nt = struct.unpack_from("<IIII", data, lc_off + 8)
            info["minos"] = "%d.%d.%d" % ((minos >> 16) & 0xFFFF, (minos >> 8) & 0xFF, minos & 0xFF)

        lc_off += cmdsize

    if trie_off is not None and trie_size:
        trie = data[trie_off:trie_off + trie_size]
        info["trie"] = trie
        walk_trie(trie, info["exports"])

    return info


def parse_fat(data):
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        return [("<thin>", 0, len(data))]
    nfat = struct.unpack_from(">I", data, 4)[0]
    out = []
    off = 8
    for _ in range(nfat):
        if magic == FAT_MAGIC:
            cputype, cpusub, offset, size, align = struct.unpack_from(">iiIII", data, off)
            off += 20
        else:
            cputype, cpusub, offset, size, align, _r = struct.unpack_from(">iiIIII", data, off)
            off += 32
        name = "arm64e" if (cputype == CPU_ARM64 and (cpusub & 0xFFFFFF) == 2) else \
               "arm64" if cputype == CPU_ARM64 else "cpu%x" % cputype
        out.append((name, offset, size))
    return out


def find_app(ipa_path):
    zf = zipfile.ZipFile(ipa_path)
    names = zf.namelist()
    apps = sorted({n.split("/")[1] for n in names
                   if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
    if not apps:
        raise SystemExit("IPA 里没找到 Payload/*.app")
    app = apps[0]
    plist_name = "Payload/%s/Info.plist" % app
    if plist_name not in names:
        raise SystemExit("缺 Info.plist")
    pl = plistlib.loads(zf.read(plist_name))
    exe = pl.get("CFBundleExecutable")
    bin_name = "Payload/%s/%s" % (app, exe)
    if bin_name not in names:
        raise SystemExit("缺主二进制 %s" % bin_name)
    return zf, app, exe, bin_name, pl


def detect_python_version(blob):
    """
    在二进制里找 Python 版本串。
    载荷用了 _thread.get_native_id()（3.8+）和 nonlocal，所以引擎必须 >= 3.8，
    否则注入进去也是 SyntaxError / AttributeError。
    """
    import re
    hits = {}
    for m in re.finditer(rb"Python (\d+\.\d+\.\d+)", blob):
        v = m.group(1).decode()
        hits[v] = hits.get(v, 0) + 1
    for m in re.finditer(rb"3\.(\d+)\.\d+ \(", blob):
        v = "3.%s.x" % m.group(1).decode()
        hits[v] = hits.get(v, 0) + 1
    if not hits:
        return None, {}
    best = max(hits.items(), key=lambda kv: kv[1])[0]
    return best, hits


def cmd_inspect(ipa):
    print("=" * 74)
    print(" IPA 预检: %s" % os.path.basename(ipa))
    print("=" * 74)
    zf, app, exe, bin_name, pl = find_app(ipa)
    print("  Bundle        : %s" % app)
    print("  可执行文件    : %s" % exe)
    print("  Bundle ID     : %s" % pl.get("CFBundleIdentifier"))
    print("  版本          : %s (%s)" % (pl.get("CFBundleShortVersionString"),
                                        pl.get("CFBundleVersion")))
    print("  最低系统      : %s" % pl.get("MinimumOSVersion"))

    data = zf.read(bin_name)
    print("  主二进制大小  : %.2f MB" % (len(data) / 1048576.0))

    arches = parse_fat(data)
    print("  架构          : %s" % ", ".join(a[0] for a in arches))

    target = None
    for name, off, size in arches:
        if name in ("arm64", "arm64e"):
            target = (name, off, size)
            break
    if not target:
        raise SystemExit("没有 arm64 slice")

    name, off, size = target
    info = parse_thin(data[off:off + size])
    print("  选中 slice    : %s (0x%x, %.2f MB)" % (name, off, size / 1048576.0))
    print("  minos         : %s" % info["minos"])

    print("-" * 74)
    cryptid = info["cryptid"]
    if cryptid is None:
        print("  ⚠ 没有 LC_ENCRYPTION_INFO_64 —— 可能是已解密包，也可能不是 App Store 包")
    elif cryptid == 0:
        print("  ✓ cryptid = 0  已解密，可以直接改包 / 注入")
    else:
        print("  ✗ cryptid = %d  仍是加密的（App Store 原包），必须先砸壳" % cryptid)
        print("    → iOS 15.1 上：Dopamine 越狱 + frida-ios-dump，或找已解密的同版本 IPA")

    print("-" * 74)
    exports = info["exports"]
    print("  export trie   : %d 个符号" % len(exports))
    if not exports:
        print("  ✗ 没有 export trie，dylib 方案无法解析符号")
    else:
        hit = 0
        for w in WANTED:
            ok = w in exports
            hit += ok
            print("    %-26s %s" % (w, ("✓ 0x%x" % exports[w]) if ok else "✗"))
        py_all = [k for k in exports if k.startswith("Py") or k.startswith("_Py")]
        print("    Py* 符号总数            : %d" % len(py_all))
        print("-" * 74)
        if all(k in exports for k in ("PyRun_SimpleString", "PyGILState_Ensure", "PyGILState_Release")):
            print("  ✅ 结论: 符号齐全 —— dylib 注入方案可直接落地")
        elif "PyRun_SimpleStringFlags" in exports:
            print("  ✅ 结论: 有 PyRun_SimpleStringFlags —— 走它，方案可行")
        else:
            print("  ⚠ 结论: 关键符号缺失 —— 需要 Frida 取偏移，填进 dylib/YGXOffsets.h")
            print("     参考 docs/部署手册.md 第 4 节「偏移兜底」")

    print("-" * 74)
    pv, allpv = detect_python_version(data[off:off + size])
    if pv:
        print("  内嵌 Python   : %s" % pv)
        if allpv and len(allpv) > 1:
            print("    其他版本串  : %s" % ", ".join(
                "%s×%d" % (k, v) for k, v in sorted(allpv.items(), key=lambda x: -x[1])[:5]))
        major = pv.split(".")[0]
        minor = pv.split(".")[1] if "." in pv else "0"
        try:
            ok38 = (int(major) == 3 and int(minor) >= 8) or int(major) > 3
        except ValueError:
            ok38 = False
        if ok38:
            print("    ✓ >= 3.8，载荷里的 _thread.get_native_id / nonlocal 可用")
        else:
            print("    ✗ < 3.8，载荷会因 get_native_id 缺失而报错")
            print("      → 需要给载荷加降级补丁，或换更高版本的客户端")
    else:
        print("  内嵌 Python   : 未找到版本串（可能被裁剪，需真机确认）")

    print("-" * 74)
    dylibs = [d for d in info["dylibs"] if not d.startswith("/usr/lib/")]
    print("  非系统 dylib  : %d 个" % len(dylibs))
    for d in dylibs[:12]:
        print("    %s" % d)

    print("-" * 74)
    print("  其他关键条目:")
    names = set(zf.namelist())
    for pat in ("Frameworks/", "PlugIns/", "res/", "assets/", "script"):
        n = len([x for x in names if pat in x])
        if n:
            print("    %-16s %d 条" % (pat, n))
    print("=" * 74)


def cmd_check_dylib(path):
    data = open(path, "rb").read()
    print("== %s  %.2f MB" % (os.path.basename(path), len(data) / 1048576.0))
    arches = parse_fat(data)
    for name, off, size in arches:
        info = parse_thin(data[off:off + size])
        ids = [d for d in info["dylibs"]]
        print("  %-8s filetype=%d cryptid=%s minos=%s" %
              (name, info["filetype"], info["cryptid"], info["minos"]))
        print("  install_name: %s" % (ids[0] if ids else "-"))
        print("  依赖: %s" % ", ".join(ids[1:6]) if len(ids) > 1 else "  依赖: -")
    if not any(a[0] in ("arm64", "arm64e") for a in arches):
        print("  ✗ 没有 arm64 slice")


def cmd_pack(app_dir, out_ipa, ldid=None):
    import subprocess
    if not os.path.isdir(os.path.join(app_dir, "Payload")):
        print("  %s 下没有 Payload/ 目录" % app_dir)
        return

    if ldid:
        for root, _dirs, files in os.walk(app_dir):
            for fn in files:
                if fn.endswith((".dylib", ".app")) or fn == os.path.basename(app_dir):
                    pass
        print("  用 %s 重签…" % ldid)
        subprocess.run([ldid, "-S", os.path.join(app_dir, "Payload")], check=False)

    if os.path.exists(out_ipa):
        os.remove(out_ipa)
    with zipfile.ZipFile(out_ipa, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(app_dir):
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, app_dir).replace("\\", "/")
                zf.write(full, rel)
    print("  -> %s  %.2f MB" % (out_ipa, os.path.getsize(out_ipa) / 1048576.0))


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    mode = sys.argv[1]
    if mode == "inspect":
        cmd_inspect(sys.argv[2])
    elif mode == "check-dylib":
        cmd_check_dylib(sys.argv[2])
    elif mode == "pack":
        out = sys.argv[sys.argv.index("-o") + 1] if "-o" in sys.argv else "out.ipa"
        ldid = sys.argv[sys.argv.index("--ldid") + 1] if "--ldid" in sys.argv else None
        cmd_pack(sys.argv[2], out, ldid)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
