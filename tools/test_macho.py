#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""自检: 造一个带 export trie 的最小 Mach-O, 验证 ipa_tool 的解析链路。"""
import struct
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipa_tool as T

LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO_64 = 0x2C
LC_DYLD_INFO_ONLY = 0x80000022


def uleb(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def build_trie(symbols):
    """symbols: {name: addr} -> bytes"""
    names = sorted(symbols.items())
    # 第一轮估算 root 大小
    root_len = 1 + 1 + sum(len(n) + 1 + 2 for n, _ in names)
    for _ in range(8):
        terms = []
        pos = root_len
        for n, a in names:
            body = uleb(0) + uleb(a)          # flags=0, addr
            terms.append((n, pos, body))
            pos += 1 + len(body)              # terminalSize byte(s) + body
        root = bytearray()
        root += uleb(0)                       # root terminalSize = 0
        root.append(len(names))
        for n, off, _body in terms:
            root += n.encode() + b"\x00" + uleb(off)
        new_len = len(root)
        if new_len == root_len:
            break
        root_len = new_len
    out = bytearray(root)
    for _n, _off, body in terms:
        out += uleb(len(body)) + body
    return bytes(out)


def build_macho(exports, cryptid=0):
    trie = build_trie(exports)

    # 先算 load commands 大小
    LC_SEG = 72
    LC_ENC = 24
    LC_DYLD = 48
    cmds_size = LC_SEG + LC_ENC + LC_DYLD
    header_size = 32
    trie_off = header_size + cmds_size

    out = bytearray()
    out += struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 2, 2,
                       3, cmds_size, 0, 0)

    # LC_SEGMENT_64 __TEXT
    out += struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, LC_SEG,
                       b"__TEXT".ljust(16, b"\x00"), 0x100000000, 0x4000,
                       0, 0x4000, 5, 5, 1, 0)
    # LC_ENCRYPTION_INFO_64
    out += struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, LC_ENC,
                       0x4000, 0x1000, cryptid, 0)
    # LC_DYLD_INFO_ONLY: cmd,cmdsize + rebase(2) bind(2) weak(2) lazy(2) export(2) = 12 uint32
    out += struct.pack("<IIIIIIIIIIII", 0x80000022, LC_DYLD,
                       0, 0, 0, 0, 0, 0, 0, 0, trie_off, len(trie))

    assert len(out) == trie_off, (len(out), trie_off)
    out += trie
    out += b"\x00" * 16
    return bytes(out)


def main():
    exports = {
        "PyRun_SimpleString": 0x1234,
        "PyGILState_Ensure": 0x2345,
        "PyGILState_Release": 0x3456,
        "Py_IsInitialized": 0x4567,
        "PyEval_GetBuiltins": 0x5678,
        "PyImport_ImportModule": 0x6789,
        "_OBJC_CLASS_$_NSObject": 0x7777,
    }

    for cryptid in (0, 1):
        blob = build_macho(exports, cryptid=cryptid)
        info = T.parse_thin(blob)
        assert info["cryptid"] == cryptid, info["cryptid"]
        assert info["cputype"] == 0x0100000C
        missing = [k for k in exports if k not in info["exports"]]
        bad = [k for k in exports if k in info["exports"] and info["exports"][k] != exports[k]]
        print("  cryptid=%d  exports=%d  missing=%s  bad=%s  %s"
              % (cryptid, len(info["exports"]), missing, bad,
                 "OK" if not missing and not bad else "FAIL"))
        if missing or bad:
            raise SystemExit(1)

    # 关键符号齐全判定
    info = T.parse_thin(build_macho(exports))
    need = ("PyRun_SimpleString", "PyGILState_Ensure", "PyGILState_Release")
    ok = all(k in info["exports"] for k in need)
    print("  ready-check:", "OK" if ok else "FAIL")
    print("== ipa_tool Mach-O 解析自检通过 ==")


if __name__ == "__main__":
    main()
