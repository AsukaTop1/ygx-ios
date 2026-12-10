#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
YGX 三层载荷编解码器 —— 纯字符串运算，不执行样本任何代码。

链:  base85  ->  H98 Huffman (可选)  ->  LZ 回溯

第 1 层 自定义 base85
    字母表: 0-9 A-Z a-z ! # $ % & ( ) * + - ; < = > ? @ ^ _ ` { | } ~
    5 字符 -> 4 字节大端; 尾部按 width-1 截断, 缺失位补 84

第 2 层 H98 Huffman (magic b"\\x00H98\\x00")
    4 字节小端原始长度 + 256 字节码长表 -> 规范 Huffman, 读到长度即停

第 3 层 LZ
    t < 128   : 字面块, 长度 = t
    t == 128  : 后接 2 字节小端长度, 字面块
    t > 128   : 匹配, 长度 = t - 128, 后接 2 字节小端距离, 允许重叠复制

本文件同时实现 encoder, 用于离线 round-trip 自检 (不依赖样本)。
"""
import struct

B85 = ("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
       "abcdefghijklmnopqrstuvwxyz"
       "!#$%&()*+-;<=>?@^_`{|}~")
B85_INDEX = {c: i for i, c in enumerate(B85)}
assert len(B85) == 85

H98_MAGIC = b"\x00H98\x00"


# --------------------------------------------------------------------------
# 第 1 层: 自定义 base85
# --------------------------------------------------------------------------
def b85decode(s):
    if isinstance(s, bytes):
        s = s.decode("latin-1")
    s = s.strip()
    # 容错: 去掉可能的包裹引号
    if s[:1] in "'\"" and s[-1:] == s[:1]:
        s = s[1:-1]
    out = bytearray()
    n = len(s)
    i = 0
    while i < n:
        chunk = s[i:i + 5]
        pad = 5 - len(chunk)
        vals = [B85_INDEX[c] for c in chunk]
        vals += [84] * pad
        acc = 0
        for v in vals:
            acc = acc * 85 + v
        if acc > 0xFFFFFFFF:
            raise ValueError("b85 overflow at offset %d" % i)
        four = acc.to_bytes(4, "big")
        out += four[:4 - pad]
        i += 5
    return bytes(out)


def b85encode(data):
    out = []
    n = len(data)
    for i in range(0, n, 4):
        chunk = data[i:i + 4]
        pad = 4 - len(chunk)
        acc = int.from_bytes(chunk + b"\x00" * pad, "big")
        digits = []
        for _ in range(5):
            digits.append(acc % 85)
            acc //= 85
        digits.reverse()
        out.append("".join(B85[d] for d in digits[:5 - pad]))
    return "".join(out)


# --------------------------------------------------------------------------
# 第 2 层: H98 规范 Huffman
# --------------------------------------------------------------------------
def _canonical_codes(lengths):
    """lengths: list[int] 每个符号的码长(0 表示不出现) -> dict[sym]=(code,bits)"""
    max_len = max(lengths) if lengths else 0
    bl_count = [0] * (max_len + 2)
    for l in lengths:
        if l:
            bl_count[l] += 1
    code = 0
    next_code = [0] * (max_len + 2)
    for bits in range(1, max_len + 1):
        code = (code + bl_count[bits - 1]) << 1
        next_code[bits] = code
    table = {}
    for sym, l in enumerate(lengths):
        if l:
            table[sym] = (next_code[l], l)
            next_code[l] += 1
    return table


def _build_decode_tree(lengths):
    """返回 (child0, child1) 数组式树; 节点值 >=0 为叶子符号, <0 为内部节点"""
    # 用 dict 表示: node_id -> [c0, c1]
    nodes = {0: [None, None]}
    next_id = 1
    codes = _canonical_codes(lengths)
    for sym, (code, bits) in codes.items():
        cur = 0
        for b in range(bits - 1, -1, -1):
            bit = (code >> b) & 1
            if b == 0:
                nodes[cur][bit] = ("L", sym)
            else:
                nxt = nodes[cur][bit]
                if nxt is None or nxt[0] != "N":
                    nxt = ("N", next_id)
                    nodes[cur][bit] = nxt
                    nodes[next_id] = [None, None]
                    next_id += 1
                cur = nxt[1]
    return nodes


def h98_decode(data):
    if not data.startswith(H98_MAGIC):
        return data
    if len(data) < len(H98_MAGIC) + 4 + 256:
        raise ValueError("h98 truncated header")
    off = len(H98_MAGIC)
    want = struct.unpack_from("<I", data, off)[0]
    off += 4
    lengths = list(data[off:off + 256])
    off += 256
    nodes = _build_decode_tree(lengths)
    out = bytearray()
    cur = 0
    for byte in data[off:]:
        for b in range(7, -1, -1):
            bit = (byte >> b) & 1
            nxt = nodes[cur][bit]
            if nxt is None:
                raise ValueError("h98 bad code at out=%d" % len(out))
            if nxt[0] == "L":
                out.append(nxt[1])
                cur = 0
                if len(out) >= want:
                    return bytes(out[:want])
            else:
                cur = nxt[1]
    if len(out) < want:
        raise ValueError("h98 short output %d/%d" % (len(out), want))
    return bytes(out[:want])


def h98_encode(data):
    if not data:
        return b""
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    # 建 Huffman 树 (heap)
    import heapq
    heap = [(f, i, [i]) for i, f in enumerate(freq) if f]
    if len(heap) == 1:
        lengths = [0] * 256
        lengths[heap[0][2][0]] = 1
    else:
        heapq.heapify(heap)
        counter = 256
        while len(heap) > 1:
            f1, _, s1 = heapq.heappop(heap)
            f2, _, s2 = heapq.heappop(heap)
            heapq.heappush(heap, (f1 + f2, counter, s1 + s2))
            counter += 1
        # 重新按深度算码长
        lengths = [0] * 256
        stack = [(heap[0][2], 0)]
        # 需要树结构, 改为重跑一次带树的构建
        lengths = _huff_lengths(freq)
    table = _canonical_codes(lengths)
    bits = []
    for b in data:
        code, n = table[b]
        for i in range(n - 1, -1, -1):
            bits.append((code >> i) & 1)
    while len(bits) % 8:
        bits.append(0)
    body = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for b in bits[i:i + 8]:
            v = (v << 1) | b
        body.append(v)
    return (H98_MAGIC + struct.pack("<I", len(data)) +
            bytes(lengths) + bytes(body))


def _huff_lengths(freq):
    import heapq
    nodes = []
    heap = []
    for sym, f in enumerate(freq):
        if f:
            nodes.append([sym, None, None])
            heapq.heappush(heap, (f, len(nodes) - 1))
    if len(heap) == 1:
        lengths = [0] * 256
        lengths[nodes[heap[0][1]][0]] = 1
        return lengths
    while len(heap) > 1:
        f1, i1 = heapq.heappop(heap)
        f2, i2 = heapq.heappop(heap)
        nodes.append([None, i1, i2])
        heapq.heappush(heap, (f1 + f2, len(nodes) - 1))
    lengths = [0] * 256
    root = heap[0][1]
    stack = [(root, 0)]
    while stack:
        idx, d = stack.pop()
        sym, l, r = nodes[idx]
        if sym is not None:
            lengths[sym] = max(1, d)
        else:
            stack.append((l, d + 1))
            stack.append((r, d + 1))
    return lengths


# --------------------------------------------------------------------------
# 第 3 层: LZ 回溯
# --------------------------------------------------------------------------
def lz_decode(data):
    """
    权威实现（来自 libload_smoke 引导源 _ygx_unpack 内部）:

        while at < len(packed):
            size = packed[at]; at += 1
            if size < 128:
                source += packed[at:at+size]; at += size
            else:
                if size == 128:
                    length = u16(packed[at:]); at += 2
                else:
                    length = size - 128
                distance = u16(packed[at:]); at += 2
                for _ in range(length):
                    source.append(source[-distance])

    注意 size == 128 是「匹配长度用 2 字节」，不是字面块。
    """
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        t = data[i]
        i += 1
        if t < 128:
            if i + t > n:
                raise ValueError("lz literal overrun at %d" % i)
            out += data[i:i + t]
            i += t
        else:
            if t == 128:
                if i + 2 > n:
                    raise ValueError("lz long-match truncated")
                ln = struct.unpack_from("<H", data, i)[0]
                i += 2
            else:
                ln = t - 128
            if i + 2 > n:
                raise ValueError("lz match truncated")
            dist = struct.unpack_from("<H", data, i)[0]
            i += 2
            if dist == 0 or dist > len(out):
                raise ValueError("lz bad distance %d (out=%d, at=%d)" % (dist, len(out), i))
            start = len(out) - dist
            for k in range(ln):
                out.append(out[start + k])
    return bytes(out)


def lz_encode(data, max_match=512, window=65535):
    out = bytearray()
    i = 0
    n = len(data)
    lit_start = 0

    def flush_lit(a, b):
        while a < b:
            chunk = min(127, b - a)
            out.append(chunk)
            out.extend(data[a:a + chunk])
            a += chunk

    while i < n:
        best_len = 0
        best_dist = 0
        if i + 3 <= n:
            lo = max(0, i - window)
            probe = data[i:i + 3]
            j = lo
            limit = min(i, lo + window)
            while j < limit:
                k = data.find(probe, j, limit)
                if k < 0:
                    break
                dist = i - k
                ln = 3
                while ln < max_match and i + ln < n and data[k + ln] == data[i + ln]:
                    ln += 1
                if ln > best_len:
                    best_len = ln
                    best_dist = dist
                    if ln >= max_match:
                        break
                j = k + 1
        if best_len >= 3:
            flush_lit(lit_start, i)
            if best_len >= 128:
                out.append(128)
                out.extend(struct.pack("<H", best_len))
            else:
                out.append(128 + best_len)
            out.extend(struct.pack("<H", best_dist))
            i += best_len
            lit_start = i
        else:
            i += 1
    flush_lit(lit_start, n)
    return bytes(out)


# --------------------------------------------------------------------------
# 全链
# --------------------------------------------------------------------------
def unpack(raw, verbose=False):
    """raw: so 里那段 base85 文本 (str/bytes) -> 解码后的 Python 源码 bytes"""
    stage1 = b85decode(raw)
    if verbose:
        print("[1] b85 -> %d bytes" % len(stage1))
    stage2 = h98_decode(stage1)
    if verbose:
        print("[2] h98 -> %d bytes%s" % (len(stage2), "" if stage2 is stage1 else " (applied)"))
    stage3 = lz_decode(stage2)
    if verbose:
        print("[3] lz  -> %d bytes" % len(stage3))
    return stage3


def pack(src):
    # 与 unpack 严格互逆: 解码是 b85 -> h98 -> lz, 所以编码是 lz -> h98 -> b85
    return b85encode(h98_encode(lz_encode(src)))


def _selftest():
    import os
    import random
    samples = [
        b"",
        b"a",
        b"hello world",
        b"import sys\nprint 'hi'\n" * 50,
        bytes(random.getrandbits(8) for _ in range(3000)),
        open(__file__, "rb").read()[:20000],
    ]
    for idx, s in enumerate(samples):
        enc = pack(s)
        dec = unpack(enc)
        ok = dec == s
        print("  sample %-2d  raw=%-7d enc=%-7d  %s" % (idx, len(s), len(enc), "OK" if ok else "FAIL"))
        if not ok:
            raise SystemExit("selftest failed on sample %d" % idx)
    # 分层验证
    s = b"def f(x):\n    return x * 2\n" * 200
    e1 = lz_encode(s)
    assert lz_decode(e1) == s, "lz"
    e2 = h98_encode(s)
    assert h98_decode(e2) == s, "h98"
    e3 = b85encode(s)
    assert b85decode(e3) == s, "b85"
    print("  layer-isolated: LZ/H98/B85 all OK")
    print("  alphabet len =", len(B85))


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        print("== ygx_codec selftest ==")
        _selftest()
    elif len(sys.argv) > 1 and sys.argv[1] == "unpack":
        raw = open(sys.argv[2], "rb").read()
        out = unpack(raw, verbose=True)
        dst = sys.argv[3] if len(sys.argv) > 3 else sys.argv[2] + ".py"
        open(dst, "wb").write(out)
        print("-> %s (%d bytes)" % (dst, len(out)))
    else:
        print(__doc__)
