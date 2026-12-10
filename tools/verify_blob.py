#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
校验 dylib/YGXBlob.h：把编译进 dylib 的字节数组解出来，跟源文件逐字节比对。

    python tools/verify_blob.py dylib/YGXBlob.h build/ios_payload

这一步替代「本地没法编译 C」的缺口：如果数组长度、字节偏移、条目表任何一处
错位，这里都会暴露；而语法层面的问题由 ast 检查覆盖。
"""
import hashlib
import os
import re
import sys


def parse_header(text):
    """
    解析 base64 分块格式：
        static const char kYGXPayload_00_0000[] = "...";
        static const char * const kYGXPayload_00[] = { kYGXPayload_00_0000, ... };
        static const unsigned int kYGXPayload_00_count = N;
        static const unsigned int kYGXPayload_00_size  = M;
    返回 (entries, decoded, sizes)
    """
    import base64

    # 分块字符串
    chunks = {}
    for m in re.finditer(r'static const char (kYGXPayload_\w+?)_(\d{4})\[\] = "([^"]*)";', text):
        base, idx, body = m.group(1), int(m.group(2)), m.group(3)
        chunks.setdefault(base, {})[idx] = body

    decoded = {}
    for base, parts in chunks.items():
        b64 = "".join(parts[i] for i in sorted(parts))
        try:
            decoded[base] = base64.b64decode(b64)
        except Exception:
            decoded[base] = b""

    sizes = {}
    for m in re.finditer(r'static const unsigned int (kYGXPayload_\w+)_size = (\d+);', text):
        sizes[m.group(1)] = int(m.group(2))

    entries = []
    for m in re.finditer(
            r'\{\s*"([^"]+)"\s*,\s*(kYGXPayload_\w+)\s*,\s*'
            r'kYGXPayload_\w+_count\s*,\s*kYGXPayload_\w+_size\s*\}', text):
        entries.append((m.group(1), m.group(2), sizes.get(m.group(2), 0)))
    return entries, decoded, sizes


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    header = sys.argv[1]
    src_dir = sys.argv[2]

    text = open(header, encoding="utf-8").read()
    entries, arrays, lens = parse_header(text)

    print("== 条目 %d 个 ==" % len(entries))
    ok = True
    total = 0
    for name, ident, declared in entries:
        data = arrays.get(ident)
        if data is None:
            print("  ✗ %-44s 数组 %s 不存在" % (name, ident))
            ok = False
            continue
        real_len = lens.get(ident)
        if real_len != len(data) or declared != len(data):
            print("  ✗ %-44s 长度不一致: 解码=%d 声明=%d 表项=%d"
                  % (name, len(data), real_len, declared))
            ok = False
            continue
        total += len(data)

        if name == "_entry.py":
            # 入口是生成的，只做语法检查
            try:
                compile(data.decode("utf-8"), "_entry.py", "exec")
                print("  ✓ %-44s %8d B  语法 OK" % (name, len(data)))
            except SyntaxError as e:
                print("  ✗ %-44s 语法错误 line %s: %s" % (name, e.lineno, e.msg))
                ok = False
            continue

        src_path = os.path.join(src_dir, name)
        if not os.path.isfile(src_path):
            print("  ? %-44s 源文件缺失，跳过比对" % name)
            continue
        src = open(src_path, "rb").read()
        if src == data:
            print("  ✓ %-44s %8d B  字节一致  sha=%s"
                  % (name, len(data), hashlib.sha256(data).hexdigest()[:12]))
        else:
            print("  ✗ %-44s 字节不一致 (源 %d / 头 %d)" % (name, len(src), len(data)))
            ok = False

    print("\n合计 %d 字节 / %.2f MB" % (total, total / 1048576.0))
    print("== %s ==" % ("全部通过" if ok else "存在问题"))
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
