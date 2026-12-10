#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 iOS 化之后的 Python 载荷编译进 dylib（生成 dylib/YGXBlob.h）。

用法:
    python embed_payload.py <payload_dir> -o dylib/YGXBlob.h [--order a.py,b.py]

规则:
  · 目录下所有 .py 都编进 blob 表
  · 同时生成 _entry.py（按 --order 或默认顺序 execfile 每个载荷）
  · 若某文件名含 "override"，跳过（留给设备上热改）
"""
import os
import sys

DEFAULT_ORDER_HINT = [
    "libload_smoke",       # 美化主体（最大，含 master/qte/wheel 三个内嵌模块）
    "combat_bridge_v14",   # 自动战斗
    "combat_bridge_v9",
    "draw_entities",       # 实体透视
    "auto_qte72",
    "wheel_clamp72",
]

ENTRY_TMPL = '''# -*- coding: utf-8 -*-
# [YGX-iOS] 载荷入口（自动生成）
# 目标引擎是 Python 3.8+（载荷里用了 _thread.get_native_id），
# 所以这里不能用 py2 的 execfile，改用 compile + exec（py2/py3 通用）。
import os, sys, traceback

_HOME = os.environ.get("YGX_HOME") or os.getcwd()
for _p in (_HOME, os.path.join(_HOME, "payload")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_ORDER = {order!r}

_ok, _fail = [], []
for _name in _ORDER:
    _path = os.path.join(_HOME, "payload", _name)
    if not os.path.isfile(_path):
        continue
    try:
        with open(_path, "rb") as _f:
            _code = compile(_f.read(), _path, "exec")
        exec(_code, {{"__name__": "ygx_" + _name[:-3], "__file__": _path}})
        _ok.append(_name)
    except Exception:
        _fail.append(_name)
        traceback.print_exc()

try:
    import json
    with open(os.path.join(_HOME, "payload_status.json"), "w") as _f:
        json.dump({{"ok": _ok, "fail": _fail, "order": _ORDER,
                   "python": sys.version.split()[0]}}, _f)
except Exception:
    pass
'''


def sort_key(fn):
    for i, hint in enumerate(DEFAULT_ORDER_HINT):
        if hint in fn:
            return (i, fn)
    return (len(DEFAULT_ORDER_HINT), fn)


def emit_blob(f, ident, data, chunk_chars=6000):
    """
    二进制 -> base64 -> 分块 C 字符串字面量。

    为什么不用 hex 数组：
      4MB 载荷 = 400 万个初始化器，clang 要逐字节处理，编译几分钟且吃内存。
      base64 字符串字面量由编译器批量处理，同样内容编译时间降到十几秒。
      解码在运行时用 Foundation 的 initWithBase64EncodedString:，零 C 代码。
    """
    import base64
    b64 = base64.b64encode(data).decode("ascii")
    chunks = [b64[i:i + chunk_chars] for i in range(0, len(b64), chunk_chars)]
    for i, ch in enumerate(chunks):
        f.write('static const char %s_%04d[] = "%s";\n' % (ident, i, ch))
    f.write("static const char * const %s[] = {\n" % ident)
    for i in range(len(chunks)):
        f.write("    %s_%04d,\n" % (ident, i))
    f.write("};\n")
    f.write("static const unsigned int %s_count = %d;\n" % (ident, len(chunks)))
    f.write("static const unsigned int %s_size = %d;\n\n" % (ident, len(data)))
    return len(chunks)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    src = sys.argv[1]
    out = "dylib/YGXBlob.h"
    if "-o" in sys.argv:
        out = sys.argv[sys.argv.index("-o") + 1]

    order_arg = None
    if "--order" in sys.argv:
        order_arg = [x.strip() for x in sys.argv[sys.argv.index("--order") + 1].split(",")]

    files = [f for f in sorted(os.listdir(src), key=sort_key)
             if f.endswith(".py") and "override" not in f
             and "bootstrap" not in f and f != "_entry.py"]

    if order_arg:
        files = [f for f in order_arg if f in files] + [f for f in files if f not in order_arg]

    entry = ENTRY_TMPL.format(order=files)
    entry_bytes = entry.encode("utf-8")

    # 同时把 _entry.py 落盘到载荷目录。
    # dylib 路线把它编进 blob 表；Frida 路线需要它是一个真实文件才能 push 到设备。
    # 再次运行本脚本时，下面的 files 过滤会跳过 "_entry.py"，不会重复打包。
    if "--no-entry-file" not in sys.argv:
        entry_path = os.path.join(src, "_entry.py")
        with open(entry_path, "w", encoding="utf-8", newline="\n") as ef:
            ef.write(entry)
        print("  [--] %-40s %9d B  (落盘，供 Frida 路线使用)"
              % ("_entry.py", len(entry_bytes)))

    os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("//\n//  YGXBlob.h  —— 由 tools/embed_payload.py 自动生成，勿手改\n//\n")
        f.write("//  载荷: %d 个 Python 文件 + 1 个入口\n//\n" % len(files))
        f.write("#ifndef YGX_BLOB_H\n#define YGX_BLOB_H\n\n#include <stddef.h>\n\n")
        f.write("typedef struct {\n"
                "    const char *name;\n"
                "    const char * const *chunks;   // base64 分块\n"
                "    unsigned int chunk_count;\n"
                "    unsigned int size;            // 解码后字节数\n"
                "} YGXBlobEntry;\n\n")

        total = 0
        entries = []
        for i, fn in enumerate(files):
            data = open(os.path.join(src, fn), "rb").read()
            total += len(data)
            ident = "kYGXPayload_%02d" % i
            nchunk = emit_blob(f, ident, data)
            entries.append((fn, ident, len(data)))
            print("  [%02d] %-40s %9d B  (%d 块 base64)" % (i, fn, len(data), nchunk))

        nchunk = emit_blob(f, "kYGXPayload_entry", entry_bytes)
        entries.append(("_entry.py", "kYGXPayload_entry", len(entry_bytes)))
        total += len(entry_bytes)

        f.write("static const YGXBlobEntry kYGXBlobs[] = {\n")
        for name, ident, ln in entries:
            f.write('    { "%s", %s, %s_count, %s_size },\n' % (name, ident, ident, ident))
        f.write("    { NULL, NULL, 0, 0 }\n};\n\n")
        f.write("static const size_t kYGXBlobCount = %d;\n\n" % len(entries))
        f.write("#endif /* YGX_BLOB_H */\n")

    print("== %d 个载荷 / %d 字节 -> %s" % (len(entries), total, out))


if __name__ == "__main__":
    main()
