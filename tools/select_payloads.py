#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从解包结果里选出「iOS 实际要跑的那几个」，去重 + 按优先级挑版本。

规则:
  1. 相同 sha256 只留一份（v9/v14 完整版字节一致，会在这里被合并）
  2. 每个模块只留最大的那份（完整版 > 前置 stub）
  3. v14 优先于 v9
  4. bootstrap 是引导源，不参与运行（但保留备查）

用法:
    python select_payloads.py build/out/payload -o build/ios_src
"""
import hashlib
import os
import re
import shutil
import sys

# 模块名 -> 优先级（越小越优先）
PRIORITY = [
    (r"libload_smoke", 0),
    (r"combat_bridge_v14", 1),
    (r"combat_bridge_v9", 3),
    (r"draw_entities", 2),
    (r"auto_qte72", 4),
    (r"wheel_clamp72", 5),
]


def module_of(fn):
    for pat, pri in PRIORITY:
        if re.search(pat, fn):
            return pat, pri
    return None, 99


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    src = sys.argv[1]
    out = sys.argv[sys.argv.index("-o") + 1] if "-o" in sys.argv else "build/ios_src"
    os.makedirs(out, exist_ok=True)

    cands = {}
    for fn in sorted(os.listdir(src)):
        if not fn.endswith(".py") or "bootstrap" in fn:
            continue
        path = os.path.join(src, fn)
        data = open(path, "rb").read()
        if len(data) < 5000:
            continue
        mod, pri = module_of(fn)
        h = hashlib.sha256(data).hexdigest()
        key = (mod, h)
        # 同一模块同一内容只留一份；同一模块不同内容按大小取最大
        prev = cands.get(mod)
        if prev is None or (len(data), -pri) > (prev["size"], -prev["pri"]):
            if prev and prev["sha"] == h:
                continue
            cands[mod] = {"file": path, "name": fn, "size": len(data),
                          "sha": h, "pri": pri, "mod": mod}

    # 再按 sha 去重（v9 完整版 == v14 完整版）
    seen = {}
    picked = []
    for mod in sorted(cands, key=lambda m: cands[m]["pri"]):
        c = cands[mod]
        if c["sha"] in seen:
            print("  [合并] %-40s 与 %s 字节相同，丢弃" % (c["name"], seen[c["sha"]]))
            continue
        seen[c["sha"]] = c["name"]
        picked.append(c)

    print("\n选中的 %d 个模块:" % len(picked))
    for c in picked:
        dst = os.path.join(out, c["name"])
        shutil.copy2(c["file"], dst)
        print("  %-44s %8d B  %5d 行  sha=%s"
              % (c["name"], c["size"],
                 open(c["file"], "rb").read().count(b"\n") + 1, c["sha"][:12]))
    print("-> %s" % out)


if __name__ == "__main__":
    main()
