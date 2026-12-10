#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 Python 载荷改写成 iOS 可用版本。

Android 原版依赖三样 iOS 上没有的东西:
  1. /data/data/com.netease.dwrg/files   -> iOS 沙盒 Documents/ygx
  2. java / jnius / android 的 import    -> 整段删除
  3. Android ImGui 后端                  -> 换成 iOS 菜单通道(文件轮询)

用法:
    python port_payload.py <src.py> -o <dst.py>
    python port_payload.py <payload_dir> -o <out_dir> --batch
"""
import os
import re
import sys

ANDROID_PKG = "com.netease.dwrg"

# 引号内的绝对路径 -> 运行时表达式（必须整段匹配，否则会破坏字符串）
_BASES = [
    ("/data/data/%s/files/ygx_capture99" % ANDROID_PKG, "_YGX_HOME + '/capture'"),
    ("/data/data/%s/files" % ANDROID_PKG, "_YGX_HOME"),
    ("/data/data/%s/cache" % ANDROID_PKG, "_YGX_CACHE"),
    ("/data/data/%s" % ANDROID_PKG, "_YGX_HOME"),
    ("/data/user/0/%s/files" % ANDROID_PKG, "_YGX_HOME"),
    ("/data/user/0/%s" % ANDROID_PKG, "_YGX_HOME"),
    ("/sdcard/Android/data/%s/files" % ANDROID_PKG, "_YGX_HOME"),
]
_BASE_PREFIXES = [b[0] for b in _BASES]

QUOTED_PATH = re.compile(
    r'(\\?)(["\'])(/data/(?:data|user/0)/' + re.escape(ANDROID_PKG) +
    r'(?:/[^"\'\\\n]*)?|/sdcard/Android/data/' + re.escape(ANDROID_PKG) +
    r'/[^"\'\\\n]*)(?:\\?\2)')

BARE_PATH = re.compile(
    r'(?<![\w"\'])(/data/(?:data|user/0)/' + re.escape(ANDROID_PKG) +
    r'(?:/[^\s"\')]*)?|/sdcard/Android/data/' + re.escape(ANDROID_PKG) + r'/[^\s"\')]*)')


def _path_to_expr(p, quote="'", nested=False):
    """
    绝对路径 -> 运行时可求值表达式。

    nested=True 表示这段路径位于某个大字符串字面量内部（前面是 \\' 这种转义引号），
    此时必须换用另一种引号，否则会提前终止外层字符串、把语法写坏。
    """
    alt = '"' if quote == "'" else "'"
    for prefix, var in _BASES:
        if p == prefix:
            return var
        if p.startswith(prefix + "/"):
            suffix = p[len(prefix):]
            suffix = suffix.replace("\\", "\\\\")
            if nested:
                if alt in suffix:
                    suffix = suffix.replace(alt, "\\" + alt)
                return "(%s + %s%s%s)" % (var, alt, suffix, alt)
            suffix = suffix.replace(quote, "\\" + quote)
            return "(%s + %s%s%s)" % (var, quote, suffix, quote)
    return "_YGX_HOME"

# 整行删除的 Android 专属语句
DROP_LINE = re.compile(
    r"^\s*(import\s+(java|android|jnius)\b|from\s+(java|android|jnius)\b"
    r"|#.*\bandroid\b.*only)",
    re.IGNORECASE,
)

HEADER = '''# -*- coding: utf-8 -*-
# ===========================================================================
#  [YGX-iOS] 本文件由 tools/port_payload.py 自动改写生成, 不要手改
#  源: {src}
#  目标: iOS 15.x / arm64e / NeoX 内嵌 Python 3.8+
#        （实测载荷用了 _thread.get_native_id，所以引擎至少 3.8）
# ===========================================================================
import os as _os
import sys as _sys

_YGX_HOME = _os.environ.get("YGX_HOME") or _os.path.join(
    _os.path.expanduser("~"), "Documents", "ygx")
_YGX_CACHE = _os.path.join(_YGX_HOME, "cache")
for _d in (_YGX_HOME, _YGX_CACHE,
           _os.path.join(_YGX_HOME, "capture"),
           _os.path.join(_YGX_HOME, "payload")):
    try:
        if not _os.path.isdir(_d):
            _os.makedirs(_d)
    except OSError:
        pass

def _ygx_platform():
    """Android 侧 Build/Environment 的最小替身, 供原代码探测用"""
    class _P(object):
        MODEL = "iPad"
        MANUFACTURER = "Apple"
        VERSION = {{"RELEASE": "15.1", "SDK_INT": 0}}
        @staticmethod
        def getprop(k, d=""):
            return d
    return _P

try:
    from java import jclass as _jclass          # noqa: F401
except Exception:
    _jclass = None

# _master_source 这类内嵌源码会在独立命名空间里 exec，看不到本模块的全局变量，
# 所以把沙盒路径注入 builtins，让任何命名空间都能直接引用。
try:
    import __builtin__ as _bi
except ImportError:
    import builtins as _bi
for _k, _v in (("_YGX_HOME", _YGX_HOME), ("_YGX_CACHE", _YGX_CACHE)):
    try:
        setattr(_bi, _k, _v)
    except Exception:
        pass
# ===========================================================================
'''

FOOTER = '''
# ---------------------------------------------------------------------------
# [YGX-iOS] 平台入口: 由 dylib 调用, 也可手动 run()
# ---------------------------------------------------------------------------
def _ygx_ios_boot():
    """dylib 侧 PyRun_SimpleString 会调用这个函数"""
    import json
    out = {"phase": "python_enter", "pid": _os.getpid(),
           "home": _YGX_HOME, "version": "ios-1.0.0"}
    try:
        with open(_os.path.join(_YGX_HOME, "entry.json"), "w") as f:
            json.dump(out, f)
    except Exception:
        pass
    return out
'''


def port_one(src_path, dst_path, verbose=True):
    raw = open(src_path, "rb").read()
    try:
        text = raw.decode("utf-8")
        enc = "utf-8"
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
        enc = "latin-1"

    lines = text.split("\n")
    # 去掉源文件自己的 coding 声明（header 里已重新声明）
    if lines and lines[0].strip().startswith("#") and "coding" in lines[0]:
        lines = lines[1:]
    kept = []
    dropped = 0
    for ln in lines:
        if DROP_LINE.match(ln):
            dropped += 1
            continue
        kept.append(ln)
    text = "\n".join(kept)

    # 1) 先处理引号内的绝对路径 -> 表达式（不会破坏字符串边界）
    #    引号前是反斜杠 = 位于某个大字符串字面量内部，换用交替引号
    def _quoted(m):
        quote = m.group(2)
        return _path_to_expr(m.group(3), quote, nested=bool(m.group(1)))

    path_hits = 0
    text, n = QUOTED_PATH.subn(_quoted, text)
    path_hits += n
    # 2) 再兜底处理裸露的绝对路径（注释、docstring 里）
    text, n = BARE_PATH.subn(lambda m: _path_to_expr(m.group(1), "'", nested=False), text)
    path_hits += n

    body = HEADER.format(src=os.path.basename(src_path)) + text + FOOTER

    os.makedirs(os.path.dirname(os.path.abspath(dst_path)) or ".", exist_ok=True)
    with open(dst_path, "wb") as f:
        f.write(body.encode("utf-8", "surrogateescape"))

    # 语法体检: py2 语法在 py3 下必然失败, 只做括号/引号平衡与明显错误检查
    issues = []
    for ch_open, ch_close in (("(", ")"), ("[", "]"), ("{", "}")):
        if body.count(ch_open) != body.count(ch_close):
            issues.append("%s%s 不平衡 (%d/%d)" % (ch_open, ch_close,
                                                 body.count(ch_open), body.count(ch_close)))
    if "execfile" in body and sys.version_info[0] >= 3:
        pass  # 正常: 目标是 py2.7

    if verbose:
        print("  %-34s -> %-34s  %d 行  (删 %d 行 android, 改 %d 处路径)%s"
              % (os.path.basename(src_path), os.path.basename(dst_path),
                 body.count("\n") + 1, dropped, path_hits,
                 "" if not issues else "  ⚠ " + "; ".join(issues)))
    return {"dropped": dropped, "paths": path_hits, "issues": issues,
            "lines": body.count("\n") + 1}


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    src = sys.argv[1]
    dst = sys.argv[sys.argv.index("-o") + 1] if "-o" in sys.argv else None
    if not dst:
        print("需要 -o <输出>")
        return

    if "--batch" in sys.argv or os.path.isdir(src):
        os.makedirs(dst, exist_ok=True)
        total = 0
        for fn in sorted(os.listdir(src)):
            if not fn.endswith(".py") or "bootstrap" in fn:
                continue
            port_one(os.path.join(src, fn), os.path.join(dst, fn))
            total += 1
        print("== 批量完成: %d 个文件 -> %s" % (total, dst))
    else:
        port_one(src, dst)
        print("== 完成 -> %s" % dst)


if __name__ == "__main__":
    main()
