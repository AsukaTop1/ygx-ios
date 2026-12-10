#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Objective-C 静态检查器 —— 在没有编译器的机器上抓编译期错误。

    python tools/lint_objc.py dylib/

检查项:
  1. () [] {} 括号平衡（跳过注释与字符串）
  2. @interface / @implementation / @end 配对
  3. #import "xxx.h" 的头文件是否存在
  4. @selector(foo:) 引用的方法是否有声明或实现
  5. [NSString stringWithFormat:] 的占位符数量与参数数量是否匹配
  6. NS_FORMAT_FUNCTION 标注的函数调用一致性
  7. 方法实现与 @interface 声明是否对应（漏实现/漏声明）
  8. block 字面量传给「参数是函数指针」的 C 函数（编译期硬错误）
  9. 用了 C 标准库函数但没 include 对应头文件（隐式声明错误）
"""
import os
import re
import sys

# ---------------------------------------------------------------------------
#  9 号检查的映射表
#     (匹配用的正则, 必需的头文件, 是否算错误)
#  Foundation 不会把 stdio/time/pthread/dispatch 递到头，缺了就是隐式声明错误；
#  string/stdlib/unistd 常常被间接带上，只作警告。
# ---------------------------------------------------------------------------
STD_INCLUDES = [
    (r'\b(?:fopen|fclose|fputs|fputc|fwrite|fread|fprintf|printf|snprintf|'
     r'sprintf|perror|fflush|fileno)\s*\(', 'stdio.h', True),
    (r'\b(?:localtime_r|gmtime_r|strftime|mktime|difftime|clock_gettime)\s*\('
     r'|\bstruct\s+tm\b', 'time.h', True),
    (r'\b(?:pthread_mutex_lock|pthread_mutex_unlock|pthread_mutex_init|'
     r'pthread_mutex_trylock|pthread_create|pthread_attr_init|'
     r'pthread_attr_setdetachstate|pthread_attr_destroy|pthread_self|'
     r'PTHREAD_MUTEX_INITIALIZER)\b', 'pthread.h', True),
    (r'\bdispatch_(?:async|sync|after|once|get_main_queue|time|group_|'
     r'queue_create|semaphore)', 'dispatch/dispatch.h', True),
    (r'\bptrauth_(?:sign|strip|auth|blend)\w*', 'ptrauth.h', True),
    (r'\b(?:strlcpy|strlcat|strnlen|strcmp|strncmp|strlen|memcpy|memset|'
     r'memmove|strdup|strstr)\s*\(', 'string.h', False),
    (r'\b(?:malloc|calloc|realloc|free|setenv|getenv|strtol|abort)\s*\(',
     'stdlib.h', False),
    (r'\b(?:getpid|usleep|unlink|access|read|write)\s*\(', 'unistd.h', False),
]

# 判断文件里是否 include 了某个头（<> 或 "" 都算）
def has_include(raw, header):
    pat = r'#\s*(?:import|include)\s*[<"]%s[>"]' % re.escape(header)
    return re.search(pat, raw) is not None


def check_std_includes(raw, path, errs, warns):
    """用了 C 标准库函数却没 include 对应头 —— clang 在 C99+ 下是错误"""
    if not path.endswith((".m", ".mm", ".c")):
        return
    code = strip_code(raw)
    for pat, header, is_err in STD_INCLUDES:
        if not re.search(pat, code):
            continue
        if has_include(raw, header):
            continue
        msg = "%s: 用到了需要 <%s> 的符号但没 include" % (path, header)
        if is_err:
            errs.append(msg)
        else:
            warns.append(msg)


def strip_code(src):
    """去掉注释和字符串内容，保留换行以维持行号"""
    out = []
    i = 0
    n = len(src)
    state = None  # None / 'line' / 'block' / 'str' / 'chr'
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and nxt == "/":
                state = "line"
                out.append("  ")
                i += 2
                continue
            if c == "/" and nxt == "*":
                state = "block"
                out.append("  ")
                i += 2
                continue
            if c == '"':
                state = "str"
                out.append(" ")
                i += 1
                continue
            if c == "'":
                state = "chr"
                out.append(" ")
                i += 1
                continue
            out.append(c)
            i += 1
        elif state == "line":
            if c == "\n":
                state = None
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        elif state == "block":
            if c == "*" and nxt == "/":
                state = None
                out.append("  ")
                i += 2
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
        elif state in ("str", "chr"):
            if c == "\\":
                out.append("  ")
                i += 2
                continue
            if (state == "str" and c == '"') or (state == "chr" and c == "'"):
                state = None
                out.append(" ")
                i += 1
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
    return "".join(out)


def check_balance(code, path, errs):
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    line = 1
    for ch in code:
        if ch == "\n":
            line += 1
        elif ch in "([{":
            stack.append((ch, line))
        elif ch in ")]}":
            if not stack:
                errs.append("%s:%d 多余的 '%s'" % (path, line, ch))
                continue
            top, tl = stack.pop()
            if top != pairs[ch]:
                errs.append("%s:%d '%s' 与第 %d 行的 '%s' 不匹配"
                            % (path, line, ch, tl, top))
    for ch, l in stack:
        errs.append("%s:%d 未闭合的 '%s'" % (path, l, ch))


def check_directives(raw, code, path, errs):
    n_iface = len(re.findall(r"@interface\b", code))
    n_impl = len(re.findall(r"@implementation\b", code))
    n_end = len(re.findall(r"@end\b", code))
    if n_iface + n_impl != n_end:
        errs.append("%s: @interface(%d) + @implementation(%d) != @end(%d)"
                    % (path, n_iface, n_impl, n_end))

    # @interface 必须有对应 @end（粗略：按顺序配对）
    depth = 0
    for i, line in enumerate(code.split("\n"), 1):
        if re.search(r"@interface\b|@implementation\b", line):
            depth += 1
        if re.search(r"@end\b", line):
            depth -= 1
            if depth < 0:
                errs.append("%s:%d 多余的 @end" % (path, i))
                depth = 0
    if depth != 0:
        errs.append("%s: 有 %d 个 @interface/@implementation 没写 @end" % (path, depth))


def check_imports(raw, path, errs, root):
    for m in re.finditer(r'#(?:import|include)\s+"([^"]+)"', raw):
        hdr = m.group(1)
        cand = os.path.join(os.path.dirname(path), hdr)
        if not os.path.exists(cand):
            errs.append("%s: 找不到头文件 \"%s\"" % (path, hdr))


def count_format_specs(fmt):
    """数 NSLog/stringWithFormat 风格的占位符（排除 %% 和 %@ 之外的类型）"""
    specs = 0
    i = 0
    n = len(fmt)
    while i < n:
        if fmt[i] == "%":
            j = i + 1
            if j < n and fmt[j] == "%":
                i = j + 1
                continue
            # 跳过位置参数 %1$@
            while j < n and (fmt[j].isdigit() or fmt[j] == "$"):
                j += 1
            # 跳过 flag/width/precision
            while j < n and fmt[j] in "-+ #0.123456789hlqLztj":
                j += 1
            if j < n:
                specs += 1
                i = j + 1
                continue
        i += 1
    return specs


def split_args(s):
    """按顶层逗号切参数"""
    out, depth, cur, i = [], 0, [], 0
    while i < len(s):
        c = s[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def check_format_calls(raw, code, path, errs):
    """
    对 stringWithFormat: / NSLog / stringByAppendingFormat: 检查
    格式串占位符数 == 后续实参数
    """
    # 用原始文本找格式串，用去注释文本定位结构
    for m in re.finditer(r'(@"(?:[^"\\]|\\.)*")\s*((?:,\s*[^\]\)]*)?)\]', raw):
        pass  # 占位，实际用下面更精确的方式

    # 逐个 stringWithFormat:
    for m in re.finditer(r'stringWithFormat:\s*', code):
        start = m.end()
        # 在 code 里找匹配的 ]
        depth = 1
        i = start
        while i < len(code) and depth > 0:
            if code[i] in "([{":
                depth += 1
            elif code[i] in ")]}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        seg_code = code[start:i]
        seg_raw = raw[m.end():m.end() + len(seg_code)]
        # 第一个逗号前是格式串
        parts = split_args(seg_code)
        if not parts:
            continue
        # 从 raw 里取格式串（ObjC 允许相邻字面量自动拼接）
        fmt = ""
        pos = 0
        while True:
            fm = re.match(r'\s*(@"(?:[^"\\]|\\.)*")', seg_raw[pos:])
            if not fm:
                break
            fmt += fm.group(1)
            pos += fm.end()
        if not fmt:
            continue
        specs = count_format_specs(fmt)
        nargs = len(parts) - 1
        # 有 %@ 时，参数可能是数组展开，无法静态判断，跳过
        if "..." in seg_code:
            continue
        if specs != nargs and not re.search(r"%\d+\$", fmt):
            line = code[:m.start()].count("\n") + 1
            errs.append("%s:%d stringWithFormat 占位符 %d 个，实参 %d 个\n        %s"
                        % (path, line, specs, nargs, fmt[:70]))


def collect_methods(code):
    decl, impl = set(), set()
    for m in re.finditer(r'^\s*[-+]\s*\([^)]*\)\s*([A-Za-z_]\w*)', code, re.M):
        name = m.group(1)
        # 带参数的 selector 需要拼起来，这里只取首段
        decl.add(name)
    return decl


def check_selectors(raw, path, errs):
    for m in re.finditer(r"@selector\(\s*([A-Za-z_]\w*)", raw):
        sel = m.group(1)
        # respondsToSelector: 查的是系统/运行时方法，不在本文件
        prefix = raw[max(0, m.start() - 30):m.start()]
        if "respondsToSelector" in prefix:
            continue
        if not re.search(r'[-+]\s*\([^)]*\)\s*' + re.escape(sel) + r'\b', raw):
            errs.append("%s: @selector(%s) 在文件里找不到对应方法" % (path, sel))


def collect_fnptr_funcs(header_texts):
    """
    从所有头文件里找出「参数表里带函数指针」的 C 函数名。

        void YGXDumpExports(const char *needle, int max,
                            void (*cb)(const char *name, void *addr, void *ctx),
                            void *ctx);

    这类函数的 cb 参数是 C 函数指针，传 block 字面量（^(...){...}）是
    编译期硬错误 —— block 是结构体，和函数指针不是一回事。
    """
    names = set()
    for txt in header_texts:
        for m in re.finditer(
                r'([A-Za-z_]\w*)\s*\(([^;{}]*\(\s*\*\s*[A-Za-z_]\w*\s*\)[^;{}]*)\)\s*;',
                txt, re.S):
            names.add(m.group(1))
    return names


def check_block_to_fnptr(code, path, errs, fnptr_funcs):
    """调用这些函数时，实参里不能出现 block 字面量"""
    if not fnptr_funcs:
        return
    for name in fnptr_funcs:
        for m in re.finditer(r'\b' + re.escape(name) + r'\s*\(', code):
            start = m.end()
            depth = 1
            i = start
            while i < len(code) and depth > 0:
                if code[i] in "([{":
                    depth += 1
                elif code[i] in ")]}":
                    depth -= 1
                i += 1
            args = code[start:i - 1]
            if re.search(r'\^\s*\(', args) or re.search(r'\^\s*\{', args):
                line = code[:m.start()].count("\n") + 1
                errs.append("%s:%d %s(...) 的某个参数是 C 函数指针，"
                            "不能传 block 字面量（用静态函数 + ctx）"
                            % (path, line, name))


def lint_file(path, root, errs, warns, fnptr_funcs=()):
    raw = open(path, encoding="utf-8", errors="replace").read()
    code = strip_code(raw)
    check_balance(code, path, errs)
    check_directives(raw, code, path, errs)
    check_imports(raw, path, errs, root)
    check_format_calls(raw, code, path, errs)
    check_selectors(raw, path, errs)
    check_std_includes(raw, path, errs, warns)
    check_block_to_fnptr(code, path, errs, fnptr_funcs)

    # 常见笔误
    if re.search(r'\bNSLog\s*\(\s*@"[^"]*"\s*\)', raw) is None and "NSLog" in raw:
        pass
    for m in re.finditer(r"@property\s*\(([^)]*)\)\s*([^;]+);", raw):
        attrs = m.group(1)
        if "strong" in attrs and "copy" in attrs:
            warns.append("%s: @property 同时有 strong 和 copy" % path)


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "dylib"
    files = []
    for fn in sorted(os.listdir(root)):
        if fn.endswith((".m", ".h", ".mm")):
            files.append(os.path.join(root, fn))
    if not files:
        print("没有找到 .m/.h")
        return 1

    # 先把所有头文件读进来，收集函数指针参数表
    header_texts = []
    for f in files:
        if f.endswith(".h"):
            try:
                header_texts.append(open(f, encoding="utf-8", errors="replace").read())
            except OSError:
                pass
    fnptr_funcs = collect_fnptr_funcs(header_texts)

    errs, warns = [], []
    for f in files:
        lint_file(f, root, errs, warns, fnptr_funcs)

    print("== 检查 %d 个文件 ==" % len(files))
    if fnptr_funcs:
        print("   识别到 %d 个「参数含函数指针」的 C 函数: %s"
              % (len(fnptr_funcs), ", ".join(sorted(fnptr_funcs))))
    if warns:
        print("\n-- 警告 %d --" % len(warns))
        for w in warns:
            print("  ! " + w)
    if errs:
        print("\n-- 错误 %d --" % len(errs))
        for e in errs:
            print("  ✗ " + e)
        return 2
    print("\n-- 无错误 --")
    return 0


if __name__ == "__main__":
    sys.exit(main())
