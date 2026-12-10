//
//  YGXPython.h
//  在游戏进程里找到内嵌 CPython 的 C API 并执行代码。
//
//  Android 版走的是 JNI_OnLoad -> dlopen("libclient.so") -> dlsym(Py*)；
//  iOS 没有 libclient.so 这个独立文件（静态链进主二进制），所以改成：
//      dlsym(RTLD_DEFAULT)  ->  export trie  ->  硬编码偏移（可选）
//
#ifndef YGX_PYTHON_H
#define YGX_PYTHON_H

#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int  (*YGX_fn_gil_ensure)(void);
typedef void (*YGX_fn_gil_release)(int);
typedef int  (*YGX_fn_run_simplestring)(const char *);
typedef int  (*YGX_fn_is_initialized)(void);
typedef void *(*YGX_fn_get_builtins)(void);

typedef struct {
    int     found_is_initialized;
    int     found_gil_ensure;
    int     found_gil_release;
    int     found_run_simplestring;
    int     found_get_builtins;
    int     ready;              ///< Python 已初始化且可执行
    char    source[24];         ///< "dlsym" / "trie" / "offset" / "-"
} YGXPythonProbe;

/// 解析一遍符号，返回探针结果（可反复调用，内部有缓存）
YGXPythonProbe YGXPythonProbeOnce(void);

/// 阻塞等待 Python 就绪，超时返回 NO
BOOL YGXPythonWaitReady(NSTimeInterval timeout);

/// 在 GIL 保护下执行一段 Python 源码，返回 PyRun_SimpleString 的返回值（0 成功）
int YGXPythonRun(NSString *source);

/// 调试：把导出表里名字含 needle 的符号写成日志
void YGXPythonDumpSymbols(NSString *needle);

#ifdef __cplusplus
}
#endif

#endif /* YGX_PYTHON_H */
