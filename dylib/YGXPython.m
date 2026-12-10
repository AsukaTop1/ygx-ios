//
//  YGXPython.m
//
#import "YGXPython.h"
#import "YGXMachO.h"
#import "YGXPlatform.h"
#import "YGXOffsets.h"

#include <dlfcn.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define YGX_SIGN_FN(p) ptrauth_sign_unauthenticated((void *)(p), \
                            ptrauth_key_function_pointer, 0)
#else
#define YGX_SIGN_FN(p) (void *)(p)
#endif

static YGX_fn_gil_ensure          g_ensure  = NULL;
static YGX_fn_gil_release         g_release = NULL;
static YGX_fn_run_simplestring    g_run     = NULL;
static YGX_fn_is_initialized      g_isinit  = NULL;
static YGX_fn_get_builtins        g_builtins = NULL;
static char g_source[24] = "-";
static BOOL g_probed = NO;
static pthread_mutex_t g_probeLock = PTHREAD_MUTEX_INITIALIZER;

// ---------------------------------------------------------------------------
// 三层解析
// ---------------------------------------------------------------------------
static void *resolve_one(const char *name, BOOL *from_trie)
{
    if (from_trie) *from_trie = NO;

    // ① 常规 dlsym（动态导出，最理想）
    void *p = dlsym(RTLD_DEFAULT, name);
    if (p) return p;

    // ② export trie（strip 过的 release 包仍保留）
    p = YGXLookupExport(name);
    if (p) {
        if (from_trie) *from_trie = YES;
        return YGX_SIGN_FN(p);
    }

    // ③ 硬编码偏移（同一 App 版本可用，见 YGXOffsets.h）
    intptr_t off = YGXHardcodedOffset(name);
    if (off) {
        const void *mh = YGXMainHeader();
        if (mh) {
            void *addr = (void *)((uintptr_t)mh + (uintptr_t)off);
            if (from_trie) *from_trie = YES;
            return YGX_SIGN_FN(addr);
        }
    }
    return NULL;
}

static void probe_locked(void)
{
    if (g_probed) return;
    g_probed = YES;

    BOOL trie = NO;
    BOOL anyTrie = NO;

    g_isinit = (YGX_fn_is_initialized)resolve_one("Py_IsInitialized", &trie);
    anyTrie |= trie;
    g_ensure = (YGX_fn_gil_ensure)resolve_one("PyGILState_Ensure", &trie);
    anyTrie |= trie;
    g_release = (YGX_fn_gil_release)resolve_one("PyGILState_Release", &trie);
    anyTrie |= trie;

    g_run = (YGX_fn_run_simplestring)resolve_one("PyRun_SimpleString", &trie);
    if (!g_run) {
        g_run = (YGX_fn_run_simplestring)resolve_one("PyRun_SimpleStringFlags", &trie);
    }
    anyTrie |= trie;

    g_builtins = (YGX_fn_get_builtins)resolve_one("PyEval_GetBuiltins", &trie);
    anyTrie |= trie;

    if (g_run && g_ensure && g_release) {
        strlcpy(g_source, anyTrie ? "trie" : "dlsym", sizeof(g_source));
    } else if (g_run) {
        strlcpy(g_source, "partial", sizeof(g_source));
    } else {
        strlcpy(g_source, "missing", sizeof(g_source));
    }

    YGXLog(@"probe: isinit=%d ensure=%d release=%d run=%d builtins=%d via=%s",
           g_isinit != NULL, g_ensure != NULL, g_release != NULL,
           g_run != NULL, g_builtins != NULL, g_source);
}

YGXPythonProbe YGXPythonProbeOnce(void)
{
    pthread_mutex_lock(&g_probeLock);
    probe_locked();
    YGXPythonProbe r;
    r.found_is_initialized  = g_isinit != NULL;
    r.found_gil_ensure      = g_ensure != NULL;
    r.found_gil_release     = g_release != NULL;
    r.found_run_simplestring = g_run != NULL;
    r.found_get_builtins    = g_builtins != NULL;
    r.ready = 0;
    if (g_isinit) r.ready = g_isinit() ? 1 : 0;
    strlcpy(r.source, g_source, sizeof(r.source));
    pthread_mutex_unlock(&g_probeLock);
    return r;
}

BOOL YGXPythonWaitReady(NSTimeInterval timeout)
{
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    BOOL logged = NO;

    while ([deadline timeIntervalSinceNow] > 0) {
        YGXPythonProbe p = YGXPythonProbeOnce();
        if (p.found_run_simplestring && p.found_gil_ensure && p.found_gil_release) {
            if (p.ready) {
                YGXLog(@"python ready (%.1fs left)", [deadline timeIntervalSinceNow]);
                return YES;
            }
            if (!p.found_is_initialized) {
                // 没有 Py_IsInitialized：符号齐了就再等 3 秒兜底
                if (!logged) {
                    YGXLog(@"no Py_IsInitialized, fallback wait 3s");
                    logged = YES;
                }
                usleep(300 * 1000);
                static int grace = 0;
                if (++grace >= 10) {
                    YGXLog(@"grace expired, assume ready");
                    return YES;
                }
                continue;
            }
        }
        usleep(200 * 1000);
    }
    YGXLog(@"python wait timeout");
    return NO;
}

int YGXPythonRun(NSString *source)
{
    if (!source) return -1;
    pthread_mutex_lock(&g_probeLock);
    probe_locked();
    pthread_mutex_unlock(&g_probeLock);

    if (!g_run) {
        YGXLog(@"run: PyRun_SimpleString 未解析到，放弃");
        return -2;
    }

    int gil = 0;
    BOOL haveGil = (g_ensure != NULL && g_release != NULL);
    if (haveGil) gil = g_ensure();

    int rc = g_run(source.UTF8String);

    if (haveGil) g_release(gil);
    return rc;
}

// YGXDumpExports 的回调是 C 函数指针，不能传 block 字面量
// （block 是结构体，和函数指针不是一回事，clang 会直接报错）
static void dump_cb(const char *name, void *addr, void *ctx)
{
    int *shown = (int *)ctx;
    if (!shown || *shown >= 200) return;
    YGXLog(@"  sym %-48s +0x%lx", name, (unsigned long)(uintptr_t)addr);
    (*shown)++;
}

void YGXPythonDumpSymbols(NSString *needle)
{
    static int dumped = 0;
    if (dumped > 400) return;
    NSString *n = needle ?: @"Py";
    int shown = 0;
    const char *c = n.UTF8String;
    if (!c) return;
    YGXDumpExports(c, 200, dump_cb, &shown);
    dumped += shown;
    YGXLog(@"dump(%@): %d 个", n, shown);
}
