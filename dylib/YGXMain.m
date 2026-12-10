//
//  YGXMain.m
//  注入入口：落盘载荷 -> 等 Python -> 执行 -> 装菜单。
//
//  与 Android 侧链路对照：
//    classes5.dex  ProbeLoader.load()        ->  __attribute__((constructor))
//    System.loadLibrary("load_smoke")        ->  dylib 本身被 dyld 加载
//    JNI_OnLoad 起线程                        ->  pthread_create
//    dlopen("libclient.so") + dlsym(Py*)     ->  dlsym(RTLD_DEFAULT) + export trie
//    PyGILState_Ensure -> PyRun_SimpleString ->  同名同序
//    .request 文件轮询                        ->  Documents/ygx/config.json
//
#import "YGXPlatform.h"
#import "YGXPython.h"
#import "YGXOverlay.h"
#import "YGXConfig.h"
#import "YGXBlob.h"

#include <pthread.h>
#include <dispatch/dispatch.h>
#include <unistd.h>

static BOOL g_started = NO;

#pragma mark - 载荷落盘

// 载荷以 base64 分块字符串编进 dylib（见 tools/embed_payload.py），
// 运行时用 Foundation 解码。不用 hex 数组是因为 4MB 载荷 = 400 万个初始化器，
// clang 会处理很久且吃内存；字符串字面量是批量处理的。
static NSData *YGXBlobDecode(const YGXBlobEntry *e)
{
    if (!e || !e->chunks || !e->chunk_count) return nil;

    NSMutableString *b64 = [NSMutableString stringWithCapacity:(e->size * 4 / 3) + 16];
    for (unsigned int i = 0; i < e->chunk_count; i++) {
        const char *c = e->chunks[i];
        if (!c) continue;
        NSString *s = [NSString stringWithUTF8String:c];
        if (s) [b64 appendString:s];
    }
    return [[NSData alloc] initWithBase64EncodedString:b64 options:0];
}

static void YGXExtractBlobs(void)
{
    NSString *dir = YGXPayloadDir();
    NSFileManager *fm = [NSFileManager defaultManager];
    int written = 0, skipped = 0;

    for (size_t i = 0; i < kYGXBlobCount; i++) {
        const YGXBlobEntry *e = &kYGXBlobs[i];
        if (!e->name || !e->chunks || !e->chunk_count) continue;

        NSString *path = [dir stringByAppendingPathComponent:
                          [NSString stringWithUTF8String:e->name]];

        // 大小一致就跳过（避免覆盖设备上手改的 override）
        if ([fm fileExistsAtPath:path]) {
            NSDictionary *attr = [fm attributesOfItemAtPath:path error:NULL];
            if (attr.fileSize == e->size) { skipped++; continue; }
        }

        NSData *d = YGXBlobDecode(e);
        if (!d || d.length != e->size) {
            YGXLog(@"blob 解码失败: %s (得到 %lu / 期望 %u)",
                   e->name, (unsigned long)d.length, e->size);
            continue;
        }
        if ([d writeToFile:path atomically:YES]) written++;
        else YGXLog(@"blob 写入失败: %s", e->name);
    }
    YGXLog(@"blobs: 写入 %d / 跳过 %d / 共 %zu", written, skipped, kYGXBlobCount);
    YGXSetStatus(@"blobs_written", @(written));
}

#pragma mark - Python 引导

static NSString *YGXBootstrapSource(void)
{
    NSString *entry = [YGXPayloadDir() stringByAppendingPathComponent:@"_entry.py"];
    // 目标引擎是 Python 3.8+（载荷用了 _thread.get_native_id），
    // py3 没有 execfile，统一用 compile + exec。
    return [NSString stringWithFormat:
        @"# -*- coding: utf-8 -*-\n"
        @"import sys, os, traceback\n"
        @"_home = os.environ.get('YGX_HOME') or r'%@'\n"
        @"os.environ['YGX_HOME'] = _home\n"
        @"for _p in (_home, os.path.join(_home, 'payload')):\n"
        @"    if _p and _p not in sys.path:\n"
        @"        sys.path.insert(0, _p)\n"
        @"_entry = r'%@'\n"
        @"try:\n"
        @"    with open(_entry, 'rb') as _f:\n"
        @"        _code = compile(_f.read(), _entry, 'exec')\n"
        @"    exec(_code, {'__name__': '__ygx_entry__', '__file__': _entry})\n"
        @"except Exception:\n"
        @"    traceback.print_exc()\n",
        YGXHome(), entry];
}

static void YGXRunBootstrap(void)
{
    NSString *src = YGXBootstrapSource();
    int rc = YGXPythonRun(src);
    YGXLog(@"bootstrap rc=%d", rc);
    YGXSetStatus(@"bootstrap_rc", @(rc));
    if (rc == 0) {
        YGXSetStatus(@"python_entered", @YES);
    }
}

void YGXPushHooks(void)
{
    if (!YGXPythonWaitReady(2.0)) {
        YGXLog(@"push: python 未就绪");
        return;
    }
    YGXRunBootstrap();
}

#pragma mark - 工作线程

static void *YGXWorker(void *arg)
{
    @autoreleasepool {
        YGXLog(@"worker start, v%@ (%@)", YGX_VERSION_STRING, YGX_BUILD_TAG);

        YGXExtractBlobs();
        [YGXConfig shared];   // 触发默认配置落盘

        // 先把符号情况记下来，失败也有据可查
        YGXPythonProbe probe = YGXPythonProbeOnce();
        YGXSetStatus(@"probe", @{
            @"is_initialized": @(probe.found_is_initialized),
            @"gil_ensure": @(probe.found_gil_ensure),
            @"gil_release": @(probe.found_gil_release),
            @"run_simplestring": @(probe.found_run_simplestring),
            @"get_builtins": @(probe.found_get_builtins),
            @"source": [NSString stringWithUTF8String:probe.source],
        });

        if (!probe.found_run_simplestring) {
            YGXLog(@"PyRun_SimpleString 未找到 —— 走诊断模式");
            YGXPythonDumpSymbols(@"Py");
            YGXSetStatus(@"phase", @"symbol_missing");
            [YGXOverlay setDiagnostic:
                [NSString stringWithFormat:@"符号未解析\nPyRun_SimpleString 缺失\n见 Documents/ygx/ygx.log"]];
            return NULL;
        }

        // 等游戏把 Python 环境跑起来（NeoX 在进入登录界面前就初始化完了）
        if (!YGXPythonWaitReady(90.0)) {
            YGXSetStatus(@"phase", @"python_timeout");
            [YGXOverlay setDiagnostic:@"等待 Python 超时（90s）\n见 ygx.log"];
            return NULL;
        }

        [YGXOverlay setDiagnostic:[NSString stringWithFormat:
            @"符号 OK (via %s)\n正在注入载荷…",
            probe.source]];

        YGXRunBootstrap();

        YGXSetStatus(@"phase", @"running");
        YGXLog(@"worker done");
    }
    return NULL;
}

#pragma mark - 入口

__attribute__((constructor))
static void YGXInit(void)
{
    if (g_started) return;
    g_started = YES;

    YGXHome();
    YGXLog(@"===== YGX iOS 注入 dylib 已加载 =====");
    YGXLog(@"home = %@", YGXHome());
    YGXWriteStatus(@{@"phase": @"loaded", @"home": YGXHome()});

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, YGXWorker, NULL) != 0) {
        YGXLog(@"pthread_create 失败");
    }
    pthread_attr_destroy(&attr);

    // 菜单要等主线程 runloop 起来；游戏首帧通常在 2~4s
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [YGXOverlay install];
    });
}
