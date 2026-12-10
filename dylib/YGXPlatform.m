//
//  YGXPlatform.m
//
#import "YGXPlatform.h"
#import <pthread.h>
#import <dispatch/dispatch.h>
#import <stdarg.h>
#import <sys/time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static NSString *gHome = nil;
static pthread_mutex_t gLogLock = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary *gStatus = nil;

NSString *YGXHome(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // 注入到游戏进程后 NSHomeDirectory() 就是游戏的沙盒容器
        NSString *doc = [NSSearchPathForDirectoriesInDomains(
                            NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (doc.length == 0) {
            doc = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        }
        gHome = [doc stringByAppendingPathComponent:@"ygx"];
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *sub in @[@"", @"payload", @"capture", @"cache"]) {
            NSString *p = sub.length ? [gHome stringByAppendingPathComponent:sub] : gHome;
            if (![fm fileExistsAtPath:p]) {
                [fm createDirectoryAtPath:p withIntermediateDirectories:YES
                               attributes:nil error:NULL];
            }
        }
        // 把路径交给 Python 侧
        setenv("YGX_HOME", gHome.UTF8String, 1);
        setenv("YGX_VERSION", YGX_VERSION_STRING.UTF8String, 1);
    });
    return gHome;
}

NSString *YGXPayloadDir(void)
{
    return [YGXHome() stringByAppendingPathComponent:@"payload"];
}

NSString *YGXCaptureDir(void)
{
    return [YGXHome() stringByAppendingPathComponent:@"capture"];
}

NSString *YGXConfigPath(void)
{
    return [YGXHome() stringByAppendingPathComponent:@"config.json"];
}

NSString *YGXStatusPath(void)
{
    return [YGXHome() stringByAppendingPathComponent:@"status.json"];
}

NSString *YGXLogPath(void)
{
    return [YGXHome() stringByAppendingPathComponent:@"ygx.log"];
}

void YGXLog(NSString *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    NSLog(@"[YGX] %@", msg);

    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tmv;
    time_t sec = tv.tv_sec;
    localtime_r(&sec, &tmv);
    char stamp[32];
    strftime(stamp, sizeof(stamp), "%H:%M:%S", &tmv);

    NSString *line = [NSString stringWithFormat:@"[%s.%03d] %@\n",
                      stamp, (int)(tv.tv_usec / 1000), msg];

    pthread_mutex_lock(&gLogLock);
    NSString *path = YGXLogPath();
    FILE *f = fopen(path.UTF8String, "a");
    if (f) {
        fputs(line.UTF8String, f);
        fclose(f);
    }
    pthread_mutex_unlock(&gLogLock);
}

static void status_flush_locked(void)
{
    if (!gStatus) return;
    NSData *d = [NSJSONSerialization dataWithJSONObject:gStatus
                                               options:NSJSONWritingPrettyPrinted
                                                 error:NULL];
    if (d) {
        [d writeToFile:YGXStatusPath() atomically:YES];
    }
}

void YGXWriteStatus(NSDictionary *dict)
{
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&m);
    gStatus = [dict mutableCopy] ?: [NSMutableDictionary dictionary];
    gStatus[@"version"] = YGX_VERSION_STRING;
    gStatus[@"build"] = YGX_BUILD_TAG;
    gStatus[@"pid"] = @(getpid());
    status_flush_locked();
    pthread_mutex_unlock(&m);
}

void YGXSetStatus(NSString *key, id value)
{
    if (!key) return;
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&m);
    if (!gStatus) {
        NSData *d = [NSData dataWithContentsOfFile:YGXStatusPath()];
        if (d) {
            id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL];
            if ([obj isKindOfClass:[NSDictionary class]]) gStatus = [obj mutableCopy];
        }
    }
    if (!gStatus) gStatus = [NSMutableDictionary dictionary];
    gStatus[key] = value ?: [NSNull null];
    status_flush_locked();
    pthread_mutex_unlock(&m);
}
