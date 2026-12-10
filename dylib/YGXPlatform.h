//
//  YGXPlatform.h
//  路径 / 日志 / 全局开关
//
#ifndef YGX_PLATFORM_H
#define YGX_PLATFORM_H

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#define YGX_VERSION_STRING @"1.0.0-ios"
#define YGX_BUILD_TAG      @"ipad-pro-2020-ios15.1"

#ifdef __cplusplus
extern "C" {
#endif

/// <沙盒>/Documents/ygx   —— 所有运行时文件的根
NSString *YGXHome(void);
NSString *YGXPayloadDir(void);
NSString *YGXCaptureDir(void);
NSString *YGXConfigPath(void);
NSString *YGXStatusPath(void);
NSString *YGXLogPath(void);

/// 线程安全地追加一行日志（同时 NSLog）
void YGXLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);

/// 写一份 JSON 状态（用于外部检查注入是否成功）
void YGXWriteStatus(NSDictionary *dict);

/// 合并写入状态里的一个键
void YGXSetStatus(NSString *key, id value);

#ifdef __cplusplus
}
#endif

#endif /* YGX_PLATFORM_H */
