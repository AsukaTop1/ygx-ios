//
//  YGXOverlay.h
//  iOS 侧菜单：一个不抢触摸的悬浮窗 + 开关面板。
//  Android 版靠 ImGui + 悬浮窗权限；iOS 没有这两样，直接用 UIKit。
//
#ifndef YGX_OVERLAY_H
#define YGX_OVERLAY_H

#import <Foundation/Foundation.h>

@interface YGXOverlay : NSObject

/// 必须在主线程调用；可重复调用（幂等）
+ (void)install;

/// 更新面板顶部那行诊断信息（符号解析结果）
+ (void)setDiagnostic:(NSString *)text;

@end

#endif /* YGX_OVERLAY_H */
