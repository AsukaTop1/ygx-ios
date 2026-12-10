//
//  YGXConfig.h
//  与 Android 侧 ygx_standalone_features.json (schema 2) 完全同构，
//  这样 Python 载荷读到的字段名不需要改。
//
#ifndef YGX_CONFIG_H
#define YGX_CONFIG_H

#import <Foundation/Foundation.h>

extern NSString *const YGXConfigChangedNotification;

@interface YGXConfig : NSObject

+ (instancetype)shared;

/// 全部开关的展示顺序（菜单按这个顺序渲染）
+ (NSArray<NSString *> *)boolKeys;
+ (NSString *)titleForBoolKey:(NSString *)key;

- (BOOL)boolForKey:(NSString *)key;
- (void)setBool:(BOOL)v forKey:(NSString *)key;

- (NSString *)stringForKey:(NSString *)key;
- (void)setString:(NSString *)v forKey:(NSString *)key;

- (NSInteger)integerForKey:(NSString *)key;
- (void)setInteger:(NSInteger)v forKey:(NSString *)key;

- (NSDictionary *)raw;
- (void)reload;
- (BOOL)save;

@end

#endif /* YGX_CONFIG_H */
