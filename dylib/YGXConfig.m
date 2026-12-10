//
//  YGXConfig.m
//
#import "YGXConfig.h"
#import "YGXPlatform.h"
#import <dispatch/dispatch.h>

NSString *const YGXConfigChangedNotification = @"YGXConfigChanged";

static NSArray *gBoolKeys = nil;
static NSDictionary *gTitles = nil;

// 私有方法前置声明：-init 里就要用 -defaults，不能等它出现在 @implementation 里
@interface YGXConfig ()
- (NSDictionary *)defaults;
@end

@implementation YGXConfig {
    NSMutableDictionary *_dict;
}

+ (void)initialize
{
    if (self != [YGXConfig class]) return;
    gBoolKeys = @[
        @"name_enabled",
        @"id_enabled",
        @"rank_enabled",
        @"model_enabled",
        @"tags_enabled",
        @"currency_enabled",
        @"curtain_enabled",
        @"auto_qte_enabled",
        @"wheel_clamp_enabled",
    ];
    gTitles = @{
        @"name_enabled":        @"昵称改写",
        @"id_enabled":          @"ID 显示",
        @"rank_enabled":        @"段位徽章",
        @"model_enabled":       @"皮肤模型",
        @"tags_enabled":        @"称号标签",
        @"currency_enabled":    @"商店价格",
        @"curtain_enabled":     @"档案幕布",
        @"auto_qte_enabled":    @"密码机自动校准",
        @"wheel_clamp_enabled": @"破轮落点夹",
    };
}

+ (NSArray<NSString *> *)boolKeys { return gBoolKeys; }

+ (NSString *)titleForBoolKey:(NSString *)key
{
    return gTitles[key] ?: key;
}

+ (instancetype)shared
{
    static YGXConfig *inst = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ inst = [[YGXConfig alloc] init]; });
    return inst;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _dict = [[self defaults] mutableCopy];
        [self reload];
    }
    return self;
}

- (NSDictionary *)defaults
{
    return @{
        @"schema": @2,
        @"name_enabled": @YES,
        @"id_enabled": @YES,
        @"rank_enabled": @YES,
        @"model_enabled": @YES,
        @"tags_enabled": @YES,
        @"currency_enabled": @NO,
        @"curtain_enabled": @NO,
        @"auto_qte_enabled": @NO,
        @"wheel_clamp_enabled": @NO,
        @"display_id": @"",
        @"character_skin_id": @0,
        @"rank": @{@"part": @7, @"part_lv": @1, @"part_star": @0},
        @"tags": @{@"chief": @[], @"deputy": @[], @"social": @[]},
        @"platform": @"ios",
    };
}

- (void)reload
{
    NSData *d = [NSData dataWithContentsOfFile:YGXConfigPath()];
    if (!d) return;
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL];
    if (![obj isKindOfClass:[NSDictionary class]]) return;
    NSMutableDictionary *merged = [[self defaults] mutableCopy];
    [merged addEntriesFromDictionary:(NSDictionary *)obj];
    _dict = merged;
}

- (BOOL)save
{
    _dict[@"schema"] = @2;
    NSError *err = nil;
    NSData *d = [NSJSONSerialization dataWithJSONObject:_dict
                                               options:NSJSONWritingPrettyPrinted
                                                 error:&err];
    if (!d) {
        YGXLog(@"config save failed: %@", err);
        return NO;
    }
    BOOL ok = [d writeToFile:YGXConfigPath() atomically:YES];
    if (ok) {
        YGXSetStatus(@"config_saved_at", @([[NSDate date] timeIntervalSince1970]));
    }
    return ok;
}

- (BOOL)boolForKey:(NSString *)key
{
    id v = _dict[key];
    return [v respondsToSelector:@selector(boolValue)] ? [v boolValue] : NO;
}

- (void)setBool:(BOOL)v forKey:(NSString *)key
{
    if (!key) return;
    _dict[key] = @(v);
    [self save];
    [[NSNotificationCenter defaultCenter]
        postNotificationName:YGXConfigChangedNotification object:self];
}

- (NSString *)stringForKey:(NSString *)key
{
    id v = _dict[key];
    return [v isKindOfClass:[NSString class]] ? v : @"";
}

- (void)setString:(NSString *)v forKey:(NSString *)key
{
    if (!key) return;
    _dict[key] = v ?: @"";
    [self save];
    [[NSNotificationCenter defaultCenter]
        postNotificationName:YGXConfigChangedNotification object:self];
}

- (NSInteger)integerForKey:(NSString *)key
{
    id v = _dict[key];
    return [v respondsToSelector:@selector(integerValue)] ? [v integerValue] : 0;
}

- (void)setInteger:(NSInteger)v forKey:(NSString *)key
{
    if (!key) return;
    _dict[key] = @(v);
    [self save];
    [[NSNotificationCenter defaultCenter]
        postNotificationName:YGXConfigChangedNotification object:self];
}

- (NSDictionary *)raw { return [_dict copy]; }

@end
