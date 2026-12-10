//
//  YGXOverlay.m
//
#import "YGXOverlay.h"
#import "YGXConfig.h"
#import "YGXPlatform.h"
#import <dispatch/dispatch.h>

#pragma mark - 穿透窗口

@interface YGXPassWindow : UIWindow
@end

@implementation YGXPassWindow
// 只有落在按钮 / 面板上的触摸才被吃掉，其余全部透给游戏
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event
{
    UIView *v = [super hitTest:point withEvent:event];
    if (v == self) return nil;
    if (v == self.rootViewController.view) return nil;
    return v;
}
@end

#pragma mark - 悬浮按钮

@interface YGXFloatButton : UIButton
@end

@implementation YGXFloatButton
- (instancetype)initWithFrame:(CGRect)frame
{
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor colorWithRed:0.13 green:0.16 blue:0.22 alpha:0.92];
        self.layer.cornerRadius = 22;
        self.layer.borderWidth = 1.0;
        self.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.25].CGColor;
        self.titleLabel.font = [UIFont boldSystemFontOfSize:11];
        [self setTitle:@"YGX" forState:UIControlStateNormal];
        [self setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    }
    return self;
}
@end

#pragma mark - 面板

@interface YGXPanelView : UIView
@property (nonatomic, strong) UILabel *diagLabel;
@property (nonatomic, strong) NSMutableArray<UISwitch *> *switches;
@property (nonatomic, copy) void (^onClose)(void);
- (void)refreshFromConfig;
@end

// 私有方法统一前置声明，避免 @selector(...) 引用到尚未进入方法池的 selector
@interface YGXPanelView ()
- (void)buildUI;
- (UILabel *)label:(NSString *)text size:(CGFloat)size bold:(BOOL)bold;
- (void)handleSwitch:(UISwitch *)sw;
- (void)handleTextEditEnd:(UITextField *)tf;
- (void)handleReload;
- (void)handleResend;
- (void)handleClose;
@end

@implementation YGXPanelView

- (instancetype)initWithFrame:(CGRect)frame
{
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor colorWithRed:0.10 green:0.12 blue:0.16 alpha:0.97];
        self.layer.cornerRadius = 14;
        self.layer.borderWidth = 1.0;
        self.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.15].CGColor;
        self.switches = [NSMutableArray array];
        [self buildUI];
    }
    return self;
}

- (UILabel *)label:(NSString *)text size:(CGFloat)size bold:(BOOL)bold
{
    UILabel *l = [[UILabel alloc] init];
    l.text = text;
    l.textColor = [UIColor whiteColor];
    l.font = bold ? [UIFont boldSystemFontOfSize:size] : [UIFont systemFontOfSize:size];
    l.translatesAutoresizingMaskIntoConstraints = YES;
    return l;
}

- (void)buildUI
{
    CGFloat w = self.bounds.size.width;
    CGFloat y = 12;

    UILabel *title = [self label:@"YGX  iOS" size:16 bold:YES];
    title.frame = CGRectMake(16, y, w - 80, 20);
    [self addSubview:title];
    y += 24;

    UIButton *close = [UIButton buttonWithType:UIButtonTypeSystem];
    close.frame = CGRectMake(w - 44, 10, 34, 26);
    [close setTitle:@"✕" forState:UIControlStateNormal];
    [close setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
    [close addTarget:self action:@selector(handleClose) forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:close];

    self.diagLabel = [self label:@"probe: -" size:10 bold:NO];
    self.diagLabel.textColor = [UIColor colorWithWhite:0.62 alpha:1.0];
    self.diagLabel.numberOfLines = 2;
    self.diagLabel.frame = CGRectMake(16, y, w - 32, 26);
    [self addSubview:self.diagLabel];
    y += 30;

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:
                            CGRectMake(0, y, w, self.bounds.size.height - y - 8)];
    scroll.showsVerticalScrollIndicator = YES;
    [self addSubview:scroll];

    CGFloat sy = 4;
    NSArray *keys = [YGXConfig boolKeys];
    for (NSUInteger i = 0; i < keys.count; i++) {
        NSString *key = keys[i];
        UILabel *l = [self label:[YGXConfig titleForBoolKey:key] size:13 bold:NO];
        l.frame = CGRectMake(16, sy + 6, w - 90, 20);
        [scroll addSubview:l];

        UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(w - 66, sy, 51, 31)];
        sw.transform = CGAffineTransformMakeScale(0.82, 0.82);
        sw.tag = (NSInteger)i;
        [sw addTarget:self action:@selector(handleSwitch:) forControlEvents:UIControlEventValueChanged];
        [scroll addSubview:sw];
        [self.switches addObject:sw];

        sy += 38;
    }

    // 分隔
    UIView *line = [[UIView alloc] initWithFrame:CGRectMake(16, sy + 2, w - 32, 1)];
    line.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.12];
    [scroll addSubview:line];
    sy += 12;

    UILabel *dl = [self label:@"显示 ID（留空 = 不改）" size:12 bold:NO];
    dl.frame = CGRectMake(16, sy, w - 32, 18);
    [scroll addSubview:dl];
    sy += 22;

    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(16, sy, w - 32, 32)];
    tf.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.08];
    tf.textColor = [UIColor whiteColor];
    tf.font = [UIFont systemFontOfSize:13];
    tf.layer.cornerRadius = 6;
    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 8, 32)];
    tf.leftViewMode = UITextFieldViewModeAlways;
    tf.text = [[YGXConfig shared] stringForKey:@"display_id"];
    tf.placeholder = @"例如 12345678";
    tf.tag = 9001;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    [tf addTarget:self action:@selector(handleTextEditEnd:)
        forControlEvents:UIControlEventEditingDidEnd];
    [scroll addSubview:tf];
    sy += 42;

    UIButton *reload = [UIButton buttonWithType:UIButtonTypeSystem];
    reload.frame = CGRectMake(16, sy, (w - 44) / 2, 34);
    [reload setTitle:@"重载配置" forState:UIControlStateNormal];
    [reload setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    reload.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.12];
    reload.layer.cornerRadius = 7;
    [reload addTarget:self action:@selector(handleReload) forControlEvents:UIControlEventTouchUpInside];
    [scroll addSubview:reload];

    UIButton *resend = [UIButton buttonWithType:UIButtonTypeSystem];
    resend.frame = CGRectMake(28 + (w - 44) / 2, sy, (w - 44) / 2, 34);
    [resend setTitle:@"重发钩子" forState:UIControlStateNormal];
    [resend setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    resend.backgroundColor = [UIColor colorWithRed:0.20 green:0.45 blue:0.85 alpha:0.85];
    resend.layer.cornerRadius = 7;
    [resend addTarget:self action:@selector(handleResend) forControlEvents:UIControlEventTouchUpInside];
    [scroll addSubview:resend];
    sy += 46;

    scroll.contentSize = CGSizeMake(w, sy + 10);

    [self refreshFromConfig];
}

- (void)refreshFromConfig
{
    YGXConfig *c = [YGXConfig shared];
    NSArray *keys = [YGXConfig boolKeys];
    for (NSUInteger i = 0; i < self.switches.count && i < keys.count; i++) {
        self.switches[i].on = [c boolForKey:keys[i]];
    }
    UITextField *tf = (UITextField *)[self viewWithTag:9001];
    if ([tf isKindOfClass:[UITextField class]]) {
        tf.text = [c stringForKey:@"display_id"];
    }
}

- (void)handleSwitch:(UISwitch *)sw
{
    NSArray *keys = [YGXConfig boolKeys];
    if (sw.tag < 0 || sw.tag >= (NSInteger)keys.count) return;
    NSString *key = keys[(NSUInteger)sw.tag];
    [[YGXConfig shared] setBool:sw.isOn forKey:key];
    YGXLog(@"config %@ = %@", key, sw.isOn ? @"on" : @"off");
}

- (void)handleTextEditEnd:(UITextField *)tf
{
    [[YGXConfig shared] setString:tf.text ?: @"" forKey:@"display_id"];
    YGXLog(@"config display_id = %@", tf.text);
}

- (void)handleReload
{
    [[YGXConfig shared] reload];
    [self refreshFromConfig];
    YGXLog(@"config reloaded");
}

- (void)handleResend
{
    extern void YGXPushHooks(void);
    YGXPushHooks();
    YGXLog(@"hooks re-pushed");
}

- (void)handleClose
{
    if (self.onClose) self.onClose();
}

@end

#pragma mark - 控制器

@interface YGXOverlayController : NSObject
@property (nonatomic, strong) YGXPassWindow *window;
@property (nonatomic, strong) YGXFloatButton *button;
@property (nonatomic, strong) YGXPanelView *panel;
@property (nonatomic, assign) BOOL panelOpen;
@property (nonatomic, assign) CGPoint dragStart;
@end

@interface YGXOverlayController ()
- (void)build;
- (void)togglePanel;
- (void)handlePan:(UIPanGestureRecognizer *)g;
@end

static YGXOverlayController *gCtl = nil;

@implementation YGXOverlayController

- (void)build
{
    CGRect screen = [UIScreen mainScreen].bounds;

    self.window = [[YGXPassWindow alloc] initWithFrame:screen];
    self.window.windowLevel = UIWindowLevelAlert + 20;
    self.window.backgroundColor = [UIColor clearColor];

    if (@available(iOS 13.0, *)) {
        // iOS 13+ 一个没有 windowScene 的 UIWindow 根本不会显示，
        // 所以三级兜底把它绑到当前活跃场景上。
        UIWindowScene *target = nil;
        for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]] &&
                s.activationState == UISceneActivationStateForegroundActive) {
                target = (UIWindowScene *)s;
                break;
            }
        }
        if (!target) {
            for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
                if ([s isKindOfClass:[UIWindowScene class]]) {
                    target = (UIWindowScene *)s;
                    break;
                }
            }
        }
        if (!target) {
            for (UIWindow *w in [UIApplication sharedApplication].windows) {
                if (w.windowScene) { target = w.windowScene; break; }
            }
        }
        if (target) self.window.windowScene = target;
        else YGXLog(@"overlay: 没找到 UIWindowScene，悬浮窗可能不显示");
    }

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.window.rootViewController = vc;

    // 悬浮按钮
    CGFloat bw = 46;
    self.button = [[YGXFloatButton alloc] initWithFrame:
                   CGRectMake(screen.size.width - bw - 14,
                              screen.size.height * 0.42, bw, bw)];
    [self.button addTarget:self action:@selector(togglePanel)
          forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc]
                                   initWithTarget:self action:@selector(handlePan:)];
    [self.button addGestureRecognizer:pan];
    [vc.view addSubview:self.button];

    // 面板
    CGFloat pw = MIN(320, screen.size.width - 40);
    CGFloat ph = MIN(430, screen.size.height - 120);
    self.panel = [[YGXPanelView alloc] initWithFrame:
                  CGRectMake((screen.size.width - pw) / 2,
                             (screen.size.height - ph) / 2, pw, ph)];
    __weak typeof(self) weakSelf = self;
    self.panel.onClose = ^{ [weakSelf togglePanel]; };
    self.panel.hidden = YES;
    [vc.view addSubview:self.panel];

    self.window.hidden = NO;
}

- (void)togglePanel
{
    self.panelOpen = !self.panelOpen;
    self.panel.hidden = !self.panelOpen;
    if (self.panelOpen) {
        [self.panel refreshFromConfig];
        [self.window.rootViewController.view bringSubviewToFront:self.panel];
    }
}

- (void)handlePan:(UIPanGestureRecognizer *)g
{
    CGPoint t = [g translationInView:self.window];
    if (g.state == UIGestureRecognizerStateBegan) {
        self.dragStart = self.button.center;
    } else if (g.state == UIGestureRecognizerStateChanged) {
        CGPoint c = CGPointMake(self.dragStart.x + t.x, self.dragStart.y + t.y);
        CGRect b = self.window.bounds;
        CGFloat r = self.button.bounds.size.width / 2;
        c.x = MAX(r + 4, MIN(b.size.width - r - 4, c.x));
        c.y = MAX(r + 30, MIN(b.size.height - r - 4, c.y));
        self.button.center = c;
    }
}

@end

#pragma mark - 对外

@implementation YGXOverlay

+ (void)install
{
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ [self install]; });
        return;
    }
    if (gCtl) {
        gCtl.window.hidden = NO;
        return;
    }
    gCtl = [[YGXOverlayController alloc] init];
    [gCtl build];
    YGXLog(@"overlay installed");
    YGXSetStatus(@"overlay", @YES);
}

+ (void)setDiagnostic:(NSString *)text
{
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gCtl && gCtl.panel) {
            gCtl.panel.diagLabel.text = text ?: @"probe: -";
        }
    });
}

@end
