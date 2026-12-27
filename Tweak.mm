#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <sys/sysctl.h>
#import <string.h>
#include "fishhook/fishhook.h"

typedef struct __SecTask *SecTaskRef;
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);

static uint32_t hash32(const char *s) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; s[i]; i++) { h ^= (uint8_t)s[i]; h *= 16777619u; }
    return h;
}
static NSString *hexStr(uint32_t n, int len) {
    NSMutableString *s = [NSMutableString stringWithCapacity:len];
    for (int i = len - 1; i >= 0; i--) [s appendFormat:@"%X", (n >> (i * 4)) & 0xF];
    return s;
}
static NSString *makeUDID(NSString *prefix, NSString *seed) {
    return [NSString stringWithFormat:@"%@-%@%@", prefix,
        hexStr(hash32([[seed stringByAppendingString:@"u1"] UTF8String]), 8),
        hexStr(hash32([[seed stringByAppendingString:@"u2"] UTF8String]), 8)];
}
static NSString *makeSerial(NSString *seed) {
    const char *chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    uint32_t x = hash32([[seed stringByAppendingString:@"ser"] UTF8String]);
    NSMutableString *s = [NSMutableString string];
    for (int i = 0; i < 10; i++) { [s appendFormat:@"%c", chars[x & 0x1F]]; x = x * 1103515245u + 12345u; }
    return s;
}
static NSString *makeMLB(NSString *seed) {
    const char *chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    uint32_t x = hash32([[seed stringByAppendingString:@"mlb"] UTF8String]);
    NSMutableString *s = [NSMutableString string];
    for (int i = 0; i < 17; i++) { [s appendFormat:@"%c", chars[x & 0x1F]]; x = x * 1103515245u + 12345u; }
    return s;
}
static NSString *makeMAC(NSString *seed, NSString *tag) {
    NSArray *ouis = @[@"A4:D1:8C", @"F0:B4:79", @"AC:61:EA", @"00:1E:C2", @"3C:15:C2"];
    NSString *s = [seed stringByAppendingString:tag];
    NSString *oui = ouis[hash32([[s stringByAppendingString:@"oui"] UTF8String]) % ouis.count];
    uint32_t h = hash32([s UTF8String]);
    return [NSString stringWithFormat:@"%@:%02X:%02X:%02X", oui, h & 0xFF, (h >> 8) & 0xFF, (h >> 16) & 0xFF];
}
static NSString *makeIDFV(NSString *seed) {
    uint32_t h1 = hash32([[seed stringByAppendingString:@"v1"] UTF8String]);
    uint32_t h2 = hash32([[seed stringByAppendingString:@"v2"] UTF8String]);
    uint32_t h3 = hash32([[seed stringByAppendingString:@"v3"] UTF8String]);
    uint32_t h4 = hash32([[seed stringByAppendingString:@"v4"] UTF8String]);
    uint32_t h5 = hash32([[seed stringByAppendingString:@"v5"] UTF8String]);
    NSArray *variants = @[@"8", @"9", @"A", @"B"];
    return [NSString stringWithFormat:@"%@-%@-4%@-%@%@-%@%@",
        hexStr(h1, 8), hexStr(h2, 4), hexStr(h2 >> 4, 3),
        variants[h3 & 3], hexStr(h3 >> 4, 3), hexStr(h4, 8), hexStr(h5, 4)];
}

static NSString *gSeed, *gUDID, *gSerial, *gMLB, *gIDFV, *gWifiMAC, *gBleMAC;
static CFAbsoluteTime gBlockUntil = 0;

static CFStringRef (*orig_MGGetStringAnswer)(CFStringRef) = NULL;
static int (*orig_csops)(pid_t, uint32_t, void *, size_t) = NULL;
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *) = NULL;
static const char *(*orig_dyld_get_image_name)(uint32_t) = NULL;
static CFTypeRef (*orig_SecTaskCopyValueForEntitlement)(SecTaskRef, CFStringRef, CFErrorRef *) = NULL;

static CFStringRef my_MGGetStringAnswer(CFStringRef key) {
    if (key) {
        NSString *k = (__bridge NSString *)key;
        if ([k isEqualToString:@"UniqueDeviceID"])  return (__bridge CFStringRef)gUDID;
        if ([k isEqualToString:@"SerialNumber"])    return (__bridge CFStringRef)gSerial;
        if ([k isEqualToString:@"MLBSerialNumber"]) return (__bridge CFStringRef)gMLB;
        if ([k isEqualToString:@"WifiAddress"])     return (__bridge CFStringRef)gWifiMAC;
        if ([k isEqualToString:@"BluetoothAddress"])return (__bridge CFStringRef)gBleMAC;
    }
    return orig_MGGetStringAnswer(key);
}
static int my_csops(pid_t pid, uint32_t ops, void *addr, size_t size) {
    int r = orig_csops(pid, ops, addr, size);
    if (ops == 0 && addr && size >= 4) {
        uint32_t *p = (uint32_t *)addr;
        *p &= ~0x10000000u; *p &= ~0x100u; *p &= ~0x10u;
    }
    return r;
}
static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && oldp && oldlenp && oldlenp[0] > 0x24 && name[0] == 1 && name[1] == 1) {
        uint32_t *p = (uint32_t *)((uint8_t *)oldp + 0x20);
        *p &= ~0x00080000u;
    }
    return r;
}
static OSStatus my_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    if (query) {
        NSDictionary *q = (__bridge NSDictionary *)query;
        for (NSString *k in @[@"agrp", @"svce", @"acct"]) {
            id v = q[k];
            if (v) {
                NSString *s = [[v description] lowercaseString];
                if ([s containsString:@"snapchat"] || [s containsString:@"picaboo"] || [s containsString:@"toyopagroup"]) {
                    if (result) *result = NULL;
                    return errSecItemNotFound;
                }
            }
        }
    }
    return orig_SecItemCopyMatching(query, result);
}
static const char *my_dyld_get_image_name(uint32_t idx) {
    const char *p = orig_dyld_get_image_name(idx);
    if (p && (strstr(p, "frida") || strstr(p, "gadget") || strstr(p, "substrate"))) return "/usr/lib/libSystem.B.dylib";
    return p;
}
static CFTypeRef my_SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error) {
    if (entitlement) {
        NSString *e = (__bridge NSString *)entitlement;
        if ([e isEqualToString:@"get-task-allow"]) return (__bridge_retained CFTypeRef)@NO;
        if ([e isEqualToString:@"application-identifier"]) return (__bridge_retained CFTypeRef)@"3MY7A92V5W.com.toyopagroup.picaboo";
        if ([e isEqualToString:@"com.apple.developer.team-identifier"]) return (__bridge_retained CFTypeRef)@"3MY7A92V5W";
        if ([e isEqualToString:@"keychain-access-groups"]) return (__bridge_retained CFTypeRef)@[@"3MY7A92V5W.com.toyopagroup.picaboo"];
        if ([e isEqualToString:@"aps-environment"]) return (__bridge_retained CFTypeRef)@"production";
        if ([e isEqualToString:@"com.apple.developer.devicecheck.appattest-environment"]) return (__bridge_retained CFTypeRef)@"production";
    }
    return orig_SecTaskCopyValueForEntitlement(task, entitlement, error);
}

static NSUUID *fake_idfv(id self, SEL _cmd) { return [[NSUUID alloc] initWithUUIDString:gIDFV]; }
static NSString *fake_name(id self, SEL _cmd) { return @"iPhone"; }
static NSString *fake_model(id self, SEL _cmd) { return @"iPhone"; }

static void init_appattest(void) {
    Class dcService = objc_getClass("DCAppAttestService");
    if (dcService) {
        Method m = class_getInstanceMethod(dcService, @selector(isSupported));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^BOOL(id self){ return YES; }));
        m = class_getInstanceMethod(dcService, @selector(generateKeyWithCompletionHandler:));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^(id self, void (^cb)(NSString*, NSError*)){
            if (cb) dispatch_async(dispatch_get_main_queue(), ^{ cb(@"c2FtcGxlLWtleS1pZAAAAA==", nil); });
        }));
        m = class_getInstanceMethod(dcService, @selector(attestKey:clientDataHash:completionHandler:));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^(id self, NSString *k, NSData *h, void (^cb)(NSData*, NSError*)){
            if (cb) { uint8_t b[256]; for(int i=0;i<256;i++) b[i]=(uint8_t)(i^0xA5);
                NSData *d=[NSData dataWithBytes:b length:256];
                dispatch_async(dispatch_get_main_queue(), ^{ cb(d, nil); }); }
        }));
        m = class_getInstanceMethod(dcService, @selector(generateAssertion:clientDataHash:completionHandler:));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^(id self, NSString *k, NSData *h, void (^cb)(NSData*, NSError*)){
            if (cb) { uint8_t b[128]; for(int i=0;i<128;i++) b[i]=(uint8_t)((i*7)^0x5A);
                NSData *d=[NSData dataWithBytes:b length:128];
                dispatch_async(dispatch_get_main_queue(), ^{ cb(d, nil); }); }
        }));
    }
    Class dcDevice = objc_getClass("DCDevice");
    if (dcDevice) {
        Method m = class_getInstanceMethod(dcDevice, @selector(generateTokenWithCompletionHandler:));
        if (m) method_setImplementation(m, imp_implementationWithBlock(^(id self, void (^cb)(NSData*, NSError*)){
            if (cb) { uint8_t b[32]; for(int i=0;i<32;i++) b[i]=(uint8_t)(i*3+0x11);
                NSData *d=[NSData dataWithBytes:b length:32];
                dispatch_async(dispatch_get_main_queue(), ^{ cb(d, nil); }); }
        }));
    }
}

// ═════════ Detection ═════════

static NSString *extractTextFromView(UIView *v) {
    if (!v) return nil;
    NSMutableString *buf = nil;
    if ([v isKindOfClass:[UILabel class]]) {
        UILabel *l = (UILabel *)v;
        buf = [NSMutableString string];
        if (l.text.length) [buf appendString:l.text];
        if (l.attributedText.length) [buf appendString:l.attributedText.string];
    } else if ([v isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)v;
        buf = [NSMutableString string];
        if (tf.placeholder.length) [buf appendString:tf.placeholder];
        if (tf.attributedPlaceholder.length) [buf appendString:tf.attributedPlaceholder.string];
        if (tf.text.length) [buf appendString:tf.text];
    } else if ([v isKindOfClass:[UIButton class]]) {
        UIButton *b = (UIButton *)v;
        buf = [NSMutableString string];
        NSString *t = [b titleForState:UIControlStateNormal];
        if (t.length) [buf appendString:t];
        if (b.titleLabel.text.length) [buf appendString:b.titleLabel.text];
        if (b.titleLabel.attributedText.length) [buf appendString:b.titleLabel.attributedText.string];
    } else if ([v isKindOfClass:[UITextView class]]) {
        UITextView *tv = (UITextView *)v;
        buf = [NSMutableString string];
        if (tv.text.length) [buf appendString:tv.text];
        if (tv.attributedText.length) [buf appendString:tv.attributedText.string];
    } else if ([v isKindOfClass:[UISearchBar class]]) {
        UISearchBar *sb = (UISearchBar *)v;
        buf = [NSMutableString string];
        if (sb.placeholder.length) [buf appendString:sb.placeholder];
        if (sb.text.length) [buf appendString:sb.text];
    }
    return buf.length ? buf : nil;
}

static BOOL textIsActivation(NSString *t) {
    if (!t || !t.length) return NO;
    NSString *l = [t lowercaseString];
    return [l containsString:@"activation code"] ||
           [l containsString:@"activtion code"] ||
           [l containsString:@"don't have a code"] ||
           [l containsString:@"dont have a code"] ||
           [l containsString:@"this version is paid"] ||
           [l containsString:@"requires purchasing"] ||
           [l containsString:@"zerosnap"] ||
           [l containsString:@"use of the modified version"];
}

static BOOL viewContainsActivation(UIView *v, int depth) {
    if (!v || depth > 30) return NO;
    NSString *t = extractTextFromView(v);
    if (t && textIsActivation(t)) return YES;
    NSArray<UIView *> *subs = v.subviews;
    for (NSUInteger i = 0; i < subs.count; i++) {
        if (viewContainsActivation(subs[i], depth + 1)) return YES;
    }
    return NO;
}

// ═════════ Killer ═════════

static void hideViewAndAncestors(UIView *v) {
    if (!v) return;
    // ابحث عن VC المسؤول
    UIResponder *r = v.nextResponder;
    UIViewController *vc = nil;
    while (r) {
        if ([r isKindOfClass:[UIViewController class]]) { vc = (UIViewController *)r; break; }
        r = r.nextResponder;
    }

    // 1) اضرب إخفاء كل السلسلة لين الـ window
    UIView *curr = v;
    for (int i = 0; i < 25 && curr; i++) {
        curr.hidden = YES;
        curr.alpha = 0.0;
        curr.userInteractionEnabled = NO;
        curr.clipsToBounds = YES;
        if ([curr isKindOfClass:[UIWindow class]]) break;
        curr = curr.superview;
    }

    // 2) امسح VC إذا معروض كـ modal
    if (vc) {
        UIViewController *presenter = vc.presentingViewController;
        if (presenter && vc == presenter.presentedViewController) {
            [presenter dismissViewControllerAnimated:NO completion:nil];
        }
    }
}

static void scanAndKill(UIView *v, int depth) {
    if (!v || depth > 30) return;
    NSString *t = extractTextFromView(v);
    if (t && textIsActivation(t)) {
        hideViewAndAncestors(v);
        return;
    }
    NSArray<UIView *> *subs = v.subviews;
    for (NSUInteger i = 0; i < subs.count; i++) {
        scanAndKill(subs[i], depth + 1);
    }
}

static void killActivationOverlays(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIApplication *app = [UIApplication sharedApplication];
        NSArray<UIWindow *> *wins = app.windows;

        // ضرب الشيتات المضافة كـ subview للـ window
        for (UIWindow *w in wins) {
            scanAndKill(w, 0);
        }

        // اضرب الـ presented VCs اللي فيها تفعيل
        for (UIWindow *w in wins) {
            UIViewController *root = w.rootViewController;
            if (!root) continue;
            UIViewController *presented = root.presentedViewController;
            while (presented) {
                if (presented.view && viewContainsActivation(presented.view, 0)) {
                    [presented.presentingViewController dismissViewControllerAnimated:NO completion:nil];
                    break;
                }
                presented = presented.presentedViewController;
            }
        }

        // خلّي الـ window الرئيسي هو الأمام
        UIWindow *mainWin = nil;
        for (UIWindow *w in wins) {
            if (w.isKeyWindow) { mainWin = w; break; }
        }
        if (!mainWin && wins.count > 0) mainWin = wins.firstObject;
        if (mainWin) {
            mainWin.hidden = NO;
            [mainWin makeKeyAndVisible];
        }
    });
}

// ═════════ Hooks ═════════

static BOOL shouldBlockPresentedVC(UIViewController *vc) {
    if (!vc) return NO;
    const char *name = object_getClassName(vc);
    if (!name) return NO;
    NSString *s = [NSString stringWithUTF8String:name];
    if ([s isEqualToString:@"SIGAlertDialog"]) return YES;
    if ([s containsString:@"ZeroSnap"] || [s containsString:@"Activation"] || [s containsString:@"Pledge"]) return YES;
    return NO;
}

static void hook_vc(void) {
    Class vcClass = objc_getClass("UIViewController");
    if (!vcClass) return;

    // presentViewController:
    Method mp = class_getInstanceMethod(vcClass, @selector(presentViewController:animated:completion:));
    if (mp) {
        IMP orig = method_getImplementation(mp);
        method_setImplementation(mp, imp_implementationWithBlock(^(id self, UIViewController *vc, BOOL animated, void (^completion)(void)) {
            if (!vc) {
                ((void(*)(id,SEL,UIViewController*,BOOL,void(^)(void)))orig)(self,@selector(presentViewController:animated:completion:),vc,animated,completion);
                return;
            }
            if (shouldBlockPresentedVC(vc)) {
                gBlockUntil = CFAbsoluteTimeGetCurrent() + 30.0;
                dispatch_async(dispatch_get_main_queue(), ^{ killActivationOverlays(); });
                if (completion) completion();
                return;
            }
            // فحص محتوى الـ VC إذا في كولداون
            if (CFAbsoluteTimeGetCurrent() < gBlockUntil && vc.view && viewContainsActivation(vc.view, 0)) {
                if (completion) completion();
                return;
            }
            ((void(*)(id,SEL,UIViewController*,BOOL,void(^)(void)))orig)(self,@selector(presentViewController:animated:completion:),vc,animated,completion);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ killActivationOverlays(); });
        }));
    }

    // viewDidAppear:
    Method ma = class_getInstanceMethod(vcClass, @selector(viewDidAppear:));
    if (ma) {
        IMP orig = method_getImplementation(ma);
        method_setImplementation(ma, imp_implementationWithBlock(^(id self, BOOL animated) {
            ((void(*)(id,SEL,BOOL))orig)(self,@selector(viewDidAppear:),animated);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ killActivationOverlays(); });
        }));
    }

    // viewWillLayoutSubviews:
    Method ml = class_getInstanceMethod(vcClass, @selector(viewWillLayoutSubviews));
    if (ml) {
        IMP orig = method_getImplementation(ml);
        method_setImplementation(ml, imp_implementationWithBlock(^(id self) {
            ((void(*)(id,SEL))orig)(self,@selector(viewWillLayoutSubviews));
            if (CFAbsoluteTimeGetCurrent() < gBlockUntil + 1.0) {
                dispatch_async(dispatch_get_main_queue(), ^{ killActivationOverlays(); });
            }
        }));
    }
}

static void hook_addSubview(void) {
    Class UIViewClass = objc_getClass("UIView");
    if (!UIViewClass) return;

    // addSubview:
    Method m = class_getInstanceMethod(UIViewClass, @selector(addSubview:));
    if (m) {
        IMP orig = method_getImplementation(m);
        method_setImplementation(m, imp_implementationWithBlock(^(UIView *self, UIView *sub) {
            if (sub && CFAbsoluteTimeGetCurrent() < gBlockUntil && viewContainsActivation(sub, 0)) {
                // احظر الإضافة
                return;
            }
            ((void(*)(id,SEL,UIView*))orig)(self, @selector(addSubview:), sub);
            if (sub && CFAbsoluteTimeGetCurrent() < gBlockUntil + 1.0) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ killActivationOverlays(); });
            }
        }));
    }

    // insertSubview:atIndex:
    Method m2 = class_getInstanceMethod(UIViewClass, @selector(insertSubview:atIndex:));
    if (m2) {
        IMP orig = method_getImplementation(m2);
        method_setImplementation(m2, imp_implementationWithBlock(^(UIView *self, UIView *sub, NSInteger idx) {
            if (sub && CFAbsoluteTimeGetCurrent() < gBlockUntil && viewContainsActivation(sub, 0)) {
                return;
            }
            ((void(*)(id,SEL,UIView*,NSInteger))orig)(self, @selector(insertSubview:atIndex:), sub, idx);
        }));
    }
}

// ═════════ constructor ═════════

__attribute__((constructor))
static void init_spoof(void) {
    dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY | RTLD_GLOBAL);
    dlopen("/System/Library/PrivateFrameworks/MobileGestalt.framework/MobileGestalt", RTLD_LAZY | RTLD_GLOBAL);

    typedef CFStringRef (*MG_t)(CFStringRef);
    MG_t realMG = (MG_t)dlsym(RTLD_DEFAULT, "MGGetStringAnswer");
    NSString *realUDID = @"";
    if (realMG) {
        CFStringRef ans = realMG(CFSTR("UniqueDeviceID"));
        if (ans) { realUDID = [(__bridge NSString *)ans copy]; CFRelease(ans); }
    }
    if (!realUDID.length) realUDID = [[NSUUID UUID] UUIDString];

    NSString *prefix = @"00008110";
    NSRange dash = [realUDID rangeOfString:@"-"];
    if (dash.location != NSNotFound) prefix = [realUDID substringToIndex:dash.location];

    gSeed = [@"spoof:" stringByAppendingString:realUDID];
    gUDID = makeUDID(prefix, gSeed);
    gSerial = makeSerial(gSeed);
    gMLB = makeMLB(gSeed);
    gIDFV = makeIDFV(gSeed);
    gWifiMAC = makeMAC(gSeed, @"wifi");
    gBleMAC = makeMAC(gSeed, @"bt");

    struct rebinding rebinds[] = {
        {"MGGetStringAnswer", (void *)my_MGGetStringAnswer, (void **)&orig_MGGetStringAnswer},
        {"csops", (void *)my_csops, (void **)&orig_csops},
        {"sysctl", (void *)my_sysctl, (void **)&orig_sysctl},
        {"SecItemCopyMatching", (void *)my_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching},
        {"_dyld_get_image_name", (void *)my_dyld_get_image_name, (void **)&orig_dyld_get_image_name},
        {"SecTaskCopyValueForEntitlement", (void *)my_SecTaskCopyValueForEntitlement, (void **)&orig_SecTaskCopyValueForEntitlement},
    };
    rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));

    Class UIDeviceClass = objc_getClass("UIDevice");
    if (UIDeviceClass) {
        Method m;
        m = class_getInstanceMethod(UIDeviceClass, @selector(identifierForVendor)); if (m) method_setImplementation(m, (IMP)fake_idfv);
        m = class_getInstanceMethod(UIDeviceClass, @selector(name)); if (m) method_setImplementation(m, (IMP)fake_name);
        m = class_getInstanceMethod(UIDeviceClass, @selector(model)); if (m) method_setImplementation(m, (IMP)fake_model);
    }

    init_appattest();
    hook_vc();
    hook_addSubview();

    // مسح متكرر
    double delays[] = { 0.4, 0.8, 1.2, 1.8, 2.5, 3.5, 4.5, 6.0, 8.0, 10.0, 12.5, 15.0, 18.0, 22.0, 26.0, 30.0 };
    for (int i = 0; i < sizeof(delays)/sizeof(delays[0]); i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delays[i] * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ killActivationOverlays(); });
    }
}
