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
static NSMutableString *gVCLog = nil;
static BOOL gDumped = NO;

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

static void syncPasteboard(void) {
    if (gVCLog) [[UIPasteboard generalPasteboard] setString:gVCLog];
}

static void dumpZeroClasses(void) {
    if (!gVCLog) gVCLog = [NSMutableString new];
    [gVCLog appendString:@"\n=== DUMP START ===\n"];
    int numClasses = objc_getClassList(NULL, 0);
    if (numClasses <= 0) { syncPasteboard(); return; }
    Class *classes = (Class *)malloc(sizeof(Class) * numClasses);
    numClasses = objc_getClassList(classes, numClasses);
    NSArray *kws = @[@"zero", @"zl", @"zr", @"pledge", @"activ", @"licen", @"prem", @"paid", @"trial", @"unlock", @"gate", @"verify", @"vip"];
    int found = 0;

    for (int i = 0; i < numClasses; i++) {
        Class cls = classes[i];
        const char *cname = class_getName(cls);
        if (!cname) continue;
        NSString *name = [NSString stringWithUTF8String:cname];
        if ([name hasPrefix:@"UI"] || [name hasPrefix:@"NS"] || [name hasPrefix:@"_UI"]) continue;
        NSString *lower = [name lowercaseString];
        BOOL match = NO;
        for (NSString *kw in kws) { if ([lower containsString:kw]) { match = YES; break; } }
        if (!match) continue;
        found++;
        [gVCLog appendFormat:@"C: %@\n", name];
        unsigned int cnt = 0;
        Method *ms = class_copyMethodList(cls, &cnt);
        for (unsigned int j = 0; j < cnt && j < 40; j++)
            [gVCLog appendFormat:@"  - %s\n", sel_getName(method_getName(ms[j]))];
        free(ms);
        Class meta = object_getClass(cls);
        if (meta) {
            ms = class_copyMethodList(meta, &cnt);
            for (unsigned int j = 0; j < cnt && j < 20; j++)
                [gVCLog appendFormat:@"  + %s\n", sel_getName(method_getName(ms[j]))];
            free(ms);
        }
        if (found > 80) break;
    }
    free(classes);
    [gVCLog appendFormat:@"\n=== DUMP END (found %d) ===\n", found];
    gDumped = YES;
    syncPasteboard();
}

static void hook_vc(void) {
    Class vcClass = objc_getClass("UIViewController");
    if (!vcClass) return;
    Method mp = class_getInstanceMethod(vcClass, @selector(presentViewController:animated:completion:));
    if (mp) {
        IMP orig = method_getImplementation(mp);
        method_setImplementation(mp, imp_implementationWithBlock(^(id self, UIViewController *vc, BOOL animated, void (^completion)(void)) {
            if (!gVCLog) gVCLog = [NSMutableString new];
            [gVCLog appendFormat:@"PRESENT: %s -> %s\n", object_getClassName(self), object_getClassName(vc)];
            syncPasteboard();
            ((void(*)(id, SEL, UIViewController*, BOOL, void(^)(void)))orig)(self, @selector(presentViewController:animated:completion:), vc, animated, completion);
        }));
    }
    Method ma = class_getInstanceMethod(vcClass, @selector(viewDidAppear:));
    if (ma) {
        IMP orig = method_getImplementation(ma);
        method_setImplementation(ma, imp_implementationWithBlock(^(id self, BOOL animated) {
            if (!gVCLog) gVCLog = [NSMutableString new];
            [gVCLog appendFormat:@"APPEAR: %s\n", object_getClassName(self)];
            syncPasteboard();
            ((void(*)(id, SEL, BOOL))orig)(self, @selector(viewDidAppear:), animated);
        }));
    }
}

__attribute__((constructor))
static void init_spoof(void) {
    gVCLog = [NSMutableString new];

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

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ dumpZeroClasses(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ dumpZeroClasses(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(7.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ dumpZeroClasses(); });
}
