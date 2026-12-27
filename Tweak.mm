#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <sys/sysctl.h>
#import <string.h>
#include "fishhook/fishhook.h"

typedef struct __SecTask *SecTaskRef;
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);

// ═════════ helpers ═════════

static uint32_t hash32(const char *s) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; s[i]; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static NSString *hexStr(uint32_t n, int len) {
    NSMutableString *s = [NSMutableString stringWithCapacity:len];
    for (int i = len - 1; i >= 0; i--) {
        unsigned int nib = (n >> (i * 4)) & 0xF;
        [s appendFormat:@"%X", nib];
    }
    return s;
}

static NSString *makeUDID(NSString *prefix, NSString *seed) {
    uint32_t h1 = hash32([[seed stringByAppendingString:@"u1"] UTF8String]);
    uint32_t h2 = hash32([[seed stringByAppendingString:@"u2"] UTF8String]);
    return [NSString stringWithFormat:@"%@-%@%@", prefix, hexStr(h1, 8), hexStr(h2, 8)];
}

static NSString *makeSerial(NSString *seed) {
    const char *chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    uint32_t x = hash32([[seed stringByAppendingString:@"ser"] UTF8String]);
    NSMutableString *s = [NSMutableString string];
    for (int i = 0; i < 10; i++) {
        [s appendFormat:@"%c", chars[x & 0x1F]];
        x = x * 1103515245u + 12345u;
    }
    return s;
}

static NSString *makeMLB(NSString *seed) {
    const char *chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    uint32_t x = hash32([[seed stringByAppendingString:@"mlb"] UTF8String]);
    NSMutableString *s = [NSMutableString string];
    for (int i = 0; i < 17; i++) {
        [s appendFormat:@"%c", chars[x & 0x1F]];
        x = x * 1103515245u + 12345u;
    }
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
    NSString *variant = variants[h3 & 3];
    return [NSString stringWithFormat:@"%@-%@-4%@-%@%@-%@%@",
        hexStr(h1, 8), hexStr(h2, 4), hexStr(h2 >> 4, 3),
        variant, hexStr(h3 >> 4, 3), hexStr(h4, 8), hexStr(h5, 4)];
}

// ═════════ globals ═════════

static NSString *gSeed, *gUDID, *gSerial, *gMLB, *gIDFV, *gWifiMAC, *gBleMAC;
static NSMutableString *gVCLog = nil;

// ═════════ originals ═════════

static CFStringRef (*orig_MGGetStringAnswer)(CFStringRef) = NULL;
static int (*orig_csops)(pid_t, uint32_t, void *, size_t) = NULL;
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *) = NULL;
static const char *(*orig_dyld_get_image_name)(uint32_t) = NULL;
static CFTypeRef (*orig_SecTaskCopyValueForEntitlement)(SecTaskRef, CFStringRef, CFErrorRef *) = NULL;

// ═════════ hooks ═════════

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
        *p &= ~0x10000000u;
        *p &= ~0x100u;
        *p &= ~0x10u;
    }
    return r;
}

static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && oldp && oldlenp && oldlenp[0] > 0x24) {
        if (name[0] == 1 && name[1] == 1) {
            uint32_t *p = (uint32_t *)((uint8_t *)oldp + 0x20);
            *p &= ~0x00080000u;
        }
    }
    return r;
}

static OSStatus my_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    if (query) {
        NSDictionary *q = (__bridge NSDictionary *)query;
        NSArray *keys = @[@"agrp", @"svce", @"acct"];
        for (NSString *k in keys) {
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
    if (p && (strstr(p, "frida") || strstr(p, "gadget") || strstr(p, "substrate"))) {
        return "/usr/lib/libSystem.B.dylib";
    }
    return p;
}

// ═════════ entitlements spoof ═════════

static CFTypeRef my_SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error) {
    if (entitlement) {
        NSString *e = (__bridge NSString *)entitlement;
        if ([e isEqualToString:@"get-task-allow"])
            return (__bridge_retained CFTypeRef)@NO;
        if ([e isEqualToString:@"application-identifier"])
            return (__bridge_retained CFTypeRef)@"3MY7A92V5W.com.toyopagroup.picaboo";
        if ([e isEqualToString:@"com.apple.developer.team-identifier"])
            return (__bridge_retained CFTypeRef)@"3MY7A92V5W";
        if ([e isEqualToString:@"keychain-access-groups"])
            return (__bridge_retained CFTypeRef)@[@"3MY7A92V5W.com.toyopagroup.picaboo"];
        if ([e isEqualToString:@"aps-environment"])
            return (__bridge_retained CFTypeRef)@"production";
        if ([e isEqualToString:@"com.apple.developer.devicecheck.appattest-environment"])
            return (__bridge_retained CFTypeRef)@"production";
    }
    return orig_SecTaskCopyValueForEntitlement(task, entitlement, error);
}

// ═════════ UIDevice ═════════

static NSUUID *fake_idfv(id self, SEL _cmd) {
    return [[NSUUID alloc] initWithUUIDString:gIDFV];
}
static NSString *fake_name(id self, SEL _cmd) { return @"iPhone"; }
static NSString *fake_model(id self, SEL _cmd) { return @"iPhone"; }

// ═════════ App Attest bypass ═════════

static void init_appattest(void) {
    Class dcService = objc_getClass("DCAppAttestService");
    if (dcService) {
        Method isSup = class_getInstanceMethod(dcService, @selector(isSupported));
        if (isSup) {
            method_setImplementation(isSup, imp_implementationWithBlock(^BOOL(id self) {
                return YES;
            }));
        }

        Method genKey = class_getInstanceMethod(dcService, @selector(generateKeyWithCompletionHandler:));
        if (genKey) {
            method_setImplementation(genKey, imp_implementationWithBlock(^(id self, void (^completion)(NSString *, NSError *)) {
                if (completion) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        completion(@"c2FtcGxlLWtleS1pZAAAAA==", nil);
                    });
                }
            }));
        }

        Method attest = class_getInstanceMethod(dcService, @selector(attestKey:clientDataHash:completionHandler:));
        if (attest) {
            method_setImplementation(attest, imp_implementationWithBlock(^(id self, NSString *keyId, NSData *hash, void (^completion)(NSData *, NSError *)) {
                if (completion) {
                    uint8_t buf[256];
                    for (int i = 0; i < 256; i++) buf[i] = (uint8_t)(i ^ 0xA5);
                    NSData *fake = [NSData dataWithBytes:buf length:256];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        completion(fake, nil);
                    });
                }
            }));
        }

        Method assertion = class_getInstanceMethod(dcService, @selector(generateAssertion:clientDataHash:completionHandler:));
        if (assertion) {
            method_setImplementation(assertion, imp_implementationWithBlock(^(id self, NSString *keyId, NSData *hash, void (^completion)(NSData *, NSError *)) {
                if (completion) {
                    uint8_t buf[128];
                    for (int i = 0; i < 128; i++) buf[i] = (uint8_t)((i * 7) ^ 0x5A);
                    NSData *fake = [NSData dataWithBytes:buf length:128];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        completion(fake, nil);
                    });
                }
            }));
        }
    }

    Class dcDevice = objc_getClass("DCDevice");
    if (dcDevice) {
        Method genTok = class_getInstanceMethod(dcDevice, @selector(generateTokenWithCompletionHandler:));
        if (genTok) {
            method_setImplementation(genTok, imp_implementationWithBlock(^(id self, void (^completion)(NSData *, NSError *)) {
                if (completion) {
                    uint8_t buf[32];
                    for (int i = 0; i < 32; i++) buf[i] = (uint8_t)(i * 3 + 0x11);
                    NSData *fake = [NSData dataWithBytes:buf length:32];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        completion(fake, nil);
                    });
                }
            }));
        }
    }
}

// ═════════ VC Logger & Zero Dumper ═════════

static void hook_vc_present(void) {
    Class vcClass = objc_getClass("UIViewController");
    if (!vcClass) return;
    Method m = class_getInstanceMethod(vcClass, @selector(presentViewController:animated:completion:));
    if (!m) return;
    IMP orig = method_getImplementation(m);
    method_setImplementation(m, imp_implementationWithBlock(^(id self, UIViewController *vc, BOOL animated, void (^completion)(void)) {
        @try {
            const char *selfName = object_getClassName(self);
            const char *vcName = object_getClassName(vc);
            if (gVCLog) {
                [gVCLog appendFormat:@"PRESENT: %s -> %s\n", selfName, vcName];
                [[UIPasteboard generalPasteboard] setString:gVCLog];
            }
        } @catch (NSException *e) {}
        ((void(*)(id, SEL, UIViewController*, BOOL, void(^)(void)))orig)(self, @selector(presentViewController:animated:completion:), vc, animated, completion);
    }));
}

static void hook_vc_appear(void) {
    Class vcClass = objc_getClass("UIViewController");
    if (!vcClass) return;
    Method m = class_getInstanceMethod(vcClass, @selector(viewDidAppear:));
    if (!m) return;
    IMP orig = method_getImplementation(m);
    method_setImplementation(m, imp_implementationWithBlock(^(id self, BOOL animated) {
        @try {
            const char *selfName = object_getClassName(self);
            if (gVCLog) {
                [gVCLog appendFormat:@"APPEAR: %s\n", selfName];
                [[UIPasteboard generalPasteboard] setString:gVCLog];
            }
        } @catch (NSException *e) {}
        ((void(*)(id, SEL, BOOL))orig)(self, @selector(viewDidAppear:), animated);
    }));
}

static void dumpZeroClasses(void) {
    NSMutableString *out = [NSMutableString stringWithString:gVCLog ?: @""];
    [out appendString:@"\n=== EXTENSIONOVA CLASSES ===\n"];
    int numClasses = objc_getClassList(NULL, 0);
    if (numClasses <= 0) return;
    Class *classes = (Class *)malloc(sizeof(Class) * numClasses);
    numClasses = objc_getClassList(classes, numClasses);
    NSArray *kws = @[@"zero", @"zr", @"sl", @"activ", @"pledge", @"licen", @"prem", @"paid", @"sub", @"login", @"auth", @"code", @"pay", @"lock", @"unlock", @"gate", @"verify", @"trial", @"vip", @"pro", @"private", @"legacy", @"alert", @"sheet", @"window", @"controller", @"vc"];

    for (int i = 0; i < numClasses; i++) {
        Class cls = classes[i];
        const char *cname = class_getName(cls);
        if (!cname) continue;
        NSString *name = [NSString stringWithUTF8String:cname];
        Dl_info info;
        BOOL inExt = NO;
        if (dladdr((__bridge void *)cls, &info) && info.dli_fname) {
            NSString *fname = [NSString stringWithUTF8String:info.dli_fname];
            if ([fname containsString:@"ExtensionOVA"]) inExt = YES;
        }
        if (!inExt) continue;

        NSString *lower = [name lowercaseString];
        BOOL match = NO;
        for (NSString *kw in kws) {
            if ([lower containsString:kw]) { match = YES; break; }
        }
        if (!match) continue;

        [out appendFormat:@"C: %@\n", name];
        unsigned int count = 0;
        Method *methods = class_copyMethodList(cls, &count);
        for (unsigned int j = 0; j < count && j < 50; j++) {
            [out appendFormat:@"  - %s\n", sel_getName(method_getName(methods[j]))];
        }
        free(methods);

        Class meta = object_getClass(cls);
        if (meta) {
            methods = class_copyMethodList(meta, &count);
            for (unsigned int j = 0; j < count && j < 30; j++) {
                [out appendFormat:@"  + %s\n", sel_getName(method_getName(methods[j]))];
            }
            free(methods);
        }
        if (out.length > 180000) break;
    }
    free(classes);
    [[UIPasteboard generalPasteboard] setString:out];
}

// ═════════ constructor ═════════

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
        if (ans) {
            realUDID = [(__bridge NSString *)ans copy];
            CFRelease(ans);
        }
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
        m = class_getInstanceMethod(UIDeviceClass, @selector(identifierForVendor));
        if (m) method_setImplementation(m, (IMP)fake_idfv);
        m = class_getInstanceMethod(UIDeviceClass, @selector(name));
        if (m) method_setImplementation(m, (IMP)fake_name);
        m = class_getInstanceMethod(UIDeviceClass, @selector(model));
        if (m) method_setImplementation(m, (IMP)fake_model);
    }

    init_appattest();
    hook_vc_present();
    hook_vc_appear();

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ dumpZeroClasses(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ dumpZeroClasses(); });
}
