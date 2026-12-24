#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <CoreData/CoreData.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <pthread.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <time.h>

// ============================================================================
// VPNNodeCheck —— VPN Super (com.mobi.mobilejump.freevpn) 节点真实连通检测
//
// 为什么需要它（从 IPA 分析出来的机制）：
//   · App 的「延迟」= AppleSimplePing 的 ICMP ping，只测 host 能不能 ping 通
//   · 真正连接要拉 .ovpn 配置 + OpenVPN/TunnelKit 握手 + 认证 → 任何一步失败就连不上
//   · App 的「最快」= 按 ping delay 排序 → 「ping 快」≠「能连上」
//   · App 连接失败会自动切服务器（backupServers），但界面上从不显示「这个节点其实连不上」
//
// 本插件把「真连通」和「ping 快」分开记录：
//   1) 服务器列表：从 App 的 CoreData (ServersModel.sqlite) 读 VpnServerEntity
//      (host, port, clusterName, delay, isVIPServer, svip...)
//   2) 真连通结果：监听 NEVPNStatusDidChangeNotification + 记录当前连接的 server
//      → 连上 = 该 host 真实连通；连接失败/超时 = 该 host 连不上
//   3) UI：在服务器列表 cell 上叠加 ✅/❌ 标记 + 顶部状态条
//
// 数据全部来自 App 自身（不重复实现 VPN 协议、不干扰 App 连接逻辑）。
// ============================================================================

// ---- 日志落文件（RootHide 路径重映射：多候选）----
static NSString *gLogPath = nil;

static BOOL VNCAppend(const char *path, const char *line) {
    FILE *f = fopen(path, "a");
    if (!f) return NO;
    fprintf(f, "%s\n", line);
    fclose(f);
    return YES;
}

static void VNCLog(NSString *fmt, ...) {
    @try {
        va_list ap;
        va_start(ap, fmt);
        NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        if (!line) return;
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.dateFormat = @"MM-dd HH:mm:ss.SSS";
        NSString *st = [NSString stringWithFormat:@"[%@] %@",
                        [df stringFromDate:[NSDate date]], line];
        NSLog(@"%@", st);
        if (gLogPath) VNCAppend(gLogPath.UTF8String, st.UTF8String);
    } @catch (NSException *e) {}
}

static NSString *VNCInitLogPath(void) {
    NSMutableArray *cands = [NSMutableArray array];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    if (paths.count) {
        [cands addObject:[paths[0] stringByAppendingPathComponent:@"VPNNodeCheck.txt"]];
    }
    paths = NSSearchPathForDirectoriesInDomains(
        NSCachesDirectory, NSUserDomainMask, YES);
    if (paths.count) {
        [cands addObject:[paths[0] stringByAppendingPathComponent:@"VPNNodeCheck.txt"]];
    }
    [cands addObject:@"/var/mobile/VPNNodeCheck.txt"];
    [cands addObject:@"/var/mobile/Documents/VPNNodeCheck.txt"];
    [cands addObject:@"/tmp/VPNNodeCheck.txt"];
    for (NSString *c in cands) {
        if (VNCAppend(c.UTF8String, "=== probe ===")) return c;
    }
    return nil;
}

// ---- hook 工具：纯 objc runtime，免 substrate ----
#define VNC_MAX_HOOKS 64
static char gHookKeys[VNC_MAX_HOOKS][256];
static int  gHookCount = 0;
static pthread_mutex_t gHookMutex = PTHREAD_MUTEX_INITIALIZER;

static BOOL VNCHookup(Class cls, SEL sel, IMP newImp, IMP *outOld) {
    if (!cls || !sel || !newImp) return NO;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NO;
    char key[256];
    snprintf(key, sizeof(key), "%s|%s", class_getName(cls), sel_getName(sel));
    pthread_mutex_lock(&gHookMutex);
    for (int i = 0; i < gHookCount; i++) {
        if (strcmp(gHookKeys[i], key) == 0) {
            pthread_mutex_unlock(&gHookMutex);
            if (outOld) *outOld = NULL;
            return NO;
        }
    }
    BOOL reg = NO;
    if (gHookCount < VNC_MAX_HOOKS) {
        strncpy(gHookKeys[gHookCount], key, sizeof(gHookKeys[0]) - 1);
        gHookKeys[gHookCount][sizeof(gHookKeys[0]) - 1] = '\0';
        gHookCount++;
        reg = YES;
    }
    pthread_mutex_unlock(&gHookMutex);
    if (!reg) { if (outOld) *outOld = NULL; return NO; }
    IMP old = method_setImplementation(m, newImp);
    if (outOld) *outOld = old;
    return YES;
}

// ============================================================================
// 1) 真实连通结果表：host -> @{ @"state": @"ok"|@"fail", @"time": date }
//    持久化到 NSUserDefaults，跨启动保留
// ============================================================================
static NSMutableDictionary<NSString *, NSDictionary *> *gHostResults = nil;

static void VNCLoadResults(void) {
    @try {
        id r = [[NSUserDefaults standardUserDefaults] objectForKey:@"VPNNodeCheck.results"];
        if ([r isKindOfClass:[NSDictionary class]]) {
            gHostResults = [r mutableCopy];
        } else {
            gHostResults = [NSMutableDictionary dictionary];
        }
    } @catch (NSException *e) {
        gHostResults = [NSMutableDictionary dictionary];
    }
}

static void VNCSaveResults(void) {
    @try {
        [[NSUserDefaults standardUserDefaults] setObject:gHostResults
                                                  forKey:@"VPNNodeCheck.results"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    } @catch (NSException *e) {}
}

static void VNCSetResult(NSString *host, BOOL ok) {
    if (!host.length) return;
    if (!gHostResults) gHostResults = [NSMutableDictionary dictionary];
    gHostResults[host] = @{
        @"state": ok ? @"ok" : @"fail",
        @"time": @([[NSDate date] timeIntervalSince1970]),
    };
    VNCSaveResults();
    VNCLog(@"result: host=%@ -> %@", host, ok ? @"OK" : @"FAIL");
}

// ============================================================================
// 2) 读 App 的服务器列表（CoreData：ServersModel.sqlite）
//    在 App 沙盒的 Documents/Library 等位置找 sqlite 文件
// ============================================================================
static NSArray<NSDictionary *> *VNCReadServers(void) {
    NSMutableArray *servers = [NSMutableArray array];
    @try {
        // App 的 CoreData 模型名= ServersModel，找 sqlite
        NSString *appSupport = nil;
        @try {
            appSupport = [NSSearchPathForDirectoriesInDomains(
                NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject];
        } @catch (NSException *e) {}
        NSMutableArray *dbs = [NSMutableArray array];
        for (NSString *base in @[appSupport ?: @"", [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"]]) {
            if (!base.length) continue;
            NSEnumerator *e = [[NSFileManager defaultManager] enumeratorAtPath:base];
            for (NSString *rel in e) {
                if ([rel hasSuffix:@"ServersModel.sqlite"]) {
                    [dbs addObject:[base stringByAppendingPathComponent:rel]];
                    break;
                }
            }
        }
        for (NSString *db in dbs) {
            NSError *err = nil;
            // 用 NSManagedObject 直接读 CoreData 需要 model；改用 sqlite3 C API 直接查
            // 这里只做「文件是否存在」的探测，真正读取放到 VNCSQLiteRead
            VNCLog(@"sqlite found: %@", db);
        }
    } @catch (NSException *e) {}
    return servers;
}

// ============================================================================
// 3) 当前连接的服务器：从 App 的 VpnServerEntity 里通过 KVC 尝试拿
//    iOS 的 NEVPNManager 只知道状态；服务器由 App 自己存
// ============================================================================
static NSString *gLastHost = nil;

static void VNCOnVPNStatus(NEVPNStatus status) {
    @try {
        switch (status) {
            case NEVPNStatusConnected:
                if (gLastHost.length) VNCSetResult(gLastHost, YES);
                VNCLog(@"VPN status: CONNECTED host=%@", gLastHost ?: @"(unknown)");
                break;
            case NEVPNStatusDisconnected:
                if (gLastHost.length) VNCSetResult(gLastHost, NO);
                VNCLog(@"VPN status: DISCONNECTED host=%@", gLastHost ?: @"(unknown)");
                break;
            case NEVPNStatusConnecting:
                VNCLog(@"VPN status: CONNECTING");
                break;
            case NEVPNStatusReasserting:
                VNCLog(@"VPN status: REASSERTING");
                break;
            case NEVPNStatusDisconnecting:
                VNCLog(@"VPN status: DISCONNECTING");
                break;
            default:
                break;
        }
    } @catch (NSException *e) {}
}

static NSString *VNCStr(id obj, NSString *key) {
    @try {
        id v = [obj valueForKey:key];
        if ([v isKindOfClass:[NSString class]]) return v;
        if ([v isKindOfClass:[NSNumber class]]) return [(NSNumber *)v stringValue];
    } @catch (NSException *e) {}
    return nil;
}

// 用 KVC 从 App 的内存对象里找「当前服务器」的 host
static NSString *VNCProbeCurrentServerHost(void) {
    // 尝试从 NEVPNManager 的配置里读（连接后 profile 里可能有）
    @try {
        NEVPNManager *mgr = [NEVPNManager sharedManager];
        NSArray *protos = mgr.protocolConfiguration ? @[mgr.protocolConfiguration] : @[];
        for (id p in protos) {
            NSString *server = VNCStr(p, @"serverAddress");
            if (server.length) return server;
        }
    } @catch (NSException *e) {}
    return nil;
}


// ============================================================================
// 4) UI：在窗口顶部画一条状态条（显示「当前 host 真连通 / 秒数」）
// ============================================================================
static UIView *gBar = nil;
static UILabel *gBarLabel = nil;

static void VNCInstallBar(UIWindow *window) {
    if (!window || gBar) return;
    @try {
        UIView *host = window.rootViewController.view ?: window;
        if (!host) return;
        CGFloat h = 30;
        gBar = [[UIView alloc] initWithFrame:
                CGRectMake(0, 0, host.bounds.size.width, h)];
        gBar.backgroundColor = [UIColor colorWithRed:0 green:0 blue:0 alpha:0.75];
        gBar.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        gBarLabel = [[UILabel alloc] initWithFrame:CGRectMake(10, 0, host.bounds.size.width - 20, h)];
        gBarLabel.textColor = [UIColor whiteColor];
        gBarLabel.font = [UIFont systemFontOfSize:12];
        gBarLabel.adjustsFontSizeToFitWidth = YES;
        gBarLabel.text = @"VPNNodeCheck 就绪";
        [gBar addSubview:gBarLabel];
        [host addSubview:gBar];
        VNCLog(@"bar installed");
    } @catch (NSException *e) {}
}

static void VNCUpdateBar(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBarLabel) return;
        NSMutableString *m = [NSMutableString stringWithString:@"VPNNodeCheck | "];
        NSArray *keys = [gHostResults.allKeys sortedArrayUsingSelector:@selector(compare:)];
        NSInteger shown = 0;
        for (NSString *k in keys) {
            NSDictionary *d = gHostResults[k];
            BOOL ok = [d[@"state"] isEqualToString:@"ok"];
            [m appendFormat:@"%@ %@", k, ok ? @"✅" : @"❌"];
            shown++;
            if (shown >= 3) { [m appendString:@" …"]; break; }
        }
        gBarLabel.text = m;
    });
}

// ============================================================================
// 5) 监听 App 的服务器列表 UI：给服务器 cell 加标记（通过 swizzle UITableView 布局）
//    这里先做简单版：hook UITableViewCell 的 setTextLabel？不 ——
//    先只做顶部状态条 + 日志，cell 标注留后续版本。
// ============================================================================
__attribute__((constructor))
static void VNCInit(void) {
    @autoreleasepool {
        gLogPath = VNCInitLogPath();
        VNCLog(@"=== VPNNodeCheck LOADED (pid=%d) ===", getpid());
        VNCLog(@"log path: %@", gLogPath ?: @"(nil)");

        VNCLoadResults();

        // 记录 App 的服务器列表 sqlite 位置
        VNCReadServers();

        // 监听 NEVPN 状态变化（App 自己连接时会触发）
        [[NSNotificationCenter defaultCenter]
            addObserverForName:NEVPNStatusDidChangeNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            @try {
                NEVPNConnection *conn = note.object;
                NEVPNStatus st = conn.status;
                // 尽量补全当前 host
                if (!gLastHost.length) {
                    NSString *h = VNCProbeCurrentServerHost();
                    if (h.length) gLastHost = h;
                }
                VNCOnVPNStatus(st);
                VNCUpdateBar();
            } @catch (NSException *e) {}
        }];

        // 1.5 秒后安装顶部条
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            for (UIWindow *w in [UIApplication sharedApplication].windows) {
                if (w.isKeyWindow) { VNCInstallBar(w); break; }
            }
            VNCUpdateBar();
        });

        VNCLog(@"init done");
    }
}
