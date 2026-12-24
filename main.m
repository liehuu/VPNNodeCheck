#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CoreData/CoreData.h>
#import <NetworkExtension/NetworkExtension.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <arpa/inet.h>
#import <netdb.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>

// ============================================================================
// VPNNodeCheck —— VPN Super (com.mobi.mobilejump.freevpn) 节点真实连通检测
//
// 【为什么需要】
//   IPA 分析结论：
//     · App 的「延迟」= AppleSimplePing 的 ICMP ping，只测 host 能不能 ping 通
//     · 真正连接要：拉 .ovpn 配置 + OpenVPN/TunnelKit 握手 + 认证
//       → 任何一步失败就连不上
//     · App 的「最快」= 按 ping delay 排序 → ping 快 ≠ 能连上
//     · App 连不上会自动切服务器，但界面上从不告诉你哪个节点其实连不上
//
// 【本插件做什么】
//   打开 App 后主动对每个节点做 TCP 端口连通测试：
//     · TCP 能建连 → 节点端口开着，很可能能连（✅）
//     · TCP 拒绝/超时 → 该节点连不上（❌）
//   在屏幕顶部浮层显示「可连 / 不可连」结果，与 App 的 ping 延迟对照。
//   TCP 测试比 ICMP ping 更接近真实（ping 只测 host 可达；TCP 测服务端口）。
//
// 【为什么不用 App 内部连接接口】
//   App 用 Swift（非 @objc）方法 + SwiftUI，运行时无法可靠 hook/调用连接服务。
//   TCP 探测是纯 socket 操作，独立可靠，打开 App 即可出结果。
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

// ============================================================================
// 1) 服务器模型 + 读取（CoreData: ServersModel.sqlite, VpnServerEntity）
// ============================================================================
@interface VNCServer : NSObject
@property (nonatomic, copy) NSString *host;
@property (nonatomic, assign) NSInteger port;
@property (nonatomic, copy) NSString *clusterName;
@property (nonatomic, assign) double delay;
@property (nonatomic, assign) BOOL isVIP;
@property (nonatomic, copy) NSString *countryCode;
@property (nonatomic, copy) NSString *aliasName;
@end
@implementation VNCServer
@end

static NSManagedObjectContext *gCtx = nil;

static NSManagedObjectContext *VNCGetContext(void) {
    if (gCtx) return gCtx;
    @try {
        NSBundle *main = [NSBundle mainBundle];
        NSURL *modelURL = [main URLForResource:@"ServersModel" withExtension:@"momd"];
        if (!modelURL) {
            modelURL = [main URLForResource:@"ServersModel" withExtension:@"mom"];
        }
        NSManagedObjectModel *model =
            modelURL ? [[NSManagedObjectModel alloc] initWithContentsOfURL:modelURL] : nil;
        if (!model) {
            VNCLog(@"ServersModel.momd not found in bundle");
            return nil;
        }
        NSString *sqlitePath = nil;
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(
            NSApplicationSupportDirectory, NSUserDomainMask, YES);
        if (dirs.count) {
            NSEnumerator *e = [[NSFileManager defaultManager] enumeratorAtPath:dirs[0]];
            for (NSString *rel in e) {
                if ([rel hasSuffix:@"ServersModel.sqlite"]) {
                    sqlitePath = [dirs[0] stringByAppendingPathComponent:rel];
                    break;
                }
            }
        }
        if (!sqlitePath) {
            dirs = NSSearchPathForDirectoriesInDomains(
                NSDocumentDirectory, NSUserDomainMask, YES);
            if (dirs.count) {
                NSEnumerator *e = [[NSFileManager defaultManager] enumeratorAtPath:dirs[0]];
                for (NSString *rel in e) {
                    if ([rel hasSuffix:@"ServersModel.sqlite"]) {
                        sqlitePath = [dirs[0] stringByAppendingPathComponent:rel];
                        break;
                    }
                }
            }
        }
        VNCLog(@"sqlite path: %@", sqlitePath ?: @"(nil)");
        if (!sqlitePath) return nil;
        NSPersistentStoreCoordinator *coord =
            [[NSPersistentStoreCoordinator alloc] initWithManagedObjectModel:model];
        NSError *err = nil;
        [coord addPersistentStoreWithType:NSSQLiteStoreType
                            configuration:nil
                                      URL:[NSURL fileURLWithPath:sqlitePath]
                                  options:nil
                                    error:&err];
        if (err) { VNCLog(@"store err: %@", err); return nil; }
        gCtx = [[NSManagedObjectContext alloc]
                  initWithConcurrencyType:NSMainQueueConcurrencyType];
        gCtx.persistentStoreCoordinator = coord;
    } @catch (NSException *e) {
        VNCLog(@"ctx exception: %@", e);
    }
    return gCtx;
}

static NSArray<VNCServer *> *VNCReadServers(void) {
    NSMutableArray *out = [NSMutableArray array];
    @try {
        NSManagedObjectContext *ctx = VNCGetContext();
        if (!ctx) return out;
        NSFetchRequest *req = [NSFetchRequest fetchRequestWithEntityName:@"VpnServerEntity"];
        NSError *err = nil;
        NSArray *objs = [ctx executeFetchRequest:req error:&err];
        if (err) { VNCLog(@"fetch err: %@", err); return out; }
        for (NSManagedObject *mo in objs) {
            VNCServer *s = [VNCServer new];
            id h = [mo valueForKey:@"host"];
            s.host = [h isKindOfClass:[NSString class]] ? h : @"";
            id port = [mo valueForKey:@"port"];
            s.port = [port isKindOfClass:[NSNumber class]] ? [port integerValue] : 0;
            id cn = [mo valueForKey:@"clusterName"];
            s.clusterName = [cn isKindOfClass:[NSString class]] ? cn : @"";
            id delay = [mo valueForKey:@"delay"];
            s.delay = [delay isKindOfClass:[NSNumber class]] ? [delay doubleValue] : -1;
            id vip = [mo valueForKey:@"isVIPServer"];
            s.isVIP = [vip isKindOfClass:[NSNumber class]] ? [vip boolValue] : NO;
            id cc = [mo valueForKey:@"countryCode"];
            s.countryCode = [cc isKindOfClass:[NSString class]] ? cc : @"";
            id an = [mo valueForKey:@"aliasName"];
            s.aliasName = [an isKindOfClass:[NSString class]] ? an : @"";
            if (s.host.length) [out addObject:s];
        }
        VNCLog(@"servers loaded: %lu", (unsigned long)out.count);
    } @catch (NSException *e) {
        VNCLog(@"read servers exception: %@", e);
    }
    return out;
}

// ============================================================================
// 2) 主动 TCP 连通探测：connect(host, port) 超时 2 秒
// ============================================================================
static BOOL VNCTCPProbe(NSString *host, NSInteger port, int timeoutSec) {
    if (!host.length || port <= 0) return NO;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%ld", (long)port);
    if (getaddrinfo(host.UTF8String, portStr, &hints, &res) != 0 || !res) return NO;

    BOOL ok = NO;
    for (struct addrinfo *p = res; p && !ok; p = p->ai_next) {
        int fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int r = connect(fd, p->ai_addr, p->ai_addrlen);
        if (r == 0) {
            ok = YES;
        } else if (errno == EINPROGRESS) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);
            struct timeval tv;
            tv.tv_sec = timeoutSec;
            tv.tv_usec = 0;
            if (select(fd + 1, NULL, &wfds, NULL, &tv) > 0) {
                int soErr = 0;
                socklen_t len = sizeof(soErr);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len);
                if (soErr == 0) ok = YES;
            }
        }
        close(fd);
    }
    freeaddrinfo(res);
    return ok;
}

// ============================================================================
// 2.5) 读系统 VPN 配置：App 用 NEVPNManager + NEVPNProtocolIKEv2 装个人 VPN
//      连上后 设置->VPN->个人VPN 能看到该配置，serverAddress 就是当前节点 host
//      → 这是「真连通」节点的直接证据
// ============================================================================
static void VNCOnActiveVPNHost(NSString *host);

static NSString *VNCReadActiveVPNHost(void) {
    @try {
        NEVPNManager *mgr = [NEVPNManager sharedManager];
        if (!mgr) return nil;
        [mgr loadFromPreferencesWithCompletionHandler:^(NSError *err) {
            if (err) { VNCLog(@"NEVPNManager load err: %@", err); return; }
            id proto = mgr.protocolConfiguration;
            if (!proto) {
                VNCLog(@"NEVPNManager: no protocolConfiguration (no profile installed)");
                return;
            }
            NSString *sr = nil;
            @try { sr = [proto valueForKey:@"serverAddress"]; } @catch (NSException *e) {}
            VNCLog(@"NEVPNManager: proto=%@ serverAddress=%@ enabled=%d status=%ld",
                   NSStringFromClass([proto class]), sr ?: @"(nil)",
                   (int)mgr.enabled,
                   (long)[[NEVPNManager sharedManager].connection status]);
            if (sr.length) VNCOnActiveVPNHost(sr);
        }];
    } @catch (NSException *e) {
        VNCLog(@"readActiveVPNHost exception: %@", e);
    }
    return nil;
}

// ============================================================================
// 3) 探测结果表 + 后台探测
// ============================================================================
// 系统 VPN 当前的 host（NEVPNManager.serverAddress 读到的）
static NSString *gActiveVPNHost = nil;

// ============================================================================
static NSMutableArray<VNCServer *> *gServers = nil;
static NSMutableDictionary<NSString *, NSNumber *> *gProbeResults = nil;
static BOOL gProbing = NO;

static void VNCUpdateBar(void);

static void VNCOnActiveVPNHost(NSString *host) {
    if (host.length == 0) return;
    @try {
        gActiveVPNHost = host;
        // 把该 host 标成「真连通」（系统 VPN 当前连着的就是这个）
        VNCLog(@"system VPN active host: %@", host);
        // 在结果表里标 ok（若该 host 在列表里）
        @synchronized (gProbeResults) {
            if (!gProbeResults) gProbeResults = [NSMutableDictionary dictionary];
            gProbeResults[host] = @YES;
        }
        dispatch_async(dispatch_get_main_queue(), ^{ VNCUpdateBar(); });
    } @catch (NSException *e) {}
}

static void VNCRunProbes(void) {
    if (gProbing) return;
    gProbing = YES;
    NSArray *servers = gServers;
    // ★ 按 ping 延迟从小到大排序：先测「看起来快」的，用户等得短
    NSArray *sorted = [servers sortedArrayUsingComparator:^NSComparisonResult(VNCServer *a, VNCServer *b) {
        if (a.delay < 0 && b.delay < 0) return NSOrderedSame;
        if (a.delay < 0) return NSOrderedDescending;
        if (b.delay < 0) return NSOrderedAscending;
        if (a.delay < b.delay) return NSOrderedAscending;
        if (a.delay > b.delay) return NSOrderedDescending;
        return NSOrderedSame;
    }];
    // ★ 并发上限 8：太多会拖慢/触发限流，太少太慢
    dispatch_semaphore_t sem = dispatch_semaphore_create(8);
    dispatch_group_t grp = dispatch_group_create();
    dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    for (VNCServer *s in sorted) {
        if (!s.host.length || s.port <= 0) continue;
        dispatch_group_enter(grp);
        dispatch_async(q, ^{
            dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
            BOOL ok = VNCTCPProbe(s.host, s.port, 2);
            dispatch_semaphore_signal(sem);
            @synchronized (gProbeResults) {
                gProbeResults[s.host] = @(ok);
            }
            VNCLog(@"probe %@:%ld -> %@", s.host, (long)s.port, ok ? @"OK" : @"FAIL");
            dispatch_async(dispatch_get_main_queue(), ^{ VNCUpdateBar(); });
            dispatch_group_leave(grp);
        });
    }
    dispatch_group_notify(grp, dispatch_get_main_queue(), ^{
        gProbing = NO;
        VNCUpdateBar();
        VNCLog(@"probe all done");
    });
}

// ============================================================================
// 3.5) 在服务器列表 UI 上叠加 ✅/❌ 标记
//      App 的列表是 SwiftUI，行文本用 UILabel 承载（aliasName 如 "US - 洛杉矶"）
//      → 遍历 window 的视图树，找到文字匹配 aliasName 的 label，
//        在它右侧叠加一个标记
// ============================================================================
static NSMutableArray<UIView *> *gOverlayViews = nil;

// 遍历视图树（含 layer subviews），找 UILabel 且文字匹配 aliasName
static void VNCCollectLabels(UIView *root, NSMutableArray *out, int depth) {
    if (!root || depth > 30) return;
    if ([root isKindOfClass:[UILabel class]]) {
        [out addObject:root];
    }
    for (UIView *sub in root.subviews) {
        VNCCollectLabels(sub, out, depth + 1);
    }
}

// 在 label 右边叠加一个小标记（✅/❌），或更新已有标记
static void VNCAddMarkForLabel(UILabel *label, BOOL ok) {
    if (!label || !label.superview) return;
    NSString *key = [NSString stringWithFormat:@"%p", label];
    // 已有标记 → 只更新文字
    for (UIView *v in gOverlayViews) {
        if (v.tag == (NSInteger)(uintptr_t)label) {
            if ([v isKindOfClass:[UILabel class]]) {
                ((UILabel *)v).text = ok ? @"✅" : @"❌";
            }
            return;
        }
    }
    @try {
        CGRect lb = [label convertRect:label.bounds toView:label.superview];
        CGFloat size = 16;
        UILabel *mark = [[UILabel alloc] initWithFrame:
                         CGRectMake(CGRectGetMaxX(lb) + 4,
                                    CGRectGetMidY(lb) - size / 2, size, size)];
        mark.text = ok ? @"✅" : @"❌";
        mark.font = [UIFont systemFontOfSize:14];
        mark.textAlignment = NSTextAlignmentCenter;
        mark.backgroundColor = [UIColor clearColor];
        mark.tag = (NSInteger)(uintptr_t)label;
        [label.superview addSubview:mark];
        [gOverlayViews addObject:mark];
    } @catch (NSException *e) {}
}

// 刷新所有标记：根据 aliasName -> host 的映射，给对应 label 打 ✅/❌
static void VNCRefreshMarks(void) {
    @try {
        // ★ 清理：父视图已消失的标记（列表滚动/刷新后会残留）
        if (gOverlayViews.count > 0) {
            NSMutableArray *dead = [NSMutableArray array];
            for (UIView *v in gOverlayViews) {
                if (!v.superview || v.hidden) [dead addObject:v];
            }
            for (UIView *v in dead) { [v removeFromSuperview]; [gOverlayViews removeObject:v]; }
        }
        if (!gServers || gServers.count == 0) return;
        // 收集所有 label
        NSMutableArray *labels = [NSMutableArray array];
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (!w || w.hidden) continue;
            VNCCollectLabels(w, labels, 0);
        }
        // ★ 诊断：首次刷新时把扫到的 label 文字打出来（帮助确认 aliasName 是否匹配）
        static BOOL logged = NO;
        if (!logged && labels.count > 0) {
            logged = YES;
            NSMutableArray *ts = [NSMutableArray array];
            for (UILabel *lb in labels) {
                if (lb.text.length > 0 && lb.text.length < 40) [ts addObject:lb.text];
            }
            VNCLog(@"labels(%lu): %@", (unsigned long)ts.count,
                   [ts componentsJoinedByString:@" | "]);
            NSMutableArray *an = [NSMutableArray array];
            for (VNCServer *sv in gServers) if (sv.aliasName.length) [an addObject:sv.aliasName];
            VNCLog(@"server aliasNames(%lu): %@", (unsigned long)an.count,
                   [an componentsJoinedByString:@" | "]);
        }
        for (UILabel *lb in labels) {
            NSString *text = lb.text;
            if (text.length == 0) continue;
            // 找匹配 aliasName 的服务器
            BOOL matched = NO;
            for (VNCServer *sv in gServers) {
                if (sv.aliasName.length && [text isEqualToString:sv.aliasName]) {
                    BOOL ok = NO;
                    @synchronized (gProbeResults) {
                        NSNumber *v = gProbeResults[sv.host];
                        ok = (v != nil && [v boolValue]);
                    }
                    VNCAddMarkForLabel(lb, ok);
                    matched = YES;
                    break;
                }
            }
            if (!matched) {
                // 这个 label 不再是服务器名（滚动复用）→ 移除它的标记
                for (UIView *v in [gOverlayViews copy]) {
                    if (v.tag == (NSInteger)(uintptr_t)lb) {
                        [v removeFromSuperview];
                        [gOverlayViews removeObject:v];
                    }
                }
            }
        }
    } @catch (NSException *e) {}
}

// ============================================================================
// 4) 顶部浮层 UI
// ============================================================================
static UIView *gBar = nil;
static UILabel *gBarLabel = nil;

static void VNCInstallBar(UIWindow *window) {
    if (!window || gBar) return;
    @try {
        UIView *host = window.rootViewController.view ?: window;
        if (!host) return;
        CGFloat h = 34;
        gBar = [[UIView alloc] initWithFrame:
                CGRectMake(0, 0, host.bounds.size.width, h)];
        gBar.backgroundColor = [UIColor colorWithRed:0 green:0.3 blue:0 alpha:0.85];
        gBar.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        gBarLabel = [[UILabel alloc] initWithFrame:
                     CGRectMake(10, 0, host.bounds.size.width - 20, h)];
        gBarLabel.textColor = [UIColor whiteColor];
        gBarLabel.font = [UIFont systemFontOfSize:12];
        gBarLabel.adjustsFontSizeToFitWidth = YES;
        gBarLabel.text = @"VPNNodeCheck 就绪，正在探测…";
        [gBar addSubview:gBarLabel];
        [host addSubview:gBar];
        VNCLog(@"bar installed");
    } @catch (NSException *e) {}
}

static void VNCUpdateBar(void) {
    // ★ 节流：探测循环里每个结果都调一次，节点多时会狂刷主线程
    static CFTimeInterval last = 0;
    CFTimeInterval now = CACurrentMediaTime();
    if (now - last < 0.3) return;
    last = now;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBarLabel) return;
        NSInteger total = gServers.count;
        NSInteger done = 0, okCount = 0;
        NSMutableArray *okHosts = [NSMutableArray array];
        @synchronized (gProbeResults) {
            for (NSString *h in gProbeResults.allKeys) {
                done++;
                if ([gProbeResults[h] boolValue]) { okCount++; [okHosts addObject:h]; }
            }
        }
        NSString *txt;
        if (done < total) {
            txt = [NSString stringWithFormat:@"探测中 %ld/%ld  可连 %ld",
                   (long)done, (long)total, (long)okCount];
        } else {
            txt = [NSString stringWithFormat:@"探测完成：可连 %ld/%ld",
                   (long)okCount, (long)total];
            if (okHosts.count > 0) {
                NSArray *sorted = [okHosts sortedArrayUsingSelector:@selector(compare:)];
                NSArray *show = sorted.count > 3
                    ? [sorted subarrayWithRange:NSMakeRange(0, 3)] : sorted;
                txt = [txt stringByAppendingFormat:@"  %@",
                       [show componentsJoinedByString:@" "]];
            }
        }
        gBarLabel.text = txt;
        VNCRefreshMarks();
    });
}

// ============================================================================
// 5) ctor
// ============================================================================
__attribute__((constructor))
static void VNCInit(void) {
    @autoreleasepool {
        gLogPath = VNCInitLogPath();
        VNCLog(@"=== VPNNodeCheck LOADED (pid=%d) ===", getpid());
        VNCLog(@"log path: %@", gLogPath ?: @"(nil)");
        gProbeResults = [NSMutableDictionary dictionary];
        gOverlayViews = [NSMutableArray array];

        gServers = [VNCReadServers() mutableCopy] ?: [NSMutableArray array];
        VNCLog(@"servers=%lu", (unsigned long)gServers.count);
        for (VNCServer *s in gServers) {
            VNCLog(@"  server: %@:%ld cluster=%@ delay=%.0f vip=%d",
                   s.host, (long)s.port, s.clusterName, s.delay, (int)s.isVIP);
        }

        // 监听系统 VPN 状态变化（App 连接 IKEv2 时会有）
        [[NSNotificationCenter defaultCenter]
            addObserverForName:NEVPNStatusDidChangeNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            @try {
                VNCLog(@"NEVPNStatusDidChange notification");
                VNCReadActiveVPNHost();
            } @catch (NSException *e) {}
        }];

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            for (UIWindow *w in [UIApplication sharedApplication].windows) {
                if (w.isKeyWindow) { VNCInstallBar(w); break; }
            }
            VNCUpdateBar();
            VNCRunProbes();
            VNCReadActiveVPNHost();
            // ★ 定时刷新标记：探测是异步的、列表滚动会换 label → 每 1.5 秒重定位
            [NSTimer scheduledTimerWithTimeInterval:1.5 repeats:YES block:^(NSTimer *t) {
                VNCRefreshMarks();
            }];
        });

        VNCLog(@"init done");
    }
}
