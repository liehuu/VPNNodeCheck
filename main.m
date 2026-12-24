#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <sqlite3.h>
#import <NetworkExtension/NetworkExtension.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <string.h>
#import <strings.h>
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

// ★★ 1.0.2：CoreData 模型版本不匹配（NSCocoaErrorDomain 134100）→ 改为 sqlite3 直查
//   App 的 ServersModel.sqlite 是 CoreData 格式（表名 ZVPNMAX...，列名 ZHOST 等），
//   用 sqlite3 C API 直接 SELECT 绕开模型版本问题。

// 找一个列名（CoreData 列名大写、前缀 Z；实体前缀不确定）
static NSString *VNCSQLiteFindColumn(sqlite3 *db, const char *table,
                                    const char *wantedUpper) {
    NSString *found = nil;
    NSString *q = [NSString stringWithFormat:
        @"SELECT name FROM PRAGMA_TABLE_INFO('%s')", table];
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, q.UTF8String, -1, &st, NULL) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const char *nm = (const char *)sqlite3_column_text(st, 0);
            if (nm && strcasecmp(nm, wantedUpper) == 0) {
                found = [NSString stringWithUTF8String:nm];
                break;
            }
        }
        sqlite3_finalize(st);
    }
    return found;
}

static void VNCLogTables(sqlite3 *db) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT name FROM sqlite_master WHERE type='table'", -1, &st, NULL) != SQLITE_OK)
        return;
    NSMutableArray *ts = [NSMutableArray array];
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *nm = (const char *)sqlite3_column_text(st, 0);
        if (nm) [ts addObject:[NSString stringWithUTF8String:nm]];
    }
    sqlite3_finalize(st);
    VNCLog(@"sqlite tables: %@", [ts componentsJoinedByString:@" | "]);
}

static void VNCLogAllColumns(sqlite3 *db, NSString *table) {
    NSString *q = [NSString stringWithFormat:@"SELECT name FROM PRAGMA_TABLE_INFO('%@')", table];
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, q.UTF8String, -1, &st, NULL) != SQLITE_OK) return;
    NSMutableArray *cs = [NSMutableArray array];
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *nm = (const char *)sqlite3_column_text(st, 0);
        if (nm) [cs addObject:[NSString stringWithUTF8String:nm]];
    }
    sqlite3_finalize(st);
    VNCLog(@"cols of %@: %@", table, [cs componentsJoinedByString:@" | "]);
}

static NSArray<VNCServer *> *VNCReadServers(void) {
    NSMutableArray *out = [NSMutableArray array];
    @try {
        // 找 sqlite 路径
        NSString *sqlitePath = nil;
        for (NSNumber *nd in @[@(NSApplicationSupportDirectory),
                               @(NSDocumentDirectory)]) {
            NSArray *dirs = NSSearchPathForDirectoriesInDomains(
                (NSSearchPathDirectory)[nd integerValue], NSUserDomainMask, YES);
            if (!dirs.count) continue;
            NSEnumerator *e = [[NSFileManager defaultManager] enumeratorAtPath:dirs[0]];
            for (NSString *rel in e) {
                if ([rel hasSuffix:@"ServersModel.sqlite"]) {
                    sqlitePath = [dirs[0] stringByAppendingPathComponent:rel];
                    break;
                }
            }
            if (sqlitePath) break;
        }
        VNCLog(@"sqlite path: %@", sqlitePath ?: @"(nil)");
        if (!sqlitePath) return out;

        sqlite3 *db = NULL;
        if (sqlite3_open_v2(sqlitePath.UTF8String, &db,
                            SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
            VNCLog(@"sqlite open failed: %s", db ? sqlite3_errmsg(db) : "?");
            if (db) sqlite3_close(db);
            return out;
        }
        VNCLogTables(db);

        // 找 VpnServerEntity 对应的表（CoreData 表名 = Z前缀 + 大写实体名）
        NSString *table = nil;
        {
            sqlite3_stmt *st = NULL;
            if (sqlite3_prepare_v2(db,
                  "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Z%%'",
                  -1, &st, NULL) == SQLITE_OK) {
                while (sqlite3_step(st) == SQLITE_ROW) {
                    const char *nm = (const char *)sqlite3_column_text(st, 0);
                    if (!nm) continue;
                    NSString *n = [NSString stringWithUTF8String:nm];
                    if ([n.uppercaseString containsString:@"VPNSERVER"]) { table = n; break; }
                    if ([n.uppercaseString containsString:@"SERVER"] && !table) table = n;
                }
                sqlite3_finalize(st);
            }
        }
        if (!table) { VNCLog(@"no server table found"); sqlite3_close(db); return out; }
        VNCLog(@"table: %@", table);
        VNCLogAllColumns(db, table);

        // 找需要的列
        NSString *cHost = VNCSQLiteFindColumn(db, table.UTF8String, "ZHOST");
        NSString *cPort = VNCSQLiteFindColumn(db, table.UTF8String, "ZPORT");
        NSString *cCluster = VNCSQLiteFindColumn(db, table.UTF8String, "ZCLUSTERNAME");
        NSString *cDelay = VNCSQLiteFindColumn(db, table.UTF8String, "ZDELAY");
        NSString *cVIP = VNCSQLiteFindColumn(db, table.UTF8String, "ZISVIPSERVER");
        NSString *cCountry = VNCSQLiteFindColumn(db, table.UTF8String, "ZCOUNTRYCODE");
        NSString *cAlias = VNCSQLiteFindColumn(db, table.UTF8String, "ZALIASNAME");
        VNCLog(@"cols: host=%@ port=%@ cluster=%@ delay=%@ vip=%@ alias=%@",
               cHost, cPort, cCluster, cDelay, cVIP, cAlias);

        NSMutableString *q = [NSMutableString stringWithFormat:@"SELECT "];
        NSMutableArray *cols = [NSMutableArray array];
        for (NSString *c in @[cHost ?: @"", cPort ?: @"", cCluster ?: @"",
                              cDelay ?: @"", cVIP ?: @"", cCountry ?: @"",
                              cAlias ?: @""]) {
            if (c.length) [cols addObject:c];
        }
        if (cols.count == 0) { sqlite3_close(db); return out; }
        [q appendString:[cols componentsJoinedByString:@","]];
        [q appendFormat:@" FROM %@", table];

        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, q.UTF8String, -1, &st, NULL) != SQLITE_OK) {
            VNCLog(@"prepare err: %s", sqlite3_errmsg(db));
            sqlite3_close(db);
            return out;
        }
        while (sqlite3_step(st) == SQLITE_ROW) {
            VNCServer *sv = [VNCServer new];
            int i = 0;
            if (cHost) { const char *t = (const char *)sqlite3_column_text(st, i++);
                sv.host = t ? [NSString stringWithUTF8String:t] : @""; }
            if (cPort) { sv.port = sqlite3_column_int64(st, i++); }
            if (cCluster) { const char *t = (const char *)sqlite3_column_text(st, i++);
                sv.clusterName = t ? [NSString stringWithUTF8String:t] : @""; }
            if (cDelay) { sv.delay = sqlite3_column_double(st, i++); }
            if (cVIP) { sv.isVIP = sqlite3_column_int(st, i++) != 0; }
            if (cCountry) { const char *t = (const char *)sqlite3_column_text(st, i++);
                sv.countryCode = t ? [NSString stringWithUTF8String:t] : @""; }
            if (cAlias) { const char *t = (const char *)sqlite3_column_text(st, i++);
                sv.aliasName = t ? [NSString stringWithUTF8String:t] : @""; }
            if (sv.host.length) [out addObject:sv];
        }
        sqlite3_finalize(st);
        sqlite3_close(db);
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
// ★ SwiftUI 的 Text 不是 UILabel（1.0.7 日志 labels(1) 只扫到 banner 自己）→
//   扫所有 view 的 accessibilityLabel/Value（SwiftUI 会自动设），
//   以及 UILabel.text；返回「文字 → view」的列表（用于定位 + 加标记）
static void VNCCollectTextViews(UIView *root, NSMutableArray *out, int depth) {
    if (!root || depth > 40) return;
    if ([root isKindOfClass:[UILabel class]]) {
        UILabel *lb = (UILabel *)root;
        if (lb.text.length) [out addObject:lb];
    }
    NSString *acc = root.accessibilityLabel;
    if (acc.length) [out addObject:root];       // 可能是同一 view 两次，去重靠后面
    NSString *accVal = root.accessibilityValue;
    if (accVal.length) [out addObject:root];
    for (UIView *sub in root.subviews) {
        VNCCollectTextViews(sub, out, depth + 1);
    }
}

// 取一个 view 的「可读文字」（label 的 text，或 accessibilityLabel）
static NSString *VNCTextOfView(UIView *v) {
    if ([v isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)v).text;
        if (t.length) return t;
    }
    if (v.accessibilityLabel.length) return v.accessibilityLabel;
    if (v.accessibilityValue.length) return v.accessibilityValue;
    return nil;
}

// 在 label 右边叠加一个小标记（✅/❌），或更新已有标记
static void VNCAddMarkForLabel(UIView *label, BOOL ok) {
    if (!label) return;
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
        // ★ 挂到 window 上（而不是 label.superview）：SwiftUI 的 view 可能在
        //   裁剪层/图形层里，加到它父视图会被裁掉；window 层级一定在最上
        UIWindow *win = nil;
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (!w.hidden && w.isKeyWindow) { win = w; break; }
        }
        if (!win) return;
        CGRect lb = [label convertRect:label.bounds toView:win];
        if (lb.size.width <= 1 || lb.size.height <= 1) return;
        CGFloat size = 18;
        UILabel *mark = [[UILabel alloc] initWithFrame:
                         CGRectMake(CGRectGetMaxX(lb) + 6,
                                    CGRectGetMidY(lb) - size / 2, size, size)];
        mark.text = ok ? @"✅" : @"❌";
        mark.font = [UIFont systemFontOfSize:15];
        mark.textAlignment = NSTextAlignmentCenter;
        mark.backgroundColor = [UIColor clearColor];
        mark.userInteractionEnabled = NO;
        mark.tag = (NSInteger)(uintptr_t)label;
        [win addSubview:mark];
        [gOverlayViews addObject:mark];
    } @catch (NSException *e) {}
}

// ============================================================================
// 本地化名解析：UI 显示的是中文城市名（如「US - 凤凰城」），
// 而 aliasName 是英文（如 "US-Phoenix-3"）。
// 读 App 的 ServerList.strings（zh-Hans.lproj）把英文城市映射成中文。
//   key 形如 "US::Phoenix::" -> "凤凰城"，"US::::" -> "美国"
// ============================================================================
static NSDictionary *gLocTable = nil;

static NSDictionary *VNCLoadLocTable(void) {
    if (gLocTable) return gLocTable;
    @try {
        NSBundle *main = [NSBundle mainBundle];
        // ServerListUI_ServerListUI.bundle
        NSString *bundlePath = nil;
        for (NSString *name in @[@"ServerListUI_ServerListUI", @"ServerListUI"]) {
            bundlePath = [main pathForResource:name ofType:@"bundle"];
            if (bundlePath) break;
        }
        if (!bundlePath) {
            VNCLog(@"ServerListUI bundle not found");
            return nil;
        }
        NSBundle *b = [NSBundle bundleWithPath:bundlePath];
        // 优先当前语言，其次 zh-Hans
        NSString *lp = [b preferredLocalizations].firstObject ?: @"zh-Hans";
        NSString *p = [b pathForResource:@"ServerList" ofType:@"strings" inDirectory:nil forLocalization:lp];
        if (!p) p = [b pathForResource:@"ServerList" ofType:@"strings" inDirectory:nil forLocalization:@"zh-Hans"];
        if (!p) p = [b pathForResource:@"ServerList" ofType:@"strings" inDirectory:nil forLocalization:@"en"];
        if (!p) { VNCLog(@"ServerList.strings not found in %@", lp); return nil; }
        gLocTable = [NSDictionary dictionaryWithContentsOfFile:p];
        VNCLog(@"loc table loaded: %@ (%lu entries)", p, (unsigned long)gLocTable.count);
    } @catch (NSException *e) {
        VNCLog(@"load loc table exception: %@", e);
    }
    return gLocTable;
}

// 把 aliasName（"US-Phoenix-3"）转成 UI 可能显示的中文串
// 返回可能的多个候选（"凤凰城"、"美国 - 凤凰城"、"US - 凤凰城"…）
static NSArray<NSString *> *VNCNameCandidates(VNCServer *sv) {
    NSMutableArray *cands = [NSMutableArray array];
    if (!sv.aliasName.length) return cands;
    NSDictionary *t = VNCLoadLocTable();
    if (!t) return cands;
    // aliasName 形如 "US-Phoenix-3" → 拆成 country / city / num
    NSArray *parts = [sv.aliasName componentsSeparatedByString:@"-"];
    if (parts.count >= 2) {
        NSString *country = parts[0];
        NSString *city = parts[1];
        // 剩余部分是编号（"122" 之类）
        NSString *num = (parts.count >= 3) ? parts[2] : @"";
        NSString *cnCountry = t[[NSString stringWithFormat:@"%@::::", country]] ?: country;
        NSString *cnCity = t[[NSString stringWithFormat:@"%@::%@::", country, city]] ?: city;
        // 各种 UI 可能拼接形式
        [cands addObject:cnCity];
        [cands addObject:[NSString stringWithFormat:@"%@ - %@", cnCountry, cnCity]];
        [cands addObject:[NSString stringWithFormat:@"%@ - %@", country, cnCity]];
        [cands addObject:[NSString stringWithFormat:@"%@ - %@", cnCountry, num]];
        [cands addObject:[NSString stringWithFormat:@"%@ - %@", country, num]];
        [cands addObject:[NSString stringWithFormat:@"%@ - %@", cnCity, num]];
        [cands addObject:[NSString stringWithFormat:@"%@ - %@ - %@", cnCountry, cnCity, num]];
        [cands addObject:[NSString stringWithFormat:@"%@ - %@", city, num]];
    }
    return cands;
}

// 判断 host 是否像正常的 IP / 域名（加密后的乱码不是）
static BOOL VNCHostLooksValid(NSString *host) {
    if (!host.length || host.length > 60) return NO;
    // 只允许 [0-9a-zA-Z.-] 且必须含 '.' 或 ':'（IP/域名）
    NSCharacterSet *okc = [NSCharacterSet characterSetWithCharactersInString:
        @"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:_"];
    if ([host rangeOfCharacterFromSet:[okc invertedSet]].location != NSNotFound) return NO;
    if ([host rangeOfString:@"."].location == NSNotFound &&
        [host rangeOfString:@":"].location == NSNotFound) return NO;
    return YES;
}

// 刷新所有标记：根据 aliasName -> host 的映射，给对应 label 打 ✅/❌
static void VNCRefreshMarks(void) {
    @try {
        // ★ 清理：对应的 label view 已不在屏幕上（滚动/复用）的标记要删掉
        if (gOverlayViews.count > 0) {
            NSMutableArray *dead = [NSMutableArray array];
            for (UIView *v in gOverlayViews) {
                if (!v.superview || v.hidden) { [dead addObject:v]; continue; }
                UIView *owner = (__bridge UIView *)(void *)(uintptr_t)v.tag;
                if (!owner || owner.window == nil) [dead addObject:v];
            }
            for (UIView *v in dead) { [v removeFromSuperview]; [gOverlayViews removeObject:v]; }
        }
        if (!gServers || gServers.count == 0) return;
        // 收集所有「文字 view」（SwiftUI 的 Text 不在 UILabel 里，用 accessibility）
        NSMutableArray *labels = [NSMutableArray array];
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (!w || w.hidden) continue;
            VNCCollectTextViews(w, labels, 0);
        }
        // 去重（同一 view 可能既是 UILabel 又有 accessibility）
        NSMutableArray *uniq = [NSMutableArray array];
        NSMutableSet *seen = [NSMutableSet set];
        for (UIView *v in labels) {
            NSString *k = [NSString stringWithFormat:@"%p", v];
            if ([seen containsObject:k]) continue;
            [seen addObject:k];
            [uniq addObject:v];
        }
        labels = uniq;

        // ★ 诊断：首次刷新时把扫到的文字打出来
        static BOOL logged = NO;
        if (!logged && labels.count > 0) {
            logged = YES;
            NSMutableArray *ts = [NSMutableArray array];
            for (UIView *lb in labels) {
                NSString *t = VNCTextOfView(lb);
                if (t.length > 0 && t.length < 40) [ts addObject:t];
            }
            VNCLog(@"textviews(%lu): %@", (unsigned long)ts.count,
                   [ts componentsJoinedByString:@" | "]);
            NSMutableArray *an = [NSMutableArray array];
            for (VNCServer *sv in gServers) if (sv.aliasName.length) [an addObject:sv.aliasName];
            VNCLog(@"server aliasNames(%lu): %@", (unsigned long)an.count,
                   [an componentsJoinedByString:@" | "]);
        }
        for (UIView *lb in labels) {
            NSString *text = VNCTextOfView(lb);
            if (text.length == 0) continue;
            // 找匹配 aliasName 的服务器
            BOOL matched = NO;
            for (VNCServer *sv in gServers) {
                BOOL nameHit = NO;
                if (sv.aliasName.length && [text isEqualToString:sv.aliasName]) nameHit = YES;
                else if (sv.clusterName.length && [text isEqualToString:sv.clusterName]) nameHit = YES;
                else {
                    // ★ 中文本地化名（如「US - 凤凰城」「洛杉矶 - 21」）
                    NSArray *cands = VNCNameCandidates(sv);
                    for (NSString *c in cands) {
                        if (c.length >= 2 && [text isEqualToString:c]) { nameHit = YES; break; }
                        if (c.length >= 3 && [text containsString:c]) { nameHit = YES; break; }
                    }
                }
                if (nameHit) {
                    BOOL ok = NO;
                    @synchronized (gProbeResults) {
                        NSNumber *v = gProbeResults[sv.host];
                        if (v != nil) ok = [v boolValue];
                    }
                    // ★ host 加密拿不到（不是合法 IP/域名）→ 用 App 自己的 delay 判断
                    if (!VNCHostLooksValid(sv.host)) {
                        ok = (sv.delay > 0);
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
