#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <sqlite3.h>
#import <NetworkExtension/NetworkExtension.h>
#import <QuartzCore/QuartzCore.h>
#import <Vision/Vision.h>
#import <objc/runtime.h>
#import <objc/message.h>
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
    // ★ 日志上限 512KB：超过就截断，只保留最后 200 行
    @try {
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *ps = [NSString stringWithUTF8String:path];
        NSDictionary *st = [fm attributesOfItemAtPath:ps error:nil];
        if (st && [st[NSFileSize] unsignedLongLongValue] > 512 * 1024) {
            NSString *all = [NSString stringWithContentsOfFile:ps
                                                     encoding:NSUTF8StringEncoding
                                                        error:nil];
            if (all.length) {
                NSArray *lines = [all componentsSeparatedByString:@"\n"];
                NSUInteger n = lines.count;
                if (n > 200) {
                    all = [[lines subarrayWithRange:NSMakeRange(n - 200, 200)]
                           componentsJoinedByString:@"\n"];
                }
                [all writeToFile:ps atomically:YES
                        encoding:NSUTF8StringEncoding error:nil];
            }
        }
    } @catch (NSException *e) {}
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
@property (nonatomic, assign) NSInteger number;
@property (nonatomic, assign) NSInteger serverNumber;
@end
@implementation VNCServer
@end

// ★ 解密 ZHOST：App 在模型里给 host 属性指定了 CryptoStringTransformer
//   （NSValueTransformer），它注册在 NSValueTransformer 表里，运行期能取到，
//   调 reverseTransformedValue: 就是解密。
//   sqlite 里读出来的是「密文转 UTF8 的乱码」，真正的值要用 NSData 传进去。
static id VNCDecryptHost(NSData *cipherData) {
    if (!cipherData) return nil;
    @try {
        // ★ 不缓存失败：transformer 是 App 启动后才注册的，构造函数里太早
        id t = [NSValueTransformer valueTransformerForName:@"CryptoStringTransformer"];
        if (!t) {
            static BOOL once = NO;
            if (!once) { once = YES; VNCLog(@"CryptoStringTransformer: (not found yet)"); }
            return nil;
        }
        static BOOL logged_once = NO;
        if (!logged_once) {
            logged_once = YES;
            VNCLog(@"CryptoStringTransformer: %@", NSStringFromClass([t class]));
        }
        if (![t respondsToSelector:@selector(reverseTransformedValue:)]) return nil;
        id out = [t reverseTransformedValue:cipherData];
        if ([out isKindOfClass:[NSString class]]) return out;
        if ([out isKindOfClass:[NSData class]]) {
            return [[NSString alloc] initWithData:(NSData *)out encoding:NSUTF8StringEncoding];
        }
    } @catch (NSException *e) {
        VNCLog(@"decrypt host exception: %@", e);
    }
    return nil;
}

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
    static BOOL done = NO; if (done) return; done = YES;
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
    static BOOL done = NO; if (done) return; done = YES;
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

static BOOL gQuietRead = NO;   // true：重读时静默（不打日志）

// 找 ServersModel.sqlite 路径（和 App 同容器）
static NSString *VNCFindDBPath(void) {
    static NSString *cached = nil;
    if (cached.length) return cached;
    for (NSNumber *nd in @[@(NSApplicationSupportDirectory),
                           @(NSDocumentDirectory)]) {
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(
            (NSSearchPathDirectory)[nd integerValue], NSUserDomainMask, YES);
        if (!dirs.count) continue;
        NSEnumerator *e = [[NSFileManager defaultManager] enumeratorAtPath:dirs[0]];
        for (NSString *rel in e) {
            if ([rel hasSuffix:@"ServersModel.sqlite"]) {
                cached = [dirs[0] stringByAppendingPathComponent:rel];
                return cached;
            }
        }
    }
    return nil;
}

static BOOL VNCHostLooksValid(NSString *host);

static void VNCBuildNameIndex(void);
static void VNCRunProbes(void);

static NSArray<VNCServer *> *VNCReadServers(void) {
    NSMutableArray *out = [NSMutableArray array];
    @try {
        NSString *sqlitePath = VNCFindDBPath();
        if (!gQuietRead) VNCLog(@"sqlite path: %@", sqlitePath ?: @"(nil)");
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
        if (!gQuietRead) VNCLog(@"table: %@", table);
        if (!gQuietRead) VNCLogAllColumns(db, table);

        // 找需要的列
        NSString *cHost = VNCSQLiteFindColumn(db, table.UTF8String, "ZHOST");
        NSString *cPort = VNCSQLiteFindColumn(db, table.UTF8String, "ZPORT");
        NSString *cCluster = VNCSQLiteFindColumn(db, table.UTF8String, "ZCLUSTERNAME");
        NSString *cDelay = VNCSQLiteFindColumn(db, table.UTF8String, "ZDELAY");
        NSString *cVIP = VNCSQLiteFindColumn(db, table.UTF8String, "ZVIP");
        NSString *cCountry = VNCSQLiteFindColumn(db, table.UTF8String, "ZCOUNTRYCODE");
        NSString *cAlias = VNCSQLiteFindColumn(db, table.UTF8String, "ZALIASNAME");
        NSString *cPK = VNCSQLiteFindColumn(db, table.UTF8String, "Z_PK");
        NSString *cNumber = VNCSQLiteFindColumn(db, table.UTF8String, "ZNUMBER");
        NSString *cSrvNumber = VNCSQLiteFindColumn(db, table.UTF8String, "ZSERVERNUMBER");
        if (!gQuietRead) VNCLog(@"cols: host=%@ cluster=%@ delay=%@ alias=%@ pk=%@",
               cHost, cCluster, cDelay, cAlias, cPK);

        NSMutableString *q = [NSMutableString stringWithFormat:@"SELECT "];
        NSMutableArray *cols = [NSMutableArray array];
        for (NSString *c in @[cPK ?: @"", cHost ?: @"", cPort ?: @"", cCluster ?: @"",
                              cDelay ?: @"", cVIP ?: @"", cCountry ?: @"",
                              cAlias ?: @"", cNumber ?: @"", cSrvNumber ?: @""]) {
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
        NSMutableDictionary<NSNumber *, VNCServer *> *byPK = [NSMutableDictionary dictionary];
        while (sqlite3_step(st) == SQLITE_ROW) {
            VNCServer *sv = [VNCServer new];
            int i = 0;
            NSInteger pk = 0;
            if (cPK) { pk = (NSInteger)sqlite3_column_int64(st, i++); }
            if (cHost) {
                // ★ ZHOST 是 CryptoStringTransformer 加密的 → 用 blob 取原始字节解密
                int bytes = sqlite3_column_bytes(st, i);
                const void *blob = sqlite3_column_blob(st, i);
                i++;
                NSData *raw = (blob && bytes > 0) ? [NSData dataWithBytes:blob length:bytes] : nil;
                NSString *dec = nil;
                @try { dec = [VNCDecryptHost(raw) copy]; } @catch (NSException *e) {}
                if (dec.length) {
                    sv.host = dec;
                    static int decLogN = 0;
                    if (raw && decLogN < 3) {
                        decLogN++;
                        VNCLog(@"host decrypted: %@ (%lu bytes)", dec, (unsigned long)raw.length);
                    }
                } else {
                    // 解密失败：退回旧的 text 读法（乱码），保持现有逻辑不崩
                    const char *t = (const char *)sqlite3_column_text(st, i - 1);
                    sv.host = (t && strlen(t)) ? [NSString stringWithUTF8String:t] : @"";
                    static int failN = 0;
                    if (raw && failN < 3) { failN++;
                        VNCLog(@"host decrypt FAILED (%lu bytes)", (unsigned long)raw.length); }
                }
            }
            if (cPort) { sv.port = sqlite3_column_int64(st, i++); }
            if (cCluster) { const char *t = (const char *)sqlite3_column_text(st, i++);
                sv.clusterName = t ? [NSString stringWithUTF8String:t] : @""; }
            if (cDelay) { sv.delay = sqlite3_column_double(st, i++); }
            if (cVIP) { sv.isVIP = sqlite3_column_int(st, i++) != 0; }
            if (cCountry) { const char *t = (const char *)sqlite3_column_text(st, i++);
                sv.countryCode = t ? [NSString stringWithUTF8String:t] : @""; }
            if (cAlias) { const char *t = (const char *)sqlite3_column_text(st, i++);
                sv.aliasName = t ? [NSString stringWithUTF8String:t] : @""; }
            if (cNumber) { sv.number = (NSInteger)sqlite3_column_int64(st, i++); }
            if (cSrvNumber) { sv.serverNumber = (NSInteger)sqlite3_column_int64(st, i++); }
            if (sv.host.length) [out addObject:sv];
            if (pk) byPK[@(pk)] = sv;
        }
        sqlite3_finalize(st);

        // ★ 端口在 ZVPNSERVICEENTITY（ZPORTS 数组 + ZSERVER 外键）
        {
            NSString *svcTable = nil;
            sqlite3_stmt *st2 = NULL;
            if (sqlite3_prepare_v2(db,
                  "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Z%'",
                  -1, &st2, NULL) == SQLITE_OK) {
                while (sqlite3_step(st2) == SQLITE_ROW) {
                    const char *nm = (const char *)sqlite3_column_text(st2, 0);
                    if (!nm) continue;
                    NSString *n = [NSString stringWithUTF8String:nm];
                    if ([n.uppercaseString containsString:@"VPNSERVICE"]) { svcTable = n; break; }
                }
                sqlite3_finalize(st2);
            }
            if (!gQuietRead) VNCLog(@"service table: %@", svcTable ?: @"(none)");
            if (svcTable) {
                if (!gQuietRead) VNCLogAllColumns(db, svcTable);
                NSString *cPorts = VNCSQLiteFindColumn(db, svcTable.UTF8String, "ZPORTS");
                NSString *cFK = nil;
                for (NSString *cand in @[@"ZSERVER", @"ZSERVERS", @"ZVPNSERVER"]) {
                    cFK = VNCSQLiteFindColumn(db, svcTable.UTF8String, cand.UTF8String);
                    if (cFK) break;
                }
                if (!gQuietRead) VNCLog(@"svc cols: ports=%@ fk=%@", cPorts, cFK);
                if (cPorts && cFK) {
                    NSString *qs = [NSString stringWithFormat:@"SELECT %@,%@ FROM %@", cFK, cPorts, svcTable];
                    sqlite3_stmt *st3 = NULL;
                    if (sqlite3_prepare_v2(db, qs.UTF8String, -1, &st3, NULL) == SQLITE_OK) {
                        int once = 0;
                        while (sqlite3_step(st3) == SQLITE_ROW) {
                            NSInteger fk = (NSInteger)sqlite3_column_int64(st3, 0);
                            int bytes = sqlite3_column_bytes(st3, 1);
                            const void *blob = sqlite3_column_blob(st3, 1);
                            if (bytes <= 0 || !blob) continue;
                            NSData *raw = [NSData dataWithBytes:blob length:bytes];
                            if (once < 2) {
                                once++;
                                if (!gQuietRead) VNCLog(@"ports raw(%lu bytes) head=%@", (unsigned long)bytes,
                                       [raw subdataWithRange:NSMakeRange(0, MIN((NSUInteger)24, (NSUInteger)bytes))]);
                            }
                            NSArray *arr = nil;
                            @try {
                                id un = [NSKeyedUnarchiver unarchiveObjectWithData:raw];
                                if ([un isKindOfClass:[NSArray class]]) arr = (NSArray *)un;
                            } @catch (NSException *e) {}
                            if (!arr) {
                                @try {
                                    id pl = [NSPropertyListSerialization propertyListWithData:raw
                                              options:NSPropertyListImmutable format:NULL error:NULL];
                                    if ([pl isKindOfClass:[NSArray class]]) arr = (NSArray *)pl;
                                } @catch (NSException *e) {}
                            }
                            {
                                static int dbgN = 0;
                                if (dbgN < 3) {
                                    dbgN++;
                                    VNCLog(@"ports fk=%ld arr=%@ first=%@", (long)fk,
                                           arr ? @(arr.count) : @"nil",
                                           arr.firstObject ?: @"nil");
                                }
                            }
                            if (arr.count > 0) {
                                id first = arr.firstObject;
                                if ([first isKindOfClass:[NSNumber class]]) {
                                    VNCServer *sv = byPK[@(fk)];
                                    if (sv) sv.port = [first integerValue];
                                } else if ([first isKindOfClass:[NSString class]]) {
                                    VNCServer *sv = byPK[@(fk)];
                                    if (sv) sv.port = [first integerValue];
                                }
                            }
                        }
                        sqlite3_finalize(st3);
                    }
                }
            }
        }
        sqlite3_close(db);
        {
            static int n=0;
            if (n<2) {
                n++;
                NSInteger withPort = 0, withHost = 0;
                for (VNCServer *sv in out) {
                    if (sv.port > 0) withPort++;
                    if (VNCHostLooksValid(sv.host)) withHost++;
                }
                VNCLog(@"servers loaded: %lu (withPort=%ld withValidHost=%ld)",
                       (unsigned long)out.count, (long)withPort, (long)withHost);
            }
        }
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
static NSArray<VNCServer *> *gProbeTargets = nil;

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

static NSArray<NSString *> *VNCNameCandidates(VNCServer *sv);

static NSArray<VNCServer *> *VNCSelectProbeTargets(void);

static void VNCRunProbes(void) {
    if (gProbing) return;
    gProbing = YES;
    NSArray *servers = VNCSelectProbeTargets();
    gProbeTargets = servers;
    // 清掉上一轮的结果（服务器/范围可能变了）
    @synchronized (gProbeResults) { [gProbeResults removeAllObjects]; }
    NSArray *sorted = servers;
    if (sorted.count == 0) { gProbing = NO; return; }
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
static UIView *gBar = nil;
static UILabel *gBarLabel = nil;

// ★ 扫描两类来源：
//   A) 视图树：UILabel.text / view.accessibilityLabel（UIKit 普通控件）
//   B) 辅助功能树：NSArray *els = window.accessibilityElements;
//      SwiftUI 的文字在 UIAccessibilityElement（不是 UIView），只出现在这里
//      每个元素有 accessibilityLabel / accessibilityFrame（屏幕坐标）
typedef struct {
    __unsafe_unretained id obj;      // UIView 或 UIAccessibilityElement
    CGRect frame;                    // 屏幕坐标（window 坐标）
    __unsafe_unretained NSString *text;
    BOOL isView;
} VNCTextItem;

static NSMutableArray<NSValue *> *gTextItems = nil;  // 存 VNCTextItem 的指针
static NSMutableArray *gTextKeep = nil;              // 持有 id，避免释放
static NSArray<NSDictionary *> *gOCRItems = nil;      // OCR 结果 @{text,x,y,w,h}

static void VNCAddItem(id obj, CGRect frame, NSString *text, BOOL isView) {
    if (text.length == 0 || text.length > 80) return;
    VNCTextItem *it = (VNCTextItem *)malloc(sizeof(VNCTextItem));
    it->obj = obj;
    it->frame = frame;
    it->text = [text copy];
    it->isView = isView;
    NSValue *v = [NSValue valueWithPointer:it];
    [gTextItems addObject:v];
    if (gTextKeep && obj) [gTextKeep addObject:obj];
    if (gTextKeep && it->text) [gTextKeep addObject:it->text];
}

static void VNCScanAccessibility(id node, int depth);

// SwiftUI 的文字通过 UIAccessibilityContainer 协议方法暴露：
//   accessibilityElementCount / accessibilityElementAtIndex:
// 必须用协议方法拿，accessibilityElements 属性可能返回 nil
// ★ UIAccessibilityContainer 是私有协议（SDK 里没有这个类型）→ 用 id + 动态分派
static void VNCScanContainer(id c, int depth) {
    if (!c || depth > 30) return;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wobjc-method-access"
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    @try {
        NSInteger n = 0;
        SEL selCount = NSSelectorFromString(@"accessibilityElementCount");
        if ([c respondsToSelector:selCount]) {
            n = ((NSInteger (*)(id, SEL))objc_msgSend)(c, selCount);
        }
        SEL selAt = NSSelectorFromString(@"accessibilityElementAtIndex:");
        for (NSInteger i = 0; i < n; i++) {
            id el = nil;
            if ([c respondsToSelector:selAt]) {
                @try {
                    el = ((__unsafe_unretained id (*)(id, SEL, NSInteger))objc_msgSend)(c, selAt, i);
                } @catch (NSException *e) {}
            }
            if (!el) continue;
            VNCScanAccessibility(el, depth + 1);
        }
    } @catch (NSException *e) {}
#pragma clang diagnostic pop
}

static void VNCScanViewTree(UIView *root, int depth) {
    if (!root || depth > 40) return;
    // 每个 view 也可能有 accessibilityElements（SwiftUI 宿主视图就是这样暴露文字的）
    id axEls = nil;
    @try { axEls = [root accessibilityElements]; } @catch (NSException *e) {}
    if (axEls) VNCScanAccessibility(axEls, depth);
    // 协议方法（SwiftUI 主要走这条路）
    @try {
        if ([root respondsToSelector:@selector(accessibilityElementCount)]) {
            VNCScanContainer(root, depth);
        }
    } @catch (NSException *e) {}
    if ([root isKindOfClass:[UILabel class]]) {
        UILabel *lb = (UILabel *)root;
        if (lb.text.length) {
            CGRect r = [lb convertRect:lb.bounds toView:nil];
            VNCAddItem(lb, r, lb.text, YES);
        }
    }
    if (root.accessibilityLabel.length) {
        CGRect r = root.accessibilityFrame;
        if (CGRectIsEmpty(r)) r = [root convertRect:root.bounds toView:nil];
        VNCAddItem(root, r, root.accessibilityLabel, YES);
    }
    for (UIView *sub in root.subviews) VNCScanViewTree(sub, depth + 1);
}

static void VNCScanAccessibility(id node, int depth) {
    if (!node || depth > 30) return;
    @try {
        if ([node isKindOfClass:[NSArray class]]) {
            for (id c in (NSArray *)node) VNCScanAccessibility(c, depth + 1);
            return;
        }
        // 跳过我自己加的 banner / 标记
        if ([node isKindOfClass:[UIView class]]) {
            UIView *v = (UIView *)node;
            if ([v isDescendantOfView:gBar]) return;
            VNCScanViewTree(v, 0);        // 是 UIView 就顺带扫它的子树
            return;
        }
        NSString *lbl = nil;
        @try { lbl = [node accessibilityLabel]; } @catch (NSException *e) {}
        if (lbl.length > 0) {
            CGRect r = CGRectZero;
            @try { r = [node accessibilityFrame]; } @catch (NSException *e) {}
            VNCAddItem(node, r, lbl, NO);
        }
        id kids = nil;
        @try { kids = [node accessibilityElements]; } @catch (NSException *e) {}
        if (kids) VNCScanAccessibility(kids, depth + 1);
    } @catch (NSException *e) {}
}

// 标记管理：key（文字+位置）→ window 上的小标签
// ★ 用字典按 key 复用，位置每轮刷新（列表滚动时跟着走，滚走的自动删）
static NSMutableDictionary<NSString *, UILabel *> *gMarks = nil;

static void VNCReconcileMarks(NSArray<NSDictionary *> *wanted) {
    // wanted: @[ @{key, x, y, text} ]（window 坐标）
    if (!gMarks) gMarks = [NSMutableDictionary dictionary];
    UIWindow *win = nil;
    for (UIWindow *w in [UIApplication sharedApplication].windows) {
        if (!w.hidden && w.isKeyWindow) { win = w; break; }
    }
    if (!win) return;
    NSMutableSet *alive = [NSMutableSet set];
    for (NSDictionary *d in wanted) {
        NSString *key = d[@"key"];
        if (!key) continue;
        [alive addObject:key];
        UILabel *mark = gMarks[key];
        if (!mark) {
            mark = [[UILabel alloc] initWithFrame:CGRectZero];
            mark.font = [UIFont systemFontOfSize:15];
            mark.textAlignment = NSTextAlignmentCenter;
            mark.backgroundColor = [UIColor clearColor];
            mark.userInteractionEnabled = NO;
            [win addSubview:mark];
            gMarks[key] = mark;
        }
        mark.text = d[@"text"];
        mark.frame = CGRectMake([d[@"x"] doubleValue], [d[@"y"] doubleValue], 20, 20);
        mark.hidden = NO;
    }
    for (NSString *k in [gMarks allKeys]) {
        if (![alive containsObject:k]) {
            UILabel *m = gMarks[k];
            [m removeFromSuperview];
            [gMarks removeObjectForKey:k];
        }
    }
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
        // ★ UI 显示的编号来自 number / serverNumber 列（不一定等于 aliasName 第三段）
        NSMutableSet *nums = [NSMutableSet set];
        if (num.length) [nums addObject:num];
        if (sv.number > 0) [nums addObject:[NSString stringWithFormat:@"%ld", (long)sv.number]];
        if (sv.serverNumber > 0) [nums addObject:[NSString stringWithFormat:@"%ld", (long)sv.serverNumber]];
        for (NSString *n in nums) {
            [cands addObject:[NSString stringWithFormat:@"%@ - %@", cnCity, n]];
            [cands addObject:[NSString stringWithFormat:@"%@ - %@", city, n]];
            [cands addObject:[NSString stringWithFormat:@"%@ - %@", cnCountry, n]];
            [cands addObject:[NSString stringWithFormat:@"%@ - %@", country, n]];
        }
    }
    return cands;
}

// 文字归一化：去空格/连字符/全角标点 + 小写（UI 与 aliasName 写法差异）
static NSString *VNCNormText(NSString *t) {
    if (!t.length) return @"";
    NSMutableString *m = [t mutableCopy];
    NSArray *strip = @[ @" ", @"\u3000", @"-", @"－", @"—", @"–", @"_",
                        @":", @"：", @",", @"，", @".", @"·",
                        @"•", @"●", @"·", @"《", @"》", @"(", @")", @"（", @"）",
                        @"“", @"”", @"\"", @"'", @"\n" ];
    for (NSString *ch in strip) {
        NSRange r = [m rangeOfString:ch];
        while (r.location != NSNotFound) {
            [m replaceCharactersInRange:r withString:@""];
            r = [m rangeOfString:ch];
        }
    }
    return [m lowercaseString];
}

// 名称索引：归一化名字 -> 服务器数组（唯一才用）
static NSDictionary<NSString *, NSArray<VNCServer *> *> *gNameIndex = nil;

static void VNCBuildNameIndex(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    for (VNCServer *sv in gServers) {
        NSMutableSet *keys = [NSMutableSet set];
        void (^addK)(NSString *) = ^(NSString *k) {
            if (!k.length) return;
            NSString *nk = VNCNormText(k);
            if (nk.length < 2) return;
            [keys addObject:nk];
        };
        addK(sv.aliasName);
        addK(sv.clusterName);
        for (NSString *c in VNCNameCandidates(sv)) addK(c);
        for (NSString *k in keys) {
            NSMutableArray *a = d[k];
            if (!a) { a = [NSMutableArray array]; d[k] = a; }
            [a addObject:sv];
        }
    }
    gNameIndex = d;
    VNCLog(@"name index: %lu keys", (unsigned long)d.count);
}

// 重读 DB 并重载（静默）；返回 YES 表示 gServers 变了
static BOOL VNCReloadServers(BOOL quiet) {
    BOOL wasQuiet = gQuietRead;
    if (quiet) gQuietRead = YES;
    NSArray *fresh = VNCReadServers();
    gQuietRead = wasQuiet;
    if (fresh.count == 0) return NO;
    BOOL changed = NO;
    if (fresh.count != gServers.count) changed = YES;
    else {
        for (NSUInteger i = 0; i < fresh.count; i++) {
            VNCServer *a = gServers[i], *b = fresh[i];
            if (![a.host isEqualToString:b.host] || a.port != b.port) { changed = YES; break; }
        }
    }
    if (!changed) return NO;
    gServers = [fresh mutableCopy] ?: [NSMutableArray array];
    gNameIndex = nil;
    VNCBuildNameIndex();
    VNCRunProbes();
    return YES;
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

// 刷新所有标记：双树扫描 + OCR → 归一化名字匹配 → 在文字右侧摆 ✅
static void VNCRefreshMarks(void) {
    @try {
        if (!gServers || gServers.count == 0) return;
        if (!gTextItems) gTextItems = [NSMutableArray array];
        if (!gTextKeep) gTextKeep = [NSMutableArray array];
        for (NSValue *v in gTextItems) { VNCTextItem *it = (VNCTextItem *)v.pointerValue; free(it); }
        [gTextItems removeAllObjects];
        [gTextKeep removeAllObjects];

        // ★ 扫所有可见 window（列表可能在非 key window / 多窗口）
        NSMutableArray<UIWindow *> *wins = [NSMutableArray array];
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (w && !w.hidden && w.alpha > 0) [wins addObject:w];
        }
        if (wins.count == 0) return;
        for (UIWindow *w in wins) {
            VNCScanViewTree(w, 0);
            id ax = nil;
            @try { ax = [w accessibilityElements]; } @catch (NSException *e) {}
            if (ax) VNCScanAccessibility(ax, 0);
        }

        NSString *bannerText = gBarLabel ? gBarLabel.text : nil;

        // OCR 结果并入
        NSMutableArray *ocrList = [NSMutableArray array];
        @synchronized (gOCRItems) { if (gOCRItems) [ocrList addObjectsFromArray:gOCRItems]; }
        for (NSDictionary *od in ocrList) {
            NSString *t = od[@"text"];
            if (!t.length) continue;
            CGRect fr = CGRectMake([od[@"x"] doubleValue], [od[@"y"] doubleValue],
                                   [od[@"w"] doubleValue], [od[@"h"] doubleValue]);
            VNCTextItem *it = (VNCTextItem *)malloc(sizeof(VNCTextItem));
            it->obj = nil; it->frame = fr; it->text = [t copy]; it->isView = YES;
            [gTextItems addObject:[NSValue valueWithPointer:it]];
            [gTextKeep addObject:t];
        }

        // 诊断：内容变化时打
        static NSString *lastDiag = nil;
        {
            NSMutableArray *ts = [NSMutableArray array];
            for (NSValue *v in gTextItems) {
                VNCTextItem *it = (VNCTextItem *)v.pointerValue;
                if (it->text.length && it->text.length < 40) [ts addObject:it->text];
            }
            NSString *diag = [ts componentsJoinedByString:@" | "];
            if (diag.length && ![diag isEqualToString:lastDiag]) {
                lastDiag = diag;
                VNCLog(@"textitems(%lu): %@", (unsigned long)ts.count, diag);
            }
        }

        if (!gNameIndex) VNCBuildNameIndex();

        NSMutableArray *wanted = [NSMutableArray array];
        for (NSValue *v in gTextItems) {
            VNCTextItem *it = (VNCTextItem *)v.pointerValue;
            NSString *text = it->text;
            if (text.length < 2) continue;
            if (bannerText && [text isEqualToString:bannerText]) continue;
            if ([text containsString:@"VPNNodeCheck"]) continue;
            if ([text containsString:@"延迟"] || [text containsString:@"毫秒"]) continue;

            NSString *nk = VNCNormText(text);
            if (nk.length < 2) continue;
            NSArray<VNCServer *> *hits = gNameIndex[nk];
            // 也试「前缀去空格」的几种切法（OCR 可能把「- 18」识别成「-18」或断行）
            if (!hits) {
                for (NSUInteger cut = 1; cut < nk.length; cut++) {
                    NSArray *h2 = gNameIndex[[nk substringToIndex:cut]];
                    if (h2.count == 1) { hits = h2; break; }
                }
            }
            if (hits.count == 0) continue;
            {
                static int hitLogN = 0;
                if (hitLogN < 12) {
                    hitLogN++;
                    VNCLog(@"match \"%@\" -> %lu hits (first alias=%@ host=%@ port=%ld)",
                           text, (unsigned long)hits.count,
                           hits.firstObject.aliasName, hits.firstObject.host,
                           (long)hits.firstObject.port);
                }
            }

            VNCServer *sv = hits.firstObject;
            BOOL ok = NO;
            @synchronized (gProbeResults) {
                NSNumber *pv = gProbeResults[sv.host];
                if (pv != nil) ok = [pv boolValue];
            }
            if (!ok) continue;                 // 只有 TCP 探测通 / 系统 VPN 正在用 才标
            CGRect wr = it->frame;
            if (CGRectIsEmpty(wr)) continue;
            NSDictionary *d = @{
                @"key": [NSString stringWithFormat:@"%@|%.0f|%.0f", text, wr.origin.x, wr.origin.y],
                @"x": @(CGRectGetMaxX(wr) + 4),
                @"y": @(CGRectGetMidY(wr) - 10),
                @"text": @"✅",
            };
            [wanted addObject:d];
        }
        VNCReconcileMarks(wanted);
    } @catch (NSException *e) {}
}

// ============================================================================
// 3.7) OCR：SwiftUI List 行文字不进 accessibility 树（1.1.0 实测）
//      → 对窗口截图，用 Vision 识别，拿到「文字 + 屏幕坐标」
//      每 2 秒做一次（只在列表页做，切到别的页会自然没有匹配）
// ============================================================================
static BOOL gOCRRunning = NO;

// 截屏：多次方案 + 每次结果记录
//   1) drawViewHierarchyInRect:afterScreenUpdates:NO（不触发渲染回合，可连续调）
//      若返回 NO 或全黑 → 2) presentationLayer renderInContext（拿当前显示帧）
//   一次成功后就记住用哪种，下次优先用
static int gShotMode = 0;   // 0 未定 / 1 drawViewHierarchy(NO) / 2 presentationLayer

static UIImage *VNCBlankCheck(UIImage *shot, CGFloat w, CGFloat h) {
    // 8x8 缩略图判断是否全黑（全黑就没意义）
    @try {
        CGSize sz = CGSizeMake(8, 8);
        UIGraphicsImageRendererFormat *f2 = [UIGraphicsImageRendererFormat defaultFormat];
        f2.scale = 1.0; f2.opaque = YES;
        UIGraphicsImageRenderer *r2 = [[UIGraphicsImageRenderer alloc] initWithSize:sz format:f2];
        UIImage *small = [r2 imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
            [shot drawInRect:CGRectMake(0, 0, 8, 8)];
        }];
        unsigned char px[8 * 8 * 4] = {0};
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef c = CGBitmapContextCreate(px, 8, 8, 8, 32, cs, kCGImageAlphaPremultipliedLast);
        CGContextDrawImage(c, CGRectMake(0, 0, 8, 8), small.CGImage);
        CGContextRelease(c);
        CGColorSpaceRelease(cs);
        int maxv = 0, sum = 0;
        for (int i = 0; i < 8 * 8 * 4; i++) { if (px[i] > maxv) maxv = px[i]; sum += px[i]; }
        VNCLog(@"shot size=%.0fx%.0f maxv=%d avg=%.0f", w, h, maxv, sum / 256.0);
        return maxv > 8 ? shot : nil;
    } @catch (NSException *e) { return nil; }
}

static UIImage *VNCSnapshotWindow(UIWindow *win) {
    if (!win) return nil;
    CGRect b = win.bounds;
    if (b.size.width < 2 || b.size.height < 2) return nil;
    CGFloat w = b.size.width, h = b.size.height;

    // ---- 法1：drawViewHierarchy(afterScreenUpdates:NO) ----
    if (gShotMode == 0 || gShotMode == 1) {
        @try {
            UIGraphicsImageRendererFormat *fmt = [UIGraphicsImageRendererFormat defaultFormat];
            fmt.scale = [UIScreen mainScreen].scale;
            fmt.opaque = YES;
            UIGraphicsImageRenderer *r = [[UIGraphicsImageRenderer alloc] initWithBounds:b format:fmt];
            __block BOOL ok = NO;
            UIImage *shot = [r imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
                ok = [win drawViewHierarchyInRect:b afterScreenUpdates:NO];
            }];
            if (shot && ok) {
                UIImage *v = VNCBlankCheck(shot, w, h);
                if (v) { gShotMode = 1; return v; }
                VNCLog(@"shot method1 blank -> fallback");
            } else {
                VNCLog(@"shot method1 ok=%d -> fallback", (int)ok);
            }
        } @catch (NSException *e) { VNCLog(@"shot method1 ex: %@", e); }
    }

    // ---- 法2：presentationLayer renderInContext ----
    if (gShotMode == 0 || gShotMode == 2) {
        @try {
            UIGraphicsBeginImageContextWithOptions(b.size, YES, 0);
            CGContextRef ctx = UIGraphicsGetCurrentContext();
            CALayer *pl = win.layer.presentationLayer ?: win.layer;
            if (ctx) [pl renderInContext:ctx];
            UIImage *shot2 = UIGraphicsGetImageFromCurrentImageContext();
            UIGraphicsEndImageContext();
            if (shot2) {
                UIImage *v = VNCBlankCheck(shot2, w, h);
                if (v) { gShotMode = 2; return v; }
                VNCLog(@"shot method2 blank");
            }
        } @catch (NSException *e) { VNCLog(@"shot method2 ex: %@", e); }
    }
    return nil;
}

static NSInteger gOCRZeroStreak = 0;

static void VNCRunOCR(void) {
    if (gOCRRunning) return;
    // 连续 0 条 → 退避（可能是没权限/没内容，别一直截图）
    if (gOCRZeroStreak >= 3) {
        static CFTimeInterval lastTry = 0;
        CFTimeInterval now = CACurrentMediaTime();
        if (now - lastTry < 8.0) return;
        lastTry = now;
    }
    gOCRRunning = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
        // 选最大的可见 window（可能多个）
        UIWindow *win = nil; CGFloat best = 0;
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (!w || w.hidden || w.alpha <= 0) continue;
            CGFloat a = w.bounds.size.width * w.bounds.size.height;
            if (a > best) { best = a; win = w; }
        }
        if (!win) { gOCRRunning = NO; return; }
        UIImage *shot = VNCSnapshotWindow(win);
        if (!shot) { gOCRRunning = NO; return; }
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            @try {
                VNRecognizeTextRequest *req = [[VNRecognizeTextRequest alloc] init];
                req.recognitionLevel = VNRequestTextRecognitionLevelAccurate;
                req.recognitionLanguages = @[ @"zh-Hans", @"en-US" ];
                req.usesLanguageCorrection = NO;
                VNImageRequestHandler *h = [[VNImageRequestHandler alloc] initWithCGImage:shot.CGImage options:@{}];
                NSError *err = nil;
                if ([h performRequests:@[req] error:&err]) {
                    NSMutableArray *arr = [NSMutableArray array];
                    CGFloat W = shot.size.width, H = shot.size.height;
                    for (VNRecognizedTextObservation *ob in req.results) {
                        VNRecognizedText *top = [ob topCandidates:1].firstObject;
                        if (!top || top.string.length == 0) continue;
                        CGRect box = ob.boundingBox;
                        CGFloat x = box.origin.x * W;
                        CGFloat y = (1.0 - box.origin.y - box.size.height) * H;
                        CGFloat w = box.size.width * W;
                        CGFloat hh = box.size.height * H;
                        [arr addObject:@{@"text": top.string,
                                         @"x": @(x), @"y": @(y), @"w": @(w), @"h": @(hh)}];
                    }
                    @synchronized (gOCRItems) { gOCRItems = arr; }
                    if (arr.count > 0) gOCRZeroStreak = 0; else gOCRZeroStreak++;
                    VNCLog(@"ocr items(%lu): %@", (unsigned long)arr.count,
                           [[arr valueForKey:@"text"] componentsJoinedByString:@" | "]);
                } else {
                    VNCLog(@"ocr failed: %@", err);
                }
            } @catch (NSException *e) {
                VNCLog(@"ocr exception: %@", e);
            }
            gOCRRunning = NO;
        });
    });
}

// ============================================================================
// 4) 顶部浮层 UI
// ============================================================================
// ★ 探测范围：1321 条全测太慢（也打爆日志）。
//   1) 屏幕可见的（有名字匹配）→ 必测
//   2) 其余按 delay 排序取前 N（N=40）→ 防止用户滚动时没结果
static NSArray<VNCServer *> *VNCSelectProbeTargets(void) {
    NSMutableArray *targets = [NSMutableArray array];
    NSMutableSet *seenHost = [NSMutableSet set];
    // 1) 屏幕可见
    @try {
        if (gServers.count) {
            NSMutableArray *visTexts = [NSMutableArray array];
            for (NSValue *v in gTextItems) {
                VNCTextItem *it = (VNCTextItem *)v.pointerValue;
                if (it->text.length) [visTexts addObject:it->text];
            }
            @synchronized (gOCRItems) {
                for (NSDictionary *od in gOCRItems) if (od[@"text"]) [visTexts addObject:od[@"text"]];
            }
            for (VNCServer *sv in gServers) {
                BOOL hit = NO;
                for (NSString *t in visTexts) {
                    if (sv.aliasName.length && [t isEqualToString:sv.aliasName]) { hit = YES; break; }
                    if (sv.clusterName.length && [t isEqualToString:sv.clusterName]) { hit = YES; break; }
                    for (NSString *c in VNCNameCandidates(sv)) {
                        if (c.length >= 2 && [t isEqualToString:c]) { hit = YES; break; }
                        if (c.length >= 3 && [t containsString:c]) { hit = YES; break; }
                    }
                    if (hit) break;
                }
                if (hit && ![seenHost containsObject:sv.host]) { [targets addObject:sv]; [seenHost addObject:sv.host]; }
            }
        }
    } @catch (NSException *e) {}

    // 2) 按 delay 排序取前 40
    NSArray *sorted = [gServers sortedArrayUsingComparator:^NSComparisonResult(VNCServer *a, VNCServer *b) {
        if (a.delay < 0 && b.delay < 0) return NSOrderedSame;
        if (a.delay < 0) return NSOrderedDescending;
        if (b.delay < 0) return NSOrderedAscending;
        if (a.delay < b.delay) return NSOrderedAscending;
        if (a.delay > b.delay) return NSOrderedDescending;
        return NSOrderedSame;
    }];
    for (VNCServer *sv in sorted) {
        if (targets.count >= 40) break;
        if ([seenHost containsObject:sv.host]) continue;
        [targets addObject:sv];
        [seenHost addObject:sv.host];
    }
    return targets;
}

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
        NSInteger total = gProbeTargets.count;
        if (total == 0) total = gServers.count;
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

        gServers = [VNCReadServers() mutableCopy] ?: [NSMutableArray array];
        VNCLog(@"servers=%lu", (unsigned long)gServers.count);
        VNCBuildNameIndex();
        {
            int n = 0;
            for (VNCServer *s in gServers) {
                if (n++ >= 8) break;
                VNCLog(@"  server: %@:%ld cluster=%@ delay=%.0f vip=%d",
                       s.host, (long)s.port, s.clusterName, s.delay, (int)s.isVIP);
            }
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
            // ★ 解密重试：构造函数里 transformer 可能还没注册（host 是乱码）
            //   1.5s/3s/6s 各试一次；一旦 host 变成合法 IP → 重载 + 重探
            for (NSNumber *msd in @[@1500, @3000, @6000]) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                             (int64_t)([msd doubleValue] * NSEC_PER_MSEC)),
                               dispatch_get_main_queue(), ^{
                    @try {
                        VNCLog(@"decrypt retry @%.1fs", [msd doubleValue] / 1000.0);
                        VNCReloadServers(NO);
                    } @catch (NSException *e) {}
                });
            }
            // ★ 定时刷新标记：探测是异步的、列表滚动会换 label → 每 1.5 秒重定位
            [NSTimer scheduledTimerWithTimeInterval:1.5 repeats:YES block:^(NSTimer *t) {
                VNCRefreshMarks();
            }];
            // ★ OCR 每 2 秒跑一次（列表页文字不在辅助功能树 → 只能识别）
            [NSTimer scheduledTimerWithTimeInterval:2.0 repeats:YES block:^(NSTimer *t) {
                VNCRunOCR();
            }];
            // ★ 每 4 秒检查 DB 文件是否变化（mtime/size），变了才重读（静默读）
            [NSTimer scheduledTimerWithTimeInterval:4.0 repeats:YES block:^(NSTimer *t) {
                NSString *dbPath = VNCFindDBPath();
                if (!dbPath) return;
                NSDictionary *st = [[NSFileManager defaultManager] attributesOfItemAtPath:dbPath error:nil];
                NSDate *mt = st[NSFileModificationDate];
                NSNumber *sz = st[NSFileSize];
                static NSDate *lastMt = nil;
                static NSNumber *lastSz = nil;
                if (lastMt && [lastMt isEqualToDate:mt] && [lastSz isEqualToNumber:sz]) return;
                lastMt = mt; lastSz = sz;
                if (VNCReloadServers(YES)) VNCLog(@"db changed -> reload");
            }];
        });

        VNCLog(@"init done");
    }
}
