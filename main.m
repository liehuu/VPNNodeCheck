#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <sqlite3.h>
#import <NetworkExtension/NetworkExtension.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <string.h>
#import <stdint.h>
#import <strings.h>
#import <stdio.h>
#import <stdlib.h>
#import <sys/socket.h>
#import <poll.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <arpa/inet.h>
#import <netdb.h>
#import <net/if.h>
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
@property (nonatomic, copy) NSArray<NSNumber *> *allPorts;   // ZPORTS 全部端口（可能多个）
@property (nonatomic, copy) NSString *clusterName;
@property (nonatomic, assign) double delay;
@property (nonatomic, assign) BOOL isVIP;
@property (nonatomic, copy) NSString *countryCode;
@property (nonatomic, copy) NSString *aliasName;
@property (nonatomic, assign) NSInteger number;
@property (nonatomic, assign) NSInteger serverNumber;
@property (nonatomic, copy) NSString *displayName;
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

static void VNCBuildDisplayNames(void);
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
                // ★ 诊断：service 表全部列名（找协议列：protocol/type/vpnType…）
                if (!gQuietRead) {
                    static BOOL loggedSvcCols = NO;
                    if (!loggedSvcCols) {
                        loggedSvcCols = YES;
                        NSMutableArray *allCols = [NSMutableArray array];
                        sqlite3_stmt *cs = NULL;
                        NSString *q2 = [NSString stringWithFormat:@"SELECT name FROM PRAGMA_TABLE_INFO('%@')", svcTable];
                        if (sqlite3_prepare_v2(db, q2.UTF8String, -1, &cs, NULL) == SQLITE_OK) {
                            while (sqlite3_step(cs) == SQLITE_ROW) {
                                const char *nm = (const char *)sqlite3_column_text(cs, 0);
                                if (nm) [allCols addObject:[NSString stringWithUTF8String:nm]];
                            }
                            sqlite3_finalize(cs);
                        }
                        VNCLog(@"svc ALL cols: %@", [allCols componentsJoinedByString:@" | "]);
                    }
                }
                if (cPorts && cFK) {
                    // ★ 模型里 ports 用 IntArrayTransformer（和 host 的 Crypto 同一机制）
                    id trans = [NSValueTransformer valueTransformerForName:@"IntArrayTransformer"];
                    if (!gQuietRead) VNCLog(@"IntArrayTransformer: %@",
                                            trans ? NSStringFromClass([trans class]) : @"(nil)");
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
                            if (trans && [trans respondsToSelector:@selector(reverseTransformedValue:)]) {
                                @try {
                                    id out = [trans reverseTransformedValue:raw];
                                    if ([out isKindOfClass:[NSArray class]]) arr = (NSArray *)out;
                                } @catch (NSException *e) {}
                            }
                            if (!arr) @try {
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
                                NSMutableArray<NSNumber *> *ps = [NSMutableArray array];
                                for (id pv in arr) {
                                    NSInteger pi = 0;
                                    if ([pv isKindOfClass:[NSNumber class]]) pi = [pv integerValue];
                                    else if ([pv isKindOfClass:[NSString class]]) pi = [pv integerValue];
                                    if (pi > 0) [ps addObject:@(pi)];
                                }
                                VNCServer *sv = byPK[@(fk)];
                                if (sv && ps.count > 0) {
                                    sv.allPorts = ps;
                                    sv.port = [ps.firstObject integerValue];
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
static BOOL VNCTCPProbe(NSString *host, NSInteger port, int timeoutSec);

// 端口 → 协议（原生 VPN 端口：1194/500 都是 UDP；443/80 是 TCP）
static BOOL VNCPortIsUDP(NSInteger port) {
    return port == 500 || port == 1194 || port == 4500 || port == 1701;
}

// 写一个 16 位大端
static void VNCPut16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void VNCPut32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

// 合法 IKEv2 SA_INIT（带 SA + KE + Nonce 三个 payload）
//   服务端收到必回 IKE_SA_INIT response（或 NO_PROPOSAL）→ 拿到回包就算通
static int VNCBuildIKEv2SAInit(uint8_t *buf, size_t cap) {
    if (cap < 256) return 0;
    memset(buf, 0, 256);
    // ---- ISAKMP header (28 bytes) ----
    for (int i = 0; i < 8; i++) buf[i] = (uint8_t)(arc4random() & 0xff);  // initiator SPI
    buf[16] = 0x21;      // next payload = SA (33)
    buf[17] = 0x20;      // version IKEv2
    buf[18] = 0x22;      // exchange type = IKE_SA_INIT (34)
    buf[19] = 0x08;      // flags = initiator
    VNCPut32(buf + 20, 0);           // message id = 0
    // length 稍后填

    int off = 28;

    // ---- SA payload (next=KE(34), critical=0, reserved, length) ----
    //   proposal: last=0, reserved, length, num=1, protocol_id=1(IKE), spi_size=0, num_trans=1
    //   transform: last=1, reserved, length, type=1(ENCR), id=12(AES-CBC), keylen attr
    int sa_start = off;
    buf[off + 0] = 0x22;  // next payload = KE (34)
    buf[off + 1] = 0x00;  // critical
    buf[off + 2] = 0x00;
    buf[off + 3] = 0x00;
    off += 4;
    // proposal
    buf[off + 0] = 0x00;  // last proposal
    buf[off + 1] = 0x00;
    buf[off + 2] = 0x00; buf[off + 3] = 0x00;   // proposal length（稍后填）
    buf[off + 4] = 0x01;  // num proposals
    buf[off + 5] = 0x01;  // protocol = IKE
    buf[off + 6] = 0x00;  // SPI size
    buf[off + 7] = 0x01;  // num transforms
    int prop_start = off;
    off += 8;
    // transform: ENCR AES-CBC(12) keylen=256
    buf[off + 0] = 0x00;  // last transform (this is last)
    buf[off + 1] = 0x00;
    VNCPut16(buf + off + 2, 12);           // ★ transform length：头4+type2+id2+attr4 = 12（之前写16，实际只有12字节）
    buf[off + 4] = 0x01;  // type = ENCR
    buf[off + 5] = 0x00;
    VNCPut16(buf + off + 6, 12);          // transform id = AES-CBC (12)
    VNCPut16(buf + off + 8, 0x800E);      // attribute type = key length (0x800E)
    VNCPut16(buf + off + 10, 256);        // 256 bits
    off += 12;
    VNCPut16(buf + prop_start + 2, (uint16_t)(off - prop_start));  // proposal length
    VNCPut16(buf + sa_start + 2, (uint16_t)(off - sa_start));      // SA payload length

    // ---- KE payload (next=Nonce(40), critical=0, length=4+4+128) ----
    int ke_start = off;
    buf[off + 0] = 0x28;  // next payload = Nonce (40)
    buf[off + 1] = 0x00;
    VNCPut16(buf + off + 2, 4 + 4 + 128);
    // ★ 用一个「老到几乎所有服务器都不支持」的 group（3=1536-bit MODP，或 1=768）
    //   IKEv2 规范：服务端若不支持该 group，必须回 INVALID_KE_PAYLOAD（比沉默好）
    VNCPut16(buf + off + 4, 1);           // DH group = 1 (MODP_768, 已废弃 → 多数服务端不支持)
    VNCPut16(buf + off + 6, 0);
    for (int i = 0; i < 128; i++) buf[off + 8 + i] = (uint8_t)(arc4random() & 0xff);
    off += 4 + 4 + 128;

    // ---- Nonce payload (next=0, length=4+16) ----
    int nonce_start = off;
    buf[off + 0] = 0x00;
    buf[off + 1] = 0x00;
    VNCPut16(buf + off + 2, 4 + 16);
    for (int i = 0; i < 16; i++) buf[off + 4 + i] = (uint8_t)(arc4random() & 0xff);
    off += 4 + 16;

    VNCPut32(buf + 24, (uint32_t)off);    // total length
    return off;
}

// 合法 OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2
//   0x38 | session_id(8) | ack_len(1)=0 | packet_id(4)=0 | tls_payload_len(1) | tls_payload(TLS ClientHello)
static int VNCBuildOpenVPNReset(uint8_t *buf, size_t cap) {
    if (cap < 128) return 0;
    memset(buf, 0, 128);
    // OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 包格式：
    //   opcode(1)=0x38 | session_id(8) | ack_len(1)=0 | packet_id(4)=0
    //   | tls_payload_len(1) | tls_payload(N)
    buf[0] = 0x38;
    for (int i = 1; i <= 8; i++) buf[i] = (uint8_t)(arc4random() & 0xff);
    buf[9] = 0;                          // ack_len = 0
    buf[10] = 0; buf[11] = 0; buf[12] = 0; buf[13] = 0;   // packet_id = 0

    // 最小 TLS ClientHello（带 SNI 也可以省略）→ 让服务端有东西可回
    uint8_t hello[64];
    int hl = 0;
    hello[hl++] = 0x16; hello[hl++] = 0x03; hello[hl++] = 0x01;   // TLS record handshake
    hello[hl++] = 0x00; hello[hl++] = 0x00;                       // record len（稍后填）
    hello[hl++] = 0x01; hello[hl++] = 0x00; hello[hl++] = 0x00; hello[hl++] = 0x00;  // ClientHello（len 稍后）
    hello[hl++] = 0x03; hello[hl++] = 0x03;                       // TLS 1.2
    int rand_off = hl;
    for (int i = 0; i < 32; i++) hello[hl++] = (uint8_t)(arc4random() & 0xff);
    hello[hl++] = 0x00;                  // session id len
    hello[hl++] = 0x00; hello[hl++] = 0x02;   // cipher suites len 2
    hello[hl++] = 0x00; hello[hl++] = 0x2f;   // TLS_RSA_WITH_AES_128_CBC_SHA
    hello[hl++] = 0x01; hello[hl++] = 0x00;   // compression methods: null
    hello[hl++] = 0x00; hello[hl++] = 0x00;   // extensions len 0
    // 填 ClientHello 长度（从 hello[5] 起 3 字节）
    int ch_len = hl - 9;
    hello[6] = (uint8_t)(ch_len >> 16); hello[7] = (uint8_t)(ch_len >> 8); hello[8] = (uint8_t)ch_len;
    // 填 record 长度（从 hello[3] 起 2 字节）
    int rec_len = hl - 5;
    hello[3] = (uint8_t)(rec_len >> 8); hello[4] = (uint8_t)rec_len;
    (void)rand_off;

    buf[14] = (uint8_t)hl;               // tls_payload_len
    memcpy(buf + 15, hello, hl);
    return 15 + hl;
}

// 探测包：500/4500 → IKEv2 SA_INIT；1194 → OpenVPN reset；其他 → 1 字节
static int VNCBuildUDPProbePacket(NSInteger port, uint8_t *buf, size_t cap) {
    memset(buf, 0, cap);
    if (port == 500 || port == 4500) {
        return VNCBuildIKEv2SAInit(buf, cap);
    }
    if (port == 1194) {
        return VNCBuildOpenVPNReset(buf, cap);
    }
    buf[0] = 0x55;
    return 1;
}

// ★ VPN 连上后默认路由走隧道，探测包会被 VPN 截走 → 全 FAIL。
//   用 IP_BOUND_IF 把探测 socket 绑到物理网卡（en0=WiFi / pdp_ip0=蜂窝），绕过 VPN。
//   返回 YES 表示绑定成功（或不需要绑定）。
static BOOL VNCBindToPhysicalInterface(int fd) {
    if (fd < 0) return NO;
    // 候选接口：en0(WiFi)、pdp_ip0(蜂窝)、en1
    const char *ifnames[] = { "en0", "pdp_ip0", "en1" };
    for (int i = 0; i < 3; i++) {
        unsigned int ifindex = if_nametoindex(ifnames[i]);
        if (ifindex > 0) {
            if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) == 0) {
                return YES;
            }
        }
    }
    return NO;
}

static __thread BOOL gLastUDPWasICMP = NO;   // 线程局部：本次 UDP 探测是否收到 ICMP 不可达
static BOOL VNCUDPProbe(NSString *host, NSInteger port, int timeoutSec) {
    if (!host.length || port <= 0) return NO;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%ld", (long)port);
    if (getaddrinfo(host.UTF8String, portStr, &hints, &res) != 0 || !res) return NO;

    BOOL ok = NO;
    for (struct addrinfo *p = res; p && !ok; p = p->ai_next) {
        int fd = socket(p->ai_family, SOCK_DGRAM, 0);
        if (fd < 0) continue;
        VNCBindToPhysicalInterface(fd);      // ★ 绕过 VPN 隧道
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int r = connect(fd, p->ai_addr, p->ai_addrlen);
        if (r < 0 && errno != EINPROGRESS) { close(fd); continue; }

        uint8_t pkt[512];
        size_t plen = (size_t)VNCBuildUDPProbePacket(port, pkt, sizeof(pkt));
        // 发两次（UDP 丢包 + 有的服务端只回第二次）：间隔 0.25s
        for (int attempt = 0; attempt < 2 && !ok; attempt++) {
            ssize_t w = send(fd, pkt, plen, 0);
            if (attempt == 0) {
                static int dbgN = 0;
                if (dbgN < 6) {
                    dbgN++;
                    VNCLog(@"udp dbg %@:%ld send=%ld plen=%zu errno=%d",
                           host, (long)port, (long)w, plen, errno);
                }
            }
            if (w < 0) break;

            int waitMs = attempt == 0 ? 400 : timeoutSec * 1000;
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, waitMs);
            if (pr > 0) {
                if (pfd.revents & POLLERR) {
                    ok = NO;        // ICMP 端口不可达 → 服务没开
                    gLastUDPWasICMP = YES;
                    static int eN = 0; if (eN < 3) { eN++; VNCLog(@"udp dbg %@:%ld POLLERR", host, (long)port); }
                    break;          // 明确不可达 → 不用再试
                } else if (pfd.revents & POLLIN) {
                    uint8_t rb[1024];
                    ssize_t n = recv(fd, rb, sizeof(rb), 0);
                    if (n > 0) {
                        ok = YES;    // 收到回包 → 端口活着
                        static int rN = 0;
                        if (rN < 6) { rN++; VNCLog(@"udp reply %@:%ld n=%ld first=0x%02x",
                                                    host, (long)port, (long)n, rb[0]); }
                    }
                }
            }
        }
        close(fd);
    }
    freeaddrinfo(res);
    return ok;
}

// 探测一个端口：按端口选协议（TCP 兜底）
static BOOL VNCProbePort(NSString *host, NSInteger port, int timeoutSec) {
    if (!host.length || port <= 0) return NO;
    if (VNCPortIsUDP(port)) {
        return VNCUDPProbe(host, port, timeoutSec);
    }
    if (VNCTCPProbe(host, port, timeoutSec)) return YES;
    // TCP 不通再试 UDP（443/80 也可能跑 UDP，如 QUIC）
    return VNCUDPProbe(host, port, timeoutSec);
}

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
static BOOL gProbePending = NO;   // 探测中途有新数据集 → 本轮结束后自动重跑
static NSArray<VNCServer *> *gProbeTargets = nil;
static NSArray<VNCServer *> *gProbeAll = nil;    // 全量候选（按 delay 排序）
static NSUInteger gProbeCursor = 0;              // 已经发起到哪儿了
static NSUInteger gProbeBatch = 100;             // 每批条数（第 1 批 100，之后 200）
static NSUInteger gBatchCount = 0;               // 已发起的批次数
static BOOL gBatchProbing = NO;                  // 本批在跑

static void VNCUpdateBar(void);
static void VNCPanelRefresh(void);
static void VNCPanelOpen(UIWindow *win);
static void VNCPanelClose(void);

// 清空探测结果后，把「系统 VPN 当前连着的 host」重新标回 @1（否则被探测结果写回 @0 就丢了）
static void VNCReapplyActiveHost(void) {
    NSString *ah = gActiveVPNHost;
    if (ah.length == 0) return;
    @synchronized (gProbeResults) {
        if (!gProbeResults) gProbeResults = [NSMutableDictionary dictionary];
        gProbeResults[ah] = @1;
    }
}

static void VNCOnActiveVPNHost(NSString *host) {
    if (host.length == 0) return;
    @try {
        gActiveVPNHost = host;
        // 把该 host 标成「真连通」（系统 VPN 当前连着的就是这个）
        VNCLog(@"system VPN active host: %@", host);
        // 在结果表里标 ok（若该 host 在列表里）
        @synchronized (gProbeResults) {
            if (!gProbeResults) gProbeResults = [NSMutableDictionary dictionary];
            gProbeResults[host] = @1;
        }
        dispatch_async(dispatch_get_main_queue(), ^{ VNCUpdateBar(); });
    } @catch (NSException *e) {}
}

// 网络基准诊断：UDP 出站对不对（8.8.8.8:53 发 DNS query 必回）/ TCP 出站对不对
//   如果基准也 FAIL → 网络/UDP 被限制，探测结论不可信
static void VNCNetBaseline(void) {
    @try {
        // ---- TCP：8.8.8.8:443 ----
        BOOL tcpOK = NO;
        {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) {
                int flags = fcntl(fd, F_GETFL, 0);
                fcntl(fd, F_SETFL, flags | O_NONBLOCK);
                struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
                sa.sin_family = AF_INET;
                sa.sin_port = htons(443);
                inet_pton(AF_INET, "8.8.8.8", &sa.sin_addr);
                int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
                if (r == 0) tcpOK = YES;
                else if (errno == EINPROGRESS) {
                    struct pollfd pf; pf.fd = fd; pf.events = POLLOUT; pf.revents = 0;
                    if (poll(&pf, 1, 2000) > 0) {
                        int soErr = 0; socklen_t l = sizeof(soErr);
                        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &l);
                        if (soErr == 0) tcpOK = YES;
                    }
                }
                close(fd);
            }
        }
        VNCLog(@"net baseline: tcp 8.8.8.8:443 -> %@", tcpOK ? @"OK" : @"FAIL");

        // ---- UDP：8.8.8.8:53 发一个 DNS query ----
        BOOL udpOK = NO;
        {
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            if (fd >= 0) {
                struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
                sa.sin_family = AF_INET;
                sa.sin_port = htons(53);
                inet_pton(AF_INET, "8.8.8.8", &sa.sin_addr);
                connect(fd, (struct sockaddr *)&sa, sizeof(sa));
                uint8_t q[64]; memset(q, 0, sizeof(q));
                q[0]=0xab; q[1]=0xcd;      // id
                q[2]=0x01; q[3]=0x00;      // RD
                q[4]=0; q[5]=1;            // QDCOUNT=1
                int p2 = 12;
                // "a.com" → 1'a' 3'com' 0
                q[p2++]=1; q[p2++]='a';
                q[p2++]=3; q[p2++]='c'; q[p2++]='o'; q[p2++]='m'; q[p2++]=0;
                q[p2++]=0; q[p2++]=1;      // QTYPE A
                q[p2++]=0; q[p2++]=1;      // QCLASS IN
                ssize_t w = send(fd, q, p2, 0);
                if (w > 0) {
                    struct pollfd pf; pf.fd = fd; pf.events = POLLIN; pf.revents = 0;
                    if (poll(&pf, 1, 2000) > 0 && (pf.revents & POLLIN)) {
                        uint8_t rb[512];
                        ssize_t n = recv(fd, rb, sizeof(rb), 0);
                        if (n > 0) { udpOK = YES; }
                    }
                }
                close(fd);
            }
        }
        VNCLog(@"net baseline: udp 8.8.8.8:53 -> %@", udpOK ? @"OK" : @"FAIL");
    } @catch (NSException *e) {}
}

// 全量候选池（delay 升序，host 去重，只要 port>0）
static NSArray<VNCServer *> *VNCBuildProbePool(void) {
    NSMutableArray *pool = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSArray *sorted = [gServers sortedArrayUsingComparator:^NSComparisonResult(VNCServer *a, VNCServer *b) {
        double da = a.delay > 0 ? a.delay : 1e9;
        double db = b.delay > 0 ? b.delay : 1e9;
        return da < db ? NSOrderedAscending : (da > db ? NSOrderedDescending : NSOrderedSame);
    }];
    for (VNCServer *sv in sorted) {
        if (!sv.host.length || sv.port <= 0) continue;
        if ([seen containsObject:sv.host]) continue;
        [pool addObject:sv];
        [seen addObject:sv.host];
    }
    return pool;
}

static void VNCRunProbes(void) {
    if (gBatchProbing) return;              // 本批还没跑完
    if (!gProbeAll) {
        gProbeAll = VNCBuildProbePool();
        gProbeCursor = 0;
        gBatchCount = 0;
    }
    if (gProbeCursor >= gProbeAll.count) {
        VNCLog(@"no more to probe (%lu/%lu)", (unsigned long)gProbeCursor, (unsigned long)gProbeAll.count);
        VNCUpdateBar();
        VNCPanelRefresh();
        return;
    }
    NSUInteger from = gProbeCursor;
    NSUInteger thisBatch = (gBatchCount == 0) ? 100 : 200;   // ★ 第一次 100，之后每次 200
    NSUInteger to = MIN(from + thisBatch, gProbeAll.count);
    gBatchCount++;
    NSArray *batch = [gProbeAll subarrayWithRange:NSMakeRange(from, to - from)];
    gProbeCursor = to;
    gBatchProbing = YES;
    {
        NSMutableArray *acc = gProbeTargets ? [gProbeTargets mutableCopy] : [NSMutableArray array];
        [acc addObjectsFromArray:batch];
        gProbeTargets = acc;
    }
    VNCLog(@"batch %lu..%lu / %lu", (unsigned long)from, (unsigned long)to, (unsigned long)gProbeAll.count);

    dispatch_semaphore_t sem = dispatch_semaphore_create(24);
    dispatch_group_t grp = dispatch_group_create();
    dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    for (VNCServer *s in batch) {
        if (!s.host.length || s.port <= 0) continue;
        dispatch_group_enter(grp);
        dispatch_async(q, ^{
            dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
            BOOL ok = NO, icmp = NO;
            NSArray<NSNumber *> *ps = s.allPorts.count ? s.allPorts : @[@(s.port)];
            for (NSNumber *pn in ps) {
                gLastUDPWasICMP = NO;
                BOOL r = VNCProbePort(s.host, pn.integerValue, 1.5);
                if (r) { ok = YES; break; }
                if (gLastUDPWasICMP) icmp = YES;
            }
            dispatch_semaphore_signal(sem);
            @synchronized (gProbeResults) {
                // 0=未知 1=OK 2=ICMP 不可达
                // ★ 系统 VPN 当前连着的 host 一定是能连的 → 探测失败也不覆盖
                BOOL active = (gActiveVPNHost.length && [gActiveVPNHost isEqualToString:s.host]);
                if (active) ok = YES;
                gProbeResults[s.host] = ok ? @1 : (icmp ? @2 : @0);
            }
            {
                static int pN = 0;
                int n = __sync_fetch_and_add(&pN, 1);
                // ★ OK 必打（不节流）；失败按 12 条 + 每 50 条打一次
                if (ok || n < 12 || (n % 50) == 0) {
                    VNCLog(@"probe %@:%ld(%@) -> %@", s.host, (long)s.port,
                           VNCPortIsUDP(s.port) ? @"udp" : @"tcp",
                           ok ? @"OK" : (icmp ? @"ICMP-unreach" : @"no-reply"));
                }
            }
            dispatch_async(dispatch_get_main_queue(), ^{ VNCUpdateBar(); });
            dispatch_group_leave(grp);
        });
    }
    dispatch_group_notify(grp, dispatch_get_main_queue(), ^{
        gBatchProbing = NO;
        VNCUpdateBar();
        {
            NSInteger okN = 0, icmpN = 0, unkN = 0;
            @synchronized (gProbeResults) {
                for (NSString *h in gProbeResults.allKeys) {
                    int v = [gProbeResults[h] intValue];
                    if (v == 1) okN++;
                    else if (v == 2) icmpN++;
                    else unkN++;
                }
            }
            VNCLog(@"batch done (ok=%ld icmp=%ld unknown=%ld, tested=%lu/%lu)",
                   (long)okN, (long)icmpN, (long)unkN,
                   (unsigned long)gProbeCursor, (unsigned long)gProbeAll.count);
            {
                NSMutableArray *oks = [NSMutableArray array];
                @synchronized (gProbeResults) {
                    for (NSString *h in gProbeResults.allKeys) {
                        if ([gProbeResults[h] intValue] == 1) [oks addObject:h];
                    }
                }
                if (oks.count > 0 && oks.count <= 30) {
                    VNCLog(@"OK hosts: %@", [oks componentsJoinedByString:@","]);
                }
            }
        }
        VNCPanelRefresh();
        if (gProbePending) {          // 数据变了 → 全部重来
            gProbePending = NO;
            gProbeAll = nil; gProbeCursor = 0; gProbeTargets = nil;
            @synchronized (gProbeResults) { [gProbeResults removeAllObjects]; }
            VNCReapplyActiveHost();          // ★ 清空后把当前连着的节点标回 ✅
            VNCRunProbes();
        }
    });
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


// 文字归一化：去空格/连字符/全角标点 + 小写（UI 与 aliasName 写法差异）


// 名称索引：归一化名字 -> 服务器数组（唯一才用）
// 探测范围：1321 条全测太慢 → 按 delay 排序取前 40（delay 小的先测）


// 展示名：US-LosAngeles-14 → "US 洛杉矶 14"
static NSString *VNCDisplayNameFor(VNCServer *sv) {
    if (!sv.aliasName.length) return sv.clusterName.length ? sv.clusterName : (sv.host ?: @"?");
    NSDictionary *t = VNCLoadLocTable();
    NSArray *parts = [sv.aliasName componentsSeparatedByString:@"-"];
    if (parts.count >= 2) {
        NSString *country = parts[0];
        NSString *city = parts[1];
        NSString *num = (parts.count >= 3) ? parts[2] : @"";
        NSString *cnCity = t[[NSString stringWithFormat:@"%@::%@::", country, city]] ?: city;
        if (num.length) return [NSString stringWithFormat:@"%@ %@ %@", country, cnCity, num];
        return [NSString stringWithFormat:@"%@ %@", country, cnCity];
    }
    return sv.aliasName;
}

static void VNCBuildDisplayNames(void) {
    for (VNCServer *sv in gServers) {
        if (!sv.displayName.length) sv.displayName = VNCDisplayNameFor(sv);
    }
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
    VNCBuildDisplayNames();
    {
        NSInteger vh = 0, vp = 0;
        for (VNCServer *sv in gServers) {
            if (VNCHostLooksValid(sv.host)) vh++;
            if (sv.port > 0) vp++;
        }
        VNCLog(@"reload: %lu servers, validHost=%ld withPort=%ld",
               (unsigned long)gServers.count, (long)vh, (long)vp);
    }
    // 数据变了 → 分批状态清零，从第一批重新开始
    if (gBatchProbing) {
        gProbePending = YES;     // 本批结束后 notify 块里会重置并重跑
    } else {
        gProbeAll = nil;
        gProbeCursor = 0;
        gProbeTargets = nil;
        @synchronized (gProbeResults) { [gProbeResults removeAllObjects]; }
        VNCReapplyActiveHost();          // ★ 同上
        VNCRunProbes();
    }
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

// ============================================================================
// 4) 顶部浮层 UI + 结果面板
//     ★ v1.4：放弃「在 App 列表每行贴 ✅」（SwiftUI 不暴露行文字，OCR 也靠运气）
//       改为：顶部 banner 显示汇总，点击展开自己的结果面板（按可连/延迟排序）
// ============================================================================
static UIView *gBar = nil;
static UILabel *gBarLabel = nil;
static UIView *gPanelBg = nil;     // 展开的黑色面板
static UILabel *gPanelLabel = nil; // 面板里的文字
static UIScrollView *gPanelScroll = nil;
static BOOL gPanelOpen = NO;

// 点击处理 target（target-action，兼容所有 iOS）
@interface VNCButtonTarget : NSObject
@property (nonatomic, copy) void (^onTap)(void);
- (void)tapped;
@end
@implementation VNCButtonTarget
- (void)tapped { if (self.onTap) self.onTap(); }
@end
static VNCButtonTarget *gCloseTarget = nil;
static VNCButtonTarget *gOpenTarget = nil;
static VNCButtonTarget *gNextTarget = nil;
static UIButton *gNextBtn = nil;

// 把 gProbeTargets（或 gServers）排成「可连在前，其次 delay 小」的列表
static NSArray<VNCServer *> *VNCSortedProbeList(void) {
    NSArray *src = gProbeTargets.count ? gProbeTargets : gServers;
    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:src.count];
    for (VNCServer *sv in src) if (sv.displayName.length) [arr addObject:sv];
    if (arr.count == 0) return src;
    [arr sortUsingComparator:^NSComparisonResult(VNCServer *a, VNCServer *b) {
        BOOL oa = NO, ob = NO;
        @synchronized (gProbeResults) {
            oa = ([gProbeResults[a.host] intValue] == 1);
            ob = ([gProbeResults[b.host] intValue] == 1);
        }
        if (oa != ob) return oa ? NSOrderedAscending : NSOrderedDescending;
        double da = a.delay > 0 ? a.delay : 99999;
        double db = b.delay > 0 ? b.delay : 99999;
        return da < db ? NSOrderedAscending : (da > db ? NSOrderedDescending : NSOrderedSame);
    }];
    return arr;
}

// 面板内容重算（探测结果变化时调用；面板打开着就实时更新）
static void VNCPanelRefresh(void) {
    if (!gPanelOpen || !gPanelLabel) return;
    static CFTimeInterval lastPR = 0;
    CFTimeInterval nowPR = CACurrentMediaTime();
    if (nowPR - lastPR < 0.8) return;
    lastPR = nowPR;
    @try {
        NSMutableString *sb = [NSMutableString string];
        NSUInteger okN = 0, icmpN = 0, unkN = 0, testedN = 0, shown = 0;
        NSArray *arr = VNCSortedProbeList();
        for (VNCServer *sv in arr) {
            int st = -1; BOOL has = NO;
            @synchronized (gProbeResults) {
                NSNumber *v = gProbeResults[sv.host];
                has = (v != nil); st = has ? [v intValue] : -1;
            }
            if (!has) continue;          // 没测过的先不显示
            testedN++;
            if (st == 1) okN++;
            else if (st == 2) icmpN++;
            else unkN++;
            if (shown >= 300) continue;
            NSString *name = sv.displayName.length ? sv.displayName : (sv.aliasName ?: @"?");
            NSString *d = (sv.delay > 0) ? [NSString stringWithFormat:@"%ldms", (long)sv.delay] : @"-";
            NSString *mark = (st == 1) ? @"✅" : (st == 2 ? @"❌" : @"⚠️");
            [sb appendFormat:@"%@ %@  %@  %@:%ld\n",
             mark, name, d, sv.host, (long)sv.port];
            shown++;
        }
        if (testedN > shown) {
            [sb appendFormat:@"... 还有 %lu 条未显示\n", (unsigned long)(testedN - shown)];
        }
        NSUInteger totalN = gProbeAll ? gProbeAll.count : arr.count;
        NSString *header = [NSString stringWithFormat:
            @"可连 %lu / 无响应 %lu / 不可达 %lu（已测 %lu，共 %lu）\n\n",
            (unsigned long)okN, (unsigned long)unkN, (unsigned long)icmpN,
            (unsigned long)testedN, (unsigned long)totalN];
        gPanelLabel.text = [header stringByAppendingString:sb];
        CGFloat lw = gPanelScroll ? gPanelScroll.bounds.size.width - 20 : 300;
        CGSize sz = [gPanelLabel sizeThatFits:CGSizeMake(lw, CGFLOAT_MAX)];
        gPanelLabel.frame = CGRectMake(10, 0, lw, MAX(sz.height, 1));
        if (gPanelScroll) {
            gPanelScroll.contentSize = CGSizeMake(gPanelScroll.bounds.size.width,
                                                  MAX(sz.height + 8, 1));
        }
        if (gNextBtn) {
            NSUInteger left = (gProbeAll && gProbeCursor < gProbeAll.count)
                ? (gProbeAll.count - gProbeCursor) : 0;
            if (gBatchProbing) {
                [gNextBtn setTitle:@"探测中…" forState:UIControlStateNormal];
                gNextBtn.enabled = NO;
            } else if (left > 0) {
                NSUInteger nb = (gBatchCount == 0) ? 100 : 200;
                [gNextBtn setTitle:[NSString stringWithFormat:@"再测 %lu 条（剩 %lu）▾",
                                     (unsigned long)nb, (unsigned long)left]
                          forState:UIControlStateNormal];
                gNextBtn.enabled = YES;
            } else {
                [gNextBtn setTitle:@"已全部测完" forState:UIControlStateNormal];
                gNextBtn.enabled = NO;
            }
        }
    } @catch (NSException *e) {}
}



static void VNCPanelClose(void) {
    @try { [gPanelBg removeFromSuperview]; } @catch (NSException *e) {}
    if (gBar) gBar.hidden = NO;            // ★ 恢复底部 banner
    gPanelBg = nil;
    gPanelLabel = nil;
    gPanelScroll = nil;
    gNextBtn = nil;
    gPanelOpen = NO;
    VNCLog(@"panel closed");
}

static void VNCPanelOpen(UIWindow *win) {
    if (!win || gPanelBg) return;
    @try {
        CGFloat W = win.bounds.size.width, H = win.bounds.size.height;
        CGFloat top = MAX(win.safeAreaInsets.top, 20.0);
        CGFloat y0 = top + 4, ph = H - y0 - 60;
        gPanelBg = [[UIView alloc] initWithFrame:CGRectMake(0, y0, W, ph)];
        gPanelBg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.93];
        gPanelBg.autoresizingMask = UIViewAutoresizingFlexibleHeight | UIViewAutoresizingFlexibleWidth;

        // 顶部关闭条
        UIButton *close = [UIButton buttonWithType:UIButtonTypeCustom];
        close.frame = CGRectMake(0, 0, W, 30);
        close.backgroundColor = [UIColor colorWithWhite:0.18 alpha:1];
        [close setTitle:@"✕ 关闭（点这里）" forState:UIControlStateNormal];
        [close setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        close.titleLabel.font = [UIFont systemFontOfSize:12];
        if (!gCloseTarget) gCloseTarget = [VNCButtonTarget new];
        gCloseTarget.onTap = ^{ VNCPanelClose(); };
        [close addTarget:gCloseTarget action:@selector(tapped) forControlEvents:UIControlEventTouchUpInside];
        [gPanelBg addSubview:close];

        // 列表文字（可滚动；底部留 36 给「再测」按钮）
        gPanelScroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0, 32, W, ph - 32 - 36)];
        gPanelScroll.backgroundColor = [UIColor clearColor];
        UILabel *lb = [[UILabel alloc] initWithFrame:CGRectMake(10, 0, W - 20, ph - 50)];
        lb.numberOfLines = 0;
        lb.font = [UIFont systemFontOfSize:11];
        lb.textColor = [UIColor whiteColor];
        lb.backgroundColor = [UIColor clearColor];
        lb.userInteractionEnabled = NO;
        gPanelLabel = lb;
        [gPanelScroll addSubview:lb];
        [gPanelBg addSubview:gPanelScroll];

        // 底部：再测 100 条（上移 20，避开 home indicator）
        gNextBtn = [UIButton buttonWithType:UIButtonTypeCustom];
        gNextBtn.frame = CGRectMake(0, ph - 56, W, 36);
        gNextBtn.backgroundColor = [UIColor colorWithRed:0.0 green:0.4 blue:0.12 alpha:1];
        [gNextBtn setTitle:@"再测 100 条 ▾" forState:UIControlStateNormal];   // 首次 100，之后 200（refresh 里更新）
        [gNextBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        gNextBtn.titleLabel.font = [UIFont systemFontOfSize:13];
        if (!gNextTarget) gNextTarget = [VNCButtonTarget new];
        gNextTarget.onTap = ^{
            VNCLog(@"next batch tapped (cursor=%lu/%lu)",
                   (unsigned long)gProbeCursor, (unsigned long)gProbeAll.count);
            if (gBatchProbing) return;
            VNCRunProbes();
        };
        [gNextBtn addTarget:gNextTarget action:@selector(tapped) forControlEvents:UIControlEventTouchUpInside];
        [gPanelBg addSubview:gNextBtn];

        gPanelBg.layer.zPosition = 4000;
        [win addSubview:gPanelBg];
        if (gBar) gBar.hidden = YES;      // ★ 隐藏底部 banner（不再叠在面板上）
        gPanelOpen = YES;
        VNCPanelRefresh();
        VNCLog(@"panel opened");
    } @catch (NSException *e) {
        VNCLog(@"panel ex: %@", e);
    }
}

// banner 位置：屏幕底部（safeArea 之上）。★ 不能放 y=0（状态栏区域触摸被 SpringBoard 接管）
static CGFloat VNCBarY(UIWindow *win, CGFloat barH) {
    CGFloat H = win.bounds.size.height;
    CGFloat sb = win.safeAreaInsets.bottom;
    if (sb <= 0) sb = 20;               // 兜底
    CGFloat y = H - sb - barH - 8;
    if (y < 80) y = 80;
    return y;
}

static void VNCInstallBar(UIWindow *window) {
    if (!window || gBar) return;
    @try {
        CGFloat W = window.bounds.size.width;
        CGFloat h = 34;
        gBar = [[UIView alloc] initWithFrame:CGRectMake(0, VNCBarY(window, h), W, h)];
        gBar.backgroundColor = [UIColor colorWithRed:0 green:0.3 blue:0 alpha:0.88];
        gBar.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleTopMargin;
        gBar.userInteractionEnabled = YES;
        gBar.layer.zPosition = 5000;

        gBarLabel = [[UILabel alloc] initWithFrame:CGRectMake(10, 0, W - 20, h)];
        gBarLabel.textColor = [UIColor whiteColor];
        gBarLabel.font = [UIFont systemFontOfSize:12];
        gBarLabel.adjustsFontSizeToFitWidth = YES;
        gBarLabel.text = @"VPNNodeCheck 就绪，正在探测…";
        gBarLabel.userInteractionEnabled = NO;
        [gBar addSubview:gBarLabel];

        UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
        btn.frame = gBar.bounds;
        btn.backgroundColor = [UIColor clearColor];
        btn.userInteractionEnabled = YES;
        __weak UIWindow *weakWin = window;
        if (!gOpenTarget) gOpenTarget = [VNCButtonTarget new];
        gOpenTarget.onTap = ^{
            UIWindow *w = weakWin;
            for (UIWindow *ww in [UIApplication sharedApplication].windows) {
                if (ww.isKeyWindow) { w = ww; break; }
            }
            if (gPanelOpen) VNCPanelClose();
            else VNCPanelOpen(w);
        };
        [btn addTarget:gOpenTarget action:@selector(tapped) forControlEvents:UIControlEventTouchUpInside];
        [gBar addSubview:btn];

        // ★ 挂 window（不挂 rootViewController.view，避免被 SwiftUI 布局挤掉）
        [window addSubview:gBar];
        [window bringSubviewToFront:gBar];
        VNCLog(@"bar installed (bottom, tap = panel)");
    } @catch (NSException *e) {}
}

static void VNCUpdateBar(void) {
    static CFTimeInterval last = 0;
    CFTimeInterval now = CACurrentMediaTime();
    if (now - last < 0.3) return;
    last = now;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBarLabel) return;
        NSInteger done = 0, okCount = 0, icmpCount = 0, unkCount = 0;
        @synchronized (gProbeResults) {
            done = (NSInteger)gProbeResults.count;
            for (NSString *h in gProbeResults.allKeys) {
                int v = [gProbeResults[h] intValue];
                if (v == 1) okCount++;
                else if (v == 2) icmpCount++;
                else unkCount++;
            }
        }
        NSInteger total = (NSInteger)gProbeAll.count;
        NSString *txt;
        if (gBatchProbing) {
            txt = [NSString stringWithFormat:@"探测中 已测 %ld/%ld 可连 %ld ⚠️%ld ❌%ld ▾",
                   (long)done, (long)total, (long)okCount, (long)unkCount, (long)icmpCount];
        } else if (gProbeAll && gProbeCursor < gProbeAll.count) {
            txt = [NSString stringWithFormat:@"已测 %ld/%ld 可连 %ld ⚠️%ld ❌%ld 点面板继续 ▾",
                   (long)done, (long)total, (long)okCount, (long)unkCount, (long)icmpCount];
        } else {
            txt = [NSString stringWithFormat:@"全部测完 可连 %ld ⚠️%ld ❌%ld /%ld ▾",
                   (long)okCount, (long)unkCount, (long)icmpCount, (long)total];
        }
        gBarLabel.text = txt;
        VNCPanelRefresh();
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
        VNCBuildDisplayNames();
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
            VNCNetBaseline();
            VNCRunProbes();
            VNCReadActiveVPNHost();
            // ★ 解密重试：构造函数里 transformer 可能还没注册（host 是乱码）
            //   1.5s/3s/6s 各试一次；一旦 host 变成合法 IP → 重载 + 重探
            for (NSNumber *msd in @[@1500, @3000, @6000]) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                             (int64_t)([msd doubleValue] * NSEC_PER_MSEC)),
                               dispatch_get_main_queue(), ^{
                    @try {
                        id t = [NSValueTransformer valueTransformerForName:@"CryptoStringTransformer"];
                        VNCLog(@"decrypt retry @%.1fs transformer=%@",
                               [msd doubleValue] / 1000.0,
                               t ? NSStringFromClass([t class]) : @"(nil)");
                        VNCReloadServers(NO);
                    } @catch (NSException *e) {}
                });
            }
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
