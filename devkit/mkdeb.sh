#!/bin/sh
# 打 deb（不依赖 Theos / dpkg-deb，纯 Python 拼 ar）
#
# 用法：sh devkit/mkdeb.sh <arch> <version>
set -eu

ARCH="${1:?用法: mkdeb.sh <arch> <version>}"
VER="${2:?用法: mkdeb.sh <arch> <version>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILDDIR="${3:-$ROOT/.build}"
STAGE="$BUILDDIR/stage"
OUT="$BUILDDIR/out"
PKG="com.fengb.vpnnnodecheck"
NAME="VPNNodeCheck"

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/Library/MobileSubstrate/DynamicLibraries" \
         "$OUT"

# ---- 载荷：dylib + 注入过滤 ----
cp "$BUILDDIR/$NAME.dylib" "$STAGE/Library/MobileSubstrate/DynamicLibraries/$NAME.dylib"
cp "$ROOT/$NAME.plist"     "$STAGE/Library/MobileSubstrate/DynamicLibraries/$NAME.plist"

find "$STAGE" -type d -exec chmod 755 {} \;
find "$STAGE" -type f -exec chmod 644 {} \;
# ★ dylib 必须 755：644 会被 ellekit / RootHide 的加载器拒绝
chmod 755 "$STAGE/Library/MobileSubstrate/DynamicLibraries/$NAME.dylib"

# ---- control ----
# ★ Depends 用 `mobilesubstrate | ellekit`：RootHide 用 ellekit。
cat > "$STAGE/DEBIAN/control" <<EOF
Package: $PKG
Name: 节点连通检测
Version: $VER
Architecture: $ARCH
Description: VPN Super 节点真实连通性检测
 App 的延迟只用 ICMP ping 测 host 可达，不代表 VPN 能连上。
 本插件在 App 内显示每个节点「真实连通」与否：
    · 用 App 自己的连接引擎尝试连接节点并记录结果
    · 把「真连通 / 失败」与 App 的 ping 延迟并列显示
 不改 App 服务器选择逻辑，只做观测。
Maintainer: liehuu
Author: liehuu
Section: Tweaks
Depends: mobilesubstrate | ellekit
EOF
chmod 644 "$STAGE/DEBIAN/control"

# ---- postinst ----
# ★★ 绝不 respring / sbreload / killall SpringBoard（dpkg 末步杀 Sileo → 半装）
cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
printf '\n'
printf '节点连通检测 已安装。\n'
printf '\n'
printf '生效方式：完全退出 VPN Super 再重新打开。\n'
printf '进入「选择服务器位置」页面，节点旁会显示真实连通标记。\n'
printf '日志：/var/mobile/VPNNodeCheck.txt\n'
printf '\n'
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/postinst"

# ---- 打包 ----
DEB="$OUT/${PKG}_${VER}_${ARCH}.deb"
export STAGE OUT DEB
python3 - <<'PY'
import io, os, lzma, tarfile, gzip, hashlib, time

stage = os.environ['STAGE']
deb   = os.environ['DEB']
_MTIME = int(os.environ.get('SOURCE_DATE_EPOCH') or 1700000000)


def _is_exec(rel):
    if rel.endswith('.dylib'):
        return True
    if rel.startswith('DEBIAN/') and rel.split('/')[-1] in \
            ('postinst', 'postrm', 'preinst', 'prerm'):
        return True
    return False


def _tar():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.GNU_FORMAT) as tf:
        for root, dirs, files in os.walk(stage):
            rel_root = os.path.relpath(root, stage).replace('\\', '/')
            if rel_root == 'DEBIAN' or rel_root.startswith('DEBIAN/'):
                dirs[:] = []
                continue
            if rel_root == '.':
                dirs[:] = [d for d in dirs if d != 'DEBIAN']
            dirs.sort()
            files.sort()
            for name in dirs:
                full = os.path.join(root, name)
                ti = tf.gettarinfo(full, arcname='./' + os.path.relpath(full, stage))
                ti.mode = 0o755
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = 'root'
                ti.mtime = _MTIME
                tf.addfile(ti)
            for name in files:
                full = os.path.join(root, name)
                ti = tf.gettarinfo(full, arcname='./' + os.path.relpath(full, stage))
                rel = os.path.relpath(full, stage).replace('\\', '/')
                ti.mode = 0o755 if _is_exec(rel) else 0o644
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = 'root'
                ti.mtime = _MTIME
                with open(full, 'rb') as fh:
                    tf.addfile(ti, fh)
    return buf.getvalue()


data = lzma.compress(_tar(), format=lzma.FORMAT_XZ)

ctl = io.BytesIO()
with tarfile.open(fileobj=ctl, mode='w', format=tarfile.GNU_FORMAT) as tf:
    for name in ('control', 'postinst'):
        p = os.path.join(stage, 'DEBIAN', name)
        if os.path.exists(p):
            ti = tf.gettarinfo(p, arcname='./' + name)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = 'root'
            ti.mode = 0o755 if name in ('postinst', 'prerm', 'preinst', 'postrm') else 0o644
            ti.mtime = _MTIME
            with open(p, 'rb') as fh:
                tf.addfile(ti, fh)
control = gzip.compress(ctl.getvalue(), mtime=0)


def _check_no_pax_headers(raw, label):
    bad = []
    off = 0
    n = len(raw)
    while off + 512 <= n:
        blk = raw[off:off + 512]
        if blk == b'\x00' * 512:
            break
        tf_ = blk[156:157]
        size_f = blk[124:136].rstrip(b'\x00 ').decode('ascii', 'replace')
        try:
            size = int(size_f, 8) if size_f else 0
        except ValueError:
            size = 0
        if tf_ in (b'x', b'g'):
            nm = blk[0:100].rstrip(b'\x00').decode('ascii', 'replace')
            bad.append('%s@%d' % (nm, off))
        off += 512 + ((size + 511) // 512) * 512
    if bad:
        print('  ✗ %s 里有 %d 个 PAX 扩展头' % (label, len(bad)))
        for b in bad[:6]:
            print('      ', b)
        raise SystemExit(1)


_check_no_pax_headers(lzma.decompress(data), 'data.tar')
_check_no_pax_headers(gzip.decompress(control), 'control.tar')
print('  ✓ tar 无 PAX 扩展头（GNU_FORMAT）')

members = [
    ('debian-binary', b'2.0\n'),
    ('control.tar.gz', control),
    ('data.tar.xz', data),
]

out = io.BytesIO()
out.write(b'!<arch>\n')
for name, blob in members:
    hdr = ('%-16s' % name).encode()
    hdr += ('%-12s' % str(int(time.time()))).encode()
    hdr += ('%-6s' % '0').encode()
    hdr += ('%-6s' % '0').encode()
    hdr += ('%-8s' % '100644').encode()
    hdr += ('%-10s' % str(len(blob))).encode()
    hdr += b'`\n'
    out.write(hdr)
    out.write(blob)
    if len(blob) % 2:
        out.write(b'\n')

blob = out.getvalue()
open(deb, 'wb').write(blob)
print('  %s  %d B  sha256=%s' % (os.path.basename(deb), len(blob),
                                 hashlib.sha256(blob).hexdigest()[:16]))
PY

echo "  -> $DEB"
