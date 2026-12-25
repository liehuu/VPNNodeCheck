#!/bin/sh
# VPNNodeCheck 构建 —— 零 Theos（clang + codesign + mkdeb.sh 拼 ar）
#
# 用法：sh devkit/build.sh <arch-label> <version>
#   arch-label : iphoneos-arm64 | iphoneos-arm64e   （只影响 deb 的 Architecture）
#
# ★ 宿主 = VPN Super (com.mobi.mobilejump.freevpn)，App Store 分发 -> arm64 进程。
#   dylib 固定编 arm64；arm64e 只作 deb 标签（两个包 dylib 字节相同）。
# ★ install_name 必须 @loader_path/.jbroot/...（RootHide 加载器约定）
# ★ 必须自签：RootHide / ellekit 跳过无 LC_CODE_SIGNATURE 的 dylib
set -eu

ARCH_NAME="${1:?用法: build.sh <iphoneos-arm64|iphoneos-arm64e> <version>}"
VER="${2:?用法: build.sh <iphoneos-arm64|iphoneos-arm64e> <version>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/.build"
mkdir -p "$BUILD"

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
echo "SDK : $SDK"

CPU="arm64"
TRIPLE="arm64-apple-ios14.0"

xcrun clang -target "$TRIPLE" -isysroot "$SDK" \
  -dynamiclib -fobjc-arc -Os -Wall -Wextra \
  -Wno-unused-parameter \
  -framework Foundation -framework UIKit \
  -framework NetworkExtension \
  -framework Vision \
  -lsqlite3 \
  -framework CoreGraphics -framework QuartzCore -framework CoreFoundation \
  -Xlinker -install_name -Xlinker \
    "@loader_path/.jbroot/Library/MobileSubstrate/DynamicLibraries/VPNNodeCheck.dylib" \
  "$ROOT/main.m" \
  -o "$BUILD/VPNNodeCheck.dylib"

codesign --force --sign - --timestamp=none "$BUILD/VPNNodeCheck.dylib"

# ---------- 产物闸门 ----------
xcrun lipo -info "$BUILD/VPNNodeCheck.dylib" | grep -q "arm64" \
  || { echo "✗ dylib 缺 arm64 切片"; exit 1; }

DTYPE=$(od -An -tu4 -j12 -N4 "$BUILD/VPNNodeCheck.dylib" | tr -d ' ')
[ "$DTYPE" = "6" ] || { echo "✗ dylib Mach-O 类型 $DTYPE != 6（MH_DYLIB）"; exit 1; }

xcrun otool -l "$BUILD/VPNNodeCheck.dylib" | grep -q "LC_CODE_SIGNATURE" \
  || { echo "✗ dylib 缺 LC_CODE_SIGNATURE（RootHide 会跳过不加载）"; exit 1; }

echo "=== 产物体检 ==="
echo "--- install_name ---"
xcrun otool -l "$BUILD/VPNNodeCheck.dylib" | grep -A2 LC_ID_DYLIB | head -4
echo "---------------"
/usr/bin/file "$BUILD/VPNNodeCheck.dylib"
ls -l "$BUILD/VPNNodeCheck.dylib"

sh "$ROOT/devkit/mkdeb.sh" "$ARCH_NAME" "$VER"
