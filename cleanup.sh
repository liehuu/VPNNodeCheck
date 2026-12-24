#!/bin/sh
# 清理两个目录里的旧 VPNNodeCheck（装新包之前跑）
rm -f /usr/lib/TweakInject/VPNNodeCheck.dylib
rm -f /usr/lib/TweakInject/VPNNodeCheck.plist
rm -f /Library/MobileSubstrate/DynamicLibraries/VPNNodeCheck.dylib
rm -f /Library/MobileSubstrate/DynamicLibraries/VPNNodeCheck.plist
echo "cleaned:"
ls -la /usr/lib/TweakInject/VPNNodeCheck.* 2>/dev/null || echo "  TweakInject: none"
ls -la /Library/MobileSubstrate/DynamicLibraries/VPNNodeCheck.* 2>/dev/null || echo "  MobileSubstrate: none"
