echo "=== 1) 两个目录里都有啥 ==="
ls -la /usr/lib/TweakInject/VPNNodeCheck.* 2>/dev/null
ls -la /Library/MobileSubstrate/DynamicLibraries/VPNNodeCheck.* 2>/dev/null

echo ""
echo "=== 2) TweakInject 里 plist 的 bundle id（关键：是不是旧的 com. 前缀）==="
cat /usr/lib/TweakInject/VPNNodeCheck.plist 2>/dev/null
echo "---"
cat /Library/MobileSubstrate/DynamicLibraries/VPNNodeCheck.plist 2>/dev/null

echo ""
echo "=== 3) TweakInject 目录里有哪些别的插件 ==="
ls /usr/lib/TweakInject/ 2>/dev/null | head -20

echo ""
echo "=== 4) 有没有日志 ==="
for f in /var/mobile/VPNNodeCheck.txt /var/mobile/Documents/VPNNodeCheck.txt /tmp/VPNNodeCheck.txt; do
  [ -f "$f" ] && { echo "FOUND: $f"; head -40 "$f"; }
done
find /var/mobile/Containers/Data/Application -maxdepth 3 -name "VPNNodeCheck.txt" 2>/dev/null | head -3
