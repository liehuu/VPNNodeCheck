JB=$(ls -d /var/mobile/Containers/Shared/AppGroup/.jbroot-* 2>/dev/null | head -1)
echo "JBROOT=$JB"
echo "--- dylib/plist 是否存在 ---"
find / -name "VPNNodeCheck.*" -not -path "/proc/*" 2>/dev/null
echo "--- plist 内容 ---"
cat /Library/MobileSubstrate/DynamicLibraries/VPNNodeCheck.plist 2>/dev/null
echo "--- 日志 ---"
for f in /var/mobile/VPNNodeCheck.txt /var/mobile/Documents/VPNNodeCheck.txt /tmp/VPNNodeCheck.txt; do
  if [ -f "$f" ]; then echo "FOUND $f"; head -30 "$f"; fi
done
find /var/mobile/Containers/Data/Application -maxdepth 3 -name "VPNNodeCheck.txt" 2>/dev/null | head -3
echo "--- 进程里有没有加载 ---"
ps aux 2>/dev/null | grep -i "vpn" | grep -v grep | head -3
