#!/bin/bash
# 分片推送 APK 到手机再拼接，规避 adb 长传输中断（约 2MB 处必断）
# 注意：每次脚本启动 adb server 都是新的，必须先 connect 并等到状态 device
set -u
export MSYS_NO_PATHCONV=1

ADB="/c/Users/Administrator/Projects/maoha/work/adb/platform-tools/adb.exe"
APK="/c/Users/Administrator/Projects/maoha/com.maoha.controller.mesh.apk"
DEV="<手机虚拟IP>:5555"
DEVTMP="/data/local/tmp"
PART_SIZE=$((1024 * 1024))

wait_device() {
  local i out
  for i in $(seq 1 30); do
    out=$("$ADB" devices 2>&1 | tr -d '\r')
    if echo "$out" | grep -q "${DEV}[[:space:]]*device"; then
      return 0
    fi
    echo "  [wait $i] $("$ADB" connect "$DEV" 2>&1 | tr -d '\r') | $(echo "$out" | grep -c . ) 行"
    sleep 2
  done
  echo "  [wait] 最后状态: $(echo "$out" | tr '\n' ' ')"
  return 1
}

PARTS="/c/Users/Administrator/Projects/maoha/work/parts"
rm -rf "$PARTS" && mkdir -p "$PARTS"
split -b $PART_SIZE -d -a 2 "$APK" "$PARTS/p."
TOTAL=$(stat -c%s "$APK")
echo "APK $TOTAL 字节，分成 $(ls "$PARTS" | wc -l) 片"

"$ADB" start-server >/dev/null 2>&1
if ! wait_device; then
  echo "FAILED: 设备连不上"
  exit 1
fi
echo "设备就绪"
"$ADB" shell "rm -f $DEVTMP/p.* $DEVTMP/m.apk" >/dev/null 2>&1

fail=0
for f in "$PARTS"/p.*; do
  name=$(basename "$f")
  want=$(stat -c%s "$f")
  ok=0
  for attempt in 1 2 3 4 5; do
    if ! wait_device; then
      echo "  $name 设备掉线，重试"
      continue
    fi
    ( cd "$PARTS" && "$ADB" push "./$name" "$DEVTMP/$name" ) >/dev/null 2>&1
    got=$("$ADB" shell "stat -c %s $DEVTMP/$name 2>/dev/null" 2>/dev/null | tr -d '\r')
    if [ "$got" = "$want" ]; then
      echo "  $name OK ($got)"
      ok=1
      break
    fi
    echo "  $name 第 $attempt 次不完整 (got=${got:-none} want=$want)，重试"
    sleep 2
  done
  if [ "$ok" = 0 ]; then
    echo "  $name 放弃"
    fail=1
    break
  fi
done

if [ "$fail" = 1 ]; then
  echo "FAILED: 有分片没传完"
  exit 1
fi

if ! wait_device; then
  echo "FAILED: 拼接前设备掉线"
  exit 1
fi
got=$("$ADB" shell "cat $DEVTMP/p.* > $DEVTMP/m.apk; rm -f $DEVTMP/p.*; stat -c %s $DEVTMP/m.apk" 2>&1 | tr -d '\r' | tail -1)
echo "拼接后大小: $got （本地 $TOTAL）"
[ "$got" = "$TOTAL" ] || { echo "FAILED: 大小不一致"; exit 1; }
echo "PUSH OK"
