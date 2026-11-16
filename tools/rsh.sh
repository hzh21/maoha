#!/bin/bash
# 通过 Tailscale 登录 6818 子网路由（DERP 中继不稳，自动重试）
# 用法: rsh.sh "命令"
export SSH_ASKPASS="C:/Users/Administrator/Projects/maoha/tools/askpass.bat"
export SSH_ASKPASS_REQUIRE=force
export DISPLAY=:0
HOST="${MAOHA_SSH_HOST:-root@<主机虚拟IP>}"
for i in 1 2 3 4 5 6; do
  out=$(ssh -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/c/Users/Administrator/Projects/maoha/tools/known_hosts \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no \
            -o ConnectTimeout=20 -o ServerAliveInterval=5 "$HOST" "$1" 2>&1)
  rc=$?
  if [ $rc -eq 0 ]; then echo "$out"; exit 0; fi
  if echo "$out" | grep -q "Permission denied"; then echo "$out"; exit 2; fi
  echo "# 第 $i 次失败: $(echo "$out" | tail -1)" >&2
  sleep 2
done
echo "$out"
exit 1
