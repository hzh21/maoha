#!/bin/bash
# 经 VPS 跳板登录 6818（本地 Tailscale 路径不通时用这个）
# 用法: j6818.sh "命令"
exec ssh -o BatchMode=yes \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/c/Users/Administrator/Projects/maoha/tools/known_hosts \
    -o ProxyCommand='ssh -i /c/Users/Administrator/.ssh/gce_frps -o StrictHostKeyChecking=no -o UserKnownHostsFile=/c/Users/Administrator/Projects/maoha/tools/known_hosts -W %h:%p user@1.2.3.4' \
    -i /c/Users/Administrator/.ssh/id_ed25519 \
    -o ConnectTimeout=15 \
    root@<主机虚拟IP> "$1"
