#!/usr/bin/env bash
# 把 web 目录部署到 VPS 并重启服务。
#
#   ./deploy.sh              # 经默认主机 maoha-vps 部署
#   ./deploy.sh maoha-vps-via-hub   # 本机到 VPS 直连不通时，走 6818 跳板
#
# 首次部署会用 config.example.json 生成 config.json（token 随机），
# 之后 config.json 已存在则不覆盖，避免把访问码冲掉。
set -euo pipefail

HOST="${1:-maoha-vps}"
DIR="$(cd "$(dirname "$0")" && pwd)"
REMOTE=/home/user/maoha-web
UNIT=/etc/systemd/system/maoha-web.service

echo "==> 打包上传到 $HOST:$REMOTE"
tar czf - -C "$DIR" gateway.py server.py static config.example.json maoha-web.service README.md \
  | ssh "$HOST" "mkdir -p $REMOTE && tar xzf - -C $REMOTE"

echo "==> 初始化配置与服务"
ssh "$HOST" "bash -s" <<'REMOTE_SH'
set -e
cd /home/user/maoha-web
if [ ! -f config.json ]; then
  TOKEN="maoha-$(head -c 24 /dev/urandom | base64 | tr -dc 'a-z0-9' | head -c 10)"
  python3 - "$TOKEN" <<'PY'
import json, sys
cfg = json.load(open("config.example.json", encoding="utf-8"))
cfg["token"] = sys.argv[1]
json.dump(cfg, open("config.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
  echo "    已生成 config.json，访问码：$TOKEN"
else
  echo "    沿用已有 config.json，访问码：$(python3 -c 'import json;print(json.load(open("config.json"))["token"])')"
fi
sudo -n cp -f maoha-web.service /etc/systemd/system/maoha-web.service
sudo -n systemctl daemon-reload
sudo -n systemctl enable maoha-web >/dev/null 2>&1 || true
sudo -n systemctl restart maoha-web
sleep 2
sudo -n systemctl is-active maoha-web
REMOTE_SH

echo "==> 自检"
ssh "$HOST" "curl -s --max-time 5 http://127.0.0.1:8080/api/health; echo"
echo "==> 完成：http://$(ssh "$HOST" 'curl -s -4 --max-time 5 ifconfig.me || hostname -I | awk "{print \$1}"')"
