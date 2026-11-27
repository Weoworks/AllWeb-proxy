#!/bin/sh
# 从本地（Linux / macOS / WSL）把 allwebproxy 交叉编译并部署到远端 Alpine 主机。
#
#   sh scripts/deploy-remote.sh root@1.2.3.4 18080
#   AWP_PUBLIC_BASE=http://1.2.3.4:18080 sh scripts/deploy-remote.sh root@1.2.3.4 18080
#
# 需要本地有 go 与 ssh/scp；目标机是 Alpine（OpenRC），脚本会自动装成服务。
set -eu

HOST="${1:?usage: deploy-remote.sh user@host [port]}"
PORT="${2:-18080}"
PUBLIC_BASE="${AWP_PUBLIC_BASE:-}"

echo "== build linux/amd64 =="
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/allwebproxy ./cmd/allwebproxy

echo "== upload =="
ssh "$HOST" "mkdir -p /opt/allwebproxy/dist"
scp dist/allwebproxy "$HOST:/opt/allwebproxy/dist/allwebproxy"
scp scripts/install-alpine.sh "$HOST:/tmp/install-alpine.sh"

echo "== install =="
ssh "$HOST" "AWP_PORT=$PORT AWP_PUBLIC_BASE=$PUBLIC_BASE sh /tmp/install-alpine.sh"
