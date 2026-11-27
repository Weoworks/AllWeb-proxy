#!/bin/sh
# allwebproxy — Alpine Linux / OpenRC 安装脚本（在目标机上以 root 运行）
#
#   AWP_PORT=18080 AWP_PUBLIC_BASE=http://1.2.3.4:18080 sh install-alpine.sh
#
# 可选环境变量：
#   AWP_PORT         监听端口，默认 18080
#   AWP_PUBLIC_BASE  对外基础 URL（放在 NAT / 反向代理后面时必填）
#   AWP_BINARY       待安装的二进制路径，默认 /opt/allwebproxy/dist/allwebproxy
#   AWP_API_KEY      共享密钥，不填则首次启动自动生成到 state/api.key
#   AWP_TLS          auto = 用自签证书开 HTTPS（证书自动生成到 state/）
#   AWP_TLS_CERT     已有 PEM 证书路径（与 AWP_TLS_KEY 一起给出，优先于 AWP_TLS=auto）
#   AWP_TLS_KEY      已有 PEM 私钥路径
set -eu

DIR=/opt/allwebproxy
STATE="$DIR/state"
PORT="${AWP_PORT:-18080}"
PUBLIC_BASE="${AWP_PUBLIC_BASE:-}"
BINARY="${AWP_BINARY:-$DIR/dist/allwebproxy}"
API_KEY="${AWP_API_KEY:-}"
TLS_MODE="${AWP_TLS:-}"
TLS_CERT="${AWP_TLS_CERT:-}"
TLS_KEY="${AWP_TLS_KEY:-}"

if [ "$(id -u)" != "0" ]; then
  echo "please run as root" >&2
  exit 1
fi

if [ ! -f "$BINARY" ]; then
  echo "binary not found: $BINARY" >&2
  echo "upload it first, e.g. scp allwebproxy root@host:/opt/allwebproxy/dist/" >&2
  exit 1
fi

# https 上游需要 CA，日志时间需要 tzdata（busybox 自带 wget 做健康检查）
if command -v apk >/dev/null 2>&1; then
  apk add --no-cache ca-certificates tzdata >/dev/null
  update-ca-certificates >/dev/null 2>&1 || true
fi

id awp >/dev/null 2>&1 || adduser -S -D -H -h "$DIR" -s /sbin/nologin awp
mkdir -p "$STATE" "$DIR/dist"
if [ "$BINARY" != "$DIR/allwebproxy" ]; then
  install -m 0755 "$BINARY" "$DIR/allwebproxy"
fi

if [ -n "$API_KEY" ]; then
  printf "%s" "$API_KEY" > "$STATE/api.key"
  chmod 600 "$STATE/api.key"
fi

chown -R awp "$STATE" "$DIR/allwebproxy"

BASE_ARG=""
if [ -n "$PUBLIC_BASE" ]; then
  BASE_ARG="--public-base $PUBLIC_BASE"
fi

# HTTPS：要么用自签证书（自动生成、重启复用），要么用给定的证书对
TLS_ARG=""
SCHEME="http"
if [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ]; then
  TLS_ARG="--tls-cert $TLS_CERT --tls-key $TLS_KEY"
  SCHEME="https"
elif [ "$TLS_MODE" = "auto" ]; then
  TLS_ARG="--tls-auto"
  SCHEME="https"
fi

if [ "$SCHEME" = "https" ] && [ -z "$PUBLIC_BASE" ]; then
  echo "note: HTTPS 已开启但没给 AWP_PUBLIC_BASE，生成的分享链接会用请求里的 host" >&2
fi

cat > /etc/init.d/allwebproxy <<EOF
#!/sbin/openrc-run
name="allwebproxy"
description="allwebproxy — encrypted reverse proxy"

command="/opt/allwebproxy/allwebproxy"
command_args="--listen 0.0.0.0:$PORT --state-dir /opt/allwebproxy/state \
  --log-level warn --max-sessions 500 --max-document-bytes 2097152 \
  --max-asset-bytes 16777216 --persist-interval 60s --raw-documents=false $BASE_ARG $TLS_ARG"
command_user="awp"
command_background="yes"
pidfile="/run/allwebproxy.pid"

output_log="/var/log/allwebproxy.log"
error_log="/var/log/allwebproxy.log"

# 128M 小机器：把 Go 的堆上限压住，避免被 OOM 杀掉
export GOMEMLIMIT="80MiB"
export GOGC="50"

depend() {
  need net
}

start_pre() {
  checkpath --directory --owner awp --mode 0755 /opt/allwebproxy/state
  checkpath --file --owner awp --mode 0640 /var/log/allwebproxy.log
}
EOF

chmod 0755 /etc/init.d/allwebproxy
rc-update add allwebproxy default >/dev/null 2>&1 || true
rc-service allwebproxy restart || rc-service allwebproxy start

sleep 1
echo
echo "== health =="
if [ "$SCHEME" = "https" ]; then
  wget -qO- --no-check-certificate "https://127.0.0.1:$PORT/api/health" || echo "(health check failed, see /var/log/allwebproxy.log)"
else
  wget -qO- "http://127.0.0.1:$PORT/api/health" || echo "(health check failed, see /var/log/allwebproxy.log)"
fi
echo
echo "== credentials =="
echo "api key : $(cat "$STATE/api.key" 2>/dev/null || echo missing)"
echo "secret  : $(cat "$STATE/secret.key" 2>/dev/null | cut -c1-8)... (kept on the server)"
echo
echo "open    : ${PUBLIC_BASE:-$SCHEME://<this-host>:$PORT}/"
if [ "$SCHEME" = "https" ]; then
  echo "cert    : $SCHEME://<this-host>:$PORT/tls.crt  （下载后导入系统/浏览器信任，可消除警告）"
  echo "sha256  : 启动日志里有 self-signed certificate ready ... sha256=<指纹>"
fi
echo "share   : 顶栏「分享」生成 /s/<token> 链接，可设 1 小时到 30 天有效期"
