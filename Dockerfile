# syntax=docker/dockerfile:1
# ---- build ----------------------------------------------------------------
FROM golang:1.23-alpine AS build
WORKDIR /src

# Dependencies first (the project has none outside the standard library, but
# keeping the split makes later additions cheap).
COPY go.mod ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" \
    -o /out/allwebproxy ./cmd/allwebproxy

# ---- runtime --------------------------------------------------------------
# Alpine keeps the image tiny while still providing ca-certificates and wget
# (used by the healthcheck). The binary itself is static, so it also runs on
# scratch or on any other musl/glibc distro.
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -H -u 10001 -s /sbin/nologin awp \
 && mkdir -p /data/state \
 && chown -R awp:awp /data

COPY --from=build /out/allwebproxy /usr/local/bin/allwebproxy

USER awp
WORKDIR /data

ENV AWP_LISTEN=:8080 \
    AWP_STATE_DIR=/data/state \
    AWP_LOG_LEVEL=info

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/api/health || exit 1

ENTRYPOINT ["/usr/local/bin/allwebproxy"]
