# allwebproxy

单文件、零依赖的反向代理：把任意网址塞进自己的界面里浏览，一个二进制搞定。

- 前端 + 后端都在同一个可执行文件里（内嵌 SPA，不需要 npm、不需要数据库）
- 默认**直连模式**：代理页有真实 origin，YouTube / Google 这类重型站点能正常跑
- 也可以切**加密模式**：HTML 由后端 AES-256-GCM 加密，浏览器里解密后渲染
- 支持 m3u8 / HLS 逐行改写，分片与密钥自动走代理
- 多后端管理、会话级 Cookie、WebSocket、分享链接（可带登录状态）
- 访客有自己的身份与 Cookie 副本，管理员可以控制访客能走多远

![界面预览](docs/screenshots/youtube.png)

## 下载

到 [Releases](https://github.com/Weoworks/AllWeb-proxy/releases/latest) 下载对应平台，解压即用（单个二进制，无运行时依赖）。

| 平台 | 架构 | 文件 |
| --- | --- | --- |
| Linux | x86-64 | `allwebproxy_1.0.0_linux_amd64.tar.gz` |
| Linux | arm64 | `allwebproxy_1.0.0_linux_arm64.tar.gz` |
| Linux | armv7 | `allwebproxy_1.0.0_linux_armv7.tar.gz` |
| Linux | x86 (32 位) | `allwebproxy_1.0.0_linux_386.tar.gz` |
| macOS | Apple Silicon | `allwebproxy_1.0.0_darwin_arm64.tar.gz` |
| macOS | Intel | `allwebproxy_1.0.0_darwin_amd64.tar.gz` |
| Windows | x86-64 | `allwebproxy_1.0.0_windows_amd64.zip` |
| Windows | arm64 | `allwebproxy_1.0.0_windows_arm64.zip` |

每个压缩包里就是二进制本身，校验和在同页的 `allwebproxy_1.0.0_checksums.txt`。

## 快速开始

```bash
# Linux / macOS：解压后直接跑，密钥会打印在启动信息里
tar -xzf allwebproxy_1.0.0_linux_amd64.tar.gz
./allwebproxy --listen 127.0.0.1:8080 --state-dir ./state
# 浏览器打开 http://127.0.0.1:8080 ，把 API key 填进「后端」里
```

```powershell
# Windows
Expand-Archive allwebproxy_1.0.0_windows_amd64.zip -DestinationPath .
.\allwebproxy.exe --listen 127.0.0.1:8080 --state-dir .\state
```

```bash
# Docker（仓库里带了 Dockerfile）
docker build -t allwebproxy .
docker run -d --name allwebproxy -p 8080:8080 -v awp-state:/state \
  allwebproxy --listen 0.0.0.0:8080 --state-dir /state
```

```bash
# 从源码编译（只需要 Go 1.23+）
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o allwebproxy ./cmd/allwebproxy
```

常用参数：

| 参数 | 说明 |
| --- | --- |
| `--listen` | 监听地址，默认 `127.0.0.1:8080` |
| `--state-dir` | 会话、Cookie、分享台账的落盘目录 |
| `--public-base` | 对外地址，分享链接与代理 URL 用它拼（NAT 后必须给） |
| `--tls-auto` | 自动生成并复用自签证书，直接跑 HTTPS |
| `--documents` | `direct` / `envelope` / `both`，默认 `both` |
| `--admin-key` | 打开管理接口（分享总览、清理、访客策略） |
| `--serve` | `all` / `frontend` / `backend`，前后端分离部署用 |

完整参数与部署方式见 [使用手册](docs/USAGE.md)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/USAGE.md](docs/USAGE.md) | 部署（Alpine / systemd / Docker）、配置表、分享、Cookie、脚本、访客策略 |
| [docs/TECHNICAL.md](docs/TECHNICAL.md) | 请求链路、信封加密、路径派生、Service Worker、HLS、安全模型、HTTP API |

## 注意

- 代理 URL 本身就是凭证，拿到就能访问那个站点；分享链接请当成密码对待。
- 自签证书需要客户端信任一次（`/tls.crt` 可直接下载），有域名就换 Let's Encrypt。
- 只部署给可信的人用：它能把任意公网地址代理进你的浏览器。
