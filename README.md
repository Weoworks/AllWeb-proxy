# allwebproxy

一个单文件、零依赖的反向代理：把任意网址塞进自己的界面里浏览。默认是**直连模式**
——浏览器直接加载后端重写过的明文 HTML，页面拥有真实的 origin、Cookie 与
localStorage，所以 Google 搜索、YouTube 这类重 JS 站点也能用；也可以切回
**加密模式**：文本在服务端用密钥加密后以 JSON 下发，由前端在浏览器里解密渲染。
后端是一个 Go 静态二进制，前端是纯原生 JS，两者一起用 go:embed 打进同一个可执行
文件里，也可以拆开部署（`--serve=frontend` / `--serve=backend`）。

- 目标环境：Linux（含 **Alpine / musl**，CGO 关闭，静态二进制），也可以直接跑在
  Windows / macOS 上调试。
- 依赖：仅 Go 标准库 + 浏览器原生 API。没有构建步骤，没有 npm，没有数据库。

## 特性

- **每次访问一个专属 hash**：hash = HMAC-SHA256(secret, uid + 目标网址 + 随机 nonce)，
  同一用户访问同一网址每次都会得到不同的入口 URL。
- **文本加密**：HTML / CSS / JS / JSON / 纯文本等文本类内容由后端用
  AES-256-GCM 加密后放进 JSON 信封，前端用同一把密钥解密后再渲染。
- **静态直连**：图片、文件、字体等二进制资源不加密，直接由静态链接流式返回，
  可以正常使用浏览器缓存与 Range 请求。
- **直连模式（默认）**：浏览器直接访问 `/p/{hash}/...`，后端返回重写后的明文
  HTML，页面里的一切都在真实 origin 下运行（fetch/XHR/EventSource/WebSocket 由
  注入的 boot 脚本映射回代理路径）。地址栏与历史记录仍由外壳维护。
- **m3u8 / HLS 适配**：播放列表逐行重写，变体流、`#EXT-X-KEY` 密钥、
  `#EXT-X-MAP` 初始化段、`.ts`/`.m4s` 分片全部指向代理地址，视频可直接在
  被代理的页面里播放（播放器拿不到密钥，所以播放列表永远明文返回）。
- **前后端可分离**：`--serve=frontend` 只跑 UI、`--serve=backend` 只跑代理与
  API（无界面），跨域已内置 CORS；前端用 `?base=https://后端:端口` 指向后端。
- **跳转可用**：3xx Location、Refresh 头、meta refresh、JS 跳转、跨站跳转都会
  被重写成代理 URL，浏览器始终只和代理说话。
- **多后端管理**：前端可以添加/删除多个后端（各自的地址与密钥），随时切换。
- **会话级 Cookie**：上游 Cookie 存在服务端，按 host 隔离，浏览器拿不到。
- **WebSocket 可用**：`Upgrade: websocket` 请求被透明隧道化，页面里的
  `new WebSocket(...)` 由注入的 boot 脚本改写进同一个 hash 路径。
- **重启不丢会话**：会话表与 Cookie jar 定时快照到 `sessions.json`（原子替换），
  进程重启后自动恢复，已发出的代理链接继续可用。
- **SSRF 防护**：默认拒绝私网、回环、链路本地与云元数据地址，且防 DNS rebinding。
- **分享链接**：给某次访问生成一个带有效期的 `/s/{token}` 链接，任何人打开就能看到
  被分享的那个网站，但只能在该站点及其子域内浏览，无法拿它去代理别的地址。
- **可选 HTTPS**：`--tls-auto` 用自动生成并复用的自签证书直接提供 HTTPS，也可以用
  `--tls-cert/--tls-key` 挂自己的证书；`/tls.crt` 可下载证书导入信任库。机房拦截
  明文 HTTP 时，这一条就能绕过去。

## 界面预览

| 首页 | 加解密讲解 |
| --- | --- |
| ![首页](docs/screenshots/home.png) | ![加密四步](docs/screenshots/crypto.png) |

| 后端控制台 | 分享模式 |
| --- | --- |
| ![控制台](docs/screenshots/console.png) | ![分享模式](docs/screenshots/share-mode.png) |

| 直连模式：经代理播放 YouTube |
| --- |
| ![YouTube](docs/screenshots/youtube.png) |

## 快速开始

### 本地运行

```bash
go build -o tmp/allwebproxy ./cmd/allwebproxy
./tmp/allwebproxy --listen :8080 --api-key "my-shared-key" --secret "at-least-16-bytes-secret"
```

打开 <http://127.0.0.1:8080>，点右上角 **后端** → 编辑当前后端，把 API key 填成
启动时用的 `my-shared-key`，然后在地址栏输入任意网址。

### Docker

```bash
docker build -t allwebproxy .
docker run -d --name awp -p 8080:8080   -e AWP_API_KEY="my-shared-key"   -v awp-data:/data   allwebproxy
```

或者 `docker compose up -d`。

### 只用编译好的静态二进制（Alpine）

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o allwebproxy ./cmd/allwebproxy
scp allwebproxy root@server:/usr/local/bin/
# 在目标机上：
AWP_API_KEY=xxx AWP_STATE_DIR=/var/lib/awp /usr/local/bin/allwebproxy --listen :8080
```

Alpine 只需要 `ca-certificates`（访问 https 上游要用）；二进制本身是静态的，
`scratch` 镜像里也能跑。

## 部署到服务器（Alpine / OpenRC）

仓库里带了两个脚本，把「交叉编译 → 上传 → 装成服务」串成一条命令：

```bash
# 在本地（Linux / macOS / WSL，需要 go 与 ssh）
AWP_PUBLIC_BASE=http://1.2.3.4:18080 sh scripts/deploy-remote.sh root@1.2.3.4 18080
```

也可以手动分三步：

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o allwebproxy ./cmd/allwebproxy
ssh root@1.2.3.4 "mkdir -p /opt/allwebproxy/dist"
scp allwebproxy root@1.2.3.4:/opt/allwebproxy/dist/
ssh root@1.2.3.4 "AWP_PORT=18080 AWP_PUBLIC_BASE=http://1.2.3.4:18080 sh -s" < scripts/install-alpine.sh
```

`install-alpine.sh` 会做这些事：装 `ca-certificates` / `tzdata`、建 `awp` 系统用户、
把二进制放到 `/opt/allwebproxy/allwebproxy`、写 `/etc/init.d/allwebproxy`（OpenRC，
`command_user=awp`、`GOMEMLIMIT=80MiB`、`GOGC=50`）、`rc-update add default`、启动并
打一次健康检查，最后把 API key 打印出来（secret 只留在服务器上）。

### 小内存 / NAT 环境

- **NAT 后面必须给 `--public-base`**：分享链接、`entry`、`proxyBase` 都是用它拼出来的，
  否则会写成内网地址。`install-alpine.sh` 已经把它塞进 init 脚本。
- **端口被机房拦截就换一个，或者直接上 HTTPS**：有的机房会接管 80/8080/443，返回
  自己的证书或 307 跳转；更隐蔽的一种是**只拦标准大写方法的明文 HTTP**（`GET`/`POST`
  完全不响应、程序日志里也查不到，而小写 `get` 或自造方法 `FOO` 却能正常过），这时换
  端口没用——用 `--tls-auto` 开 HTTPS 即可绕过（实测同一台 NAT 机器：明文 HTTP 被吃掉，
  HTTPS 一路正常）。
- **128M 内存的建议参数**：`--max-sessions 500 --max-document-bytes 2097152
  --max-asset-bytes 16777216 --persist-interval 60s`（就是脚本里的默认值），实测常驻
  内存约 6 MB，Go 的虚拟地址空间大但 RSS 很小。
- **反向代理后面**：让 nginx / Caddy 转发到 `127.0.0.1:18080`，并加
  `--trust-proxy`，否则生成的链接会带上内网 scheme。

### HTTPS（自签证书）

```bash
# 自签证书：首次启动生成到 state/tls.crt + state/tls.key，重启复用（指纹不变）
./allwebproxy --listen :18080 --public-base https://1.2.3.4:18080 --tls-auto

# 或者挂自己的证书（Let's Encrypt 等）
./allwebproxy --listen :443 --public-base https://proxy.example.com \
  --tls-cert /etc/ssl/fullchain.pem --tls-key /etc/ssl/privkey.pem
```

- `--tls-auto` 生成的证书覆盖 `--public-base` 的 host、监听地址与主机名，有效期 10 年，
  `sha256` 指纹会打在启动日志里（`self-signed certificate ready ... sha256=...`）。
- 自签证书第一次访问会提示「不安全」，点继续即可；想彻底消除警告就下载
  `https://<host>:<port>/tls.crt` 导入系统/浏览器信任库。
- 开了 TLS 之后，`--public-base` 写成 `http://` 会被自动纠正成 `https://`（否则分享链接
  和代理链接都会是错的），日志里会留一条 warn。
- 用脚本安装时加 `AWP_TLS=auto`，或用 `AWP_TLS_CERT` / `AWP_TLS_KEY` 指定证书对。

### systemd 主机

非 Alpine 的机器可以照抄同样的参数写一个 unit：

```ini
[Unit]
Description=allwebproxy
After=network.target

[Service]
User=awp
Environment=GOMEMLIMIT=80MiB
ExecStart=/opt/allwebproxy/allwebproxy --listen 0.0.0.0:18080 --state-dir /opt/allwebproxy/state --public-base http://1.2.3.4:18080
Restart=always

[Install]
WantedBy=multi-user.target
```

## 一次请求发生了什么

```
浏览器                    前端 (index.html + app.js)              后端 (Go)
  |  输入 https://example.com   |                                |
  |---------------------------->| POST /api/session {uid,url}     |
  |                             |------------------------------->| hash = HMAC(secret, uid|url|nonce)
  |                             |<-------------------------------| {hash, proxyBase}
  |                             | GET /p/{hash}/example.com/     |
  |                             |  X-Awp-Mode: envelope          |
  |                             |  X-Api-Key: <共享密钥>          |
  |                             |------------------------------->| 抓上游 + 重写链接
  |                             |                                | 加密 AES-256-GCM
  |                             |<-------------------------------| {v,kind,status,ts,nonce,ct}
  |  解密后注入 iframe(srcdoc)   |                                |
  |<----------------------------|                                |
  |  页面里的 <img src=/p/...>  |                                |
  |------------------------------------------------------------>| 静态直连，不加密
```

直连模式（默认）下没有信封这一步：外壳先 `POST /api/session` 拿到 `/p/{hash}/...`，
然后把这条地址直接交给 iframe；后端返回重写后的明文 HTML，导航由浏览器原生完成，
页面里的 `fetch` / `XMLHttpRequest` / `EventSource` / `WebSocket` 由注入的 `/_awp/boot.js` 映射回
代理路径，外壳只负责把地址栏与历史记录同步过来（跨域时靠 `postMessage` 上报）。

关键点：

1. **hash 是"这次访问"的标识**，不是网址的哈希：它由用户标识 + 网址 + 随机 nonce
   派生，所以同一个人反复打开同一个网址，链接每次都不同，无法互相猜测或复用。
2. **代理 URL 自描述**：`/p/{hash}/{host}/{path}?{query}`，host 原样放在路径段里
   （含端口），后端不需要查表就能还原上游地址；hash 只用来定位会话（Cookie、
   scheme 记忆、TTL）。
3. **密钥不下发**：信封密钥是 HKDF(apiKey, salt=hash)，前端自己用同一把 apiKey
   推出来，服务端从不把密钥发给浏览器。iframe 里的页面（不可信站点）也拿不到
   密钥 —— 表单提交由父页面代发。
4. **重写**：HTML 里的 href/src/srcset/style/@import、CSS 里的 url()、表单 action、
   meta refresh、3xx Location 全部改写成代理 URL；`<base>` 和 CSP meta 会被删掉
   （否则会打断代理），并注入一个 `<base href>` 指向自身代理地址，让相对路径
   请求也走代理。

## 加密细节

| 项目 | 取值 |
| --- | --- |
| 会话 hash | `b64url(HMAC-SHA256(secret, "awp/v1/hash" + 0x00 + uid + 0x00 + url + 0x00 + nonce)[:16])`，22 字符 |
| 信封密钥 | `HKDF-SHA256(ikm=apiKey, salt=hash, info="awp/v1/envelope", 32 bytes)` |
| 内容加密 | AES-256-GCM，随机 12 字节 nonce，密文尾部带 16 字节 tag |
| AAD | `awp/v1|{hash}|{kind}|{status}|{ts}`，把密文绑定到这次响应的上下文 |
| 传输编码 | JSON 信封，nonce / 密文都是 base64url（无填充） |

信封结构：

```json
{
  "v": 1, "ok": true, "hash": "…", "kind": "html", "status": 200,
  "url": "https://example.com/", "ts": 1700000000,
  "headers": { "content-type": "text/html; charset=utf-8" },
  "nonce": "…", "ct": "…", "size": 12345
}
```

### 四个步骤，逐层拆开

**① 会话 hash —— 这次访问的名字**

```
hash = b64url( HMAC-SHA256( secret,
           "awp/v1/hash" ‖ 0x00 ‖ uid ‖ 0x00 ‖ url ‖ 0x00 ‖ nonce )[:16] )
```

- `secret` 只存在于后端（`state/secret.key` 或 `--secret`），永不出网。
- `uid` 是浏览器首次打开时随机生成、存在 localStorage 的用户标识。
- `nonce` 每次请求都重新随机，所以同一 uid + 同一网址 → 不同 hash。这让链接
  既不可预测也不可复用，会话过期即失效。
- 输出截断到 16 字节再 base64url，得到 22 个字符，直接做路径段：
  `/p/{hash}/{host}/{path}`。

**② 信封密钥 —— 从共享密钥派生出来的对称密钥**

```
k = HKDF-SHA256(ikm = apiKey, salt = hash, info = "awp/v1/envelope", L = 32)
```

- `apiKey` 是前后端共享的那把密钥（`--api-key`），只用于**认证**与**派生**，
  从不参与内容加密。
- salt 用 hash，意味着每个会话、每次访问的密钥都不同：即使同一份明文，密文也
  完全不同；一个会话的密钥泄露不会影响其他会话。
- 前端用同一套算法在本地算（`web/crypto.js` 里的 `deriveEnvelopeKey`），后端
  在内存里算，两边都不需要把 k 传出去。

**③ 内容加密 —— AES-256-GCM + AAD**

```
ct = AES-256-GCM(key = k, nonce = random 12B, plaintext = 文档字节,
                 aad = "awp/v1|{hash}|{kind}|{status}|{ts}")
```

- GCM 同时提供机密性与完整性：密文尾部 16 字节 tag，改一个 bit 就解不开。
- AAD 把 hash、内容类型、HTTP 状态码、时间戳绑进认证范围：攻击者不能把 A 会话的
  密文塞进 B 会话，也不能把 `kind: html` 换成 `kind: json` 骗过前端。
- nonce 每个响应随机，绝不复用（GCM 复用 nonce 会直接崩掉安全性）。

**④ 前端解密 —— 纯 JS，不依赖 WebCrypto**

```js
var k    = AWP.deriveEnvelopeKey(apiKey, env.hash);
var aad  = AWP.aadString(env.v, env.hash, env.kind, env.status, env.ts);
var html = AWP.gcmDecrypt(k, b64uDecode(env.nonce), b64uDecode(env.ct), aad);
frame.srcdoc = html;     // 解密后的文档才进入 iframe
```

- 为什么不用 `crypto.subtle`：它只在 secure context（https 或 localhost）可用，
  而这个项目经常跑在 http 内网地址上。所以 `web/crypto.js` 用纯 JS 实现了
  SHA-256 / HMAC / HKDF / AES-GCM（约 15 KB，无依赖），并通过
  `internal/secure/xcheck_test.go` 与 Go 标准库做跨语言一致性校验。
- 密钥只活在前端内存（`state.keyCache`），页面刷新即丢；它不会写进
  localStorage，也不会进入 iframe —— 表单提交是 iframe 把字段交给父页代发的。

**为什么子资源不加密？** 图片/字体/媒体动辄几 MB，逐块加密会让浏览器失去缓存、
Range、流式解码的能力；它们本来就只是字节，不含用户输入的内容。文本类（HTML /
CSS / JS / JSON / 纯文本）才走信封。需要更严格时可以后续加 `--encrypt-assets`。

跳转、二进制、超限的响应也是信封，但带 `kind` 与 `target` / `redirect` 字段而
没有密文：

- `kind: "redirect"` + `redirect`：代理 URL，前端自己跟随（浏览器不会看到 3xx）。
- `kind: "png"` 之类 + `target`：静态链接，前端给出提示页或直接让 iframe 加载。
- `size: -1`：文档超过 `--max-document-bytes`，同样退化成静态链接。

## 直连模式与加密模式

同一个代理有两条文档通道，由 `--documents` 决定：

| 模式 | 浏览器拿到什么 | 页面 origin | 适用 |
| --- | --- | --- | --- |
| `direct`（默认） | 后端重写过的明文 HTML，直接由浏览器加载 | 后端自己的 origin（真实、非 opaque） | Google、YouTube、需要 localStorage / Service Worker / 严格 CORS 的站点 |
| `envelope` | AES-256-GCM 加密的 JSON，前端解密后塞进 `iframe srcdoc` | `about:srcdoc`（opaque） | 只想让中间链路看不到明文时 |
| `both` | 由前端选择，默认走直连 | 同上 | 默认值 |

直连模式为什么能救 Google / YouTube：加密模式把 HTML 塞进 `srcdoc`，页面看到的是
opaque origin，于是 `location.origin` 判断、Cookie、localStorage、Service Worker、
跨域 `fetch`（`Origin: null`）全线失效。直连模式下这些限制都不存在，
代价是**代理 URL 本身就是凭证**：浏览器无法给页面请求附加自定义头，所以只要有人拿到
那条 URL（含 hash）就能用它浏览该会话。为此：

- 文档响应带 `Referrer-Policy: same-origin`，hash 不会顺着 Referer 漏给第三方；
- 会话仍然受 TTL、uid 与 host 白名单约束；
- 直连页面与外壳同源时，被代理页面理论上能读到外壳的 localStorage（里面存着 API key）。
  在意这一点就用 `--serve=frontend` 把外壳放到另一个域名/端口，或用 `--content-base` 把内容挪走。

### 第三方资源也走代理（默认开）

页面里的静态资源地址由后端重写，跨站的图片、CSS、脚本本来就已经走代理。真正的问题在
**脚本运行时才算出来的地址**：YouTube 播放器用 JS 拼出 `rr5---sn-...googlevideo.com`
的视频分片，这类 URL 后端看不见，只能由页面里的 `boot.js` 在 `fetch` / `XHR` /
`EventSource` / `sendBeacon` / `WebSocket` 上改写。

所以直连模式下默认把这些第三方请求也映射进代理路径空间（设置里「第三方资源也走代理」，
对应 `localStorage.awp.proxyall`，默认 `1`）。效果：

- 自己网络到不了目标站的用户，页面能开、视频也能播（实测：YouTube watch 页
  `readyState=4`、854×480 正常播放，所有分片请求都是 `/p/{hash}/rr5---...googlevideo.com/videoplayback`）；
- 代价是**所有带宽都走服务器**，视频站点尤其明显。只想代理 HTML 时把它关掉
  （`awp.proxyall = "0"`），外站资源就会直连浏览器，省流量但网络受限时媒体加载不出来。

### Service Worker：把跑出代理路径的请求拉回来

还有一类 URL 连 `fetch` hook 都抓不到，因为它们不是脚本拼出来的，而是浏览器自己发起的：

- 页面把文档 URL 改成相对地址（YouTube 的客户端路由会把它写成 `/watch?v=…`）；
- 页面里残留的根相对 `<script src="/s/player/….js">`、`<link>`、表单 target；
- 用户点了站点自己的链接、浏览器按原生方式发起的导航与子资源请求。

所以直连模式会注册一个 Service Worker（`/sw.js`，scope `/`）：它在这个 origin 上拦截
没有落在 `/p/` 里的请求，按「当前会话」把它们映射回 `/p/{hash}/{host}/…` 再转发。会话
按 `clientId` 记在 Cache API 里（`awp-targets`），所以刷新之后仍然有效。外壳自己的资源
（`/`、`/app.js`、`/sw.js`、`/api/*`、`/_awp/*`、`/s/{分享令牌}`）在保留名单里，不会被映射。

- 元素级兜底：`boot.js` 还改写了 `HTMLIFrameElement` / `HTMLScriptElement` /
  `HTMLImageElement` / `HTMLLinkElement` / `HTMLMediaElement` / `HTMLSourceElement` 的
  `src`（以及 `HTMLLinkElement.href`）setter。脚本先 `createElement` 再赋值的那种 URL
  后端看不到、Worker 也拦不住（跨站导航不经过本源的 Worker），比如 reCAPTCHA 的
  anchor 框架；改 setter 之后它也会被映射进 `/p/`。`blob:` / `data:` 原样保留。

两个前提：

- Service Worker 只在**安全上下文**里可用：HTTPS（自签证书要先信任）或 `localhost`。
  用裸 HTTP + 公网 IP 打开时它注册不上，这时运行时 URL 的兜底只剩 `boot.js` 的 hook。
- `boot.js` 还会 patch Navigation API 的 `updateCurrentEntry` / `navigate`（Chrome 的客户端
  路由用它改地址，不触发 `pushState`），并每 200ms 检查 `location.href`，一旦发现文档 URL
  掉出 `/p/` 就 `history.replaceState` 拉回来。

### 重型站点：用「在新标签打开」

直连模式要把被代理页面放进同源 iframe（否则拿不到 cookie 与 storage）。视频站点在这个组合里
会和外壳抢同一个渲染进程，机器内存紧张时整页会卡住（实测 16GB 的机器跑 YouTube：浏览器进程
涨到 1.8GB，iframe 内的页面停止响应；同一个代理地址直接开在顶层标签里则完全正常）。

地址栏右边因此有一个「↗ 在新标签打开」（`#newTabBtn`）：用 `target="_blank"` 的链接把当前
代理地址开到新标签，顶层加载，视频最稳。分享模式、只看一个页面时同样适用。
## HLS / m3u8

播放器不能解密，所以播放列表永远明文返回，并按行重写：

- `#EXT-X-STREAM-INF` 之后的变体流地址 → 代理地址；
- `#EXT-X-KEY:...URI="key.bin"` 与 `#EXT-X-MAP:URI="init.mp4"` 的 URI → 代理地址；
- 分片行（`.ts` / `.m4s` / 相对路径 / 跨站绝对地址）→ 代理地址；
- `skd://` 这类非 http(s) scheme 原样保留。

分片本身走静态直连（支持 Range 与浏览器缓存），实测 `test-streams.mux.dev` 的
多码率流可以直接在页面里播放。

## 前后端分离部署

一台机器只跑界面、另一台只跑代理（或者界面放在对象存储 / 别的域名下）：

```bash
# 后端：只跑代理与 API，根路径只回一行文字
./allwebproxy --listen :18080 --serve backend --api-key "shared-key" --secret "at-least-16-bytes-secret"

# 前端：只跑界面，用 ?base= 指向后端
./allwebproxy --listen :8080 --serve frontend
```

然后打开 `http://前端:8080/?base=https://后端:18080`：外壳会把该后端写进后端列表，
第一次打开会提示输入 API key（也可以用 `?base=` 之外的常规方式在后端管理里添加）。

- `/api/*` 与 `/s/*` 都带 CORS 头，预检（`OPTIONS`）会回显
  `Access-Control-Request-Headers`，所以 `X-Api-Key` 不会被浏览器拦下；
- 后端模式下根路径返回 `text/plain` 的一行说明，不提供 UI；
- 后端模式仍然提供 `/_awp/boot.js`（被代理的页面要靠它把 fetch/WebSocket 映射回代理路径）；
- 分享链接 `/s/{token}` 在后端模式下直接 302 到 `/p/...`，不需要界面；
- 跨域时外壳读不到 iframe 的 `location`，地址栏改由页面内的 boot 脚本用
  `postMessage` 上报（状态栏会显示「直连 · 已加载（跨域后端）」）。

## 配置

命令行 flag 与 `AWP_*` 环境变量一一对应：

| flag | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--listen` | `AWP_LISTEN` | `:8080` | 监听地址 |
| `--public-base` | `AWP_PUBLIC_BASE` | 空 | 对外基础 URL，放在别的反代后面时必填 |
| `--api-key` | `AWP_API_KEY` | 自动生成 | 前端要出示的共享密钥，逗号分隔可配多把（轮换） |
| `--secret` | `AWP_SECRET` | 自动生成 | 派生会话 hash 的服务端密钥，至少 16 字节 |
| `--allow-private` | `AWP_ALLOW_PRIVATE` | `false` | 允许代理私网/回环地址（关掉 SSRF 防护，仅调试用） |
| `--strict-hosts` | `AWP_STRICT_HOSTS` | `false` | 只允许会话里已经出现过的 host（默认允许任意公网 host） |
| `--session-ttl` | `AWP_SESSION_TTL` | `12h` | 会话闲置过期时间 |
| `--max-sessions` | `AWP_MAX_SESSIONS` | `5000` | 同时存在的会话上限（LRU 淘汰） |
| `--upstream-timeout` | `AWP_UPSTREAM_TIMEOUT` | `30s` | 单次上游请求超时 |
| `--max-document-bytes` | `AWP_MAX_DOCUMENT_MB` | `12MB` | 走加密通道的文档上限 |
| `--max-asset-bytes` | `AWP_MAX_ASSET_MB` | `256MB` | 单个静态资源上限 |
| `--raw-documents` | `AWP_RAW_DOCUMENTS` | `true` | 不带信封头请求 HTML 时是否返回明文（方便 curl 调试，生产可关） |
| `--documents` | `AWP_DOCUMENTS` | `both` | 文档模式：`direct` 只直连、`envelope` 只加密、`both` 都允许 |
| `--serve` | `AWP_SERVE` | `all` | 只跑前端 `frontend` / 只跑后端 `backend`（无界面）/ 全跑 `all` |
| `--content-base` | `AWP_CONTENT_BASE` | 空 | 直连页面里对外暴露的内容地址（把代理内容放到另一个域名时用） |
| `--cors-origin` | `AWP_CORS_ORIGIN` | `*` | /api 与 /p 的 CORS 头 |
| `--state-dir` | `AWP_STATE_DIR` | `state` | 自动生成的 secret / api key 存放目录 |
| `--persist-file` | `AWP_PERSIST_FILE` | `<state-dir>/sessions.json` | 会话快照文件；`off` 关闭持久化 |
| `--persist-interval` | `AWP_PERSIST_INTERVAL` | `30s` | 快照间隔（退出时会再 flush 一次） |
| `--log-level` | `AWP_LOG_LEVEL` | `info` | debug / info / warn / error |
| `--trust-proxy` | `AWP_TRUST_PROXY` | `false` | 采信 X-Forwarded-Proto/Host 生成链接 |
| `--tls-auto` | `AWP_TLS_AUTO` | `false` | 用自签证书（state 目录内生成、复用）提供 HTTPS |
| `--tls-cert` | `AWP_TLS_CERT` | 空 | PEM 证书路径，与 `--tls-key` 一起给出 |
| `--tls-key` | `AWP_TLS_KEY` | 空 | PEM 私钥路径 |
| `--user-agent` | `AWP_USER_AGENT` | 内置 | 覆写上游 User-Agent |

启动时会打印 banner，把实际使用的 API key 与 state 目录打出来；没有显式配置时
密钥会生成到 `state/api.key` 与 `state/secret.key`。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 健康检查（无需密钥） |
| GET | `/tls.crt` | 下载当前使用的证书（仅在开启 TLS 时存在） |
| GET | `/api/info` | 版本、限制、会话数、`documents` / `serve` / `contentBase` |
| POST | `/api/session` | `{uid,url,nonce?}` → 创建一次访问，返回 hash / proxyBase / entry |
| GET | `/api/session/{hash}` | 会话详情 |
| DELETE | `/api/session/{hash}` | 结束会话 |
| GET | `/api/sessions` | 当前 uid 的会话列表 |
| GET | `/api/shares?uid=` | 该用户创建的分享链接（含最近访问与访问次数） |
| DELETE | `/api/shares/{id}` | 按 id 撤销自己创建的链接 |
| GET/PUT | `/api/admin/guest` | 访客自由度开关（默认开，`X-Admin-Key`） |
| GET/PUT | `/api/share/{token}/cookies` | 访客用链接密钥读写目标站点的 Cookie |
| GET | `/api/admin/shares` | 全部分享链接（`X-Admin-Key`） |
| DELETE | `/api/admin/shares/{id}` | 删除任意链接（`X-Admin-Key`） |
| GET/PUT | `/api/admin/reaper` | 自动清理的开关与参数（`X-Admin-Key`） |
| POST | `/api/admin/reap` | 立刻执行一次清理（`X-Admin-Key`） |
| GET | `/api/scripts` | 读取插件目录（`--scripts-base` 下的 `manifest.json`，缓存 10 分钟） |
| POST | `/api/scripts/fetch` | `{url}` → 服务端代下载脚本，返回源码 + sha256 + `@name/@host/@note` |
| GET | `/api/session/{hash}/cookies` | 读取该会话的 Cookie（域 / 名字 / 值 / 路径 / 过期） |
| PUT | `/api/session/{hash}/cookies` | `{host,cookies[]}` → 用浏览器副本覆盖该域名的 Cookie |
| DELETE | `/api/session/{hash}/cookies?host=` | 清空该域名的 Cookie（不带 host 则全部清空） |
| POST | `/api/verify` | 校验密钥是否正确 |
| ANY | `/p/{hash}/{host}/{path}` | 代理入口；带 `X-Awp-Mode: envelope` 时返回加密信封 |
| GET | `/p/{hash}/{host}/{path}` + `Upgrade: websocket` | WebSocket 隧道（不需要 API key，hash 本身即凭证） |
| POST | `/api/share` | `{uid,url,ttl?}` → 生成分享链接，返回 `link` / `token` / `entry` |
| GET | `/api/share/{token}` | 解析分享链接（公开，无需密钥） |
| DELETE | `/api/share/{token}` | 撤销分享链接，立即失效 |
| GET | `/s/{token}` | 分享页面：访客打开的就是它 |

密钥的传递方式（任选其一）：`X-Api-Key` 头、`Authorization: Bearer …`、
`X-Awp-Key` 头、`?key=` 查询参数。

分享链接的访客不需要、也拿不到 API key：他们用链接里自带的另一把随机密钥
（`X-Awp-Share` 头）解密，两把密钥互不通用。

## 分享链接

想给朋友看某个网站，又不想把 API key 交出去时，用分享链接：

```
POST /api/share      {"uid":"u_x","url":"https://example.com/","ttl":86400}
  ->  {"link":"http://host:8080/s/eyJ2Ijox...","token":"eyJ2Ijox...",
       "entry":".../p/{hash}/example.com/","expiresAt":"2026-11-28T15:29:12Z",
       "share":{"secret":"...","host":"example.com"}}
```

`ttl` 单位是秒，默认 24 小时，范围 1 分钟到 365 天；**`ttl: 0` 表示无限期**（永不过期，
只能靠撤销收回）。打开 `link` 的访客看到的是同一个
前端，只是顶部多一条「只可访问 example.com 及其子域 · 有效期至 …」的横幅。

- **无状态令牌**：token = base64url(授权 JSON) + "." + base64url(HMAC-SHA256 前 16 字节)，
  服务端不存表，重启不丢；同一 token 永远映射到同一个 hash。
- **范围锁死**：hash 对应的会话带 `shareHost`，`/p/` 路径下只放行该 host 及其子域，
  其他一律 `403 share link only allows <host> and its subdomains`。前端地址栏也会先
  本地拦截一次，不会把请求发出去。
- **独立密钥**：分享会话的信封密钥由链接里的随机 `k`（32 字节）派生，访客的每一次
  请求都要带 `X-Awp-Share`，服务端常量时间比对。访客拿不到、也不需要后端 API key，
  也进不了管理/控制台接口。
- **可撤销**：`DELETE /api/share/{token}` 把 id 写进 `state/shares-revoked.json`
  并删掉会话，链接立即变成 `410 Gone`，重启后依然有效。
- **无限期**：`exp = 0` 表示永不过期。这类链接的会话与 Cookie 快照按 10 年保存，
  撤销记录也不会被时间清理，所以「撤销」仍然是唯一、且立刻生效的收回方式。
- **过期**：`exp` 写在签名里，过期后 `/s/` 与 `/api/share/` 都返回 410 并提示
  「链接已过期，请联系分享者重新生成」。
- **第三方 CDN 放行，页面导航不放行**：分享页面照样能取到外站的 JS / CSS / 图片 /
  字体 / 视频分片 / XHR，判断依据是浏览器自己标的请求类型（`Sec-Fetch-Dest` 与
  `Sec-Fetch-Mode`）：`document`、`iframe` 这类**页面导航**仍然只允许分享的 host
  及其子域，写请求（POST/PUT/…）也仍然锁在域内。换句话说，链接拿到手可以完整看这个
  站点，但不能拿它当通用代理去逛别的网站。不带 `Sec-Fetch-*` 的脚本/curl 请求一律按
  导航处理，直接 403。

## Cookie 与分享登录状态

### 浏览器端 Cookie 保管（加密副本）

后端仍然按会话保存 Cookie（`sessions.json`），但前端会再存一份**加密副本**到
`localStorage`：密钥由当前后端的 API key 经 HKDF 派生（`awp/v1/cookie-vault`），
所以换后端、换设备时可以用「导出 / 导入」搬走，而明文永远不会落进磁盘。

- 打开同名站点时，前端先把副本里的 Cookie 推给新会话（`PUT /api/session/{hash}/cookies`），
  站点保持登录状态；
- 顶栏「Cookie」面板可以看到当前会话的全部 Cookie（域 / 名字 / 值 / 路径 / 过期），
  逐条删除、按站点清空、导出 JSON、粘贴导入；
- 副本丢失（清过浏览器数据）时可以点「从浏览器副本恢复」反向灌回服务器会话。

### 分享链接携带登录状态

创建分享链接时可以勾「附带我的登录状态」：服务端把**当前会话里该站点域名的 Cookie**
做一份快照，按分享 id 存到 `state/share-cookies.json`，访客的会话建立时注入。

- 快照只包含被分享站点（及其父域）的 Cookie，访客看不到值，也拿不到别的站点；
- 快照有效期与链接一致，**撤销链接会同时删掉快照**；
- 没有该站点 Cookie 时会直接报错，不会生成一个“看起来带了但其实是空”的链接。

## 链接保密：指纹 + 日桶

直连模式的 `/p/{hash}/…` 本身就是凭证，所以 hash 必须难以猜测、也不该长期有效。
现在（v2）hash 的输入除了服务端 secret、目标网址和随机 nonce，还多了两项：

```
hash = b64url( HMAC-SHA256(secret, "awp/v2/hash" | 0 | fp | 0 | url | 0 | nonce | 0 | bucket )[:16] )
```

- **fp（浏览器特征码）**：前端把 UA / 语言 / 平台 / 屏幕与像素比 / 时区偏移 / 触点数 /
  canvas 渲染摘要 / WebGL renderer 字符串量化后取 SHA-256（**不含 IP**）。同一份链接在
  别的浏览器配置里算不出同一个 hash，撞库也就无从下手；
- **bucket（UTC 日桶）**：`floor(unix/86400)`。链接只在当天及次日（宽限 1 天）可用，
  之后再访问返回 `410 Gone`，旧书签最多再活一天；
- 能带请求头的通道（envelope、API）还会校验 `X-Awp-Fp`，不匹配直接 `403`；
- 直连模式的请求没有自定义头，此时**路径本身就是能力**：它的 128 位 HMAC 已经混入了 fp
  与日桶，泄露后也只在宽限期内、只对一个浏览器配置有效。

代价与限制：

- 浏览器大版本更新、字体/渲染路径变化都会让 fp 变化，表现为**旧链接失效**（重新打开一次即可）；
- 指纹是概率性的，不做跨站跟踪、不上报服务端以外的地方；
- 链接的生命周期现在是 `min(会话 TTL, 日桶宽限)`，长书签请重新生成。
## 脚本 / 插件

有些站点在代理里表现不对，但那是站点自己的写法（比如必须读 `localStorage`），不是代理的 bug。
这类情况可以装一个脚本修，脚本只在你打开的页面里跑、按域名生效。

### 三种安装方式

1. **目录一键装**：顶栏「脚本」→ 目录列表 → 安装。目录来自仓库的 `scripts` 分支
   （`manifest.json` + 若干 `.js`），默认地址是
   `https://raw.githubusercontent.com/Weoworks/AllWeb-proxy/scripts/`，可以用
   `--scripts-base` 换成自己的仓库或镜像。
2. **粘贴链接装**：把任意 `.js` 的 URL 填进「从链接安装」。后端代你下载（顺带绕开 CORS，
   也避免浏览器连不上 GitHub），并解析脚本头部的 `@name` / `@host` / `@note`。
3. **改目录**：在 `scripts` 分支加一个文件、在 `manifest.json` 里加一条，别人的「刷新」
   就能看到。

```json
[
  {
    "id": "sandbox-storage",
    "name": "沙箱模式存储垫片",
    "file": "sandbox-storage.js",
    "hosts": ["*"],
    "note": "说明文字，会显示在目录里",
    "version": 1
  }
]
```

脚本头部可以带元数据，安装时自动读取：

```js
// @name  沙箱模式存储垫片
// @host  example.com, *.example.com   （写 * 表示所有站点）
// @note  这个脚本做什么
```

### 怎么执行

- **直连模式**：后端在每个 HTML 文档里注入 `/_awp/plugins.js`，它带着 `data-awp-host`，
  从 `localStorage` 里读出你装的脚本，按域名匹配后在页面里执行（`DOMContentLoaded` 之后）。
- **沙箱（加密）模式**：iframe 是不透明源，读不到 `localStorage`，所以由前端把匹配到的
  脚本源码**内联**进解密后的 HTML 头部，保证在站点自己的脚本之前执行。

### 内置的两个脚本

| 脚本 | 作用 |
| --- | --- |
| `sandbox-storage.js` | 沙箱模式下 `localStorage` / `sessionStorage` / `document.cookie` 会抛
  `SecurityError`，这个脚本用内存实现补上，`indexedDB.open()` 的同步异常也会转成异步错误。 |
| `sandbox-keep-shim.js` | 站点用 `document.open()` / `write()` 重写自己时垫片会一起消失，
  这个脚本钩住重写动作、结束后补回去。 |

## 分享链接管理

分享链接本身是无状态的（令牌自带签名），但服务端会**额外记一份台账**，
存在 `state/shares.json`：创建时间、到期、最近访问、访问次数、是否带 Cookie 快照。
台账只用于管理，删掉它不影响链接本身的校验。

### 谁看得到什么

| 接口 | 凭据 | 范围 |
| --- | --- | --- |
| `GET /api/shares?uid=…` | API key | 该 `uid` 创建的链接（`uid` 是过滤条件，不是凭据） |
| `DELETE /api/shares/{id}` | API key | 按 id 撤销（前端「我的分享」用的就是它） |
| `GET /api/admin/shares` | 管理员密钥 | **全部**链接 |
| `DELETE /api/admin/shares/{id}` | 管理员密钥 | 删任意链接 |
| `GET/PUT /api/admin/reaper` | 管理员密钥 | 自动清理的开关与参数 |
| `POST /api/admin/reap` | 管理员密钥 | 立刻跑一次清理 |

管理员密钥用 `--admin-key`（或 `AWP_ADMIN_KEY`）设置，走 `X-Admin-Key` 头；
**没配置时整个管理接口关闭**（403），不会默认敞开。删除链接会同时做三件事：
把令牌写进撤销表（旧链接立刻 410）、删掉 Cookie 快照、删掉背后的代理会话。

### 自动清理

默认**开启**：一条链接同时满足下面两个条件才会被清掉——

1. **闲置**：`最近访问` 距今超过 `idleDays`（默认 7 天，创建后从未访问的按创建时间算）；
2. **有效期还很长**：剩余有效期至少 `minRemainingDays`（默认 7 天），或者干脆是无限期链接。

短命链接（比如 1 小时）不会被清，它们自己会过期；清理只针对"没人用、但还能活很久"的链接，
避免它们一直挂在那里。清理同样是撤销语义：令牌进撤销表，旧链接立刻失效。

后台每 10 分钟跑一次，顺手把访问计数落盘（访问本身只改内存，不写文件）。

```bash
# 关掉自动清理
curl -sk -X PUT https://host:38080/api/admin/reaper \
  -H "X-Admin-Key: $AWP_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"enabled":false}'

# 改成闲置 30 天才清，且只清剩余有效期超过 60 天的
curl -sk -X PUT https://host:38080/api/admin/reaper \
  -H "X-Admin-Key: $AWP_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"enabled":true,"idleDays":30,"minRemainingDays":60}'
```
## 分享模式下的访客

### 访客有自己的身份

打开分享链接的人不是分享者：链接里的 `uid` 属于分享者，访客的 `uid` 存在他自己浏览器里，
每个请求都用 `X-Awp-Uid` 带过去。服务端在共享会话上**接受任意访客 uid**（非分享会话仍然
严格比对，不符就 403），并把见过的访客记在会话里（最多 32 个），管理员在分享列表里能看到
「访客」一列。

### 访客自己的 Cookie 副本

访客在分享模式下也能用顶栏那个 Cookie 面板（分享视图里是右下角 HUD 上的「Cookie」按钮）。
副本存在访客自己的浏览器里，密钥由**链接密钥**派生，所以：

- 换设备、换浏览器都带不走，别人也读不到；
- 存在 `awp.cookies.share.<分享 id>` 下，**链接失效（撤销 / 过期 / 被清理）时一起失效**；
- 每次页面加载后前端会把站点当前的 Cookie 拉回本地存一份，下次打开同一个链接先推回会话。

访客侧的接口用链接密钥鉴权，不需要 API key：

| 接口 | 凭据 |
| --- | --- |
| `GET /api/share/{token}/cookies` | `X-Awp-Share: <链接密钥>` |
| `PUT /api/share/{token}/cookies` | 同上，body `{cookies:[…]}` |

### 管理员开关：访客自由度

`GET/PUT /api/admin/guest`，body `{"enabled":true|false}`，**默认开启**。开的时候访客可以：

1. **离开分享的站点**去读别的页面（GET/HEAD 放行，写请求仍然锁在分享范围内）；
2. 在**自己的浏览器**里保存目标站点产生的 Cookie；
3. 换一条指向**同一个站点**的分享链接时**接续**这些 Cookie（存的是按站点、按设备加密的一份副本，
   密钥是浏览器自己的随机 `awp.deviceSecret`）。

关掉之后：访客只能看分享的站点，Cookie 只存在 `awp.cookies.share.<链接 id>` 里，链接一失效就
连同浏览器里的那份一起清掉。

注意：分享会话的 Cookie jar 在服务端是**这一条链接共享**的——同一链接的访客互相可见，
这是"链接即能力"的必然结果。要隔离请给每个人单独生成链接。
## 沙箱模式为什么会白屏

加密（沙箱）模式下页面来自 `iframe[srcdoc]`，它是一个**不透明源**：`localStorage`、
`document.cookie`、`indexedDB` 全部抛 `SecurityError`。轻一点的站点会自己兜住，重的站点
（PornHub、YouTube 这类）会在解析阶段直接挂掉，于是白屏。

装 `sandbox-storage.js` 能救掉一大半。还有一类救不了：站点自己调 `location.reload()`。
`about:srcdoc` 被 reload 之后是一个**空文档**，DOM 没了、iframe 还在，看起来就是一片白。
`location` 是 unforgeable 的，页面里的脚本（包括我们注入的）都没法拦。

所以前端加了一个看门狗：每份文档都带一个 `postMessage` 心跳，超过 5 秒没心跳就认定
「页面自己刷新后空白」，顶栏下方弹出提示并给一个**「用直连模式重开」**按钮，一键换模式重开。
直连模式有真实 origin，这类站点在那里是正常的（PornHub 实测：348 个条目、139 张图、17 个样式表）。
## 安全模型与已知限制

- **密钥是唯一门槛**：拿到 API key 的人可以代理任意公网地址。请只分享给可信用户，
  必要时用逗号分隔配置多把并轮换。
- **iframe 沙箱（仅加密模式）**：默认 `sandbox="allow-scripts allow-forms …"`（不含
  `allow-same-origin`），被代理页面处于不透明源，读不到父页面的 localStorage
  和密钥。设置里的"同源模式"会加 `allow-same-origin`，兼容性更好但风险明显更高。
- **直连模式是明文的**：直连模式下 HTML 不再加密，代理链路上的任何一跳（含代理自己）
  都能看到内容；需要链路保密就把后端设成 `--documents=envelope`。另外直连页面
  与外壳同源时能读到外壳的 localStorage（里面有 API key），在意就用 `--serve=frontend`
  把外壳放到别的源，或用 `--content-base` 把内容放到别的域名。
- **指纹可能失效**：特征码由浏览器渲染细节派生，升级浏览器、改字体、换显卡驱动都可能改变它，
  表现为旧代理链接 403/410；重新打开一次网址即可拿到新链接。
- **代理 URL 即凭证（直连）**：浏览器没法给页面请求加自定义头，所以直连模式的 `/p/`
  不再要求 API key，谁拿到 URL 谁就能用这个会话；文档响应带 `Referrer-Policy: same-origin`
  避免 hash 顺着 Referer 漏给第三方。
- **不注入上游 Cookie**：上游 Cookie 存在服务端 jar 里，按 host 隔离；不同用户的
  会话互不可见，但同一会话内共享（等同于一个浏览器）。
- **HTML 解析是轻量的**：重写基于流式的标签扫描，不做完整 DOM 解析；极端畸形 HTML
  或重度依赖 JS 构建 DOM 的站点可能仍有漏网的绝对 URL。SPA 的 XHR/fetch 依靠注入
  的 `<base href>` 解析到代理地址。
- **站点仍可能把 URL 写出代理路径**：例如 YouTube 播放页会把文档地址改写成
  `/watch?v=…`（不带 `/p/{hash}/`）。直连模式下 `boot.js` 会 patch Navigation API 并轮询
  `location.href` 把它拉回来，Service Worker 再把后续请求映射回 `/p/`；但按 F5 重新加载
  时浏览器请求的是当前文档 URL，所以**刷新请用外壳自己的刷新按钮**（它按会话里的代理地址
  重新加载），不要直接按 F5。
- **第三方资源代理很吃带宽**：默认开启，视频站点会把分片流量全部压到服务器上
  （128M 小机器内存没问题，流量要自己盯）；只想要 HTML 就走代理时关掉这个开关。
- **reCAPTCHA 这类组件会报「网站密钥的网域无效」**：验证码脚本现在能完整加载（连
  `www.gstatic.com` 的依赖都经代理取回），但 reCAPTCHA 会把 iframe 的 origin 和密钥
  注册的域名比对，而代理页面的 origin 是代理自己的域名，所以它拒绝工作。这是 Google 侧的
  域名校验，反向代理无法绕过；需要验证码的站点只能先直连。
- **Google 搜索可能落到 `/sorry` 拦截页**：Google 按客户端 IP 判断「异常流量」，机房 /
  云服务器 IP 触发得很频繁。代理本身是正常的（拦截页照样完整送达、链接照样重写，换
  DuckDuckGo 或换住宅 IP 就正常），要降低概率就别在短时间内反复搜索。
- **WebSocket 是裸隧道**：握手与之后的字节双向透传，代理不解析帧、不做压缩协商。
  Origin 会被改写成上游地址，Cookie 从服务端 jar 取。页面里的 `new WebSocket()`
  依赖注入的 boot 脚本改写，所以在 boot 执行**之前**就建立的连接会直连失败。
- **分享链接把 host 范围交给持有者**：链接本身就是凭证，任何拿到它的人都能在
  有效期内浏览那个站点及其子域；链接里不含 API key，也不含别的会话。到期或撤销即失效。
- **持久化文件是明文的**：`sessions.json` 里含会话 Cookie 与上游地址，权限 0600，
  但仍应放在只有服务账号可读的目录（`/data` 卷）。不需要时用
  `--persist-file off` 关掉，重启即清空。

## 目录结构

```
cmd/allwebproxy/      main：装配、信号、请求日志
internal/config/      flag / env 解析与密钥生成
internal/secure/      HMAC、HKDF、AES-GCM 信封封装（含跨语言测试）+ 自签证书（tlscert.go）
internal/session/     会话表 + 服务端 Cookie jar + 磁盘快照（persist.go）
internal/netguard/    SSRF 防护与安全拨号
internal/share/       分享链接的签名令牌与撤销名单
internal/proxy/       代理核心：抓取、重写、信封、静态直连、HLS（hls.go）、WebSocket 隧道（ws.go）
internal/api/         控制面 API
web/                  前端（index.html / app.js / crypto.js / boot.js / sw.js / style.css）
test/e2e.js           真实二进制 + 真实前端 crypto 的端到端测试
scripts/              install-alpine.sh（OpenRC 安装）/ deploy-remote.sh（一键部署）
docs/screenshots/     界面截图
```

## 测试

```bash
go test ./...          # 单元测试 + 跨语言加密一致性（需要 node，缺失则跳过）
node test/e2e.js ./tmp/allwebproxy   # 端到端：起假上游 + 起真进程，跑完整流程
```

`test/e2e.js`（68 项）覆盖：建会话鉴权、hash 每次不同、信封解密、链接/图片/CSS
重写、静态资源直连、3xx 跟随、跨站跳转、表单提交、服务端 Cookie 回放、meta
refresh、无 head 标签注入、错密钥/错 uid 拒绝、file:// 拒绝、API key 不泄漏到上游、
WebSocket 升级与双向字节回显、403 透传、重启后会话与 Cookie 仍在、分享链接的
生成/解密/跨站拒绝/撤销、直连模式返回明文且不带 base、HLS 播放列表与分片的逐行
重写、只跑后端时根路径没有界面且分享链接 302 到代理页。

## 前端功能

- **首页**：没有打开任何网址时，地址栏会从顶栏移到页面正中——项目名在上、输入框
  在下，背后是缓慢漂移的极光渐变加网格动效（纯 CSS，prefers-reduced-motion 下
  自动静止）；往下滚是能力介绍、三步上手和「加解密是怎么做的」四步图解。点左上角
  logo 随时回到这个首页。
- **后端控制台**（顶栏「控制台」）：前端带密钥直接调后端 API，把状态码、耗时、
  字节数和 JSON 原样渲染出来；预设了健康检查、后端信息、会话列表、校验密钥、
  新建会话，也能自己填 method / path / body 发任意请求。
- **抓取预览**：输入网址 → 建会话 → 信封模式取回 → 本地解密 → 显示 kind、
  密文/明文字节数、解密耗时与前 1200 个字符。等于把整条加密链路跑一遍给你看。
- **分享**（顶栏「分享」）：选有效期（1 小时 / 6 小时 / 24 小时 / 7 天 / 30 天，或「自定义」
  填小时数、天数，或「无限期」）生成 `/s/{token}` 链接，可一键
  复制、打开、撤销。分享模式下的界面会隐藏后端管理、控制台与分享按钮，地址栏只接受
  该站点及其子域的地址。
- **直连 / 加密切换**（设置里）：默认直连（浏览器自己加载代理页），需要时切回加密
  信封模式；后端用 `--documents` 强制某一种时以前端读到的 `/api/info` 为准。
- **第三方资源也走代理**（设置里，默认开）：让 CDN、图片、视频分片这些脚本运行时才
  拼出来的地址也经过后端；关掉可省流量，但网络受限时媒体会加载不出来。
- **在新标签打开**（地址栏右侧 ↗）：把当前代理页面用新标签顶层加载。视频、地图这类
  重型站点放在同源 iframe 里会与外壳抢渲染进程，顶层打开更稳。
- **跨域外壳**：用 `?base=` 打开时，外壳会自动把该后端加入列表并提示输入密钥，
  之后所有请求（含预检）都走 CORS。

## 路线图

- SSE / EventSource 的代理与重连
- 按 host 的访问白名单 / 黑名单
- 前端流量统计（每会话字节数、命中率）
- 可选的静态资源加密（`--encrypt-assets`）
