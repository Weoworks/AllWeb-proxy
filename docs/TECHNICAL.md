# 技术细节

代理内部是怎么工作的：请求链路、信封加密、路径派生、Service Worker、HLS 改写、分享令牌、安全模型、HTTP API。
上手使用请看 [使用手册](USAGE.md)。

- [一次请求发生了什么](#一次请求发生了什么)
- [加密细节](#加密细节)
- [直连模式与加密模式](#直连模式与加密模式)
- [HLS / m3u8](#hls--m3u8)
- [HTTP API](#http-api)
- [链接保密：指纹 + 日桶](#链接保密指纹--日桶)
- [沙箱模式为什么会白屏](#沙箱模式为什么会白屏)
- [安全模型与已知限制](#安全模型与已知限制)
- [目录结构](#目录结构)
- [测试](#测试)
- [路线图](#路线图)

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

## 路线图

- SSE / EventSource 的代理与重连
- 按 host 的访问白名单 / 黑名单
- 前端流量统计（每会话字节数、命中率）
- 可选的静态资源加密（`--encrypt-assets`）

