# 使用手册

部署、配置、分享、Cookie、脚本、访客策略。想了解内部实现请看 [技术细节](TECHNICAL.md)。

- [部署到服务器（Alpine / OpenRC）](#部署到服务器alpine--openrc)
- [前后端分离部署](#前后端分离部署)
- [配置](#配置)
- [分享链接](#分享链接)
- [Cookie 与分享登录状态](#cookie-与分享登录状态)
- [脚本 / 插件](#脚本--插件)
- [分享链接管理](#分享链接管理)
- [分享模式下的访客](#分享模式下的访客)
- [前端功能](#前端功能)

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

