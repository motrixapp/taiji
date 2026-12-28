# taiji 用户手册

[English](./user-manual.md) | 简体中文

> 本文档为翻译版；与英文原版不一致时，以 [英文原版](./user-manual.md) 为准。

## HTTP/FTP 一次性下载（`taiji http`）

```sh
taiji http <URL…> -d <dir> [-o 文件名] [--checksum sha-256=<hex>]
```

- 多个 URL = 同一文件的多个镜像（aria2 addUri 语义）；接受 ftp/ftps。
- **断点续传**：会话数据库 `taiji.sqlite3` 中的位图是续传的唯一事实源。
  进程被杀（包括 kill -9）之后，**用相同参数重跑**即可自动接续未完成任务，
  不会重复下载；`--continue=false` 不改变该行为（本引擎续传恒开 —— 这一
  反转已显式声明）。
- **`--checksum <algo>=<hex>`**（algo ∈ md5|sha-1|sha-224|sha-256|sha-384|
  sha-512）：完成时做整文件校验；不匹配 = 任务失败（退出码 1），数据以
  `<file>.part` 留在磁盘供检查，不会留下损坏的最终文件。
- **文件命名**：`--out` 优先；否则由服务器响应的 `Content-Disposition` 头
  命名（`filename`，或 RFC 8187 的 `filename*` 形态）；否则从 URL 派生。
  服务器所择名里含路径分隔符或其他非法字符时，会被压平为 `-d <dir>` 内的
  单个安全文件名（绝不逃出目录）；RPC 报告的 `files[].path` 始终是实际
  磁盘名。名字只在任务首次启动时裁一次 —— 续传（暂停/恢复或重启）绝不
  改名，即使服务器以不同的头应答。引号串名字缺省按 ISO-8859-1 读；
  `--content-disposition-default-utf8`（裸旗标与 `=true|=false` 两种值形态
  均可）改为按 UTF-8 读 —— `filename*` 形态自带 charset，不受该开关影响。
- 未完成数据写入 `<file>.part`（`--http-incomplete-suffix` 可配置，创建
  任务时随任务持久化），完成后原子改名。
- **并发守卫**：每个会话数据库同一时刻只允许一个 taiji 会话
  （`<db>.lock` 内核文件锁）；第二个进程立即退出并给出明确报错，绝不会
  共写同一个 `.part`。
- attach 对比：接续未完成任务时会校验其持久化选项 —— 与任务不一致的
  `--checksum` 被**拒绝**（未完成任务按创建时的 checksum 收尾）；其他
  差异（例如后缀）仅告警，持久化值优先。
- 诚实边界：任务**失败**后重跑 = 全新的任务、从零下载（错误行不在恢复面
  内；`.part` 留盘仅供排查）。
- 退出码：0 = 完成；1 = 任务失败/中断/并发拒绝/attach 拒绝；2 = 用法或
  选项值域错误。
- 其余选项（`--split`/`--timeout`/`--header`/`--all-proxy` 等）已被接受；
  在对应选项组落地前会发出明确的运行时告警（绝不让它们看起来生效而实际
  无效）。
- **需要登录的下载（Cookie 面）**：
  - `--load-cookies <netscape 文件>`：携带 Cookie 下载受保护 URL
    （curl/浏览器导出的 Netscape 格式）。文件缺失 / 超过 1MiB =
    任务拒绝；下载过程中服务器下发的 `Set-Cookie` 会被吸收并持久化，
    续传会话因此保持有效。
  - 与 `--header "Cookie: …"` 同时存在时，文件 Cookie 优先（手工
    Cookie 行被忽略 —— 避免两个 Cookie 来源冲突；fork 引擎同规则）。
  - RPC 形态额外提供结构化直达：`taiji.addUriWithCookies`（添加时逐条
    交付 Cookie）与 `taiji.setTaskCookies`（更新等待/暂停任务的 Cookie）。

可复现演示（mock 源 + 限速 + kill -9 续传 + checksum 终局判定）：

```sh
python3 scripts/http_5gb_resume_demo.py   # 对应 ≥5GiB 判据运行
```

## DNS 与 Tracker 地址恢复

HTTP、FTP、tracker 和 DHT 引导共享系统 DNS 解析与有界缓存。同域并发请求
合并为一次查询。成功结果缓存 5 分钟，失败缓存 2 秒，超时缓存 1 秒；调用取消
或本地容量不足不会被缓存为域名失败。解析保留操作系统的 hosts 文件和 VPN
DNS 设置。

Motrix 在引擎就绪时每 10 秒检查网络和 DNS 配置，桌面唤醒时立即触发检查。
检测到变化后，成功和失败缓存都会失效，旧查询结果被隔离，UDP tracker 连接
状态也会刷新；等待中的查询沿用原来的总超时预算。容器或受限环境可能缺少
部分系统信息工具，其余配置文件和接口检查仍然生效。应用无法观察到的变化
（例如地址不变的 DNS 代理内部重配置）仍依赖缓存到期。

UDP tracker 的地址不可达时会尝试其他地址，只有 CONNECT 成功的端点才会
收到 ANNOUNCE，切换地址不会延长整次尝试的超时。DNS 和地址恢复有助于发现
节点，但没有可达节点持有所需元数据时，仍然无法获取种子。
IPv6 可达性检查在后台运行，IPv6 路由无响应不会阻塞 IPv4 tracker 请求或取消。

超时的系统解析可能继续在操作系统中运行。taiji 最多允许 32 个活跃解析、
256 个活跃或排队的查询，并将它们与其他阻塞 I/O 隔离。`/metrics` 的 DNS
指标区分缓存命中、并发合并、后端查询和实际系统活动，不包含域名标签。

## 磁链预热与缓存

Motrix 连接同步发布的 taiji 引擎后，会异步准备已启用的 DHT 发现服务。文件列表解析使用独立的四槽队列。元数据连接预算遵守
`bt-max-peers`，最多 128 个尝试（无限值也使用 128），包含等待握手的连接；
会话共享每秒 30 次的拨号速率，初始突发最多 30 次。等待握手不计为 tracker 请求中的
已连接 peer。所有元数据任务合计最多并发 128 个普通连接尝试，另保留 8 个
紧急打洞或中继尝试许可。

共享候选队列上限为 512，任务轮转取号；发生竞争时，前台文件列表请求每获得
四次机会，后台获得一次。每个任务最多排队一个普通连接请求；有候选等待时，
两秒没有进展的握手可被提前回收。候选排序采用 BEP40，并对相同优先级的地址
加入带盐的稳定排序，避免 tracker 返回顺序决定速度。元数据 tracker 共享 32 个
announce 槽位；有其他任务等待时，借用后停滞的槽位会让出。私有种子仍逐个
尝试 tracker；验证出私有属性后关闭公共发现与会话 tracker 补充。

元数据分块从每个供应者一个探测请求开始，再增长到公平份额内最多八个请求；
进度事件立即唤醒其他供应者，自适应重复请求有明确预算。BEP52 证明根据
piece length 计算 base layer，每次最多请求 512 个 hash，总获取预算为 16 MiB。
512 是请求分块上限，不是单文件 piece 数量上限。

可信元数据可复用内存缓存（128 项、16 MiB）和会话数据库缓存（1024 项、
64 MiB，单项最多 16 MiB）。内容仅包含已验证的原始 info 和 piece layers，
不继承外层 tracker 地址、凭据、输出路径或文件选择。磁盘读取后重新校验身份与结构，
损坏缓存回退到网络发现。删除任务不会删除这个有界内容缓存；已有历史任务的
元数据也可复用。数据库 v5 迁移只增加派生缓存，保留 v4 的任务记录。

## 下载与做种

```sh
taiji <torrent|magnet> -d <dir>
```

- 下载完成后自动转入做种；达到 `--seed-ratio` / `--seed-time` 后停止；
  `--bt-stop-timeout` 控制空闲做种退出。
- `-V`/`--enable-dht`/`--bt-lsd` 控制发现面；私密种子自动关闭 DHT/PEX/LSD。
- `--bt-tracker "url1,url2"` 追加 tracker（运行中任务经全局导入即时感知）；
  `changeUri` 遵循上游 file-entry URI 语义，不编辑 tracker。
- **Tracker 动态编辑（RPC 面）**：`taiji.addTracker(gid, urls, options?)` /
  `taiji.removeTracker(gid, urls)` —— 按任务增删 tracker（每个 URL 独立成
  一个 tier;`options.position` 指定插入的 tier 位置，默认表尾）。活动任务
  即时生效（announce 面）；等待/暂停任务跨重启保留。magnet/.torrent URL
  元数据阶段任务、HTTP 任务与已完结任务被显式拒绝。见
  [rpc-api.zh-CN.md](./rpc-api.zh-CN.md) 的 tracker 动态编辑一节。
- **DHT 运行时热开关（RPC 面）**：`changeGlobalOption("enable-dht",
  "true"|"false")` 对运行中的会话即时生效 —— 引擎中运行 BT 任务的 DHT 面
  随之启停（对齐 libtorrent 的 `apply_settings` 能力；上游 aria2 无法热改
  enable-dht，因此这是显式声明差异的 taiji 扩展）。`enable-dht6` 在同一
  键下被接受（值面 —— taiji 没有独立的 v6 DHT 开关；v6 面跟随
  `enable-dht` 主开关与 IPv6 连通性门）。
- **任务级 DHT 旗标**：`bt-disable-dht`（bool；在 addTorrent/addUri 选项与
  `changeOption` 中以同键接受）—— 默认跟随会话 `enable-dht`；显式
  `true` 仅对该任务关闭 DHT,`false` 仅对该任务强制开启（对齐 libtorrent
  `torrent_flags::disable_dht` 能力）。对活动任务即时生效；私密种子不受
  该旗标影响（BEP27 硬门 —— DHT 交互恒关）。
- **无 tracker 种子**（announce / announce-list 均缺失）：**恒接受**
  （CLI 下载与 RPC addTorrent / addUri（.torrent URL） 同一规则）。DHT 开
  （默认）= 纯 DHT 发现；DHT 关 = 接受 + WARN 日志（没有发现源，任务会
  停滞 —— 日志给出恢复指引：`changeGlobalOption("enable-dht","true")`
  热启用复活（无需重启）；或 `taiji.addTracker` 补 tracker；或以不同的
  DHT 初始值重启）。上游交叉验证：aria2 的摄入面不因 DHT 开关而拒绝
  （`RequestGroup.cc` 仅 NOTICE），libtorrent 也从不拒绝 —— taiji 行为
  对齐。私密种子即使被接受也禁用 DHT 交互（BEP27）；无 tracker 的私密
  种子没有任何发现源，使用时请自带 tracker。
- **顺序下载**：`--bt-sequential-download`（CLI，默认 false）或 RPC 选项
  `bt-sequential-download=true`（addTorrent/addMagnet/changeOption 的
  暂停面）—— 任务按文件顺序下载 piece（v1 全局 piece 顺序 / v2 文件内
  piece 顺序）；与多级文件优先级组合时，高优先级文件的整层先行。运行时
  切换走 `taiji.setSchedulerPolicy(gid, "sequential")`（权威面；选项键
  是它的 aria2 兼容投影，`getOption` 回显的是该策略的投影）。策略回显：
  `taiji.getSchedulerPolicy`。
- **多级文件优先级（RPC 面）**：`taiji.setFilePriority(gid, pairs)` 按文件
  调整下载优先级 —— `pairs = [{index, priority}]`（index 为 1 起，与
  `getFiles`/`select-file` 同约定；priority:-1 跳过 / 0 普通 / 1..7 高
  优先 —— 数字越大越先下载）。未列出的文件不动；活动任务即时生效
  （piece 选择顺序变为"优先级 → 稀有度"），等待/暂停任务在激活时接收，
  且跨重启保留。`-1` 等价于移出选择集（与 `select-file` 同面）；`0..7`
  恢复/加入。回显：`getFiles`/`tellStatus` 的 files[] 每项带 `priority`
  键。与流式调度策略组合时，播放头优先级恒胜（高优先级文件在窗口层之外
  加速）。上游 aria2 无此面（对齐 libtorrent `file_priority` 能力；差异
  已声明）。
- **下载 + RPC 共存**（`--enable-rpc`，对齐上游三态）：给定 torrent 时
  RPC 服务器随任务一起启动，`tellActive`/事件面覆盖完整任务生命周期：

 ```sh
 taiji <torrent> -d <dir> --enable-rpc --rpc-listen-port 6800 \
 --rpc-secret <token>
 ```

 任务保持做种常驻，进程常驻直到 Ctrl-C/SIGTERM 或 RPC `shutdown`。
 `--rpc-*` 选项组（listen-port/secret/user/passwd/aria2-compat）在下载
 模式下必须与 `--enable-rpc` 成对出现，否则启动报错（退出码 2）——
 静默忽略已被移除。

## 出口绑定（`--interface`）

```sh
taiji --interface 10.0.0.5 <torrent|magnet> -d <dir>   # 也可填接口名：--interface en0
```

- **取值**：单个 IP 地址或接口/网卡名（aria2 语义）。接口名经系统接口表
  解析（优先取该接口的 IPv4 地址）；无法解析的值记录一条警告后按未绑定
  继续运行 —— 不会启动失败。
- **生效面**：HTTP(S) 传输连接（`taiji http`、URL 位置参数、metalink 子
  任务、RPC 任务、`--input-file` 批量等全部下载形态）、BT peer TCP 拨号，
  以及共享 UDP 套接字（uTP + DHT + UDP tracker announce）—— 均在连接前
  绑定所选地址，流量从选定接口出去（VPN/公司内网场景）。绑定 v4 地址时
  UDP 收窄到 v4 面（通配 v6 面会让流量绕开所选接口）；绑定 v6 同理。入站
  peer 连接同样对照绑定校验：本地地址不是所选地址的连接在门口被拒绝并计
  数（`taiji_peer_blocked_ingress_total`）—— 入站与出站保持在所选接口上。
- 仅启动时生效（同 `--listen-port`）：进程启动时应用；RPC 选项面无
  `interface` 键。
- **声明的窄差异**（仍走默认路由，启动时披露）：FTP 传输（控制/数据连接
  在 FTP 客户端栈内部拨号）、magnet 元数据/发现阶段（升级后的正式引擎
  遵守绑定）、HTTP tracker announce 面。
- 不设置 = 零变化（系统默认路由）。

## 多接口监听（`--taiji-listen-interfaces`）

```sh
taiji --taiji-listen-interfaces "en0:6881,en1:6881" <torrent> -d <dir>
taiji --taiji-listen-interfaces "10.0.0.5:6881,[2001:db8::a]:6882" <torrent> -d <dir>
```

- **取值**：逗号分隔的 `接口名或IP:端口` 列表（`taiji.` 命名空间的扩展
  选项 —— aria2 无对应项；能力形态对齐 libtorrent 的
  `listen_interfaces`）。IPv6 字面量使用 `[v6]:port` 方括号形式。无后缀
  标志：端口数字之后的任何字符都使该条目非法。非法条目各自记录一条
  警告后被跳过 —— 不会导致启动失败。
- **生效面**（入站方向）：每个条目经系统接口表展开 —— 接口名展开为该
  接口每个地址一个监听面（多地址接口全覆盖），通配地址（`0.0.0.0` 或
  `::`）展开为该族每个接口地址一个面（多宿主规则）。每个面 = 一个 TCP
  监听 + 一个 UDP 套接字（uTP 接入、DHT 与 UDP tracker 流量按面承载）。
  双宿主主机（公司内网 + VPN 并存）借此在两个接口上同时接受 peer 连接。
- **出口分派**（uTP + UDP tracker）：出站 uTP 连接与 UDP tracker 通告按
  目的地址选面 —— 子网包含目的地址的面胜出（源地址一致性：发往内网的
  流量走内网面），无匹配时回退到该族第一个绑定的面。每族一面（默认形
  态）时每次选择都是该面 —— 零变化。
- **与 `--interface` 的组合**：出口绑定的地址族收窄监听面列表（v4 出口
  只保留 v4 端点，反之亦然）；另一族的端点被丢弃并记录警告。出口绑定
  生效时，入站 peer 连接会对照它校验：本地地址不是出口地址的连接在门
  口被拒绝并计数（`taiji_peer_blocked_ingress_total`）—— 入站与出站
  流量保持在所选接口上。
- **降级**：接口枚举失败或展开结果为空时，引擎回退到单一通配监听并记
  警告。某个面的精确端口绑定失败时该面降级（警告；端口绝不静默漂移）。
  仅启动时生效（同 `--listen-port`）；RPC 选项面无此键。不设置 = 现行
  单监听行为（零变化）。
- **声明的残留**：NAT 只映射单一通告端口（第一个 v4 面的端口 —— 按面
  映射属后续工作）；本地服务发现（LSD）保持会话级多播面。设计细节见
  `docs/design/listen-interfaces.md`。

## 制作种子

```sh
taiji create-torrent <file…> -o out.torrent \
    --piece-length 16384 --format hybrid --private --announce <url>
```

`--format v1|v2|hybrid`;hybrid 同时写入 file tree 与 files 视图，
piece layers 自动计算。

## RPC 守护进程

```sh
taiji --rpc-listen-all --rpc-secret <token>
```

- 无位置参数 = 纯守护形态（idle）：RPC 恒开 —— 与 aria2 `--enable-rpc`
  纯守护形态的同义面（该选项被接受但无效果；语义不变）。
- 未设置 `--rpc-secret` / `--rpc-user` 时，只绑定 127.0.0.1。
- **公网暴露**：请通过 WireGuard/Tailscale 或终结 TLS 的反向代理；
  引擎不内置 TLS。
- WebSocket 连接兼作事件订阅；重连后用 `tellActive/tellStopped` 补齐
  状态。
- 下载与 RPC 同进程形态见"下载与做种"一节（`--enable-rpc` + 位置参数，
  对齐上游三态）。

## 私密种子（PT）

- peer ID 默认 `-TJ0001-`；可用 `--peer-id-prefix` 覆盖（PT 白名单惯例）。
- UA / 扩展握手 `v` = `taiji/<semver>`。
- 严格遵循 min-interval;stopped 序列送达所有 tier。

## 存储与恢复

- 会话数据库 `taiji.sqlite3`（可用 `--sqlite3-db-path` 自定义，重启生效）。
- 文件分配 `none|trunc|falloc|prealloc`（`--enable-falloc` 等）。
- 启动时校验位图；`--check-integrity` 强制全量复检。
- 哈希恢复：v2 种子缺失 `piece layers` 时自动从种群补齐；补齐之前对应
  文件禁止下载与做种；事件 `taiji.recoveryStarted/Completed` 使其可见。

## 性能与调优

- `--peer-connection-type tcp|utp|prefer-tcp|prefer-utp`（默认 prefer-tcp）。
- 限速：全局 `--max-overall-{download,upload}-limit`，任务级
  `--max-{download,upload}-limit`（0 = 不限）。
- `--bt-peer-connection-type` 为同义面；`taiji.setSchedulerPolicy` 运行时
  切换 piece 选择策略。

## 日志与采集（运维）

- `--log-format text|json`（默认 text = 人类可读，与既有行为形态一致）。
  日志过滤跟随 `RUST_LOG`（默认 info）。
- `--log-format json`:stdout 逐行输出合法 JSON（时间戳/级别/target/
  字段，tracing-subscriber 默认结构），供日志采集 / 基准遥测 / AI 工具链
  机器消费：

```sh
taiji --log-format json --rpc-listen-port 6800 \
| jq 'select(.target=="taiji::core::engine")'
```

- ANSI 颜色仅在 stdout 直连终端（交互式 TTY）时输出；重定向到文件/管道
  自动干净（无 `\x1b` 转义序列）；设置 `NO_COLOR` 环境变量时整体关闭
  （no-color.org）。

### 会话指标轨迹与离线报告

`/metrics` 是拉模式：没人抓取的时段发生的事就此丢失。可选的轨迹开关把
同一份会话指标快照落成离线工件——每个 1s 会话 tick 一行 JSON（全部快照
字段，键 = 字段名）：

```sh
BH_METRICS_TRACE=/tmp/session.jsonl taiji --rpc-listen-port 6800
# ... 跑一次下载，然后 Ctrl-C / 关闭 ...
python3 scripts/metrics_report.py --input /tmp/session.jsonl
# -> /tmp/session.jsonl.md（图表资产输出在旁边）
```

- `BH_METRICS_TRACE=<path>`（默认关闭，未设置时零额外 I/O）：轨迹随会话
  启动打开、随关闭落盘。失败（路径不可写、磁盘满）仅告警并继续——绝不
  影响会话本身。
- `BH_METRICS_TRACE_BYTES`（默认 64MiB，钳制 [1MiB, 1GiB]）：轨迹文件的
  硬性大小上限。下一行将超限时文件从空重启（截断而非轮转——单个封顶
  文件才是硬性总量上界；轮转会把上限乘以保留代数）。每次进程运行都是
  全新轨迹。
- 报告按诊断族给出时间序列章节——吞吐（bytes/s）、按类别的 peer 供给、
  DHT 节点/查询、存储管线水位。matplotlib 为可选依赖：缺失时报告降级为
  采样的 Markdown 表格，工具在任何有 python3 的地方都能跑。
  `python3 scripts/metrics_report.py --self-test` 用合成数据走通全链路
  （CI 友好；无需 matplotlib）。
