# taiji RPC API

[English](./rpc-api.md) | 简体中文

> 本文档为翻译版；与英文原版不一致时，以 [英文原版](./rpc-api.md) 为准
（英文原版是受治理测试钉住的规范本体）。

JSON-RPC 2.0，经 HTTP `POST /jsonrpc`（单条/批量/system.multicall）与
WebSocket（`GET /jsonrpc` 升级）提供服务。认证：首参 `token:` 或 HTTP
Basic（`--rpc-secret` / `--rpc-user` + `--rpc-passwd`）；未设凭据时只绑定
127.0.0.1 且写操作恒被拒绝。公网暴露请走 VPN 或终结 TLS 的反向代理
（引擎不内置 TLS）。

## API 命名面（任一时刻只有一面）

方法与事件的规范命名 = `taiji.*`（默认）。开启 `--rpc-aria2-compat`
（默认 false，会话级启动项）后，方法额外接受 `aria2.*` 别名、六个事件以
`aria2.onXxx` 推送、`system.listMethods`/`system.listNotifications` 呈现
aria2 面 —— 专供外部 aria2 前端直接替换使用与差分交叉验证场景。
**任一时刻只存在一个 API 面；禁止双发**；`system.*` 自省族与
`taiji.*` 扩展方法/事件在两种状态下同名。

## aria2 兼容方法（规范名；`--rpc-aria2-compat` 下接受同名 `aria2.*` 别名）

与 fork（aria2 fork）的完整差异由白名单制度治理：**白皮书之外零差异**；
全部已知差异及其锚点见 [rpc-api-diff.zh-CN.md](./rpc-api-diff.zh-CN.md)（受控活文档；
新条目需 PR + 用户批准）。

| 方法 | 说明 |
|---|---|
| `taiji.addUri` | 添加下载（HTTP（S）/FTP（S）/magnet/torrent URL；多 URI 数组 = 同一文件的多源镜像） |
| `taiji.addTorrent` | 添加 .torrent（base64）。外部完整 payload（目录中文件与种子逐文件长度吻合）= 添加时安排一次初始全量校验（`status=active`,`completedLength` 投影校验进度）；校验完成后按实测位图转入做种（`seed_after_complete` 语义）；payload 部分缺失则照常从零下载 |
| `taiji.remove` / `forceRemove` | 移除任务 |
| `taiji.pause` / `unpause` / `pauseAll` / `unpauseAll` / `forcePause` / `forcePauseAll` | 暂停或恢复下载、校验、做种和合成池中的相应任务。批量暂停遇到写入失败会继续处理其余任务，并返回首个错误。批量恢复后，尚待确认文件选择的任务仍保持暂停。 |
| `taiji.forceRecheck` | 安排一次盘上复检（**taiji 能力扩展 —— 上游 aria2/fork 的注册面没有此方法**；双命名：规范 `taiji.forceRecheck` + 兼容 `aria2.forceRecheck`，同名同义接受）。仅限 torrent 任务：活动 = 优雅停机 → 全量校验 → 重新入队激活；等待/暂停 = 出队校验后队头重新入队。校验期间 `status` 保持 `active` 且 `completedLength` 投影已校验字节数（与 aria2 校验期 TellStatus 语义交叉验证）；完成后按实测位图恢复（损坏 piece 清零重下；完整 payload 转做种）。返回 gid；重复校验 / 非 torrent / 已完结任务 = 显式错误。暂停任务在校验后和重启时仍保持暂停。返回 GID 代表受理。轮询 `getOption(gid)` 的 `recheck-status` 字段，`in_progress` 表示排队或校验中，`complete` 和 `incomplete` 表示已落库的位图结果，`unverified` 表示缺失校验证明，`failed` 表示校验或存储异常。结果还包含十进制字符串 `recheck-verified` 和 `recheck-total`，仅在本次会话内保留至下次校验。 |
| `taiji.tellStatus` | 任务状态（含 v2 合成位图与 `http` 子字典） |
| `taiji.getUris` / `getFiles` / `getPeers` / `getServers` | 任务详情 |
| `taiji.tellActive` / `tellWaiting` / `tellStopped` | 任务列表（分页/keys） |
| `taiji.changeUri` | 真实 URI 台账编辑（上游同形臂序：gid 未命中 `Cannot remove URIs from GID#%s`、fileIndex 域校验逐字 `fileIndex is out of range`、回执 `[deleted, added]` 真实计数 —— aria2 FileEntry remove/insert/add 语义落在任务级台账上）。**torrent** = 任务级 BEP19 webseed 台账（qBittorrent/libtorrent 的 url-list 形态，与 aria2 per-file 条目的差异已声明；初始 = url-list ∪ addTorrent webseed 参数 ∪ magnet `ws=`）：del 精确匹配逐条删；add 经 http(s) 准入门（引擎 webseed 面是 HTTP Range 消费者 —— aria2 任意可解析 URI 门为已声明分歧）、无去重、pos 钳到尾。waiting/paused/seeding/checking：台账 + config_json 持久（下次激活生效）；active：额外借 changeOption 重启路径（停熄 → 原队首重排队 → 重激活时引擎重投影新集 —— aria2 为原地 kick webseed 连接，已声明）。空台账合法（纯 peer 下载）。**HTTP** = 源清单：同一变换，准入门与 addUri 同面（http/https/ftp/ftps）；活跃任务经同一重启路径换源（driver 源集 spawn 时固定）；行 `url`/`mirrors_json` 随动（重启恢复读取）。**magnet/.torrent URL/媒体** = 声明的 `[0,0]` no-op（元数据阶段任务无 file-entry URI 面）。回显 = `getUris`/`getFiles` files[].`uris`（BT：每个文件回显同一任务级台账，激活后 used / 未激活 waiting —— 平坦台账上的 aria2 spent 划分） |
| `taiji.changePosition` | 等待队列重排（`POS_SET`/`POS_CUR`/`POS_END` 三模式，越界钳制；只有等待队列可移动 —— 活动/错误项报 `GID#X not found in the waiting queue.`；回执为移动后的整数目标位置；重排与队头重新入队（pause/重启收尾）后 `queue_pos` 全段稳定重编号，重启后保留的 `tellWaiting` 顺序 = 停机时运行时顺序） |
| `taiji.changeOption` / `changeGlobalOption` | 热更新选项 |
| `taiji.getOption` | 任务级选项读取（跨活动/等待/完结三域定位；回显是接受键子集上的字符串值表 —— 活动任务的限速是活桶生效值，`select-file` 返回规范化的 1 起字符串；键集与值形差异见 rpc-api-diff.zh-CN.md §3） |
| `taiji.getGlobalOption` / `getGlobalStat` | 全局面 |
| `taiji.purgeDownloadResult` / `removeDownloadResult` | 记录清理 |
| `taiji.forceShutdown` | 引擎退出 |
| `taiji.getVersion` | 版本（`taiji/<semver>`） |
| `system.listMethods` / `system.listNotifications` / `system.multicall` | 自省与批量 |

## HTTP/FTP 多源下载面

- 原生 `tellStatus`、`tellStopped` 对有结构化错误的 HTTP、FTP 和媒体任务返回
  `errorKind`（例如 `taiji.http.mirror_mismatch`）。该字段可单独请求，无需解析
  `errorMessage`。缺少该字段时仍可使用数字 `errorCode`。aria2 兼容接口保持原样。
- **调度信息** — 原生 `tellStatus`、`tellActive` 和 `tellWaiting` 对非终态任务
  返回 `scheduling`。`pool` 取值为 `download`、`check`、`seed` 或 `synthesis`。
  `waiting` 表示正在该池中排队，`paused` 表示用户要求暂停或启动时暂挂。
  下载暂停时校验仍可继续。可选数字字段 `checkedPieces` / `totalPieces`
  表示扫描进度，包含校验失败的分片。队列位置仅在所属池内有效。总活跃数为
  `numActive`、`numChecking`、`numSeeding`、`numSynthesizing` 之和。
- **多 URI 数组**：`taiji.addUri` 的 URI 参数是数组；多项 = 同一文件的
  镜像（aria2 语义）：全部 http（s）/ftp（s） 项加入任务的源集做多源下载
  （逐源探测与合并；长度不匹配发 `taiji.http.mirror_mismatch`，给定
  `--checksum` 时能通过校验的源胜出）。源清单随任务持久化，重启恢复保持
  同一源集。
- **`tellStatus` 的 `http` 子字典**：`finalUrl` / `connections` /
  `extentsActive` / `blocksDone` / `blocksTotal` / `encoding`（键缺席 =
  identity/未探测）/ `renamePending` / `sources[]`。`sources` 每项 =
  `{url, rate, state}`（rate = 字符串化字节/秒，实测归因；state ∈
  `waiting` | `active` | `demoted` | `removed` | `failed` —— `failed` =
  探测失败或被移出合并表；不再参与本任务的 piece 分配）。该子字典整体是
  taiji 扩展面（aria2 无此键）。
- **FTP/FTPS**:`ftp://` 源恒被接受。FTPS 经 `--ftp-ssl=none|auth
  (默认)|implicit` 表达（taiji 扩展 —— aria2 无 FTPS 能力；不接受
  `ftps://` scheme 作为 URI 输入）。任务级选项：`--ftp-user` /
  `--ftp-passwd`（默认 anonymous/anonymous@；与 `--http-user`/
  `--http-passwd` 分槽保存，不互串）、`--ftp-pasv`（只接受 `true`;
  `false` = 主动模式未实现，显式拒绝）、`--ftp-reuse-connection`（默认
  true）。FTP 差异声明（`ftp-type`/`ftp-proxy` 族不接受、SIZE 不支持源
  剔除、charset 首选 UTF-8 回退 Latin-1 等）以 taiji-core
  `session::options` 的差分声明块为唯一来源。
- **`--ca-certificate`（任务级 CA 面）**：PEM CA 文件路径；任务级是
  **替换**平台信任库（aria2 的 replace 语义，非追加），对 HTTPS 与 FTPS
  均生效；在 `addUri` 选项与 `changeOption` 中同键接受。路径错误/坏 PEM
  = `taiji.option.invalid` 任务拒绝；同时存在
  `--check-certificate=false` 时后者胜（CA 文件被忽略，与 aria2 同）。
  差异声明见 rpc-api-diff.zh-CN.md 的 ca-certificate 条目。
- **Cookie 摄入门（`--load-cookies` + 两个直达方法）**：
  - `--load-cookies <file>`（Netscape cookie 文件，与 aria2 同名同义）：
    三个入口 —— addUri 选项 / `changeGlobalOption`（全局面默认源；显式
    任务级值优先）/ CLI `taiji http` 旗标。文件缺失/不可读/超 1MiB =
    `taiji.option.invalid` 任务拒绝（fail-closed）；坏行逐行跳过（与
    curl 同规则）。生效面 = 任务 CookieStore 预填 + 运行时 Set-Cookie
    吸收（RFC 6265）。
  - `taiji.addUriWithCookies` / `taiji.setTaskCookies`：见 taiji 扩展
    方法表（与 fork 的 parseRpcCookies 形态交叉验证）。
  - **组合语义**：存在 Cookie 注入门（文件源或直达）的任务，`--header`
    中的手工 `Cookie:` 行被剥离、不转发 —— jar 是任务 Cookie 的唯一来源
    （与 fork 的"结构化 Cookie 权威"同构；两条路同时存在时，服务器
    "取第一个 header"的实现会静默丢掉 jar）；没有注入门的任务照常转发
    手工 Cookie header。

## BT 任务文件选择面（`select-file`）

- **接受面**：`addTorrent` / `addUri`（magnet 与 http（s） 的 `.torrent`
  URL）选项字典中的 `select-file` 键 + 经 `changeOption` 重选（仅限
  保留/暂停的 torrent/magnet 任务；活动任务与非 BT 任务 = 显式拒绝 ——
  收紧差异见 rpc-api-diff.zh-CN.md §3；参考 `OptionHandlerFactory.cc`:1 起
  值域 [1, 1048576]，添加面初始选项 + 保留任务走 changeOption）。
- **值语法**：逗号分隔的 1 起文件序号/闭区间，如 `"1-3,5"`。非法值
  （空段/语法错/超出 [1, 1048576] 域）= 调用被**显式拒绝**
  （`taiji.option.invalid`；收紧差异见 rpc-api-diff.zh-CN.md §3）。
- **越界（两段式）**：元数据已落地（.torrent 已解析）= 在添加/changeOption
  面显式拒绝；元数据未落地（magnet 尚未升级 / `.torrent` URL 尚未抓取
  —— 没有文件数可判） = 调用被接受，越界值在升级激活面终绐为显式任务
  错误（与参考实现的延迟应用同向，RpcMethodImpl.cc —— 差异仅在错误的
  显式度）。锚点：`session::options::resolve_select_file_for_meta`
  （单一入口）。
- **生效面**：只有被选文件下载（BEP53 掩码投影，v1 与 v2-only 布局皆
  然）；`getFiles`/`tellStatus.files` 的 `selected` 回显选择面
  （`file_selected` 是唯一来源；pad 项恒为 false）；`getOption` 对
  `select-file` 的回显是规范化的 1 起逗号串。选择随任务持久化
  （`config_json.selected_files`，与 magnet `so=` 同通道），重启恢复还原
  同一选择；等待/暂停任务的重选在重新激活时经 `SetFilePolicy`（选择与
  优先级一并）重放。
- **magnet `so=` 合并规则**（本侧的超集能力设计决策；aria2 无 `so=`
  面）：同一任务上 `so=` 与 `select-file` 并存 = 显式冲突拒绝（选择面
  单一来源 —— 即使两者展开结果相同也一样；错误信息同时点名两个来源
  键）；只给其一 = 该面生效；changeOption `select-file` 替换既有选择。

## 磁链选择文件时保留同一任务

添加磁链时设置 `motrix-await-selection=true`。引擎获取并验证元数据后，在开始
文件 IO 前将升级后的 torrent 停留在原 GID。等待选择的状态会跨重启保留；
`unpauseAll` 跳过它，`unpause` 在确认前拒绝启动。没有该附加选项时，普通
`pause-metadata` 仍保持原有的暂停语义。

- `taiji.onTorrentMetadataReady` 是原生 WebSocket 通知，参数为 `[{gid}]`。
  已验证的磁链 info 注册到文件选择屏障后发出；客户端可直接读取
  `getTorrentManifest`，无须先查状态、文件或探测功能。普通用户暂停不产生此事件。
  通知是尽力投递，重启后不重放；保留状态同步以处理丢失通知和重连。
  开启 aria2 兼容命名空间后，此通知仍保留原生名称。
- 活跃会话内待选择的任务与 manifest 读取共享已完成准入校验的原始 info。
  恢复任务和确认后的证明补全仍从原始 artifact 验证；输出映射不会成为原始路径。
- `taiji.getTorrentManifest(gid)` 返回 `{data, awaitingSelection, manifest}`，
  保留的 `getTorrentMetadata` 别名返回相同结构。`data` 是保留原始 info 字节的
  base64 metainfo。`manifest` 包含 `infoHash`、可空的 `v1`/`v2`、`name`、
  `multiFile`、`isPrivate`、`verificationReady`，以及 `files` 数组（`index`、
  路径分量 `components`、`length`、`padding`）。索引对应引擎主文件视图，包含
  填充项；混合种子使用 v2 视图。输出重命名不会改变这里的原始路径。
  纯 v2 身份使用完整的 64 位十六进制 SHA-256，v1/混合种子使用 SHA-1。
  原生状态与按字段过滤的状态列表遵循同一约定；aria2 兼容命名空间保留 20 字节
  wire identity。
- 通过验证的 info 即可显示并持久化文件选择列表。`verificationReady=false`
  表示仍缺少部分 v2 piece-layer 证明，此时不能视为完整的可导出种子。
  确认后，缺少可用校验依据的选中文件需先恢复并验证证明。混合种子可通过已验证的
  v1 hash 下载，`verificationReady` 仍表示返回 artifact 的 v2 证明材料是否完整。
  返回补全后的 artifact 时会重新验证恢复的证明。仅获取元数据或保存元数据的请求仍等待完整证明。
  Motrix 用校验和绑定 manifest sidecar，证明齐全后先写入新的不可变文件，
  再更新任务引用，保证崩溃恢复时旧引用仍然有效。
- `taiji.confirmTorrentSelection(gid, options)` 仅接受 `dir`、
  `select-file` 和 `motrix-output-paths`。`dir` 必须是绝对路径；
  `select-file` 必填，使用上述不计填充文件、从 1 开始的序号。
  输出映射是 JSON 对象，键为从 0 开始的**完整元数据文件位置，包含填充项**，
  值为相对路径。映射只改变磁盘路径，不改变 info hash 或原始元数据。
- 引擎先验证整个请求并持久化选择、路径和运行意图，再启动文件下载。
  非法请求或落盘失败会保持等待状态。使用相同参数重放已接受的请求，会返回
  同一 GID，不会创建新任务；确认后改用不同参数会被拒绝。

部分选择时，任务的 `totalLength` 和 `completedLength` 按选中的文件字节计算；文件列表和分块位图仍使用完整种子的坐标。为校验边界分块而额外传输的字节不计入进度分母。

宿主应先保存用户确认，再调用此操作，以便在请求中断后重放。未选文件不会
被预分配；当选中和未选文件共享同一个分块时，为完成哈希验证，仍可能需要
下载选中文件以外的部分字节。

## 磁链发现预热与分阶段计时

`taiji.prepareBitTorrent()` 是需要认证的写方法，接受后台准备请求后返回
`"OK"`，并发请求会合并。它准备共享监听器和已启用的 DHT 地址族，不新增任务，
也不 announce 任何 infohash；遵守关闭 DHT 的设置。返回成功不表示 DHT 引导
已经完成。Motrix 与 taiji 同步发布这套契约，无需按功能名称协商。

`taiji.getMagnetResolution(gid)` 是原生只读方法。返回 `attemptId`（16 位十六进制）、`revision`、
`elapsedMs`、`state`（`queued`、`resolving`、`ready`、`paused` 或 `failed`）、
`cache`（`null`、`memory` 或 `persistent`）、`infoValidatedUs` 和 `milestones`。状态与阶段快照
在同一次读取中按当前任务队列计算。
阶段字段为可选的毫秒偏移，起点是会话收到命令或后续尝试重新准入的时刻。
字段包括 `admittedMs`、
`firstCandidateMs`、`firstHandshakeMs`、`firstInfoBlockMs`、`infoVerifiedMs`、
`verificationReadyMs`、`metadataReadyMs`、`selectionCommittedMs`。缺省表示尚未
观察到该阶段；缓存命中可以没有网络阶段。`infoValidatedUs` 从同一起点计到
原始 info 身份和文件结构均通过校验，单位为微秒，校验成功前为 `null`。
缓存写入、后续 v2 piece layer 请求和客户端通知在此之后。所有时间来自同一单调时钟，不能与
其他进程的时间戳相减。新尝试使用新 ID。内存保留最近 2048 条记录，不存在或
已淘汰的记录明确报错。原有任务状态和通知格式保持不变；宿主可在原生文件
选择任务就绪的暂停通知后读取快照。

原生文件选择屏障任务使用有界的四槽元数据队列，普通下载槽位占满时仍可
解析。确认后保持同一任务 ID，重新按下载槽位排队。解析超时应从准入开始
计算，不应消耗在等待元数据槽位期间。

### 修改解析中的磁力任务

当 `rpcExtensions` 包含 `taiji.setMagnetTrackers` 时，可调用
`taiji.setMagnetTrackers(gid, attemptId, trackerRevision, urls)`。
传入完整 GID、`getMagnetResolution` 中的尝试 ID、Tracker 版本及有序且不重复的 HTTP(S)/UDP 地址数组。
该写入需要认证，会替换发现列表，空数组表示清空。无效、过期或已升级的请求会被拒绝。
相同请求支持幂等重放。会话提交配置后返回 `OK`，实际响应状态通过 `getServers` 查看。
磁力任务升级之前，发现列表会跨重启保留。生成种子时使用单独保留的原始 `tr`。

创建任务时，`motrix-isolate-magnet-trackers=true` 禁止隐式合并会话的 Tracker。
`motrix-discovery-trackers` 接收英文逗号分隔的完整替换列表。活动磁力任务也可通过
仅含 bt-tracker 的 `changeOption` 替换列表，任务会继续运行。

`getMagnetResolution` 增加可空的 `trackerRevision`、`noSources` 和 `discovery`。
后者返回已握手的活跃连接数、DHT 返回的候选数、当次尝试中按最近结果统计的成功、空响应和失败地址数，
最多统计 256 个地址。成功包含空响应。DHT 候选可能重复。快照不含地址或节点 IP。

## 网络上下文通知

`taiji.notifyNetworkChange()` 不接收参数，返回 `"OK"`。这是仅在 taiji 原生
命名空间提供、需要认证的写操作。宿主在检测到网络/DNS 配置变化或恢复后调用。
该操作使正负 DNS 缓存失效、隔离旧世代结果，并让 tracker 刷新连接状态。
正在等待无应答网络的 HTTP 任务会立即重试，而不再等退避结束。
现有 DNS 调用在原始期限内重试；正在运行的系统调用仍持有真实资源许可，直到
实际结束。此操作不更改系统 DNS 设置，也不传入其他 DNS 服务器。
`/metrics` 提供 `taiji_dns_network_changes_total`，并分别记录系统查询排队时间
和实际解析时间，帮助区分本地资源等待与解析服务延迟。

## CLI 捷径面（`taiji http`）

`taiji http <URL…> [-d dir] [-o name] [--checksum md5|sha-1|sha-224|sha-256|sha-384|sha-512=<hex>]`
= 不启动 RPC 服务的同面捷径入口：直接引导 SessionActor（addUri →
tellStatus 轮询语义），会话数据库与任务行和 RPC 面完全同构 —— 经 CLI
创建的 HTTP 任务同样出现在 `tellActive`/`tellStatus`（`http` 子字典），
并可通过常驻守护进程的 RPC 方法面管理。见用户手册的 `taiji http` 一节
（续传/并发守卫/attach 对比语义）。

## 任务受理与启动恢复

启用会话存储时，`taiji.addMedia(url, options, position?)` 在返回 GID 前提交请求内容、初始任务 Cookie、队列位置和暂停意图。暂停任务在第一次访问下载源之前就可以恢复。解析器建立 HLS、DASH 或 HTTP 检查点后，由对应协议接管任务。转换为 HTTP 直链时保留 GID 和 Cookie。

如果客户端没有收到应答，可在 `options.gid` 提供相同的完整 16 位十六进制 GID，并重发相同的 URL、选项、Cookie 和位置。受理记录仍在时，即使引擎已重启或探测令牌已过期，完全相同的请求也会返回原 GID。相同 GID 配合不同输入会报错。移除任务或清理该任务的终态结果时会删除受理记录。省略 GID 会创建新任务。

宿主以 `MOTRIX_TAIJI_STARTUP_HOLD=1` 启动 Taiji 后，可从 `taiji.getCapabilities().rpcExtensions` 发现以下接口。

| 方法 | 应答与行为 |
|---|---|
| `taiji.getTorrentResult(gid)` | 按完整 GID 查询已提交的 BT 终态，重启后也可读取。返回 `{gid, infoHash, status, errorMessage}`，状态值为 `complete` 或 `error`。v1 和混合种子使用完整的 v1 哈希，纯 v2 使用完整的 v2 哈希，均为小写十六进制。身份不可用时 `infoHash` 为 `null`。宿主应同时核对 GID 和哈希后再确认终态。尚无已提交结果时返回 `null`。删除或清理结果后记录失效。需要启用会话存储。 |
| `taiji.listStartupTasks(afterGid?)` | 返回 `{sessionId, holdEnabled, tasks: [{gid, resume}], nextAfter}`。每页最多 256 项，按 GID 升序排列。将返回的游标传给下一页，直到收到 null。 恢复不完整时，列出、放行和丢弃启动任务均返回 RPC 错误。健康任务仍可查询。修复报告的存储问题并重启后，再进行宿主对账。 |
| `taiji.releaseStartupTasks(sessionId, gids)` | 先校验整批最多 1,000 个完整 GID，再放行可运行的任务。暂停和等待文件选择的任务继续挂起。成功及重复放行均返回 `"OK"`。 |
| `taiji.discardStartupTask(sessionId, gid)` | 移除仍在启动清单中的任务及其持久化输入。任务已移除或已放行时返回 `"OK"`。 |

两个写接口都要求通过鉴权，并启用启动挂起。守护进程重启后，旧会话 ID 的写请求会被拒绝。宿主应先读完同一会话的全部分页，再操作清单。旧版引擎通过全局选项 `motrix-startup-tasks` 和 `motrix-release-startup` 提供清单与放行操作。

## taiji 扩展方法

| 方法 | 说明 |
|---|---|
| `taiji.createTorrent` | 制作种子（files/outputDir/pieceLength/format/private/announce） |
| `taiji.addTracker` / `taiji.removeTracker` | BT 任务 tracker 动态编辑（见下一节） |
| `taiji.moveStorage` | 存储迁移：`moveStorage(gid, dir)` 将任务的盘上载荷迁往 `dir`（同卷原子 rename；跨卷临时名拷贝+fsync+unlink）。任务族：torrent 载荷（多文件 name 子树/单文件）、HTTP `.part`、magnet 与 .torrent URL 任务（纯换 dir）；媒体任务保留 not_supported 能力面。受理态：waiting/paused（立即迁移）、active（借 changeOption 重启路径自动停熄，迁后原队首重激活）、seeding（seed 停熄，提交后重回做种）；checking/合成/结果态拒绝。异步受理：迁移日志（config_json，与行 upsert 同事务、严格先于盘上动作）落库且停熄启动即回 `"OK"`；完成态经 `tellStatus` 的 `dir` 观测。崩溃安全：载荷源在提交前永不销毁——任意时点被 kill 均在下次启动幂等重做（日志收口）；运行期失败的迁移保留日志（重启重试），任务在原目录继续。空/空白 `dir` = `Illegal argument.`；目标嵌套于当前目录、移动中重复调用均拒绝。对于使用宿主输出映射的暂停种子，`moveStorage(gid, {source, target, multiFile, preflight})` 接受载荷根绝对路径，不修改磁盘文件。`preflight: true` 检查当前映射，宿主完成文件事务后以 `preflight: false` 绑定目标。多文件保留相对路径，单文件可更改文件名。同一目标可幂等重试。成功回执表示持久化和内存映射均已更新。 |
| `taiji.renameFile` | 文件重命名：`renameFile(gid, oldPath, newPath)` 重命名 torrent 任务的单个文件（叶子名或载荷根内跨子目录的相对路径；亦接受 `getFiles` 回传的 `dir` 拼接绝对路径面）。libtorrent `rename_file` 语义在本引擎执行模型上的落地：保 identity（原始 metadata BLOB 与两个 infohash 永不移动——仅运行时 wire 视图与盘上路径改变）、保进度（无重校验、piece 位图无损）。受理态：waiting/paused（先落日志再做受防护的盘上 rename）、active（借 changeOption 重启路径停熄，rename 后原队首重激活）、seeding（seed 停熄，提交后重回做种）；checking/合成/结果态拒绝，pad 文件、路径逃逸（`..`/目录外绝对路径）、占用/交叠目标、已存在目标文件同样拒绝。异步受理：rename 日志（config_json `rename_pending`，与行 upsert 同事务、严格先于盘上动作）落库即回 `"OK"`；完成态经 `getFiles`/`tellStatus` `files[].path` 观测。崩溃安全：盘上 rename 幂等（`from` 缺、`to` 在 = 已落定）——任意时点被 kill 均在下次启动重做（日志收口），持久 `file_renames` 映射重放到重建的 metainfo；运行期失败保留日志，任务在原路径继续。根目录改名不在范围（wire 视图不呈现多文件根） |
| `taiji.banAddr` / `unbanAddr` / `listBans` | peer 封禁面 |
| `taiji.setSchedulerPolicy` / `getSchedulerPolicy` | 调度策略 |
| `taiji.setStreamingPlayhead` | 流式 piece 选择播放头 |
| `taiji.setFilePriority` | 多级文件优先级的部分更新：`setFilePriority(gid, pairs)` —— pairs = `[{index, priority}]`（index 为 1 起的客户端文件序；priority ∈ -1..=7:-1 跳过 / 0 普通 / 1..7 高）；未列出的文件不动。仅限 torrent 任务；活动任务引擎内即时生效，等待/暂停任务激活时接收；-1 ⇔ 移出选择集 / 0..7 ⇔ 加入（与 `select-file` 单一选择面互恰）；持久化于 config_json（跨重启保留）。回显 = `tellStatus`/`getFiles` files[] 的 `priority` 键。写面（`--rpc-secret` 未设时被写门拒绝）。aria2 无此方法（对齐 libtorrent `file_priority` 能力的自有扩展） |
| `taiji.setDiskTier` / `getDiskTier` | 设置任务的磁盘策略。传入 `auto` 清除覆盖，查询返回当前生效的 `tier` 和是否自动的 `automatic` 标记。分配方式仅对新文件生效。 |
| `taiji.getCapabilities` | 能力发现（扩展方法/事件清单） |
| `taiji.addUriWithCookies` | 携结构化 Cookie 添加下载（uris, cookies[], options?）：cookies 逐项 `{name, value, domain, path?, hostOnly?, secure?, httpOnly?, expiresAt?}`（fork parseRpcCookies 逐字校验 —— ≤300 条 / 未知字段拒绝 / 过期时间 = 非负 Unix 毫秒）；全部 URI 必须是 http（s）；Cookie 进入任务 CookieStore（与 `--load-cookies` 同存储面），手工 `Cookie:` header 被剥离（结构化 Cookie 权威）；不接受 `.torrent` URL（元数据面无 Cookie 消费点）。早期立场翻转后接受；Motrix 基线 |
| `taiji.setTaskCookies` | 运行时覆写等待/暂停 HTTP 任务的 Cookie jar（gid, cookies[]）：整集替换 + 行持久化（跨重启保留）；活动/非 HTTP 任务 = `Task cookies can only be set on waiting or paused cookie tasks.`。早期立场翻转后接受；Motrix 基线 |

## BT 任务 Tracker 动态编辑（`taiji.addTracker` / `taiji.removeTracker`）

- **`taiji.addTracker(gid, urls, options?)`**:`urls` 为单字符串或字符串
  数组（≥1）；可选 `options.position`（整数/数字字符串）= 插入 tier 位置
  （0 起，越界钳制到表尾），默认追加表尾。每个 URL 成为**独立 tier**
  （BEP12 每 URL 一 tier，与 `--bt-tracker` 全局导入语义对齐）；已在表中
  的 URL 跳过（幂等，不计入回执）。回执 = `{"removed":0,"added":N}`
  （实际新增数）。
- **`taiji.removeTracker(gid, urls)`**：按 URL 精确匹配删除（含
  announce-list tier 清理与 tier 编号收紧）；全部删空后空表 = 纯 DHT 面
  （合法形态）。回执 = `{"removed":N,"added":0}`。
- **生效面**：活动任务经引擎 tracker 表重建即时生效（announce 面；立即
  可见于 `getServers`/`tellStatus.announceList`）；等待/暂停任务被编辑
  并持久化（`config_json`，跨重启保留，重新激活时生效）。
- **拒绝面**（显式错误，零改动）：magnet / `.torrent` URL 元数据阶段任务
  （升级前 tracker 面不可编辑）、HTTP 任务（无 tracker 面）、已完结
  （结果域）任务（收尾时 payload 已剥离，编辑永远不会生效）。两个方法
  都是写面：`--rpc-secret` 未设时被写门拒绝。
- 与 `--bt-tracker` 全局导入的关系：全局集在任务激活时并集合并（已编辑
  的任务级表预先保留）；会话内再次全局导入仍把增量 —— 对任务级表去重后
  —— 追加到在飞任务。

## 事件（WebSocket 通知）

载荷统一为 `{"jsonrpc":"2.0","method":"…","params":[{"gid":"<hex16>"}]}`。

- 六事件（规范名 = `taiji.onXxx`;`--rpc-aria2-compat` 下为
  `aria2.onXxx`）：`onDownloadStart` / `onDownloadPause` /
  `onDownloadStop` / `onDownloadComplete` / `onDownloadError` /
  `onBtDownloadComplete`（BT 任务完成下载转入做种发
  `onBtDownloadComplete`；任务终结发 `onDownloadComplete`）
- taiji 扩展（恒为 `taiji.*`，不受 compat 切换）：`taiji.recoveryStarted`
  / `taiji.recoveryCompleted`（哈希恢复过程；载荷含文件索引）

## 主要选项

`--listen-port`、`--enable-dht`、`--enable-dht-6`、`--bt-require-crypto`、
`--bt-min-crypto-level plain|arc4`、
`--peer-connection-type tcp|utp|prefer-tcp|prefer-utp`、`--peer-id-prefix`、
`--bt-enable-upnp`、`--bt-enable-nat-pmp`、`--bt-lsd`、`--bt-stop-timeout`、
`--seed-ratio`、`--seed-time`、`--bt-tracker`、`--dht-entry-point[-6]`、
`--sqlite3-db-path`、`--rpc-secret`、`--rpc-listen-all`、`--rpc-listen-port`、
`--rpc-user`、`--rpc-passwd`、`--rpc-max-request-size`、`--rpc-allow-origin-all`、
`--rpc-aria2-compat`（API 别名面开关，见上文）、
`--max-overall-download-limit`、`--max-overall-upload-limit`、
`--max-download-limit`、`--max-upload-limit`、`--bt-hash-check-seed`、
`--check-integrity`、`--enable-falloc`、
`--max-concurrent-downloads`、
`--max-concurrent-seeds`、`--max-concurrent-checks`、
`--media-synthesis-concurrency`（四池预算三件套 —— taiji 扩展，见差分
声明 §3）。

## HTTP 文件收尾

`taiji.getHttpOutput`、`taiji.finalizeHttp`、`taiji.onHttpOutputReady`
及固定宿主接口见[HTTP 文件收尾](http-publication.zh-CN.md)。

## 面向预览的种子分块顺序

`bt-prioritize-piece=head[=SIZE],tail[=SIZE]` 在创建种子/磁链任务及
`confirmTorrentSelection` 时生效。省略大小时采用 1 MiB；
`head=0,tail=0` 关闭优先规则。参数随稀有优先策略持久化，`getOption`
以字节数回读。暂停的种子和磁链可通过 `changeOption` 更新；活动或做种任务
需要先暂停。显式设置的顺序下载或流式策略优先。

在同一文件优先级内，先选择可用的头尾分块，同时保留稀有度排序与未占用分块
优先。文件选择、padding 排除和校验约束仍然生效。如果节点没有可下载的头尾
分块，其他分块仍可继续。该功能不会创建播放位置。磁链确认在放行内容下载前，
把此参数与输出路径、文件选择一起持久化；以不同参数重放确认会被拒绝。

## 媒体任务请求选项（`taiji.addMedia`、`taiji.probeMedia`）

一个媒体任务会发出多种请求 —— manifest、每条轨的播放列表、init 段、媒体分段和解密密钥 ——
校验请求方身份的源站（Referer 规则、令牌头、HTTP 认证）必须在每一种请求上都看到同一身份。
`addMedia` 接受 HTTP 任务面的请求键，键名与值域同 `addUri`：
[header, user-agent, referer, http-user, http-passwd, all-proxy, https-proxy, check-certificate, ca-certificate, timeout, connect-timeout, max-tries, retry-wait]

- `header`：每行一个 `Name: value`，各行以 `\n` 连接（`addUri` 的形式）。任务带有结构化
  Cookie 时不发送手写的 `Cookie:` 行 —— 结构化集合为准，即 `addUriWithCookies` 的规则 ——
  无论该集合是随添加给出，还是之后由 `setTaskCookies` 设置。
- `user-agent`、`referer`：随任务的每个请求发送。`referer` 键与 `header` 里的 `Referer:` 行
  同时出现会发出两个值；CLI 拒绝这种组合，RPC 面不拒绝（`addUri` 的规则）。
- `http-user` / `http-passwd`：Basic 凭据，预先发送；同一对凭据也用于应答 Digest 挑战。
- `all-proxy`、`https-proxy`：`http://` 或 `https://` 代理 URL（`socks` 协议被拒绝）；凭据放在
  URL 的 userinfo 里。`https-proxy` 对 https 目标优先于 `all-proxy`。任务的每个请求都经过
  代理。代理失败则任务失败：引擎不会改为直连重发同一请求。私网地址判断
  （`media-allow-private-key-url`）仍在引擎一侧执行；连接本身由代理建立。
- `check-certificate`（默认 `true`）与 `ca-certificate`（替换平台信任根的 PEM 文件）作用于
  任务的每个 https 请求。
- `timeout`、`connect-timeout`：整秒，最小为 1；对任务的每个请求沿用 HTTP 任务的默认值（60）。
- `max-tries`（默认 5，`0` = 不限）与 `retry-wait`（整秒）是单个分段、init 段或密钥请求的
  重试预算：请求失败后重试直到预算用尽，默认间隔四分之一秒（显式的 `retry-wait` 替换该
  间隔）。manifest 与各轨播放列表各只取一次；重试键不覆盖它们。

这些键只按任务生效：同名会话全局选项不会被媒体任务继承。对处于等待、暂停、活动或合成中的
媒体任务，`changeOption` 可以修改它们 —— 出现的键替换其对应成员（`header` 键替换整个
头部集合），未出现的键保持原值，空白值视为未出现，即 `addUri` 的规则；运行中的任务以新值
重启，等待或暂停的任务在下一次启动时采用。这些值只保存在内存中，正如 HTTP 任务面对其凭据
和代理的做法：没有一个会写入会话存储，也不进入 `addMedia` 自带 `gid` 时用来识别重复调用的
摘要 —— 仅请求键不同的重发调用是同一请求，返回同一 GID。任务在会话期间，`getOption` 列出
与默认值不同的键。因此重启后恢复的任务从默认请求面开始：续传此类任务前，宿主先通过
`changeOption` 再次给出这些键。（处于结果状态的任务不接受 `changeOption`。）直链（普通
媒体文件）转换为 HTTP 任务时沿用同一 GID 并保留请求面。
`taiji.probeMedia(url, options?)` 接受除重试键之外的请求键：
[header, user-agent, referer, http-user, http-passwd, all-proxy, https-proxy, check-certificate, ca-certificate, timeout, connect-timeout]
—— 探测只发一个请求、只尝试一次，两个重试键对它没有作用。其他键一律
`taiji.option.invalid`（unknown media option）。`addMedia` 仍然拒绝 HTTP 调度键
（`split`、`max-connection-per-server`、`min-split-size`、`http-*` 族；分段并发用
`media-segment-concurrency`），错误信息点名该键。`taiji media download` 提供同名旗标
（`--header`、`--user-agent`、`--referer`、`--http-user`、`--http-passwd`、
`--all-proxy`/`--http-proxy`、`--https-proxy` 及各自的凭据旗标、`--check-certificate`、
`--ca-certificate`、`--timeout`、`--connect-timeout`、`--max-tries`、`--retry-wait`）。

## 下载中的媒体预览（`taiji.getMediaPreview`）

`taiji.getMediaPreview(gid)` 返回一个 HLS 任务在下载过程中已可播放的部分。
只读：没有 secret 也可以调用。每个 HLS 轨都按播放列表顺序追加到同一个
归档文件，落盘部分因此始终是节目的连续前缀；引擎据此写出一份指向已落盘
字节的 HLS 播放列表（以 `EXT-X-BYTERANGE` 寻址归档，加上 init 段），播放器
直接在本地打开该路径。这里不涉及 HTTP 服务：宿主保留任务的暂存目录，并让
播放器能访问它。

| 键 | 含义 |
|---|---|
| `status` | `ready` \| `pending` \| `unsupported` \| `finished` |
| `reason` | 状态不是 `ready` 的原因（为 `ready` 时是 `null`） |
| `playlist` | 入口播放列表的绝对路径（仅 `ready`） |
| `complete` | 任务的每个 HLS 轨都已完成：播放列表即完整节目 |
| `durationMs` / `totalDurationMs` | 播放列表覆盖的播放时长 / 完整节目的时长 |
| `outputPath` | 成品的绝对路径（仅 `finished`） |
| `tracks[]` | 每轨 `{label, kind, segmentsListed, segmentsDelivered, segmentsTotal, bytes}`：播放列表列出的分段数、已落盘的分段数与明文字节数、该轨的分段总数 |

- `ready` —— 已落盘部分对应的一份 VOD 播放列表已经写好。任何播放器都从
  VOD 播放列表的第一段开始播放；不采用增长形式，是因为各播放器对没有
  结束标记的播放列表从何处开始并无一致行为。想要更新的部分就再次询问并
  重新打开同一路径：入口固定是 `preview.m3u8`，任务有多轨时其下每条被列出
  的轨对应一个 `preview-<label>.m3u8`。这些文件位于任务的暂存目录（未设置
  `media-staging-dir` 时为输出目录旁的 `.taiji-b/<gid>/`），随前缀增长原子
  替换，并随暂存目录在任务完成时一并清除。
- `pending` —— 主轨还没有任何内容落盘。音轨先于视频轨下载，预览一旦有画面
  就有声音。守护进程重启后恢复的任务，若其轨道在进程退出时仍在下载，会
  返回 `the primary track's downloaded part has no ledger checkpoint yet`：
  该轨没有持久的分段边界记录，恢复该任务一次即可预览。
- `unsupported` —— 任务没有可渲染的 HLS 媒体播放列表（DASH 源），或其
  暂存目录早于逐轨播放列表归档。
- `finished` —— 任务已完成，暂存目录已清除；请打开 `outputPath`。

截取规则：任何轨都不超出主（视频）轨已交付的前缀；仍在下载的轨会把其他
轨限制在它已覆盖的时长内，声音不会先于画面结束。本就比变体短的完整音轨
不参与截取。按位置而非按播放列表顺序写入的轨，要到完成后才能预览。

其他任务族和未知 GID 返回 `GID#<gid> is not a media task`。轨道下载期间，
`tellStatus` 按分段反映进度：`media.tracks[].segmentsDone` 与
`completedLength` 每交付一段就前进，而不是在轨道边界才更新。设计见
[media-preview.md](design/media-preview.md)。
