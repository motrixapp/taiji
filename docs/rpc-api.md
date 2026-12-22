# taiji RPC API

English | [简体中文](./rpc-api.zh-CN.md)

JSON-RPC 2.0 over HTTP `POST /jsonrpc` (single/batch/system.multicall) and
WebSocket (`GET /jsonrpc` upgrade). Authentication: `token:` as the first
parameter or HTTP Basic (`--rpc-secret` / `--rpc-user` + `--rpc-passwd`); with
no credentials set, binds to 127.0.0.1 only and write operations are always
refused. Public internet exposure goes through a VPN or a reverse proxy
terminating TLS (the engine has no built-in TLS).

## API Naming Surface (one surface at any given moment)

Canonical naming of methods and events = `taiji.*` (default). With
`--rpc-aria2-compat` (default false, a session-level startup option) enabled,
methods additionally accept `aria2.*` aliases, the six events are pushed as
`aria2.onXxx`, and `system.listMethods`/`system.listNotifications` present the
aria2 surface — dedicated to drop-in use by external aria2 frontends and to
differential cross-validation scenarios. **Only one API surface exists at any
given moment; dual emission is forbidden**; the `system.*` introspection family
and the `taiji.*` extension methods/events share the same names across both
states.

## aria2-Compatible Methods (canonical names; same-named `aria2.*` aliases accepted under `--rpc-aria2-compat`)

The full differential against the fork (the aria2 fork) is governed by a
whitelist regime: **zero differences outside the whitelist**; all known
differences and their anchors are in [rpc-api-diff.md](rpc-api-diff.md) (a
controlled living document; new entries go through PR + user approval).

| Method | Description |
|---|---|
| `taiji.addUri` | Add a download (HTTP(S)/FTP(S)/magnet/torrent URL; a multi-URI array = multi-source mirroring of the same file) |
| `taiji.addTorrent` | Add a .torrent (base64). An externally complete payload (files in the directory match the torrent's per-file lengths) = the add schedules an initial full verification (`status=active`, `completedLength` projects verification progress); once verification completes it switches to seeding based on the measured bitmap (`seed_after_complete` semantics); a partial/missing payload downloads from scratch as usual |
| `taiji.remove` / `forceRemove` | Remove a task |
| `taiji.pause` / `unpause` / `pauseAll` / `unpauseAll` / `forcePause` / `forcePauseAll` | Pause or resume eligible tasks across the download, check, seed and synthesis pools. Both batch pause methods continue after a task write fails and return the first error. An unconfirmed file selection remains parked on bulk resume. |
| `taiji.forceRecheck` | Schedules an on-disk recheck (**a taiji capability extension — upstream aria2/fork registration surfaces have no such method**; dual naming: canonical `taiji.forceRecheck` + compat `aria2.forceRecheck`, accepted under the same name with the same meaning). Torrent tasks only: active = graceful shutdown → full verification → requeue and reactivate; waiting/paused = dequeued for verification, then requeued at the head. During verification `status` stays `active` and `completedLength` projects the bytes verified so far (cross-validated against aria2's verification-period TellStatus semantics); on completion it restores from the measured bitmap (corrupt pieces are zeroed and re-downloaded; a complete payload switches to seeding). Returns the gid; duplicate verification / non-torrent / finished task = explicit error. A paused check stays paused across completion and restart. The GID acknowledges admission only. Poll `getOption(gid)` for `recheck-status`, which is `in_progress` in the check queue or during verification. `complete` and `incomplete` report the measured bitmap after persistence. `unverified` indicates missing proof layers and `failed` indicates verification or storage failure. The receipt also includes `recheck-verified` and `recheck-total` as decimal strings and lasts only for this session until the next check. |
| `taiji.tellStatus` | Task status (includes the v2 synthetic bitmap and the `http` sub-dict) |
| `taiji.getUris` / `getFiles` / `getPeers` / `getServers` | Task details |
| `taiji.tellActive` / `tellWaiting` / `tellStopped` | Task lists (pagination/keys) |
| `taiji.changeUri` | Real URI-ledger editing (upstream same-shape arm order: gid miss `Cannot remove URIs from GID#%s`, fileIndex domain validation verbatim `fileIndex is out of range`, receipt `[deleted, added]` real counts — the aria2 FileEntry remove/insert/add semantics on task-level ledgers). **Torrent** = the task-level BEP19 webseed ledger (the qBittorrent/libtorrent url-list shape, a declared difference from aria2's per-file entries; intake = url-list ∪ the addTorrent webseed-URI parameter ∪ magnet `ws=`): del = exact-match one-per-entry; add = http(s) admission (the engine's webseed face is an HTTP Range consumer — aria2's any-parseable-uri gate is a declared divergence), no dedup, pos clamped to the tail. Waiting/paused/seeding/checking: ledger + config_json persist (effective at the next activation); active: additionally rides the changeOption restart path (quiesce → requeue at the front → the engine re-projects the new set at reactivation — aria2 kicks webseed connections in place, declared). Empty ledger legal (pure peer download). **HTTP** = the source list: same transform with the addUri admission face (http/https/ftp/ftps); active tasks re-source through the same restart path (the driver's source set is fixed at spawn); the row's `url`/`mirrors_json` follow (restart recovery reads them). **Magnet/.torrent-URL/media** = the declared `[0,0]` no-op (a metadata-phase task has no file-entry URI face). Echo = `getUris`/`getFiles` files[].`uris` (BT: the same task-level ledger on every file, used once activated / waiting otherwise — the aria2 spend split on a flat ledger) |
| `taiji.changePosition` | Waiting-queue reordering (`POS_SET`/`POS_CUR`/`POS_END` three modes, out-of-range clamped; only the waiting queue can be moved — active/error items report `GID#X not found in the waiting queue.`; the receipt is the integer target position after the move; after a reorder and a requeue-at-head (pause/restart finalization), `queue_pos` is renumbered stably across the whole segment, and after a restart the preserved `tellWaiting` order = the shutdown-time runtime order) |
| `taiji.changeOption` / `changeGlobalOption` | Hot option updates |
| `taiji.getOption` | Per-task option read (located across the active/waiting/finished three domains; the echo is a string value table over the accepted-key subset — a live task's rate limits are the live-bucket effective values, `select-file` returns a normalized 1-based string; for key-set and value-form differences see rpc-api-diff.md §3) |
| `taiji.getGlobalOption` / `getGlobalStat` | Global surface |
| `taiji.purgeDownloadResult` / `removeDownloadResult` | Record cleanup |
| `taiji.forceShutdown` | Engine exit |
| `taiji.getVersion` | Version (`taiji/<semver>`) |
| `system.listMethods` / `system.listNotifications` / `system.multicall` | Introspection and batch |

## HTTP/FTP Multi-Source Download Surface

- Native `tellStatus` and `tellStopped` include `errorKind` for failures with a
  structured HTTP, FTP or media code such as `taiji.http.mirror_mismatch`.
  Select this key independently of `errorMessage`. Use `errorCode` as a
  fallback if the canonical code is unavailable. The aria2 surface is unchanged.
- **Scheduling** — Native `tellStatus`, `tellActive` and `tellWaiting` expose
  `scheduling` for nonterminal tasks. `pool` is one of `download`, `check`,
  `seed`, `synthesis`. `waiting` indicates FIFO membership, and `paused`
  records pause intent or a startup hold. A running check can have a paused
  download. Optional numeric `checkedPieces` / `totalPieces` track the scan,
  including pieces that fail validation. Queue positions are local to each
  pool. Sum `numActive`, `numChecking`, `numSeeding`, `numSynthesizing` for
  the active total.
- **Multi-URI array**: the URI parameter of `taiji.addUri` is an array; multiple
  entries = mirrors of the same file (aria2 semantics): all http(s)/ftp(s)
  entries join the task's source set for multi-source download (per-source
  probing and merging; on length mismatch `taiji.http.mirror_mismatch`, and
  when `--checksum` is given, the source verifiable against the checksum wins).
  The source manifest is persisted with the task, and restart recovery keeps
  the same source set.
- **The `http` sub-dict of `tellStatus`**: `finalUrl` / `connections` /
  `extentsActive` / `blocksDone` / `blocksTotal` / `encoding` (key absent =
  identity/unprobed) / `renamePending` / `sources[]`. Each item of `sources` =
  `{url, rate, state}` (rate = stringified bytes/second, measured attribution;
  state ∈ `waiting` | `active` | `demoted` | `removed` | `failed` — `failed` =
  probe failed or culled from the merge table; it does not take part in piece
  assignment within this task). This sub-dict as a whole is a taiji extension
  surface (aria2 has no such key).
- **FTP/FTPS**: `ftp://` sources are always accepted. FTPS is expressed via
  `--ftp-ssl=none|auth (default)|implicit` (a taiji extension — aria2 has no
  FTPS capability; the `ftps://` scheme is not accepted as URI input).
  Task-level options: `--ftp-user` / `--ftp-passwd` (default
  anonymous/anonymous@; kept in separate slots from `--http-user`/
  `--http-passwd`, with no cross-leakage), `--ftp-pasv` (only `true` accepted;
  `false` = active mode is not implemented and is explicitly refused),
  `--ftp-reuse-connection` (default true). The FTP difference declarations
  (the `ftp-type`/`ftp-proxy` family not accepted, SIZE does not support
  source culling, charset UTF-8 preferred with Latin-1 fallback, etc.) take
  the taiji-core `session::options` differential declaration block as the
  single source.
- **`--ca-certificate` (task-level CA surface)**: path to a PEM CA file; at
  task level it **replaces** the platform trust store (aria2 replace semantics,
  not append), effective on both HTTPS and FTPS; accepted under the same key in
  `addUri` options and `changeOption`. Bad path/bad PEM = `taiji.option.invalid`
  task refusal; when `--check-certificate=false` is also present, the latter
  wins (the CA file is ignored, same as aria2). For the difference declaration
  see the ca-certificate entry in rpc-api-diff.md.
- **Cookie ingestion gates (`--load-cookies` + two direct-delivery methods)**:
  - `--load-cookies <file>` (Netscape cookie file, same name and meaning as
    aria2): three entry points — addUri options / `changeGlobalOption` (the
    global-surface default source; explicit per-task values take precedence) /
    the CLI `taiji http` flag. A missing/unreadable/over-1MiB file =
    `taiji.option.invalid` task refusal (fail-closed); bad lines are skipped
    per line (same rule as curl). Effective surface = task CookieStore prefill
    + runtime Set-Cookie absorption (RFC 6265).
  - `taiji.addUriWithCookies` / `taiji.setTaskCookies`: see the taiji extension
    methods table (cross-validated against the fork's parseRpcCookies form).
  - **Combination semantics**: for tasks with a cookie injection gate present
    (file source or direct delivery), manual `Cookie:` lines in `--header` are
    stripped and not forwarded — the jar is the sole source of task cookies
    (isomorphic to the fork's "Structured cookies are authoritative"; with both
    paths present, a server's "take the first header" implementation would
    silently drop the jar); tasks without an injection gate forward manual
    Cookie headers as usual.

## BT Task File-Selection Surface (`select-file`)

- **Accepted surface**: the `select-file` key in the options dict of
  `addTorrent` / `addUri` (magnet and http(s) `.torrent` URL) + re-selection
  via `changeOption` (reserved/paused torrent/magnet tasks only; active tasks
  and non-BT tasks = explicit refusal — for the tightening difference see
  rpc-api-diff.md §3; reference `OptionHandlerFactory.cc`: 1-based value range
  [1, 1048576], add-surface initial options + changeOption for reserved).
- **Value syntax**: comma-separated 1-based file indices / closed ranges, e.g.
  `"1-3,5"`. Illegal values (empty segment/syntax error/value outside the
  [1, 1048576] range) = the call is **explicitly refused**
  (`taiji.option.invalid`; for the tightening difference see rpc-api-diff.md
  §3).
- **Out of range (two-phase)**: metadata already landed (.torrent parsed) =
  explicit refusal at the add/changeOption surface; metadata not landed
  (magnet not yet upgraded / `.torrent` URL not yet fetched — no file count to
  decide against) = the call is accepted, and the out-of-range value ends as
  an explicit task error at the upgrade-activation surface (same direction as
  the reference's delayed application, RpcMethodImpl.cc — the difference is
  only in error explicitness). Anchor:
  `session::options::resolve_select_file_for_meta` (single entry point).
- **Effective surface**: only selected files download (BEP53 mask projection,
  both the v1 and v2-only layouts); `selected` in `getFiles`/`tellStatus.files`
  echoes the selection surface (`file_selected` is the single source; pad
  entries are always false); the `getOption` echo of `select-file` is a
  normalized 1-based comma string. The selection persists with the task
  (`config_json.selected_files`, the same channel as magnet `so=`), and restart
  recovery restores the same selection; for waiting/paused tasks, a
  re-selection is replayed on re-activation (`SetFilePolicy`, the
  selection and the priorities together).
- **magnet `so=` merge rule** (a superset-capability design decision on this
  side; aria2 has no `so=` surface): on the same task, `so=` and `select-file`
  together = explicit conflict refusal (a single selection-surface source —
  including the case where both expand identically; the error message names
  both source keys); only one given = that surface takes effect; changeOption
  `select-file` replaces an existing selection.

## Magnet selection without replacing the task

Add a magnet with `motrix-await-selection=true`. The engine fetches and verifies
metadata, then parks the upgraded torrent under the same GID before payload IO.
This selection barrier survives restart; `unpauseAll` skips it and `unpause`
rejects it until confirmation. Ordinary `pause-metadata` keeps its existing
pause semantics when this additional option is absent.

- `taiji.onTorrentMetadataReady` is a native WebSocket notification with
  `params: [{gid}]`. It is emitted after verified magnet info is registered
  behind the selection barrier. Read `getTorrentManifest` directly; no preceding
  status/file query or feature negotiation is needed. Ordinary user pauses do
  not emit this event. Notifications are advisory and not replayed on restart;
  keep status reconciliation for missed events and reconnects. The name stays
  native even when the aria2 compatibility namespace is enabled.
- A live pending-selection task shares its admitted original info model with
  the manifest reader. Restored tasks and post-selection proof enrichment retain
  the raw-artifact validation path; output mappings never become original paths.
- `taiji.getTorrentManifest(gid)` returns `{data, awaitingSelection, manifest}`.
  The retained `getTorrentMetadata` alias returns the same envelope. `data` is
  base64 metainfo with the original raw info bytes. `manifest` contains
  `infoHash`, nullable `v1`/`v2`, `name`, `multiFile`, `isPrivate`,
  `verificationReady`, and `files` (`index`, path `components`, `length`,
  `padding`). Indices use the engine's primary file view, including padding;
  hybrid torrents use the v2 view. Original paths survive output renaming.
  Pure v2 identity is the full 64-character SHA-256; v1/hybrid use SHA-1.
  Native status and filtered status lists follow this identity convention;
  the aria2 compatibility namespace retains its 20-byte wire identity.
- Verified info is sufficient to display and persist a file-selection manifest.
  `verificationReady=false` means some v2 piece-layer proofs remain missing;
  clients must not treat the envelope as a complete exported torrent. After
  confirmation, files without usable verification anchors recover and verify
  proofs before payload IO. Hybrid torrents may use their verified v1 hashes
  while v2 proofs remain unavailable; `verificationReady` still describes the
  completeness of v2 proof material in the returned artifact.
  Recovered proofs are revalidated when enriching the returned artifact.
  Metadata-only or save-metadata requests still wait for complete proofs.
  Motrix stores the manifest in a checksum-bound sidecar and promotes a complete
  artifact through a new immutable path before updating its task pointer.
- `taiji.confirmTorrentSelection(gid, options)` accepts only `dir`,
  `select-file`, and `motrix-output-paths`. `dir` must be absolute;
  `select-file` is required and uses the non-padding, 1-based convention above.
  Output mappings are JSON objects from zero-based **complete metadata file
  positions, including padding** to relative paths. They change disk paths,
  never the info hash or original metadata.
- The engine validates the whole request and persists its selection, paths,
  and run intent before starting payload IO. Invalid requests or failed writes
  leave the task parked. Repeating an accepted request with the same values
  returns the same GID without creating another task; different values are
  rejected after confirmation.

For a partial selection, task `totalLength` and `completedLength` measure the selected payload files. File lists and piece bitmaps retain whole-torrent coordinates. Boundary-piece transfer overhead is not added to the progress denominator.

Hosts should persist the user's confirmation before calling this operation so
an interrupted request can be replayed after restart. Unselected files are not
preallocated. A piece shared by selected and unselected files may still require
bytes outside the selected file for hash verification.

## Magnet discovery preparation and timings

`taiji.prepareBitTorrent()` is an authenticated write method returning `"OK"`
after accepting background preparation. Calls are coalesced. It prepares the
shared listener and enabled DHT families without adding a task or announcing an
infohash. Disabled DHT policy is respected. The acknowledgement does not promise
bootstrap has completed. Motrix and taiji ship this contract together; no
feature-name negotiation is required.

`taiji.getMagnetResolution(gid)` is a read-only native method. It returns `attemptId` (16 hex characters), `revision`,
`elapsedMs`, `state` (`queued`, `resolving`, `ready`, `paused`, or `failed`),
`cache` (`null`, `memory`, or `persistent`), `infoValidatedUs`, and `milestones`. State is projected
from the current task queue in the same read as the timing snapshot.
Milestones are optional millisecond offsets from receipt of the session command
or from re-admission on a later attempt. The keys are
`admittedMs`, `firstCandidateMs`, `firstHandshakeMs`, `firstInfoBlockMs`,
`infoVerifiedMs`, `verificationReadyMs`, `metadataReadyMs`, and
`selectionCommittedMs`. Missing values mean the event has not been observed;
cache hits need not have network milestones. `infoValidatedUs` measures the same
start through successful validation of the raw info identity and file layout,
in microseconds. It is null until validation succeeds. Cache writes, subsequent
v2 piece-layer requests, and client notification follow this fetch milestone.
Times use one monotonic clock;
do not subtract timestamps from another process. A new attempt gets a new ID.
The latest 2048 records are retained in memory; unavailable or aged-out records
return an explicit error. Existing task status and notification envelopes are
unchanged. Hosts can read the snapshot when the normal pause notification
announces that a native file-selection task is ready.

Native selection-barrier tasks use the bounded four-task metadata queue, even
when payload download slots are occupied. Confirmation re-enters the payload
queue under the existing task ID. Resolution timeouts should start at admission,
not while waiting for a metadata slot.

### Editing an unresolved magnet

When `rpcExtensions` includes `taiji.setMagnetTrackers`, call
`taiji.setMagnetTrackers(gid, attemptId, trackerRevision, urls)` with the
full GID, the attempt and tracker revision from `getMagnetResolution` and
an ordered array of unique HTTP(S)/UDP addresses. The authenticated write
replaces the discovery list. An explicit empty array clears it. Invalid,
stale or upgraded tasks reject the edit. A matching replay is idempotent.
The actor commits the new table before returning `OK`. This receipt confirms
the desired configuration. Observe actual responses with `getServers`.
The discovery list survives restart until the magnet upgrades. The original
`tr` values are retained separately for generated metainfo.

For native creation, `motrix-isolate-magnet-trackers=true` suppresses implicit
session trackers for discovery. `motrix-discovery-trackers` supplies an exact,
comma-separated replacement on creation. Live `changeOption` with bt-tracker
alone also replaces the table without restarting the task.

`getMagnetResolution` adds nullable `trackerRevision`, `noSources` and
`discovery`. The latter reports active handshakes, DHT candidates returned,
and counts of the latest success, empty success or failure per observed URL
in this attempt (up to 256). Empty responses are a subset of successful ones.
DHT candidates may repeat. No URLs or peer addresses appear in the snapshot.

## Network context notification

`taiji.notifyNetworkChange()` takes no arguments and returns `"OK"`. It is a
native-only, authenticated write operation. Hosts call it after observing a
network/DNS configuration change or resume. It invalidates positive/negative
DNS cache entries, retires prior-generation results and causes tracker actors
to refresh connection state. An HTTP task that is waiting for a network that
does not answer asks again right away instead of after its backoff. Existing
DNS callers retry within their original deadlines; running system calls retain
their real resource permits until they finish. The operation does not change
OS DNS settings or provide DNS servers.
`/metrics` exposes `taiji_dns_network_changes_total` and separate system queue
and lookup duration histograms to distinguish local contention from resolver
latency.

## CLI Shortcut Surface (`taiji http`)

`taiji http <URL…> [-d dir] [-o name] [--checksum md5|sha-1|sha-224|sha-256|sha-384|sha-512=<hex>]`
= the same-surface shortcut entry that does not start the RPC service: it
bootstraps SessionActor directly (addUri → tellStatus polling semantics), and
the session database and task rows are fully isomorphic with the RPC surface —
HTTP tasks created via the CLI likewise appear in `tellActive`/`tellStatus`
(the `http` sub-dict) and can be managed through a resident daemon's RPC method
surface. See the `taiji http` section of user-manual (resume / concurrency
guard / attach comparison semantics).

## Durable admission and startup recovery

With session storage enabled, a successful `taiji.addMedia(url, options, position?)` commits the input, initial task cookies, queue position and pause intent before returning its GID. A paused task can be recovered before its first network request. The first protocol checkpoint transfers ownership to HLS, DASH or HTTP. A direct file keeps its GID and cookies.

To retry an ambiguous response, supply the same full 16-digit hexadecimal `options.gid` and repeat the same URL, options, cookies and position. While the receipt exists, an exact replay returns the original GID, including after restart or probe-token expiry. Different input for that GID fails. Removing the task or purging its terminal result retires the receipt. Omitting the GID creates a new task.

Hosts starting Taiji with `MOTRIX_TAIJI_STARTUP_HOLD=1` can discover these methods in `taiji.getCapabilities().rpcExtensions`.

| Method | Result and behavior |
|---|---|
| `taiji.getTorrentResult(gid)` | Reads a committed BT terminal result by full GID, including after restart. Returns `{gid, infoHash, status, errorMessage}` with status `complete` or `error`, or `null` when no committed result exists. `infoHash` is the full lowercase v1 hash for v1 and hybrid torrents, the full v2 hash for pure v2, or `null` if identity is unavailable. A host should match both identifiers before settling a task. Removing or purging the result retires it. Requires session storage. |
| `taiji.listStartupTasks(afterGid?)` | Returns `{sessionId, holdEnabled, tasks: [{gid, resume}], nextAfter}`. A page contains at most 256 held tasks in ascending GID order. Pass the returned exclusive cursor until it is null. An incomplete recovery makes listing, releasing and discarding startup tasks return an RPC error. Healthy tasks are still available for inspection. Repair the reported storage problem and restart before reconciling the host inventory. |
| `taiji.releaseStartupTasks(sessionId, gids)` | Validates up to 1,000 full GIDs before releasing eligible tasks. Paused tasks and torrents awaiting file selection stay held. Returns `"OK"` on success, including a repeated release. |
| `taiji.discardStartupTask(sessionId, gid)` | Removes the still-held task and its persisted input. An absent or previously released task yields `"OK"`. |

Both writes require an authenticated, held session. A session ID from an earlier daemon is rejected. A host should finish reading one session before issuing writes. Older builds expose the startup list and release operation through the `motrix-startup-tasks` and `motrix-release-startup` global options.

## taiji Extension Methods

| Method | Description |
|---|---|
| `taiji.createTorrent` | Torrent creation (files/outputDir/pieceLength/format/private/announce) |
| `taiji.addTracker` / `taiji.removeTracker` | BT task tracker dynamic editing (Plan B, see the next section) |
| `taiji.moveStorage` | Storage migration: `moveStorage(gid, dir)` moves a task's on-disk payload to `dir` (same-volume atomic rename; cross-volume copy+fsync+unlink via a temp sibling). Families: torrent payload (the multi-file `name` subtree / single file), HTTP `.part`, magnet & .torrent-URL tasks (dir-only swap); media tasks keep the not_supported capability face. Accepted states: waiting/paused (moves immediately), active (auto-quiesce via the changeOption restart path, then moves and reactivates at the front), seeding (seed-pause quiesce, re-enters seeding after the commit); checking/synthesis/results reject. Async acceptance: replies `"OK"` once the move journal (config_json, same row upsert, strictly before any on-disk action) is durable and the quiesce started; completion is observable via `tellStatus` `dir`. Crash safety: the source payload is never destroyed before the commit — a kill at any point is redone idempotently at the next startup (journal close-out); a failed runtime move keeps the journal (retried on restart) and the task continues at the old dir. Empty/blank `dir` = `Illegal argument.`; target nested inside the current dir and in-flight duplicates are refused. For a paused torrent with host-mapped outputs, `moveStorage(gid, {source, target, multiFile, preflight})` uses absolute payload roots and never modifies the filesystem. `preflight: true` checks the current mapping. After publishing the target durably the host submits `preflight: false` to bind the new root. Multi-file mappings retain their relative paths. A single-file target can change the basename. An identical retry is safe. Success confirms the persistent row and in-memory mapping. |
| `taiji.renameFile` | File renaming: `renameFile(gid, oldPath, newPath)` renames one file of a torrent task (leaf name or a relative path across subdirectories inside the payload root; absolute `dir`-joined faces as handed back by `getFiles` are accepted). libtorrent `rename_file` semantics on this engine's execution model: identity-preserving (the raw metadata BLOB and both infohashes never move — only the runtime wire view and the on-disk path change) and progress-preserving (no recheck, no piece bitfield loss). Accepted states: waiting/paused (journals, then the fenced on-disk rename), active (quiesce via the changeOption restart path, rename, reactivate at the front), seeding (seed-pause quiesce, re-enters seeding after the commit); checking/synthesis/results reject, as do pad files, path escapes (`..`/absolute outsiders), in-use/overlapping targets and an existing destination file. Async acceptance: replies `"OK"` once the rename journal (config_json `rename_pending`, same row upsert, strictly before any on-disk action) is durable; completion is observable via `getFiles`/`tellStatus` `files[].path`. Crash safety: the on-disk rename is idempotent (`from` absent + `to` present = settled) — a kill at any point is redone at the next startup (journal close-out) with the durable `file_renames` map replayed onto the rebuilt metainfo; a failed runtime rename keeps the journal and the task continues at the old path. Root-folder renames are out of scope (the wire view does not surface the multi-file root) |
| `taiji.banAddr` / `unbanAddr` / `listBans` | Peer ban surface |
| `taiji.setSchedulerPolicy` / `getSchedulerPolicy` | Scheduling policy |
| `taiji.setStreamingPlayhead` | Streaming piece-selection playhead |
| `taiji.setFilePriority` | Partial update of multi-level file priorities: `setFilePriority(gid, pairs)` — pairs = `[{index, priority}]` (index 1-based client file order; priority ∈ -1..=7: -1 skip / 0 normal / 1..7 high); unlisted files untouched. Torrent tasks only; active tasks take effect live in the engine, waiting/paused tasks receive it on activation; -1 ⇔ move out of the selection set / 0..7 ⇔ join it (mutually consistent with the single `select-file` selection surface); persisted in config_json (kept across restarts). Echo = `tellStatus`/`getFiles` files[] `priority` key. Write surface (refused by the write gate when `--rpc-secret` is unset). aria2 has no such method (an own extension aligned with libtorrent's `file_priority` capability) |
| `taiji.setDiskTier` / `getDiskTier` | Set an explicit disk tier or pass `auto` to clear the override. The getter returns the effective `tier` and `automatic` flag. Allocation changes apply only to new files. |
| `taiji.getCapabilities` | Capability discovery (extension method/event inventory) |
| `taiji.addUriWithCookies` | Add a download with structured cookies (uris, cookies[], options?): cookies item by item `{name, value, domain, path?, hostOnly?, secure?, httpOnly?, expiresAt?}` (fork parseRpcCookies verbatim validation — ≤300 entries / unknown fields refused / expiry = non-negative Unix milliseconds); all URIs must be http(s); cookies go into the task's CookieStore (the same storage surface as `--load-cookies`), and manual `Cookie:` headers are stripped (structured cookies are authoritative); `.torrent` URL not accepted (no cookie consumption point on the metadata surface). Accepted after a reversal of the early stance; Motrix baseline |
| `taiji.setTaskCookies` | Runtime override of the cookie jar of waiting/paused HTTP tasks (gid, cookies[]): whole-set replacement + row persistence (kept across restarts); active/non-HTTP tasks = `Task cookies can only be set on waiting or paused cookie tasks.`. Accepted after a reversal of the early stance; Motrix baseline |

## BT Task Tracker Dynamic Editing (`taiji.addTracker` / `taiji.removeTracker`)

- **`taiji.addTracker(gid, urls, options?)`**: `urls` is a single string or an
  array of strings (≥1); optional `options.position` (integer/numeric string) =
  the insertion tier position (0-based, out-of-range clamped to the table end),
  default = append at the table end. Each URL forms an **independent tier**
  (BEP12 one URL per tier, aligned with the `--bt-tracker` global-import
  semantics); URLs already in the table are skipped (idempotent, not counted in
  the receipt). Receipt = `{"removed":0,"added":N}` (the actual number added).
- **`taiji.removeTracker(gid, urls)`**: deletes by exact URL match (including
  announce-list tier cleanup, with tier numbering tightened); once everything
  is deleted, empty tiers = the pure DHT surface (a legal form). Receipt =
  `{"removed":N,"added":0}`.
- **Effective surface**: active tasks take effect immediately via an engine
  tracker-table rebuild (announce surface; visible in both
  `getServers`/`tellStatus.announceList` right away); waiting/paused tasks get
  their payload edited and persisted (`config_json`, kept across restarts,
  effective on re-activation).
- **Refusal surface** (explicit error, zero mutation): magnet / `.torrent` URL
  metadata-phase tasks (the tracker surface is not editable before upgrade),
  HTTP tasks (no tracker surface), and finished (result-domain) tasks (the
  payload was stripped at finalization, so edits would never take effect).
  Both methods are write-surface: refused by the write gate when
  `--rpc-secret` is unset.
- Relation to the `--bt-tracker` global import: the global set is merged as a
  union at task activation (the edited per-task table is preserved up front);
  a further global import within the session still appends the increment —
  deduplicated against the per-task table — to in-flight tasks. Two guards:
  the `bt-tracker-apply-existing` session option (taiji extension, default
  **true**; `changeGlobalOption`-writable + echoed) gates the in-session
  hot push — `false` = an import only accumulates + persists and reaches
  tasks at their next activation (the aria2 reserved-task / qBittorrent
  only-new-tasks shape); and **private torrents (BEP27) are exempt from the
  global supplement unconditionally** — neither the activation merge nor
  the hot push appends externally-curated trackers to a private task (the
  metainfo's own announce table and manual addTracker edits are unaffected;
  a magnet's metadata phase cannot know the private fact, so a private
  upgrade rebuilds its table from the metadata at the upgrade point).

## Events (WebSocket Notifications)

Payload uniformly `{"jsonrpc":"2.0","method":"…","params":[{"gid":"<hex16>"}]}`.

- Six events (canonical = `taiji.onXxx`; `aria2.onXxx` under
  `--rpc-aria2-compat`): `onDownloadStart` / `onDownloadPause` /
  `onDownloadStop` / `onDownloadComplete` / `onDownloadError` /
  `onBtDownloadComplete` (a BT task finishing its download and moving to
  seeding emits `onBtDownloadComplete`; task termination emits
  `onDownloadComplete`)
- taiji extensions (always `taiji.*`, never switched by compat):
  `taiji.recoveryStarted` / `taiji.recoveryCompleted` (the hash recovery
  process; the payload includes the files index)

## Main Options

`--listen-port`, `--enable-dht`, `--enable-dht-6`, `--bt-require-crypto`,
`--bt-min-crypto-level plain|arc4`,
`--peer-connection-type tcp|utp|prefer-tcp|prefer-utp`, `--peer-id-prefix`,
`--bt-enable-upnp`, `--bt-enable-nat-pmp`, `--bt-lsd`, `--bt-stop-timeout`,
`--seed-ratio`, `--seed-time`, `--bt-tracker`, `--dht-entry-point[-6]`,
`--sqlite3-db-path`, `--rpc-secret`, `--rpc-listen-all`, `--rpc-listen-port`,
`--rpc-user`, `--rpc-passwd`, `--rpc-max-request-size`, `--rpc-allow-origin-all`,
`--rpc-aria2-compat` (the API alias-surface switch, see the section above),
`--max-overall-download-limit`, `--max-overall-upload-limit`,
`--max-download-limit`, `--max-upload-limit`, `--bt-hash-check-seed`,
`--check-integrity`, `--enable-falloc`,
`--max-concurrent-downloads`,
`--max-concurrent-seeds`, `--max-concurrent-checks`,
`--media-synthesis-concurrency` (the four-pool budget trio — taiji
extensions, see the differential declaration §3).

## HTTP publication

See [HTTP publication](http-publication.md) for `taiji.getHttpOutput`,
`taiji.finalizeHttp`, `taiji.onHttpOutputReady`, and the fixed host contract.

## Preview-oriented torrent piece ordering

`bt-prioritize-piece=head[=SIZE],tail[=SIZE]` is consumed on torrent/magnet
creation and by `confirmTorrentSelection`. A missing size means 1 MiB;
`head=0,tail=0` disables the preference. The option is persisted with the
rarest-first policy and echoed as byte counts by `getOption`. Paused torrent
and magnet tasks can update it through `changeOption`; active/seeding tasks
must be paused first. Explicit sequential or streaming policy takes precedence.

Within a file-priority level, available head/tail pieces are preferred while
retaining rarity ordering and unclaimed-piece spreading. Selection masks,
padding exclusion and verification gates still apply. If a peer has no eligible
edge piece, ordinary pieces can progress. This does not create a playback
cursor. Magnet confirmation persists this preference together with the output
paths and selection before admitting payload work; a replay with a different
preference is rejected.

## Media Task Request Options (`taiji.addMedia`, `taiji.probeMedia`)

A media task makes several kinds of request — the manifest, each track's
playlist, the init sections, the segments and the decryption keys — and a
source that checks who is asking (a Referer rule, a token header, HTTP
authentication) has to see the same identity on all of them. `addMedia` takes
the request keys of the HTTP task face, under the same names and with the same
value domains as `addUri`:
[header, user-agent, referer, http-user, http-passwd, all-proxy, https-proxy, check-certificate, ca-certificate, timeout, connect-timeout, max-tries, retry-wait]

- `header`: one `Name: value` per line, lines joined with `\n` (the `addUri`
  form). While the task carries structured cookies, a manual `Cookie:` line is
  not sent — the structured set is authoritative, the `addUriWithCookies`
  rule — whether the set came with the add or from `setTaskCookies` later.
- `user-agent`, `referer`: sent on every request of the task. A `referer` key
  together with a `Referer:` line in `header` sends two values; the CLI
  rejects the pair, the RPC face does not (the `addUri` rule).
- `http-user` / `http-passwd`: the Basic credentials, sent up front; the same
  pair answers a Digest challenge.
- `all-proxy`, `https-proxy`: an `http://` or `https://` proxy URL (`socks`
  schemes are rejected); credentials ride the URL's userinfo. `https-proxy`
  serves https targets ahead of `all-proxy`. Every request of the task goes
  through the proxy. A proxy that fails fails the task: the engine never
  sends the same request directly instead. The private-address judgment
  (`media-allow-private-key-url`) still runs on the engine's side; the
  connection itself is made by the proxy.
- `check-certificate` (default `true`) and `ca-certificate` (a PEM file that
  replaces the platform trust roots) apply to every https request of the
  task.
- `timeout`, `connect-timeout`: whole seconds, at least 1; the HTTP task's
  defaults (60) apply to every request of the task.
- `max-tries` (default 5, `0` = unlimited) and `retry-wait` (whole seconds) are
  the retry budget of one segment, init-section or key fetch: a failed fetch is
  retried until the budget is spent, a quarter of a second apart by default
  (an explicit `retry-wait` replaces that wait). The manifest and the track
  playlists are each fetched once; the retry keys do not cover them.

The keys are per task: the session globals of the same names are not inherited
by a media task. `changeOption` edits them on a media task that is waiting,
paused, active or synthesizing — a key present replaces its member (the
`header` key, the whole header set), a key absent keeps its value and a blank
value counts as absent, the `addUri` rule; a running task restarts with the
new values, a waiting or paused one takes them when it next starts. The values
are held in memory only, as the HTTP task face holds its credentials and its
proxy: none of them is written to the session store, and neither do they enter
the digest an `addMedia` call that names its own `gid` is recognized by — a
re-sent call that differs in the request keys alone is the same request and
answers the same GID. `getOption` lists the keys that differ from the defaults
while the task is in the session. A task restored after a restart therefore
starts from the default face: a host that resumes such a task gives it the
keys again through `changeOption` first. (A task in the result state does not
take `changeOption`.) A direct link (a plain media file) is converted to an
HTTP task on the same GID that keeps the face.
`taiji.probeMedia(url, options?)` takes the request keys but the retry pair:
[header, user-agent, referer, http-user, http-passwd, all-proxy, https-proxy, check-certificate, ca-certificate, timeout, connect-timeout]
— its one request is a single attempt, so the two retry keys would do nothing.
Any other key is `taiji.option.invalid` (unknown media option). `addMedia`
keeps refusing the HTTP scheduling keys (`split`,
`max-connection-per-server`, `min-split-size`, the `http-*` family; segment
concurrency is `media-segment-concurrency`) with the same error naming the
key. `taiji media download` carries the same flags (`--header`,
`--user-agent`, `--referer`, `--http-user`, `--http-passwd`,
`--all-proxy`/`--http-proxy`, `--https-proxy` and their credential flags,
`--check-certificate`, `--ca-certificate`, `--timeout`, `--connect-timeout`,
`--max-tries`, `--retry-wait`).

## Media Preview While Downloading (`taiji.getMediaPreview`)

`taiji.getMediaPreview(gid)` reports what of an HLS task is playable
while it is still downloading. Read-only: it passes without a secret.
Every HLS track is downloaded as one archive file that grows as a
contiguous prefix of the presentation, so the engine writes an HLS
playlist addressing the bytes already on disk (`EXT-X-BYTERANGE` into
the archive plus its init sections) and a player opens that path
locally. No HTTP server is involved: the host keeps the task's staging
tree and gives the player access to it.

| Key | Meaning |
|---|---|
| `status` | `ready` \| `pending` \| `unsupported` \| `finished` |
| `reason` | Why the status is not `ready` (`null` when it is) |
| `playlist` | Absolute path of the entry playlist (`ready` only) |
| `complete` | Every HLS track of the task is complete: the playlist is the whole presentation |
| `durationMs` / `totalDurationMs` | Playback time the playlist covers / of the whole presentation |
| `outputPath` | Absolute path of the product (`finished` only) |
| `tracks[]` | `{label, kind, segmentsListed, segmentsDelivered, segmentsTotal, bytes}` per track: segments the playlist lists, segments and plaintext bytes on disk, the track's segment count |

- `ready` — a VOD playlist of the delivered prefix is on disk. Every
  player starts a VOD playlist at its first segment; the growing form
  is not used because players disagree on where a playlist without an
  end marker starts. Ask again for the newer part and reopen the same
  path: the entry is always `preview.m3u8`, with one
  `preview-<label>.m3u8` per listed track under it when the task has
  several tracks. Files live in the task's staging directory
  (`.taiji-b/<gid>/` beside the output directory unless
  `media-staging-dir` is set), are replaced atomically as the prefix
  grows, and leave with the staging tree when the task completes.
- `pending` — nothing of the primary track is on disk yet. Audio
  renditions download before the video track, so a preview has sound
  as soon as it has picture. A task restored after a daemon restart
  reports `the primary track's downloaded part has no ledger
  checkpoint yet` when its track was still downloading when the daemon
  stopped: that track has no durable segment boundaries. Resume the
  task once to preview it.
- `unsupported` — the task has no HLS media playlist to render (a DASH
  source), or its staging tree predates per-track playlist archiving.
- `finished` — the task is done and its staging tree is gone; open
  `outputPath`.

The cut rule: no track runs past the primary (video) track's delivered
prefix, and a track that is still downloading holds the others to the
time it covers, so audio never ends before the picture. A complete
rendition that is simply shorter than the variant does not cut it.
A track written positionally rather than in playlist order previews
only once it completes.

Other task families and unknown GIDs answer
`GID#<gid> is not a media task`. While a track downloads,
`tellStatus` shows its progress per segment: `media.tracks[].segmentsDone`
and `completedLength` move with every delivered segment instead of at
track boundaries. See [media-preview.md](design/media-preview.md) for
the design.
