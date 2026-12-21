# taiji-media play-while-downloading preview (design record)

Design record for previewing an HLS task while it downloads:
`taiji.getMediaPreview`, the delivered-prefix cursors the download
driver publishes, the preview playlists written into the task's
staging tree, and the status projections that read the same cursors.
The RPC face itself is documented in
[rpc-api.md](../rpc-api.md#media-preview-while-downloading-taijigetmediapreview).

## 0. Shape of the ruling

A player needs a playlist over bytes that will not move. The download
line already produces exactly that: every HLS track is one archive
file (`archive-<label>.<ext>`) that the ordered-append layer grows as
a **contiguous prefix** of the presentation — segments land strictly
in playlist order and are decrypted at the delivery boundary, and the
init sections land before the first segment. So the preview is a read
path over the download line, not a second transport:

* no streaming server (nothing listens, nothing is served over HTTP);
* no second copy of the media (the playlist addresses the archive
  bytes the download itself writes);
* no task-state change (the RPC method is read-only and passes
  without a secret).

What the preview adds is (a) a per-track cursor saying how much of the
prefix is on disk at this instant, (b) the track's source media
playlist archived next to its archive, and (c) a renderer that turns
the two into the playlist form the synthesis line already produces
after the download ([media-synthesis.md](media-synthesis.md) §1 — the
same `EXT-X-BYTERANGE:<len>@<offset>` into the archive, the same
`EXT-X-MAP` → init files, the same plaintext form).

## 1. The delivered-prefix cursor (`SegmentPrefix`)

State: the plaintext lengths of the delivered segments in playlist
order, the track's segment count, and whether the cursor is live.

* **live** — the driver calls `advance(len)` inside the delivery
  boundary of the ordered-append layer, once per segment. `snapshot()`
  hands out a clone; `progress()` is the `(segments, bytes)` pair the
  status faces read. One short standard mutex, never held across an
  await.
* **not live** — the positional layer (a known-length track written by
  range into its final place) has no ordered prefix while it runs:
  its cursor is filled once, by `finish(lens)`, when the track
  completes. Such a track previews only at completion.
* **resume** — after the archive was reconciled against the ledger,
  `seed(lens)` installs the resumed prefix, so the cursor never names
  bytes the reconciliation is about to cut.

`PrefixSnapshot::is_complete()` is "every segment delivered"; a zero
length is an undelivered placeholder (the ledger-path form below).

## 2. The registry (`PreviewFeed`)

The driver → session registry: one per task run, shared as an `Arc`
between the download driver and the session's live state.

* `reset(variant, tracks)` — called at the start of every run with
  the whole track plan (label, kind, language, whether the track has
  an HLS media playlist) in `Planned` state, so a resumed task never
  shows the previous run's cursors.
* `start(label, run)` — the track's playlist is archived and its
  archive named; the run carries the archive file name, the init file
  names and the cursor. An unknown label answers `false` (surfaced as
  a warning by the driver — a plan and a start that disagree is a
  bug, not a condition to paper over).
* `plan()` — a comparable snapshot of the whole plan with every
  cursor read under one lock: what the blocking half consumes.

**`plan.json`** (`PlanFile`): the registry's content minus the
cursors, written into the staging tree at the start of a run and
again whenever a track starts. It exists because the ledger only
holds tracks that *finished*: a task interrupted on its video track
and restored after a daemon restart has ledger rows for its audio
rendition alone, and a plan built from those rows would mistake the
task for an audio-only one. The plan file says which tracks were
planned and which were started; the preview then reports the gap
instead (§6).

## 3. Driver wiring (`mediadl.rs`, `trackdl.rs`)

* **Order**: audio renditions run before the video track (a stable
  partition of the run order by track kind; the plan order is
  unchanged). A preview therefore has sound as soon as it has
  picture. Sidecars keep their place after the variant.
* **Per track start**: the driver archives the track's raw media
  playlist as `source-<label>.m3u8` (the renderer's input — no
  network round trip, no re-resolution of the master), creates the
  cursor, registers the start and rewrites `plan.json`.
* **Per delivery**: the ordered-append sink (`ArchiveSeqSink`) calls
  `prefix.advance(plain_len)` after each append; the resumed prefix is
  seeded right after the archive reconciliation; the known-length
  layer finalizes its cursor on completion.
* **Variant facts**: the chosen variant row's `BANDWIDTH`,
  `RESOLUTION` and `CODECS` are captured for the preview's master
  playlist.

The registry is an injection face: a caller that does not pass one
(`MediaDownload::preview = None`) gets the pre-existing behaviour —
the driver's steps are conditional on it and the download itself is
unchanged.

## 4. Rendering (`materialize_preview`)

Blocking (file reads, one parse per track, file writes); the session
runs it on the blocking pool.

Inputs: the staging directory and a `PreviewPlan` — the registry's
snapshot, or the plan file merged with the ledger rows (§6). Steps:

1. **Primary track**: the first HLS track of kind video, else the
   first HLS track. No HLS track at all (a DASH expansion) is
   `unsupported`. A primary track with nothing delivered is `pending`
   — with a reason that distinguishes "nothing on disk yet" from the
   restart gap (§6).
2. **Parse** every started track's archived playlist; a side track
   without one is left out (the primary still plays), a missing
   primary playlist is `unsupported` (a staging tree from before
   playlist archiving).
3. **The cut** — the common covered duration:
   * no track runs past the primary track's delivered prefix;
   * a still-downloading audio/video track holds the others to the
     time it covers — its playlist would otherwise end early and
     leave a silent (or picture-less) tail;
   * a complete audio/video track does not constrain: a rendition
     that is simply shorter than the variant is the source's shape,
     not a stall. Subtitles never constrain.
   Every listed track is then cut to that duration (a segment is
   listed when it *starts* before the cut; the first segment is
   always kept).
4. **Render**:
   * one listed track → the entry playlist is that track's media
     playlist;
   * several → a master playlist (`EXT-X-VERSION:7`, optional
     `EXT-X-INDEPENDENT-SEGMENTS`): one `EXT-X-MEDIA:TYPE=AUDIO`
     line per audio rendition in group `audio`, one
     `TYPE=SUBTITLES` per subtitle track in group `subs`, and the
     video variant as `EXT-X-STREAM-INF` referencing them
     (`BANDWIDTH` = the declared value or the listed prefix's
     measured average; `RESOLUTION`/`CODECS` when declared). Without
     a video track every listed track is its own variant stream.
   Media playlists reuse `rewrite::render_text` with the minimum
   protocol version the tags need (4 for `EXT-X-BYTERANGE`, 6 for
   `EXT-X-MAP`), structural tags preserved, no `EXT-X-KEY`, and
   `EXT-X-ENDLIST` last (§5).
5. **Manifest text in attribute positions**: `LANGUAGE` and `CODECS`
   are emitted only when they are a well-formed language tag / RFC
   6381 identifier; anything else is left out rather than escaped
   into the attribute (a manifest cannot inject a line into the
   preview's master playlist).

## 5. Files and the snapshot form

Fixed names, in the task's staging directory (the layout block of
`crates/taiji-media/src/staging.rs`): `preview.m3u8` (the entry
playlist) and `preview-<label>.m3u8` (one per listed track under a
master).

* **Snapshot form**: the playlist is a **VOD playlist with
  `EXT-X-ENDLIST`**, covering exactly the segments on disk when the
  request arrived. Every HLS player starts a VOD playlist at its
  first segment. The growing form (no end marker until the task is
  complete, so that a player keeps reloading the same URL) is left
  out on purpose: players disagree on where a playlist without an end
  marker starts — several start it near its end, as they would a live
  stream — and that behaviour belongs to the player, not to the
  engine. A host that wants the newer part asks again and reopens the
  same path.
* **Fixed names**: a host reopens the same path, and a player that
  remembers its position per path resumes where it stopped. (An
  earlier draft numbered the files per snapshot and retired the old
  ones; that broke both properties and could remove a file a player
  was still reading.)
* **Atomic replace**: write under a temporary name unique to the
  call, rename into place. A reader never sees a partial file, and two
  concurrent requests of one task cannot collide on the temporary
  name. An unchanged playlist is not rewritten (the on-disk text is
  compared first): no churn, and fewer moments at which a reader could
  hold the file.
* **Failure mode**: a file a player holds open against replacement
  fails *that* request (the RPC call answers the error) and the next
  request retries — nothing is written around it under another name.
  On POSIX the replace always succeeds over an open file; the Windows
  sharing-violation path is designed, not measured (§9).
* **Lifetime**: the files are derived products with no synthesis
  consumer; they leave with the staging tree when the task completes
  (from then on the product plays).

## 6. The session mount (`taiji.getMediaPreview`)

Read-only (in the frozen read-only set — passes without a secret).
Resolution order for the task: the persisted media row decides the
task family (`GID#<gid> is not a media task` otherwise, unknown GIDs
included) and the terminal state; the plan comes from the freshest
source that has one:

| source | when |
|---|---|
| the running driver's registry | the task is downloading |
| the waiting job's registry | the task is paused in this session (its config keeps the last run's registry) |
| `plan.json` + the ledger rows | no run covers the task: restored after a daemon restart |

The staging directory comes from the waiting job's config (derivable
in every phase), else the live state, else the row. A `done` row has
no staging tree left: the reply is `finished` with the product's path.

**The restart gap, named.** A track that was downloading when the
daemon stopped has bytes in its archive but no ledger rows (the
download line writes a track's ledger at the track's end — pause
cancels the run mid-track). The plan file shows the track as started;
the merge keeps it started with an empty prefix, and the renderer
answers `pending` with `the primary track's downloaded part has no
ledger checkpoint yet (…; resume the task once to preview it)` rather
than an audio-only playlist. Resuming re-downloads that track from its
start (the pre-existing resume rule) and the preview follows again.

## 7. Status projections (`tellStatus`)

The same cursors feed the media sub-dictionary while a track
downloads:

* `media.tracks[].segmentsDone` — the live cursor's count while the
  track's driver advances one; the last track-boundary note's count
  otherwise (a positional-layer track, or one not started in this
  run). Before this line the count moved only at track boundaries.
* `completedLength` (and the single file entry's `completedLength`) —
  the sum of the tracks' plaintext bytes on disk, each live cursor's
  count in place of its note-time row.

The notes themselves are unchanged: they still fire at track
boundaries and still carry `delivered_bytes`.

## 8. Rulings left out, on record

* **Growing (EVENT) playlists** — §5. A host with its own player that
  starts an unfinished playlist at its first segment could be served
  the same per-track playlists without the end marker; that is a
  host opt-in, not a default, and it is not built.
* **HTTP publication** — the preview is path-based. Serving the
  playlists over a local HTTP port would let players that cannot read
  files (a browser page) play them, at the cost of a listening
  socket; it is a separate line of work with its own security review.
* **DASH** — a DASH task expands to segment files without an HLS
  media playlist; `unsupported` with a reason. The delivered-prefix
  property holds for the ordered-append layer only.
* **Per-segment ledger checkpoints** — would close the restart gap of
  §6 (a resumed track would continue instead of restarting) and make
  pause lossless for media tasks. That is a download-line change
  (ledger write cadence), deliberately not folded into this line.

## 9. Known limits

* HLS only; DASH answers `unsupported`.
* A track written positionally previews only once it completes (§1).
* Restart gap (§6): a preview of a task restored after a restart is
  `pending` until the task is resumed once.
* The snapshot is what it was when the player opened it; continuing
  means reopening the path (§5).
* Windows is unverified: the replace-over-held-file failure path is
  designed (§5), and a player reading an archive the engine holds
  open for writing depends on the player opening with write sharing.
  The session and e2e tests run on POSIX.

## 10. Test map

| level | file | what it pins |
|---|---|---|
| unit | `crates/taiji-media/src/preview.rs` (`mod tests`) | the cursor (seed/advance/finish, the positional layer); the registry (reset/start/plan, the unknown label); the ledger plan (label from the archive name, the bitmap prefix, DASH); the plan file across the ledger gap (the checkpoint-gap reason, never an audio-only playlist); pending until the primary has bytes (nothing written); unsupported without an HLS playlist / without an archived playlist; the single-track VOD snapshot, its in-place growth and the no-rewrite rule (`mtime`); MAP + discontinuity + version raise; the master cut to the shared duration; a complete short rendition not cutting the variant; subtitle renditions in the master; unsafe manifest text dropped from attributes |
| e2e (driver) | `crates/taiji-media/tests/media_preview_e2e.rs` | a two-rendition source over a local origin with the video segments gated: plan published before any track, audio-first request order, pending with nothing written, the master snapshot at three video segments with every `EXT-X-BYTERANGE` span byte-equal to what the origin served, the per-track playlists archived, completion (whole presentation under the same names), plan file + ledger reproducing the plan without a rewrite, the rows-only legacy path; a DASH plan is unsupported |
| e2e (session) | `crates/taiji-core/tests/media_preview_session.rs` | through the SessionActor: pending → ready (fixed entry path, master text, per-segment `segmentsDone`/`completedLength`) → finished naming the product; paused-in-session preview from the registry, then after a restart the checkpoint-gap reply, then the resumed task completing; a non-media task refused |
| RPC | `crates/taiji-rpc/src/dispatch/tests.rs` | the method passes the read-only gate, a non-string GID is a type error, the ready and finished reply shapes |
| registration | `crates/taiji-core/tests/media_probe_gates.rs`, `crates/taiji/tests/media_option_registration.rs`, the actor lifecycle list, the metrics golden | the name, its `read_only` bit, its place in the declared surface |
