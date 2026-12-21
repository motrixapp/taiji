# taiji-media request face (design record)

Design record for how a media task says **who is asking and how to
reach the source**: the request keys `taiji.addMedia` and
`taiji.probeMedia` take, how they reach every request the task makes,
and where their values live. The RPC face itself is documented in
[rpc-api.md](../rpc-api.md#media-task-request-options-taijiaddmedia-taijiprobemedia).

## 0. The gap this closes

An HTTP task had the full request face — identity headers, proxy, TLS
trust, timeouts, retry budget. A media task had only the structured
cookies: its client was built from `ClientConfig::default()` and its
request context carried the cookies alone. Sources that check the
caller were out of reach for `addMedia`, so a host that needed them
split the HLS work itself (one HTTP task per segment, host-side
assembly). That split gives up what the media line exists for —
ordered append, decrypt-as-consume, the ledger and resume, native
synthesis, the preview.

A media task is harder than an HTTP task in one respect: it makes
**several kinds of request**, and a source that checks the caller
checks each of them. The identity has to ride the manifest GET, every
track playlist, the init sections, every segment and every key fetch
alike. An identity that reaches only some of them fails later, and far
less legibly, than one that reaches none.

## 1. Shape of the ruling

* **Same keys, same table.** The request keys are the HTTP task
  runtime face's own names — `header`, `user-agent`, `referer`,
  `http-user`/`http-passwd`, `all-proxy`, `https-proxy`,
  `check-certificate`, `ca-certificate`, `timeout`, `connect-timeout`,
  `max-tries`, `retry-wait` — parsed by the HTTP option table's own
  drivers (`http_task_runtime_options`) over a media base. One value
  domain and one error wording; no second parser to keep in step. A
  key the table learns to parse differently changes both faces
  together.
* **One face per task.** `MediaRequestOptions { client, identity,
  retry }` holds three base types (`ClientConfig`, `RequestCtx`,
  `RetryPolicy`). It lives in `session::media` and depends on nothing
  from the actor's HTTP task types: the conversion between the two
  option shapes is two `From` impls beside the media option parser.
  Inside the run configuration the face is boxed. The configuration
  travels by value through the activation path, and in an unoptimized
  build every copy of it lands in the command handler's stack frame —
  the binary's worker threads run on a 1 MiB stack, and the unboxed
  face grew that frame past it (every `taiji http` run aborted).
* **Every request, one source.** `run_media_task` builds one client
  and one request context from the face. The driver threads the
  context through each of its fetches (`http_get_bytes`, the key
  expansion, the track fetchers), so no request kind has its own
  identity decision to get wrong.
* **Per task.** The session globals of these names are not inherited
  by a media task: nothing changes under a running task when a global
  changes.
* **`changeOption` edits the face, in memory.** The keys present in
  the payload replace their members (the `header` key, the whole header
  set), the absent ones keep their values, a blank value counts as
  absent — the HTTP face's merge rule, through the same driver. A
  running task restarts with the new values (the existing restart
  semantics); a waiting or paused one takes them at its next
  activation. The first draft refused the keys by name here because
  the face was persisted and the generic option table would have taken
  them as inert; with the face in memory (next bullet) there is
  nothing left to protect, and a host needs this call — it is how a
  task is given its identity back after a restart.
* **Never persisted.** The face is held by the job in memory only. The
  session store's rule for the HTTP task face is that identity items —
  credentials, proxy, the runtime header set — stay out of the store
  and are rebuilt by the host; a media task asks for the same
  treatment, and more so: its header lines carry tokens and its
  `http-passwd` is a password. `config_json` therefore records the
  cookie *count* and no member of the face; a task restored after a
  restart starts from the default face, and `getOption` shows no
  request key for it until the host calls `changeOption`. (The
  structured cookies are different by design: the unified cookie table
  is their store, paired with the clear-on-terminal lifecycle.) The
  admission digest — the SHA-256 by which an `addMedia` that names its
  own `gid` is recognized on a re-send — leaves the request keys out
  for the same reason: a credential does not belong in a persisted
  hash, and since the keys are not part of the stored task, a re-sent
  call that differs in them alone is the same request. The session's
  egress bind is not persisted either; it is stamped again at the
  three restore sites.
  The type derives no `Debug`: a credential-bearing value should not
  be one `{:?}` away from a log line.
* **Carried over on conversion.** A direct link (a plain media file)
  converts to an HTTP task on the same GID; the converted task is
  created from the media face member for member. Its retry base is
  therefore the media cadence (250 ms) rather than the HTTP default.
* **The probe takes the keys but the retry pair.**
  `taiji.probeMedia(url, options?)` runs the same parse over eleven of
  the thirteen keys and hands the result to its one fetch, which is a
  single attempt: `max-tries` and `retry-wait` would do nothing there
  and are refused as unknown media options (the message says why).
  Every other key is an unknown media option there too — a probe owns
  no task-level option. The keys parse as the first act of the probe's
  spawned task, so a bad value is refused before a rate slot is spent
  and the actor's thread never waits on the parse.
* **No blocking read on the actor's thread.** The `ca-certificate` row
  loads the PEM file at parse (a bad path or file is rejected up
  front). On the three paths that parse a payload — addMedia,
  changeOption, the probe — the parse runs in `spawn_blocking` when
  that key is present and inline otherwise.

## 2. What is deliberately not a media option

The HTTP face's scheduling keys — `split`, `max-connection-per-server`,
`min-split-size`, `http-scheduler`, `http-block-size`, `http-accept-gzip`,
`http-protocol`, the `http2-*` family, `load-cookies`,
`http-resume-context`, `http-incomplete-suffix` — describe the range
downloader, which a media task does not run. Segment concurrency is
`media-segment-concurrency`. Each is refused as an unknown media
option naming the key, never accepted without effect.

## 3. Defaults that differ from the HTTP task

| | HTTP task | Media task |
|---|---|---|
| retry budget (`max-tries` / `retry-wait`) | 5 / 0 | 5 / 250 ms |
| read / connect timeout | 60 s / 60 s | 60 s / 60 s |
| globals of the same names | not applied | not applied |

The retry keys bound one **segment, init-section or key fetch** —
`max-tries` attempts at most (`0` = without end), each failure
retried after a fixed `retry-wait` (whole seconds; the default is the
quarter-second, and an explicit value replaces it outright — there is
no backoff and no cap on this face, unlike the range downloader's).
The manifest and the track playlists are each fetched once: a failed
manifest fetch fails the task's resolving step, and the retry keys do
not cover it. That asymmetry predates these keys and is left as it is
(see §7).

## 4. Boundaries, on record

* **Behind a proxy** the private-address judgment (`check_uri` plus
  the resolved-address pin) still runs on the engine's side, but the
  connection is made by the proxy: the pin constrains the engine's own
  resolution, not the proxy's. A configured proxy is a trusted hop.
  A proxy that fails fails the task; the engine never sends a request
  directly instead (pinned by the dead-proxy e2e).
* **https through a proxy** rides the shared transport's CONNECT path
  and is covered by that transport's own tests; the media e2e lab
  exercises plain-http targets through a local forward proxy.
* **`referer` and a `Referer:` header line** together send two values
  (the transport appends same-name headers). The CLI rejects the pair;
  the RPC face does not — the `addUri` rule, unchanged.
* **A manual `Cookie:` line** is not sent while the task carries
  structured cookies — the structured set is authoritative (the
  HTTP face's intake rule: a manual line and the jar's value would go
  out as two Cookie headers). The rule is held at the three points of
  use — the run's request context, the direct-link conversion and the
  `getOption` echo — not at the add: the structured set can arrive
  afterwards (`setTaskCookies` on a waiting task) and what `getOption`
  lists is what the task sends.
* **Client certificates** are not an option on either face.
* **Digest authentication** is served by the same credential pair as
  Basic; the e2e lab exercises Basic only.

## 5. A neighbor fixed on the way

The e2e that pauses a task mid-download needed a one-worker track, and
the source reported eight segment requests in flight under
`media-segment-concurrency=1`. The value was parsed, echoed and
persisted, and written into the plan record — but the session built
the fetcher's configuration with defaults, so the setting had never
reached the track fetcher. The fetcher now reads its worker count
from the task's value (per-task over the session global), and the e2e
pins the in-flight count at one and at several workers.

## 6. Tests

* **Unit** (`session::actor::media_task`, `session::media`): the keys
  parse through the HTTP face; out-of-domain values keep the HTTP
  wording; the scheduling keys are unknown; the changeOption patch
  merges (present replaces, absent keeps, blank is absent, the egress
  bind survives, a violation rejects the call); the echo shows the
  lines the task sends; the probe takes eleven keys and refuses the
  retry pair by name; the task's keys are the probe's plus that pair;
  the keys are a subset of the media option keys; the direct link
  carries the face; the persisted config carries no member of the
  face (six secrets searched for in the snapshot) and a recovered
  task starts from the default one; the manual cookie line yields at
  use.
* **Session e2e** (`taiji-core/tests/media_request_e2e.rs`): a source
  that insists on Referer, User-Agent, a token header and Basic
  credentials serves every request kind of a keyed task and refuses a
  bare one at its first fetch; a local forward proxy carries every
  request with the identity intact; a dead proxy fails the task with
  zero direct connections; a direct link completes as an HTTP task
  with the identity on the classification fetch and the download; a
  task paused mid-download leaves none of its credentials in the
  store file, comes back after a restart with no request key in
  `getOption`, and its resumed fetches are refused — then
  `changeOption` re-arms it in two calls that merge, a rejected call
  changes nothing, and the download completes with the identity; a
  running task, refused mid-download, takes the new face through the
  restart and presents it from its manifest fetch on; a re-sent add
  that differs in the request keys alone answers the same GID; the
  wire carries the structured cookie alone over a manual `Cookie:`
  line, for a set given at the add and for one `setTaskCookies` puts
  on a paused task; the probe with the keys, without them, and with a
  retry key refused; the in-flight bound; the retry budget.
* **Driver e2e** (`taiji-media/tests/media_crypto_e2e.rs`): on an
  AES-128 source that gates its keys and segments, the bare context
  is refused at the key fetch and the task's context downloads the
  correctly decrypted archive.
* **Governance** (`taiji/tests/media_option_registration.rs`): the
  keys are declared in the option table, accepted by `addMedia` and —
  all but the retry pair — by `probeMedia`, present as flags on
  `taiji media download`, and both sets listed verbatim in the API
  documents from the same list. The RPC decode test pins the probe's
  refusal of a retry key at the wire.

## 7. Left as it is, on record

* **The manifest and the playlists have no retry.** A source that
  answers one flaky 503 on the manifest fails the task on the spot
  while the same 503 on a segment is retried five times. Giving the
  resolving step the same budget would be a small change in the
  driver, but it changes when a task with a genuinely dead source
  reports its error (up to `max-tries × retry-wait` later), so it is
  not folded into this face.
* **A task in the result state does not take `changeOption`** — the
  location gate every task family shares, and the reference's rule. A
  failed task's identity is therefore the host's to keep, exactly as
  for an HTTP task whose runtime face is gone once it leaves the
  session: the host that has a newer one adds the task again.
* **No capability flag.** A host learns whether an engine takes these
  keys by version: an engine without the face answers `unknown media
  option` for `addMedia`, but takes extra `probeMedia` keys silently.
