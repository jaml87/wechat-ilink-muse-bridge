# Security hardening notes for this bundle

This bundle is a best-effort hardening of the supplied 1.3.2 source snapshot
(base archive commit marker: `1c3d84872685a18c15b3688a93b1316d3eb59faa`).
Bundle revision: `3-p6` (r3-p2 version display, r3-p1 P1 items, r2-p0 send-side authorization, plus the diagnostic item below). It is not a formal security certification and does not
prove the absence of backdoors.

## Changes

- r3-p6: inbound media download retry. Poll makes one attempt; on
  failure the item is persisted as a task under
  `$ILINK_DATA_DIR/download_tasks/` (0600; holds aes_key/CDN URL, never
  logged, send-refused like other bridge state) and a detached
  `download-worker` retries in the background up to 99 attempts per
  round with backoff (5/10/20/30/45s, then 60s), so polling -- and the
  owner's "停止重试" -- is never blocked. The owner is proactively
  notified once after the 3rd failed attempt and asked after 99
  whether to run another 99 (later rounds skip the 3rd-attempt
  notice). Exact owner phrases 停止重试/继续重试/不用了 are recognized
  in poll only while a matching task exists. On success a synthetic
  entry is queued in `download_done.json`; the hook script merges it
  into pending each round (`download-done-merge`) to wake the worker.

- r3-p5: large inbound media (>=1MB) downloads in parallel 512KB byte
  ranges with per-range retry, falling back to sequential resume;
  single-stream CDN downloads were observed truncating near completion.
- r3-p4: diagnostic log also records every media-download outcome
  (reason category, sizes, URL hostname only -- never full URL/query).
- r3-p3: desensitized inbound diagnostic log (`inbound_diag.log`, 0600,
  size-capped) recording message structure only -- message/item types,
  key names, file extension, presence of aes key / download URL. Never
  sender or message ids, message text, file names, URLs, or tokens.
  Added to locate inbound file messages that vanish before queueing.

- r3-p1: all network responses (media download, iLink API, login
  redirect, GitHub version/update fetches, daemon LLM reply) are read in
  chunks with hard size caps; a declared-oversize media body is refused
  without being read, and an endless/lying body stops at cap+1 bytes
  instead of exhausting memory before the size check.
- r3-p1: inbound file extensions are whitelist-sanitized (documents and
  media types keep their extension; scripts, executables and anything
  else are saved as `.bin`). The original file name is still reported.
- r2-p0: outbound commands refuse recipients outside `owner_ids` and
  refuse to send sensitive local files (session/owner/contacts/chatlog,
  `.env`, key material, credential directories), resolving symlinks.

- Restrict protocol-provided media and login redirect URLs to HTTPS hosts under
  `*.weixin.qq.com`; reject non-standard ports, userinfo, fragments and redirects
  outside the allowlist. The allowlist may need adjustment if Tencent changes
  its official iLink CDN hosts; do not widen it without verifying the domain.
- Disable remote self-updates by default. `update-to` requires the explicit
  `ILINK_ENABLE_REMOTE_UPDATES=1` opt-in and a Release-note SHA-256 for `ilink.py`.
  This hash is not a signature and is not an independent trust anchor; it only
  detects mismatch against the hash published in the same GitHub release.
  The Muse deployment contract forbids remote self-update entirely.
- Set bridge and media directories to mode 0700; QR images to 0600 and remove
  them after successful login.
- Apply `umask 077` and restrictive permissions to Muse hook state/queue files.
- Stop the example daemon from logging message bodies or sender identifiers.
- Add explicit untrusted-content and consequential-action rules to `AGENTS.md`
  to reduce indirect prompt-injection and data-exfiltration risk. These are
  agent policy instructions, not a hard sandbox; actual tool isolation depends
  on Muse runtime permissions.

## Important limitations

- No independent signed-release verification is implemented. Do not enable
  `ILINK_ENABLE_REMOTE_UPDATES` for normal use.
- The WeChat host allowlist is intentionally strict. If official Tencent
  responses use a different host, the operation will fail closed; verify the
  host independently before adding it.
- Python dependencies are not fully reproducibly locked because the upstream
  project has a single unpinned `cryptography` requirement. Pinning without
  selecting and testing a platform-compatible version could break deployment.
- Docker runtime user was not changed because bind-mounted data ownership is
  deployment-specific and a hard-coded UID could make the user's volume
  unwritable. Muse-hook deployment does not require Docker.
- Prompt-injection instructions do not replace operating-system isolation.
  Use a dedicated runtime account and least-privilege tool permissions.
