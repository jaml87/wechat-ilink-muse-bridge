#!/usr/bin/env python3
"""iLink WeChat bot client (official Tencent protocol, no OpenClaw needed).

Usage:
  ilink.py qrcode              # get login QR, save image, print QR_CODE:<id>
  ilink.py login <qrcode> [wait_secs] [--verify-code <PIN>]
                               # poll until confirmed (up to 300s), save token;
                               # PIN may also come from ILINK_VERIFY_CODE or,
                               # on a terminal, an interactive prompt
  ilink.py bind [seconds]      # one 10-min owner-binding window (challenge code + welcome)
  ilink.py unknown-senders list|reject <id>  # approval queue: list / mark rejected
  ilink.py owner-baseline      # record current owner set as the health baseline
  ilink.py poll                # fetch new messages since cursor (JSON; two-phase: see commit)
  ilink.py download-worker <task_id>  # background media download retry (spawned by poll)
  ilink.py download-done-merge <pending>  # hook helper: merge finished downloads into pending queue
  ilink.py queue-merge-processing <pending> <processing>  # hook helper: fold stale processing back into pending
  ilink.py commit              # commit a poll round (commit block via stdin): cursor + seen ids
  ilink.py send <to> <ctx> <text> [--key <id>]  # send text reply (use - for stdin)
  ilink.py proactive <to> <text> [--key <id>]   # proactive push via cached context_token
  ilink.py typing <to> <start|stop>  # show/cancel the "typing..." indicator
  ilink.py send-image <to> <ctx> <path> [--key <id>]   # reply with an image
  ilink.py send-file <to> <ctx> <path> [--key <id>]    # reply with a file
  ilink.py send-video <to> <ctx> <path> [--key <id>]   # reply with a video
  ilink.py send-voice <to> <ctx> <path> <playtime_ms>   # voice msg (SILK@24k; NOTE: channel silently drops outbound voice)
  ilink.py proactive-image <to> <path>    # proactive image via cached ctx
  ilink.py proactive-file <to> <path>     # proactive file via cached ctx
  ilink.py health [--offline]  # self-check: auth, queue, last poll (exit 0 ok / 1 warn / 2 bad)
  ilink.py smoke-test [--no-send] [--to <owner>]  # end-to-end chain check: login probe, receive readiness, real text+image to owner, ledger (exit 0 ok / 1 fail)
  ilink.py watchdog [--max-age-mins N]  # dead-man's switch: hook heartbeat freshness (exit 0 fresh/recovered/disabled, 1 stale)
  ilink.py rotate-chatlog  # archive past-month chatlog.md lines into chatlog-YYYY-MM.md (exit 0)
  ilink.py rollback [--hook-dir <dir>]  # restore ilink.py (+ hook scripts) from newest .bak-* backup (exit 0 ok / 1 fail)
  ilink.py stats  # offline snapshot: today's exchanges/sends, ledger, quote cache, media, session, queue (exit 0)
  ilink.py preflight  # pre-login env check: Python, cryptography, network, writable dirs (exit 0 ok / 1 fail)
  ilink.py proactive-video <to> <path>    # proactive video via cached ctx
  ilink.py proactive-voice <to> <path> <playtime_ms>   # proactive voice (dropped by channel, see send-voice)

  --key <id> is an idempotency key (e.g. the batch's first message_id):
  a second invocation with the same key prints SEND_ALREADY_SENT and
  does not call sendmessage again. A keyed send runs under an
  inter-process ledger lock and persists its intent (with a stable
  client_id) BEFORE calling sendmessage; only a confirmed success
  flips the entry to sent, and a retry reuses the same client_id, so
  the server's client_id dedupe covers the send-succeeded-but-
  unconfirmed window too. Legacy ledger entries without a status
  field (result 'ok') still count as sent. Every send attempt is also
  appended to send_audit.jsonl in the data dir (timestamp, direction,
  recipient, client_id, result, error type — never message text or
  tokens). A retry under the same key with different text delivers at
  most the first text — the deduped retry never re-delivers.
"""
import base64
import contextlib
import hashlib
import hmac
from datetime import datetime
import functools
import inspect
import io
import json
import os
import random
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

try:
    import fcntl
except ImportError:  # Windows has no fcntl: the ledger lock degrades
    fcntl = None  # to a no-op there (single-process use is unaffected).

BASE_URL = "https://ilinkai.weixin.qq.com"
# Data directory (session token, contacts cache, downloaded media).
# Override with the ILINK_DATA_DIR environment variable. Everything in here is
# PRIVATE (the session file is a login credential) — never commit it.
BRIDGE = os.environ.get(
    "ILINK_DATA_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
)
os.makedirs(BRIDGE, mode=0o700, exist_ok=True)
os.chmod(BRIDGE, 0o700)
os.makedirs(os.path.join(BRIDGE, "media"), mode=0o700, exist_ok=True)
os.chmod(os.path.join(BRIDGE, "media"), 0o700)
SESSION_FILE = os.path.join(BRIDGE, "session.json")
CONTACTS_FILE = os.path.join(BRIDGE, "contacts.json")  # from_user_id -> {context_token, updated_at}
SEEN_FILE = os.path.join(BRIDGE, "seen_ids.json")  # delivered inbound message_ids (dedupe)
SEND_AUDIT_FILE = os.path.join(BRIDGE, "send_audit.jsonl")  # one JSON line per send attempt
INBOUND_DIAG_FILE = os.path.join(BRIDGE, "inbound_diag.log")  # desensitized inbound structure log (no ids/text/filenames)
INBOUND_DIAG_CAP_BYTES = 256 * 1024
SEND_LEDGER_FILE = os.path.join(BRIDGE, "send_ledger.json")  # idempotency key -> intent / successful send
SEND_LEDGER_LOCK_FILE = os.path.join(BRIDGE, "send_ledger.lock")  # inter-process lock for keyed sends
SEND_AUDIT_CAP = 1000  # audit lines kept; older lines are trimmed on write
SEND_LEDGER_TTL = 86400  # ledger entries older than this are pruned on write
DELIVERY_PENDING_FILE = os.path.join(BRIDGE, "delivery_pending.json")  # message_id -> {to, client_id, at, kind}: sent, echo not yet seen
DELIVERY_ECHO_TIMEOUT = 120  # seconds without an echo before a sent message is reported no_echo
DELIVERY_PENDING_CAP = 200  # entries kept; oldest pruned first on write
QUOTE_CACHE_FILE = os.path.join(BRIDGE, "quote_cache.json")  # msg_id -> quoted original {text, kind, from, at, media_path?}; plus svr_id -> msg_id
QUOTE_CACHE_LOCK_FILE = os.path.join(BRIDGE, "quote_cache.lock")  # inter-process lock for cache read-modify-write
QUOTE_CACHE_TTL = 30 * 86400  # quoted originals older than this are pruned on write (mirrors official text retention)
QUOTE_CACHE_CAP = 10000  # entries kept; oldest pruned first on write (mirrors official per-account cap)
MEDIA_MAX_BYTES = 100 * 1024 * 1024  # media sends refuse above this size:
# the protocol needs the whole file AES-encrypted and uploaded in one
# POST, so a send reads the file fully into memory (plus ciphertext).
# Refusing up front beats letting a huge file exhaust process memory;
# chunked upload would need a protocol change and is out of scope.
# Downloads share the same cap (M3): an inbound item larger than this
# is refused before its ciphertext can exhaust poll's memory.
# P1 (r3-p1): every network response is read in chunks with a hard cap,
# so a hostile or broken server cannot exhaust memory with an unbounded
# body before a size check runs. API/GitHub JSON is metadata, never media,
# so these caps are generous for legitimate payloads.
API_MAX_BYTES = 10 * 1024 * 1024
GITHUB_MAX_BYTES = 5 * 1024 * 1024


def _read_capped(stream, max_bytes, expected=None):
    """Read at most max_bytes+1 bytes from stream, in 64KiB chunks.

    Returns (data, complete). complete is False when the connection
    dropped mid-body (data holds the partial bytes, for the media
    resume path) or when the body exceeded max_bytes (data is then
    exactly max_bytes+1 bytes, so callers' existing >cap checks fire
    without the rest of the body ever entering memory). Chunked
    read(n) does not raise IncompleteRead on a dropped connection the
    way read() does, so when the caller knows the declared length it
    passes expected= and a short body counts as incomplete."""
    from http.client import IncompleteRead
    chunks = []
    total = 0
    while total <= max_bytes:
        try:
            chunk = stream.read(min(65536, max_bytes + 1 - total))
        except IncompleteRead as e:
            partial = e.partial or b""
            chunks.append(partial[: max_bytes + 1 - total])
            return b"".join(chunks), False
        if not chunk:
            return b"".join(chunks), expected is None or total >= expected
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), False


_SAFE_FILE_EXTS = frozenset({
    "txt", "md", "csv", "json", "log", "pdf", "doc", "docx", "xls",
    "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "jpg", "jpeg",
    "png", "gif", "webp", "bmp", "mp3", "wav", "m4a", "ogg", "mp4",
    "mov", "webm", "zip", "tar", "gz", "7z", "rar",
})
def _diag_write(record):
    """Append one desensitized diagnostic record (JSON line, 0600, capped).

    Diagnostics must never break polling: every failure is swallowed.
    Records contain structure only -- never sender/message ids, message
    text, file names, URLs, or tokens."""
    try:
        line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
        try:
            if os.path.getsize(INBOUND_DIAG_FILE) > INBOUND_DIAG_CAP_BYTES:
                with open(INBOUND_DIAG_FILE) as f:
                    tail = f.readlines()[-500:]
                with open(INBOUND_DIAG_FILE, "w") as f:
                    f.writelines(tail)
        except OSError:
            pass
        fd = os.open(INBOUND_DIAG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(INBOUND_DIAG_FILE, 0o600)
    except Exception:
        pass


def _diag_media(item_type, reason, **extra):
    """Desensitized media-download outcome: reason category and sizes
    only -- never the URL, query string, aes key, or file name."""
    rec = {"ts": int(time.time()), "event": "media_error",
           "item_type": item_type, "reason": reason}
    rec.update(extra)
    _diag_write(rec)


def _diag_inbound(m):
    """Log the shape of one inbound message: types and key names only."""
    items = []
    for item in m.get("item_list") or []:
        if not isinstance(item, dict):
            items.append({"item_not_dict": type(item).__name__})
            continue
        t = item.get("type") or 0
        info = {"type": t, "keys": sorted(str(k) for k in item.keys())}
        sub = item.get(ITEM_KEY.get(t, "")) or {}
        if isinstance(sub, dict) and sub:
            info["sub_keys"] = sorted(str(k) for k in sub.keys())
            media = sub.get("media") or {}
            if isinstance(media, dict) and media:
                info["media_keys"] = sorted(str(k) for k in media.keys())
                info["has_aes_key"] = bool(media.get("aes_key") or sub.get("aeskey"))
                info["has_download_url"] = bool(
                    media.get("full_url") or media.get("encrypt_query_param"))
            if t == 4:
                fname = sub.get("file_name") or ""
                cand = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
                info["file_ext"] = cand if cand.isalnum() and len(cand) <= 8 else "other"
                info["file_len_present"] = "len" in sub
        items.append(info)
    _diag_write({"ts": int(time.time()), "event": "inbound",
                 "message_type": m.get("message_type"),
                 "msg_keys": sorted(str(k) for k in m.keys()),
                 "item_count": len(items), "items": items})


MEDIA_DIR = os.path.join(BRIDGE, "media")
CDN_BASE_URL = "https://novac2c.cdn.weixin.qq.com/c2c"

# Only Tencent WeChat HTTPS hosts are accepted for protocol-provided URLs.
# This prevents a compromised/malformed message or API response from turning
# the bridge into an arbitrary HTTP client (SSRF) or leaking request data via
# redirects. Extend this allowlist only after verifying an official host.
WECHAT_ALLOWED_HOST_SUFFIXES = (".weixin.qq.com",)
WECHAT_ALLOWED_EXACT_HOSTS = {"weixin.qq.com"}

def _validate_wechat_url(url):
    from urllib.parse import urlsplit
    try:
        parsed = urlsplit(str(url))
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except (TypeError, ValueError):
        raise ValueError("invalid WeChat URL")
    if (parsed.scheme.lower() != "https" or not host
            or parsed.username is not None or parsed.password is not None
            or port not in (None, 443) or parsed.fragment
            or not (host in WECHAT_ALLOWED_EXACT_HOSTS
                    or any(host.endswith(s) for s in WECHAT_ALLOWED_HOST_SUFFIXES))):
        raise ValueError("refusing non-allowlisted WeChat URL")
    return str(url)

class _WeChatRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect policy for protocol URLs. Every hop must stay on an
    allowlisted *.weixin.qq.com HTTPS host. With same_host=True (API
    requests, which carry the bearer token) a redirect to a DIFFERENT
    host is refused outright: the Authorization header must never be
    forwarded across hosts, even inside Tencent's domain, on the say-so
    of a possibly polluted API response. Media CDN requests carry no
    auth header and keep the allowlist-only policy, so CDN host
    rotation keeps working."""

    def __init__(self, same_host=False):
        super().__init__()
        self._same_host = same_host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_wechat_url(newurl)
        if self._same_host:
            from urllib.parse import urlsplit
            old_host = (urlsplit(req.full_url).hostname or "").lower()
            new_host = (urlsplit(newurl).hostname or "").lower()
            if new_host != old_host:
                raise ValueError(
                    "refusing cross-host redirect for API request")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def _wechat_urlopen(request, timeout, same_host_redirect=False):
    url = request.full_url if isinstance(request, urllib.request.Request) else request
    _validate_wechat_url(url)
    opener = urllib.request.build_opener(
        _WeChatRedirectHandler(same_host=same_host_redirect))
    return opener.open(request, timeout=timeout)


def _single_line(value, limit=300):
    """One printable line from a server-supplied string.

    Login output is a line protocol (LOGIN_OK, VERIFY_URL:..., ...):
    a server string containing a newline could forge a later protocol
    line (e.g. a fake LOGIN_OK) for whatever parses stdout. Every
    server-derived value printed during login goes through here:
    control characters become spaces and the result is truncated."""
    text = "".join(c if c.isprintable() else " " for c in str(value))
    return text[:limit]


def _print_verify_url(url):
    """Surface a login verify_url only with its trust level attached.

    A *.weixin.qq.com HTTPS URL prints as VERIFY_URL:<url>; anything
    else (other host, plain http, relative path, non-string) prints as
    VERIFY_URL_UNTRUSTED:<escaped> so the deployer never forwards a
    phishing link to the user as if Tencent had issued it. Either way
    the value is single-line escaped (see _single_line)."""
    if isinstance(url, str):
        try:
            _validate_wechat_url(url)
        except ValueError:
            pass
        else:
            print(f"VERIFY_URL:{_single_line(url)}", flush=True)
            return
    print(f"VERIFY_URL_UNTRUSTED:{_single_line(url)}", flush=True)

# MessageItemType: TEXT=1, IMAGE=2, VOICE=3, FILE=4, VIDEO=5
ITEM_TYPE_NAMES = {1: "text", 2: "image", 3: "voice", 4: "file", 5: "video"}
ITEM_KEY = {2: "image_item", 3: "voice_item", 4: "file_item", 5: "video_item"}


def _aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    dec = cipher.decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _parse_aes_key(aes_key_b64: str) -> bytes:
    raw = base64.b64decode(aes_key_b64)
    if len(raw) == 16:
        return raw
    if len(raw) == 32:
        try:
            return bytes.fromhex(raw.decode("ascii"))
        except ValueError:
            pass
    raise ValueError(f"bad aes_key length: {len(raw)}")


MEDIA_PARALLEL_MIN_BYTES = 1024 * 1024
MEDIA_CHUNK_BYTES = 512 * 1024
MEDIA_PARALLEL_WORKERS = 4


def _http_get_range(url, start=0, timeout=60, end=None):
    """GET url, optionally resuming from byte offset `start`.
    Returns (status, data, total_len_or_None, complete_bool). IncompleteRead 被内部消化为 complete=False。"""
    from http.client import IncompleteRead
    req_headers = {"User-Agent": "Mozilla/5.0"}
    if start or end is not None:
        req_headers["Range"] = f"bytes={start}-{'' if end is None else end}"
    req = urllib.request.Request(_validate_wechat_url(url), headers=req_headers)
    with _wechat_urlopen(req, timeout=timeout) as r:
        status = r.status
        total = None
        cr = r.headers.get("Content-Range")  # e.g. "bytes 100-99183/99184"
        if cr and "/" in cr:
            try:
                total = int(cr.rsplit("/", 1)[1])
            except ValueError:
                pass
        if total is None:
            cl = r.headers.get("Content-Length")
            if cl:
                try:
                    # 206 的 Content-Length 是剩余字节数，200 的是全长
                    total = int(cl) + (start if status == 206 else 0)
                except ValueError:
                    pass
        if total is not None and total > MEDIA_MAX_BYTES:
            # Declared size already over the cap: refuse without reading
            # the body at all. The caller checks total and aborts.
            return status, b"", total, False
        # Stream with a cap: at most the remaining allowance enters
        # memory, even if the server lies about (or omits) its length.
        expected = None
        if status == 206 and end is not None:
            expected = end - start + 1
        elif total is not None:
            expected = total - start if status == 206 else total
        data, complete = _read_capped(r, MEDIA_MAX_BYTES - start,
                                      expected=expected)
        return status, data, total, complete


def _download_ciphertext_parallel(url, total, item_type):
    """Fetch ciphertext in parallel byte ranges.

    Large single-stream CDN downloads were observed truncating near
    completion (short read at ~96%) and sequential resume retries did
    not recover within the attempt budget. Small ranges are far less
    likely to be truncated and each retries independently. Returns
    bytes of length total, or None if any range ultimately fails."""
    from concurrent.futures import ThreadPoolExecutor
    ranges = [(st, min(st + MEDIA_CHUNK_BYTES, total) - 1)
              for st in range(0, total, MEDIA_CHUNK_BYTES)]

    def fetch(rng):
        st, en = rng
        want = en - st + 1
        buf = b""
        for attempt in range(6):
            try:
                status, chunk, _t, complete = _http_get_range(
                    url, start=st + len(buf), timeout=60, end=en)
            except Exception as e:
                _diag_media(item_type, "chunk attempt failed",
                            start=st, attempt=attempt,
                            err_type=type(e).__name__)
                time.sleep(min(2 * (attempt + 1), 8))
                continue
            if status == 206 and chunk:
                buf += chunk[:want - len(buf)]
                if len(buf) >= want:
                    return st, buf
            else:
                _diag_media(item_type, "chunk attempt failed",
                            start=st, attempt=attempt, status=status,
                            got=len(buf) + len(chunk), want=want)
            time.sleep(min(2 * (attempt + 1), 8))
        return st, None

    parts = {}
    with ThreadPoolExecutor(max_workers=MEDIA_PARALLEL_WORKERS) as ex:
        for st, buf in ex.map(fetch, ranges):
            if buf is None:
                _diag_media(item_type, "parallel incomplete",
                            failed_start=st, total=total)
                return None
            parts[st] = buf
    data = b"".join(parts[st] for st, _en in ranges)
    if len(data) != total:
        _diag_media(item_type, "parallel incomplete",
                    got=len(data), total=total)
        return None
    return data


def download_media_item(item: dict, item_type: int):
    """Download + AES-ECB decrypt an IMAGE/VOICE/FILE/VIDEO item. Returns saved path or None.
    Diagnostics go to stderr only: poll's stdout is a machine-readable JSON
    channel, and any extra line printed there corrupts the whole batch for
    callers (hook jq / daemon json.loads) — regression-tested."""
    key = ITEM_KEY.get(item_type)
    if not key:
        return None
    sub = item.get(key) or {}
    media = sub.get("media") or {}
    aes_key_b64 = media.get("aes_key")
    if not aes_key_b64:
        aes_hex = sub.get("aeskey")
        if aes_hex:
            aes_key_b64 = base64.b64encode(bytes.fromhex(aes_hex)).decode("ascii")
    if not aes_key_b64:
        print(f"MEDIA_ERROR:no aes_key", file=sys.stderr, flush=True)
        _diag_media(item_type, "no aes_key")
        return None
    aes_key = _parse_aes_key(aes_key_b64)
    full_url = media.get("full_url")
    eqp = media.get("encrypt_query_param")
    if full_url:
        url = full_url
    elif eqp:
        from urllib.parse import quote
        url = f"{CDN_BASE_URL}/download?encrypted_query_param={quote(eqp, safe='')}"
    else:
        print(f"MEDIA_ERROR:no download url", file=sys.stderr, flush=True)
        _diag_media(item_type, "no download url")
        return None
    try:
        from urllib.parse import urlparse as _urlparse
        _diag_media(item_type, "download_start",
                    url_host=_urlparse(url).hostname or "none",
                    url_source="full_url" if full_url else "eqp")
    except Exception:
        pass
    ciphertext = b""
    total = None
    last_err = "no attempt"
    # Large media: probe total with a 1-byte range; if the CDN honours
    # ranges, fetch in parallel chunks (see _download_ciphertext_parallel).
    # Only probe when the declared size says the item is large, so small
    # media keep the exact single-request behaviour.
    _declared = 0
    for _k in ("len", "size", "hd_size"):
        try:
            _declared = max(_declared, int(sub.get(_k) or 0))
        except (TypeError, ValueError):
            pass
    _st, _total = None, None
    if _declared >= MEDIA_PARALLEL_MIN_BYTES:
        try:
            _st, _d, _total, _c = _http_get_range(url, start=0, timeout=30, end=0)
        except Exception:
            _st, _total = None, None
    if _st == 206 and _total and _total > MEDIA_MAX_BYTES:
        _diag_media(item_type, "too large declared", total=_total)
        return None
    if _st == 206 and _total and _total >= MEDIA_PARALLEL_MIN_BYTES:
        data = _download_ciphertext_parallel(url, _total, item_type)
        if data is not None:
            ciphertext, total = data, _total
        # else fall through to the sequential resume loop as a fallback
    for attempt in range(8 if not ciphertext else 0):
        try:
            status, chunk, total, complete = _http_get_range(url, start=len(ciphertext), timeout=60)
        except Exception as e:
            last_err = f"{type(e).__name__}:{str(e)[:100]}"
            time.sleep(2 * (attempt + 1))
            continue
        if total is not None and total > MEDIA_MAX_BYTES:
            # M3: the send side refuses above MEDIA_MAX_BYTES; the
            # download side used to have no cap at all. Refuse before
            # any more bytes accumulate.
            print(f"MEDIA_ERROR:too large {total}>{MEDIA_MAX_BYTES}",
                  file=sys.stderr, flush=True)
            _diag_media(item_type, "too large declared", total=total)
            return None
        if status == 206 and len(ciphertext):
            ciphertext += chunk
        else:
            # 200 或服务器忽略 Range：以本次响应为准（可能是不完整的，靠 complete/total 判断）
            ciphertext = chunk
        if len(ciphertext) > MEDIA_MAX_BYTES:
            # A server that lies about total (or omits it) still
            # cannot grow the buffer past the cap.
            print(f"MEDIA_ERROR:too large {len(ciphertext)}>{MEDIA_MAX_BYTES}",
                  file=sys.stderr, flush=True)
            _diag_media(item_type, "too large body", got=len(ciphertext))
            return None
        last_err = "ok" if complete else f"short read {len(ciphertext)}/{total}"
        if total is not None and len(ciphertext) >= total:
            break
        if complete and ciphertext:
            break  # 无长度信息但一次读完，视为完成
        time.sleep(2 * (attempt + 1))
    if total is not None and len(ciphertext) < total:
        print(f"MEDIA_ERROR:incomplete after retries {len(ciphertext)}/{total} last={last_err}", file=sys.stderr, flush=True)
        _diag_media(item_type, "incomplete", got=len(ciphertext),
                    total=total, last_err=str(last_err)[:120])
        return None
    if not ciphertext:
        print(f"MEDIA_ERROR:empty download last={last_err}", file=sys.stderr, flush=True)
        _diag_media(item_type, "empty", last_err=str(last_err)[:120])
        return None
    try:
        plaintext = _aes_ecb_decrypt(ciphertext, aes_key)
    except Exception as e:
        _diag_media(item_type, "decrypt failed",
                    err_type=type(e).__name__, got=len(ciphertext))
        raise
    ext = {2: "jpg", 3: "silk", 4: "bin", 5: "mp4"}.get(item_type, "bin")
    if item_type == 4:
        # P1 (r3-p1): the sender-chosen extension is untrusted. Keep only
        # a whitelist of document/media types; executables, scripts and
        # anything with path separators or odd characters land as .bin.
        # The original file_name is still reported to the worker, so no
        # information is lost.
        fname = sub.get("file_name") or ""
        cand = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
        if cand in _SAFE_FILE_EXTS:
            ext = cand
    os.makedirs(MEDIA_DIR, exist_ok=True)
    path = os.path.join(MEDIA_DIR, f"{int(time.time())}_{random.randint(0, 0xFFFFFF):06x}.{ext}")
    with open(path, "wb") as f:
        f.write(plaintext)
    os.chmod(path, 0o600)
    _diag_media(item_type, "download_ok", bytes=len(plaintext), ext=ext)
    return path


# --- Background download retry (r3-p6) -------------------------------------
# One "attempt" = one full download_media_item() call, including its
# internal parallel-chunk retries (6 per range) and sequential resume
# loop (8). Poll performs exactly one attempt (the pre-r3-p6 behaviour,
# so poll latency does not grow); on failure the item is persisted as a
# download task and a detached worker keeps retrying in the background
# up to DOWNLOAD_RETRY_MAX attempts per round, so a long retry storm can
# never block getupdates -- including the owner's own "停止重试".
# After the 3rd failed attempt the worker proactively notifies the
# owner once; after 99 failures it asks whether to run another 99
# (later rounds do not repeat the 3rd-attempt notice). Task files hold
# the raw item (aes_key / CDN URL): data dir only, 0600, never logged.
DOWNLOAD_RETRY_MAX = 99
DOWNLOAD_NOTIFY_AFTER = 3
DOWNLOAD_TASK_STALE_SECS = 240  # active task with no heartbeat: respawn

_DL_STOP_PHRASES = {"停止重试", "取消重试", "停止下载", "别重试了", "不要重试了"}
_DL_CONTINUE_PHRASES = {"继续重试", "再重试", "继续下载", "再试试", "继续"}
_DL_DECLINE_PHRASES = {"不用了", "不要了", "算了", "放弃", "不用重试了"}


def _dl_tasks_dir():
    return os.path.join(BRIDGE, "download_tasks")


def _dl_done_file():
    return os.path.join(BRIDGE, "download_done.json")


def _dl_task_path(task_id):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(task_id or "")):
        return None
    return os.path.join(_dl_tasks_dir(), f"{task_id}.json")


@contextlib.contextmanager
def _dl_lock(task_id):
    os.makedirs(_dl_tasks_dir(), mode=0o700, exist_ok=True)
    os.chmod(_dl_tasks_dir(), 0o700)
    fd = os.open(os.path.join(_dl_tasks_dir(), f"{task_id}.lock"),
                 os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _dl_load(task_id):
    path = _dl_task_path(task_id)
    if not path:
        return None
    try:
        with open(path) as f:
            task = json.load(f)
        return task if isinstance(task, dict) else None
    except (OSError, ValueError):
        return None


def _dl_save(task):
    path = _dl_task_path(task["task_id"])
    os.makedirs(_dl_tasks_dir(), mode=0o700, exist_ok=True)
    os.chmod(_dl_tasks_dir(), 0o700)
    task["updated_at"] = int(time.time())
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(task, ensure_ascii=False).encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _dl_list_tasks():
    tasks = []
    try:
        names = os.listdir(_dl_tasks_dir())
    except OSError:
        return tasks
    for name in names:
        if name.endswith(".json"):
            task = _dl_load(name[:-5])
            if task:
                tasks.append(task)
    return tasks


def _dl_display_name(task):
    name = str(task.get("file_name") or "").replace("\n", " ").strip()
    if name:
        return name[:60]
    return {2: "图片", 4: "文件", 5: "视频"}.get(task.get("item_type"), "文件")


def _dl_item_retryable(item, item_type):
    """False for permanently-undownloadable items (no key / no URL):
    retrying those 99 times would only spam the owner."""
    sub = item.get(ITEM_KEY.get(item_type, "")) or {}
    media = sub.get("media") or {}
    has_key = bool(media.get("aes_key") or sub.get("aeskey"))
    has_url = bool(media.get("full_url") or media.get("encrypt_query_param"))
    return has_key and has_url


def _spawn_download_worker(task_id):
    """Detached background worker; never blocks the caller."""
    env = dict(os.environ)
    env["ILINK_DATA_DIR"] = BRIDGE
    env.pop("ILINK_ENABLE_REMOTE_UPDATES", None)
    subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "download-worker", task_id],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True, env=env)


def _dl_start_or_reuse(item, item_type, owner_id, message_id, context_token):
    """Persist a retry task after poll's first failed attempt and spawn
    the background worker. Deterministic task_id per message, so a
    re-polled batch (crash before commit) reuses the task instead of
    duplicating downloads/notifications. Returns the task dict."""
    sub = item.get(ITEM_KEY.get(item_type, "")) or {}
    file_name = sub.get("file_name", "") if item_type == 4 else ""
    if message_id is not None:
        seed = f"{message_id}:{item_type}:{file_name}"
        task_id = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    else:
        task_id = f"dl{int(time.time())}{random.randint(0, 0xFFFFFF):06x}"
    with _dl_lock(task_id):
        task = _dl_load(task_id)
        if task and task.get("status") in ("active", "awaiting_decision", "done"):
            return task
        task = {
            "task_id": task_id, "item": item, "item_type": item_type,
            "file_name": file_name, "owner_id": owner_id,
            "message_id": message_id, "context_token": context_token,
            "status": "active", "round": 1, "round_attempts": 1,
            "attempts_total": 1, "notified_third": False,
            "stop_requested": False, "media_path": None,
            "created_at": int(time.time()),
        }
        _dl_save(task)
    try:
        _spawn_download_worker(task_id)
    except Exception as e:
        _diag_media(item_type, "retry spawn failed",
                    err_type=type(e).__name__)
    return task


def _dl_notify(task, text, key):
    """Proactive owner notice via the normal send path (recipient
    validation + idempotency key). Stdout captured: callers may be
    inside poll's JSON channel. Best-effort, never raises."""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_proactive(task["owner_id"], text, key=key)
    except Exception:
        pass


def _download_backoff(failed_round_attempts):
    """Seconds to wait after the Nth failed attempt of a round.
    5/10/20/30/45 then 60s flat: backoff alone sums to ~95 minutes
    over a 99-attempt round, plus attempt durations."""
    return {1: 5, 2: 10, 3: 20, 4: 30, 5: 45}.get(failed_round_attempts, 60)


def _dl_sleep(task_id, seconds, sleep_fn):
    """Interruptible backoff: checks the stop flag every second.
    Returns True when a stop was requested."""
    remaining = seconds
    while remaining > 0:
        step = min(1, remaining)
        sleep_fn(step)
        remaining -= step
        task = _dl_load(task_id)
        if not task or task.get("stop_requested") \
                or task.get("status") == "cancelled":
            return True
    return False


def _dl_append_done(task, media_path):
    """Queue a synthetic entry for the hook to merge into pending, so
    the Muse worker wakes and processes the late-arriving file."""
    entry = {
        "from_user_id": task.get("owner_id"),
        "context_token": task.get("context_token"),
        "kind": ITEM_TYPE_NAMES.get(task.get("item_type"), "file"),
        "message_id": f"download-done-{task['task_id']}",
        "file_name": task.get("file_name", ""),
        "media_path": media_path,
        "media_task_id": task["task_id"],
        "queued_at": int(time.time()),
        "text": (f"[之前下载失败的{_dl_display_name(task)}已在后台重试成功"
                 f"（共尝试 {task.get('attempts_total')} 次），"
                 f"请查看并处理这个文件，并告诉用户已收到]"),
    }
    with _dl_lock("done-queue"):
        entries = []
        try:
            with open(_dl_done_file()) as f:
                loaded = json.load(f)
            if isinstance(loaded, list):
                entries = loaded
        except (OSError, ValueError):
            entries = []
        if not any(e.get("message_id") == entry["message_id"]
                   for e in entries if isinstance(e, dict)):
            entries.append(entry)
        tmp = f"{_dl_done_file()}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(entries, ensure_ascii=False).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, _dl_done_file())
        os.chmod(_dl_done_file(), 0o600)


def cmd_download_worker(task_id, sleep_fn=None, attempt_fn=None):
    """Background retry loop for one task (detached process).

    State machine: active --(99 fails)--> awaiting_decision
    --(owner 继续重试)--> active (round+1, no 3rd-attempt notice)
    --(owner 停止/不用了)--> cancelled; active --(success)--> done.
    Stop is honoured between attempts and during backoff (1s slices);
    an attempt already in flight runs to its own end (its internal
    chunk/sequential retries are not interrupted byte-wise)."""
    sleep_fn = sleep_fn or time.sleep
    attempt_fn = attempt_fn or download_media_item
    task = _dl_load(task_id)
    if not task or task.get("status") != "active":
        return 0
    while True:
        with _dl_lock(task_id):
            task = _dl_load(task_id)
            if not task or task.get("status") != "active":
                return 0
            if task.get("stop_requested"):
                task["status"] = "cancelled"
                _dl_save(task)
                _diag_media(task["item_type"], "retry cancelled",
                            attempts=task.get("attempts_total"))
                return 0
            _dl_save(task)  # heartbeat for stale-worker respawn
        try:
            path = attempt_fn(task["item"], task["item_type"])
        except Exception as e:
            path = None
            _diag_media(task["item_type"], "retry attempt exception",
                        err_type=type(e).__name__)
        notify = None
        with _dl_lock(task_id):
            task = _dl_load(task_id) or task
            task["round_attempts"] = int(task.get("round_attempts") or 0) + 1
            task["attempts_total"] = int(task.get("attempts_total") or 0) + 1
            if path:
                task["status"] = "done"
                task["media_path"] = path
                _dl_save(task)
                _dl_append_done(task, path)
                _diag_media(task["item_type"], "retry download_ok",
                            attempts=task["attempts_total"])
                return 0
            if task.get("stop_requested"):
                task["status"] = "cancelled"
                _dl_save(task)
                _diag_media(task["item_type"], "retry cancelled",
                            attempts=task["attempts_total"])
                return 0
            if task["round_attempts"] >= DOWNLOAD_RETRY_MAX:
                task["status"] = "awaiting_decision"
                _dl_save(task)
                notify = ("exhausted", task)
            elif task["round_attempts"] == DOWNLOAD_NOTIFY_AFTER \
                    and not task.get("notified_third"):
                task["notified_third"] = True
                _dl_save(task)
                notify = ("third", task)
            else:
                _dl_save(task)
            failed = task["round_attempts"]
        if notify:
            kind, t = notify
            name = _dl_display_name(t)
            if kind == "third":
                _dl_notify(t, f"文件「{name}」下载失败了，正在自动重试"
                              f"（最多 {DOWNLOAD_RETRY_MAX} 次）。"
                              f"不想等的话回复「停止重试」即可，"
                              f"下载成功后我会告诉你。",
                           key=f"dlretry-{task_id}-third")
            else:
                _dl_notify(t, f"文件「{name}」已经重试 {DOWNLOAD_RETRY_MAX} 次"
                              f"还是没下载下来。要我再继续重试 "
                              f"{DOWNLOAD_RETRY_MAX} 次吗？回复「继续重试」"
                              f"我就接着试，回复「不用了」就放弃。",
                           key=f"dlretry-{task_id}-exhausted-r{t.get('round')}")
                return 0
        if _dl_sleep(task_id, _download_backoff(failed), sleep_fn):
            with _dl_lock(task_id):
                task = _dl_load(task_id)
                if task and task.get("status") == "active":
                    task["status"] = "cancelled"
                    _dl_save(task)
                    _diag_media(task["item_type"], "retry cancelled",
                                attempts=task.get("attempts_total"))
            return 0


def _dl_handle_owner_command(text, owner_id):
    """Code-layer recognition of retry commands in owner text messages.
    Only exact short phrases, and only while a matching task exists, so
    ordinary chat is never hijacked. Returns {"action", "task_ids"}
    or None. The entry is still queued; the worker confirms in chat."""
    phrase = re.sub(r"[\s。！!，,、~～]+$", "", str(text or "").strip())
    if phrase not in _DL_STOP_PHRASES | _DL_CONTINUE_PHRASES | _DL_DECLINE_PHRASES:
        return None
    tasks = [t for t in _dl_list_tasks() if t.get("owner_id") == owner_id]
    active = [t for t in tasks if t.get("status") == "active"]
    awaiting = [t for t in tasks if t.get("status") == "awaiting_decision"]
    if phrase in _DL_CONTINUE_PHRASES and awaiting:
        ids = []
        for t in awaiting:
            with _dl_lock(t["task_id"]):
                cur = _dl_load(t["task_id"])
                if not cur or cur.get("status") != "awaiting_decision":
                    continue
                cur["status"] = "active"
                cur["round"] = int(cur.get("round") or 1) + 1
                cur["round_attempts"] = 0
                cur["stop_requested"] = False
                # notified_third stays True: later rounds send no
                # 3rd-attempt notice, per the owner's instruction.
                _dl_save(cur)
                ids.append(cur["task_id"])
        for tid in ids:
            try:
                _spawn_download_worker(tid)
            except Exception:
                pass
        return {"action": "continue", "task_ids": ids} if ids else None
    if phrase in _DL_STOP_PHRASES and active:
        ids = []
        for t in active:
            with _dl_lock(t["task_id"]):
                cur = _dl_load(t["task_id"])
                if cur and cur.get("status") == "active":
                    cur["stop_requested"] = True
                    _dl_save(cur)
                    ids.append(cur["task_id"])
        return {"action": "stop", "task_ids": ids} if ids else None
    if (phrase in _DL_STOP_PHRASES or phrase in _DL_DECLINE_PHRASES) and awaiting:
        ids = []
        for t in awaiting:
            with _dl_lock(t["task_id"]):
                cur = _dl_load(t["task_id"])
                if cur and cur.get("status") == "awaiting_decision":
                    cur["status"] = "cancelled"
                    cur["stop_requested"] = True
                    _dl_save(cur)
                    ids.append(cur["task_id"])
                    _diag_media(cur["item_type"], "retry declined",
                                attempts=cur.get("attempts_total"))
        return {"action": "decline", "task_ids": ids} if ids else None
    return None


def _dl_respawn_stale():
    """Respawn workers for active tasks whose heartbeat went stale
    (worker crash / machine restart). Called from poll; best-effort."""
    now = int(time.time())
    for t in _dl_list_tasks():
        if t.get("status") != "active":
            continue
        if now - int(t.get("updated_at") or 0) < DOWNLOAD_TASK_STALE_SECS:
            continue
        with _dl_lock(t["task_id"]):
            cur = _dl_load(t["task_id"])
            if not cur or cur.get("status") != "active":
                continue
            if now - int(cur.get("updated_at") or 0) < DOWNLOAD_TASK_STALE_SECS:
                continue
            _dl_save(cur)  # claim: prevents respawn storms
        try:
            _spawn_download_worker(t["task_id"])
        except Exception:
            pass


def cmd_download_done_merge(pending_path):
    """Hook helper: merge completed-download entries into the pending
    queue file (creating it if needed) and clear the done queue.
    Prints how many entries were merged. A corrupt pending file is
    left untouched and the done queue kept for the next round."""
    with _dl_lock("done-queue"):
        try:
            with open(_dl_done_file()) as f:
                entries = json.load(f)
            if not isinstance(entries, list):
                entries = []
        except (OSError, ValueError):
            entries = []
        if not entries:
            print(0)
            return 0
        pending = {"msgs": []}
        if os.path.exists(pending_path) and os.path.getsize(pending_path) > 0:
            try:
                with open(pending_path) as f:
                    pending = json.load(f)
                if not isinstance(pending, dict) \
                        or not isinstance(pending.get("msgs"), list):
                    raise ValueError("bad pending shape")
            except (OSError, ValueError):
                print(0)
                return 0
        have = {str(m.get("message_id")) for m in pending["msgs"]
                if isinstance(m, dict)}
        merged = 0
        for e in entries:
            if isinstance(e, dict) and str(e.get("message_id")) not in have:
                pending["msgs"].append(e)
                merged += 1
        tmp = f"{pending_path}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(pending, ensure_ascii=False).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, pending_path)
        os.chmod(pending_path, 0o600)
        try:
            os.remove(_dl_done_file())
        except OSError:
            pass
        print(merged)
        return 0


def _read_queue_file(path):
    """(msgs, corrupt): strict queue shape, shared by merge helpers.
    Missing/empty file is ([], False); unparseable or wrong-shaped
    is ([], True) — callers must leave a corrupt file untouched."""
    try:
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            return [], False
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return [], True
    if not isinstance(data, dict) or not isinstance(data.get("msgs"), list):
        return [], True
    return data["msgs"], False


def cmd_queue_merge_processing(pending_path, processing_path):
    """Hook helper: fold a stale processing batch back into pending.

    Prints how many processing messages were merged (prepended,
    deduped by message_id against pending), or -1 when either file
    is corrupt — in which case NOTHING is touched, so the scene
    stays intact for inspection. The pending rewrite is atomic
    (unique tmp, 0600) and happens before processing is removed, so
    a crash between the steps only duplicates (deduped next merge /
    by send keys), never loses. Entries without a message_id cannot
    be deduped and are always kept."""
    proc_msgs, proc_corrupt = _read_queue_file(processing_path)
    pend_msgs, pend_corrupt = _read_queue_file(pending_path)
    if proc_corrupt or pend_corrupt:
        print(-1)
        return 0
    if not os.path.exists(processing_path):
        print(0)
        return 0
    have = {str(m.get("message_id")) for m in pend_msgs
            if isinstance(m, dict) and m.get("message_id") is not None}
    merged = []
    for m in proc_msgs:
        mid = m.get("message_id") if isinstance(m, dict) else None
        if mid is not None and str(mid) in have:
            continue
        if mid is not None:
            have.add(str(mid))
        merged.append(m)
    tmp = (f"{pending_path}.tmp-merge-{os.getpid()}-"
           f"{random.randint(0, 0xFFFFFF):06x}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, json.dumps({"msgs": merged + pend_msgs},
                                ensure_ascii=False).encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, pending_path)
    os.chmod(pending_path, 0o600)
    try:
        os.remove(processing_path)
    except OSError:
        pass
    print(len(merged))
    return 0


MEDIA_PRUNE_MAX_AGE_DAYS = 30  # align with QUOTE_CACHE_TTL: a quoted
# original expires from the cache after the same window
MEDIA_PRUNE_MAX_TOTAL_BYTES = 500 * 1024 * 1024


class _PruneAbort(Exception):
    """Prune must delete nothing: a reference source is corrupt, so
    the exempt set cannot be trusted (fail closed)."""


def _prune_reference_paths():
    """(absolute paths, basenames, invalid_count) exempt from pruning.

    Sources: live quote-cache entries (expired past QUOTE_CACHE_TTL
    no longer exempt; wrong-shaped entries are skipped and counted,
    never crash), the download-done queue, and the hook pending /
    processing queues (media_path and quoted_media_path). A corrupt
    reference file raises _PruneAbort — deleting on a guessed exempt
    set could remove a file a queued batch still points at.
    Basename exemption is narrowed: it only applies when the
    referenced path lives in MEDIA_DIR or no longer exists (moved),
    so a same-named file elsewhere cannot exempt media by accident."""
    paths = set()
    invalid = 0
    now = int(time.time())
    # Quote cache: missing is fine, corrupt aborts.
    try:
        with open(QUOTE_CACHE_FILE) as f:
            cache = json.load(f)
    except FileNotFoundError:
        cache = None
    except (OSError, ValueError):
        raise _PruneAbort("quote_cache_corrupt")
    if cache is not None:
        if not isinstance(cache, dict) \
                or not isinstance(cache.get("by_id", {}), dict):
            raise _PruneAbort("quote_cache_corrupt")
        for ent in cache.get("by_id", {}).values():
            if not isinstance(ent, dict):
                invalid += 1
                continue
            media_path = ent.get("media_path")
            if media_path is None:
                continue
            if not isinstance(media_path, str) or not media_path:
                invalid += 1
                continue
            at = ent.get("at")
            if at is not None:
                if isinstance(at, bool) or not isinstance(at, (int, float)):
                    invalid += 1
                    continue
                if now - at > QUOTE_CACHE_TTL:
                    continue  # expired reference: exemption released
            paths.add(os.path.abspath(media_path))
    # Download-done queue.
    try:
        with open(_dl_done_file()) as f:
            done_entries = json.load(f)
    except FileNotFoundError:
        done_entries = []
    except (OSError, ValueError):
        raise _PruneAbort("download_done_corrupt")
    if not isinstance(done_entries, list):
        raise _PruneAbort("download_done_corrupt")
    for ent in done_entries:
        if isinstance(ent, dict) and isinstance(ent.get("media_path"), str):
            paths.add(os.path.abspath(ent["media_path"]))
    # Hook queues: a batch still waiting/processing owns its media.
    state_dir = _hook_state_dir()
    for name in ("ilink-pending.json", "ilink-processing.json"):
        msgs, corrupt = _read_queue_file(os.path.join(state_dir, name))
        if corrupt:
            raise _PruneAbort("queue_corrupt")
        for m in msgs:
            if not isinstance(m, dict):
                continue
            for key in ("media_path", "quoted_media_path"):
                if isinstance(m.get(key), str) and m[key]:
                    paths.add(os.path.abspath(m[key]))
    media_dir = os.path.abspath(MEDIA_DIR)
    names = {os.path.basename(p) for p in paths
             if os.path.dirname(p) == media_dir or not os.path.exists(p)}
    return paths, names, invalid


def _quote_referenced_media_paths():
    """Back-compat wrapper: (paths, basenames), empty on abort."""
    try:
        paths, names, _invalid = _prune_reference_paths()
        return paths, names
    except _PruneAbort:
        return set(), set()


MEDIA_PRUNE_CAP_GRACE_SECS = 24 * 3600  # size-cap pass never deletes
# media younger than this: a just-downloaded file may not have been
# read or merged yet, however full the directory is.


def cmd_prune_media(max_age_days=MEDIA_PRUNE_MAX_AGE_DAYS,
                    max_total_bytes=MEDIA_PRUNE_MAX_TOTAL_BYTES,
                    dry_run=False):
    """Delete downloaded media older than max_age_days, then oldest-first
    down to max_total_bytes. Files still referenced by the quote cache,
    the download-done queue, or a queued batch are exempt from both
    passes; the size-cap pass also spares files younger than 24h and
    reports over_cap when it cannot get under the cap. Only regular
    files are considered (symlinks/directories count as skipped, and
    freed bytes are never a symlink target's size). A corrupt
    reference source aborts the whole prune (PRUNE_FAILED, exit 1,
    nothing deleted). Prints PRUNE_OK (or PRUNE_DRY_RUN)
    deleted=N freed=BYTES skipped=M invalid_refs=K over_cap=B."""
    if max_age_days < 0 or max_total_bytes < 0:
        print("usage: ilink.py prune-media [--max-age-days N>=1] "
              "[--max-total-mb N>=1] [--dry-run]", file=sys.stderr)
        return 2
    now = int(time.time())
    cutoff = now - max_age_days * 86400
    try:
        ref_paths, ref_names, invalid_refs = _prune_reference_paths()
    except _PruneAbort as e:
        print(f"PRUNE_FAILED:{e} — reference data is corrupt, "
              "nothing deleted")
        return 1
    try:
        names = os.listdir(MEDIA_DIR)
    except FileNotFoundError:
        print("PRUNE_OK deleted=0 freed=0 skipped=0 "
              f"invalid_refs={invalid_refs} over_cap=0")
        return 0
    files = []
    skipped = 0
    for name in names:
        path = os.path.join(MEDIA_DIR, name)
        try:
            st = os.lstat(path)
        except OSError:
            skipped += 1
            continue
        if not stat.S_ISREG(st.st_mode):
            skipped += 1  # symlink / directory / other: never touched
            continue
        files.append({"path": path, "mtime": int(st.st_mtime),
                      "size": st.st_size})

    def _exempt(f):
        return (os.path.abspath(f["path"]) in ref_paths
                or os.path.basename(f["path"]) in ref_names)

    def _try_remove(f):
        if dry_run:
            return True
        try:
            os.remove(f["path"])
        except OSError:
            return False
        return True

    deleted = 0
    freed = 0
    kept = []
    for f in files:
        if f["mtime"] < cutoff and not _exempt(f):
            if _try_remove(f):
                deleted += 1
                freed += f["size"]
            else:
                skipped += 1
                kept.append(f)
        else:
            kept.append(f)
    total = sum(f["size"] for f in kept)
    if total > max_total_bytes:
        for f in sorted(kept, key=lambda x: x["mtime"]):
            if total <= max_total_bytes:
                break
            if _exempt(f) or now - f["mtime"] < MEDIA_PRUNE_CAP_GRACE_SECS:
                continue
            if _try_remove(f):
                deleted += 1
                freed += f["size"]
                total -= f["size"]
            else:
                skipped += 1
    over_cap = max(0, total - max_total_bytes)
    print(f"{'PRUNE_DRY_RUN' if dry_run else 'PRUNE_OK'} "
          f"deleted={deleted} freed={freed} skipped={skipped} "
          f"invalid_refs={invalid_refs} over_cap={over_cap}")
    return 0

# --- Version check ----------------------------------------------------------
# A deployed bridge notifies its own owner when this project's own
# repo (jaml87/wechat-ilink-muse-bridge, maintained independently
# from the upstream it forked from — the hardened 1.3.2-r3-p6 line)
# publishes a new release. Release discipline: bump VERSION here
# BEFORE tagging the release — a forgotten bump makes every
# deployment report itself outdated forever, since the check
# compares this constant with the latest release tag.
VERSION = "2.0.0"
# iLink protocol channel version. The official protocol parses only
# the first three numeric segments as the openclaw-weixin plugin
# version and treats the rest as a suffix, so another host must put
# the plugin version first and its own version in the suffix:
# "3.0.1/wechat-bridge-2.0.0" declares plugin 3.0.1, bridge 2.0.0.
# bot_agent is the ASCII Name/Version observability identifier sent
# alongside it in base_info (logging/monitoring attribution only).
CHANNEL_VERSION = "3.0.1/wechat-bridge-2.0.0"
BOT_AGENT = "wechat-bridge/2.0.0"


def _client_version_header(channel_version=CHANNEL_VERSION):
    """iLink-App-ClientVersion value: the channel version's first
    three segments packed as 0x00MMNNPP, as a decimal string
    (3.0.1 -> 0x00030001 -> "196609"). Unparseable input packs as
    0.0.0 rather than raising: a header must never break a request."""
    m = re.match(r"^[vV]?(\d+)\.(\d+)\.(\d+)", str(channel_version or ""))
    if not m:
        return "0"
    major, minor, patch = (int(g) & 0xFF for g in m.groups())
    return str((major << 16) | (minor << 8) | patch)


def _app_headers():
    """The application headers every iLink request carries. QR-code
    status polling sends ONLY these (no AuthorizationType,
    Authorization or X-WECHAT-UIN)."""
    return {
        "iLink-App-Id": "bot",
        "iLink-App-ClientVersion": _client_version_header(),
    }


def _base_info():
    """base_info for authenticated bot POSTs: channel_version plus
    the bot_agent observability identifier."""
    return {"channel_version": CHANNEL_VERSION, "bot_agent": BOT_AGENT}


def _numeric_code(value):
    """An int protocol code, or None when the value is not one.
    Booleans and numeric strings are not codes (the protocol types
    ret/errcode/code as numbers); integral floats are accepted."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _is_session_pause(data):
    """True when a response carries the -14 session-pause code in
    ret, errcode or the legacy code field."""
    if not isinstance(data, dict):
        return False
    return any(_numeric_code(data.get(field)) == -14
               for field in ("ret", "errcode", "code"))


def _getupdates_failure(data):
    """(field, value) for a failed getUpdates response, else None.
    The official monitor checks non-zero ret OR errcode; the legacy
    code field is checked the same way. A present-but-non-numeric
    code is a malformed failure, never a silent success. Missing
    fields are fine (older responses carried none of them)."""
    if not isinstance(data, dict):
        return ("response", "not-an-object")
    for field in ("ret", "errcode", "code"):
        if field not in data or data[field] is None:
            continue
        value = _numeric_code(data[field])
        if value is None:
            return (field, "invalid")
        if value != 0:
            return (field, value)
    return None


def _getconfig_ok(data):
    """getConfig is accepted only on ret === 0 exactly: a missing,
    non-numeric or non-zero ret means the payload (typing ticket
    included) must not be trusted or cached."""
    return (isinstance(data, dict)
            and _numeric_code(data.get("ret")) == 0
            and "ret" in data)


VERSION_CHECK_URL = ("https://api.github.com/repos/jaml87/"
                     "wechat-ilink-muse-bridge/releases/latest")
RELEASES_PAGE_URL = ("https://github.com/jaml87/"
                     "wechat-ilink-muse-bridge/releases")
VERSION_NOTIFY_FILE = os.path.join(BRIDGE, "version_notify.json")


def _parse_version(s):
    """Parse a version string into a comparable key.

    Rules (tightened for v2.0.0):
    - non-strings and malformed strings are invalid and sort below
      every valid version (never raise);
    - an optional leading v/V and surrounding whitespace are fine;
    - missing segments pad to three ("1.2" == "1.2.0"); extra
      numeric segments count ("1.2.3.4" > "1.2.3", "1.2.3.0" ==
      "1.2.3");
    - a "-prerelease" suffix sorts below the same release
      ("2.0.0-beta" < "2.0.0"), with semver identifier ordering;
    - "+build" metadata is ignored for ordering.
    """
    invalid = (0, (), (0,))
    if not isinstance(s, str):
        return invalid
    text = s.strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    if not text:
        return invalid
    text = text.split("+", 1)[0]
    core, dash, prerelease = text.partition("-")
    segments = core.split(".")
    if not segments or any(not seg.isdigit() for seg in segments):
        return invalid
    parts = [int(seg) for seg in segments]
    while len(parts) < 3:
        parts.append(0)
    while len(parts) > 3 and parts[-1] == 0:
        parts.pop()
    if dash:
        identifiers = prerelease.split(".")
        if any(not re.fullmatch(r"[0-9A-Za-z-]+", ident or "")
               for ident in identifiers):
            return invalid
        pre_key = (0, tuple(
            (0, int(ident), "") if ident.isdigit() else (1, 0, ident)
            for ident in identifiers))
    else:
        pre_key = (1,)
    return (1, tuple(parts), pre_key)


def _is_valid_version(s):
    """True when s parses as a version under _parse_version's rules."""
    return _parse_version(s)[0] == 1


def _compare_versions(a, b):
    """-1 if a<b, 0 if equal, 1 if a>b. Invalid versions sort below
    valid ones; two invalid versions compare equal."""
    pa, pb = _parse_version(a), _parse_version(b)
    return (pa > pb) - (pa < pb)


def _fetch_latest_release():
    """Return the latest release dict (tag_name, name, body, html_url)
    from this project's own repo, {} when the repo has no release
    yet (GitHub answers 404), or None on any other failure (never
    raises: a background check must not crash the caller)."""
    try:
        req = urllib.request.Request(
            VERSION_CHECK_URL,
            headers={"User-Agent": "wechat-ilink-muse-bridge"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data, complete = _read_capped(resp, GITHUB_MAX_BYTES)
            if not complete:
                return None
            parsed = json.loads(data.decode())
        return parsed if isinstance(parsed, dict) else None
    except urllib.error.HTTPError as e:
        return {} if e.code == 404 else None
    except Exception:
        return None


def _update_notify_text(tag, rel):
    """Notification text for a new release: version, a short excerpt of
    the release notes (mechanical truncation to 800 chars, not a
    curated summary), the release page link, and the manual-upgrade
    instruction (remote in-chat installation stays disabled)."""
    body = rel.get("body") if isinstance(rel, dict) else None
    body = body.strip() if isinstance(body, str) else ""
    excerpt = body[:800]
    if len(body) > 800:
        excerpt += "……"
    lines = [f"微信桥有新版了：{tag}（当前 {VERSION}）。"]
    if excerpt:
        lines.append(f"【更新内容】{excerpt}")
    else:
        lines.append("【更新内容】（本次无更新说明）")
    url = rel.get("html_url") if isinstance(rel, dict) else None
    if not (isinstance(url, str)
            and url.startswith(RELEASES_PAGE_URL + "/")):
        url = f"{RELEASES_PAGE_URL}/tag/{tag}"
    lines.append(f"详情：{url}")
    lines.append("已禁用微信内远程安装更新：请勿回复「安装更新」。如需升级，请在主聊天里确认后手动部署，并核对 SHA-256。")
    return "\n".join(lines)


def _load_version_notify():
    """Load version_notify.json: {"subscribed": [owner_ids],
    "notified": {owner_id: tag}}. Missing or corrupt reads as empty.
    NOTE: the pre-subscription shape {"last_notified_tag": ...} is
    deliberately ignored — subscriptions are opt-in from scratch, so
    every owner gets at most one notice per tag after subscribing."""
    try:
        with open(VERSION_NOTIFY_FILE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _atomic_write(path, writer, mode=0o600):
    """Atomically replace path with writer(f) output.

    The tmp name carries pid + thread id: two writers used to share
    one fixed "<target>.tmp" name, so one's half-written tmp could be
    renamed over the other's finished write, or vanish under it and
    break os.replace with FileNotFoundError. Pid alone is not enough
    — threads of one process share a pid and still collide (caught by
    the concurrent-write regression test). With a unique tmp name
    each replace is still atomic, and the worst case degrades to
    last-writer-wins (acceptable for these state files) instead of a
    torn or missing file. mode=None skips chmod (for files that
    deliberately keep the default mode)."""
    tmp = f"{path}.tmp-{os.getpid()}-{threading.get_ident()}"
    with open(tmp, "w") as f:
        writer(f)
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def _json_file_readable(path):
    """True when the file is missing (fresh deploy) or parses as JSON.
    A present-but-unparseable file is corrupt: read-modify-write
    callers must NOT save over it, or the merge would silently
    destroy the original contents. Same principle as upstream
    2.4.10's pairing fix (never write back on a corrupt read) and
    the send ledger's LedgerCorrupt fail-closed rule — applied here
    to the state files whose loaders degrade to empty instead of
    raising (session, contacts, seen ids, unknown senders). Callers
    skip the save and leave the file in place for operator
    inspection; the load already warned on stderr."""
    if not os.path.exists(path):
        return True
    try:
        with open(path) as f:
            json.load(f)
        return True
    except (OSError, ValueError):
        return False


def _save_version_notify(state):
    try:
        _atomic_write(VERSION_NOTIFY_FILE, lambda f: json.dump(state, f))
    except Exception:
        pass


SUBSCRIBE_ASK_FILE = os.path.join(BRIDGE, "subscribe_ask.json")
SUBSCRIBE_ASK_TTL = 86400


def _write_subscribe_ask(owner_id):
    """Open the subscribe-question window after the welcome is
    delivered. Best-effort: a failed write just means the worker has
    no window to interpret a bare 'yes' against."""
    try:
        _save_json_atomic(SUBSCRIBE_ASK_FILE,
                          {"owner_id": owner_id,
                           "asked_at": int(time.time())})
    except Exception:
        pass


def _clear_subscribe_ask():
    try:
        os.remove(SUBSCRIBE_ASK_FILE)
    except OSError:
        pass


def cmd_subscribe(owner_id):
    """Opt an owner into release reminders. Idempotent, and clears any
    pending subscribe question (the decision has been made)."""
    if _validate_recipient(owner_id):
        print("RECIPIENT_NOT_OWNER: refusing subscribe")
        return 1
    state = _load_version_notify()
    subscribed = state.get("subscribed") or []
    if owner_id not in subscribed:
        subscribed.append(owner_id)
    state["subscribed"] = subscribed
    _save_version_notify(state)
    _clear_subscribe_ask()
    print(f"SUBSCRIBED:{owner_id}")
    return 0


def cmd_unsubscribe(owner_id):
    """Opt an owner out of release reminders. Idempotent, and clears
    any pending subscribe question."""
    state = _load_version_notify()
    state["subscribed"] = [o for o in (state.get("subscribed") or [])
                           if o != owner_id]
    _save_version_notify(state)
    _clear_subscribe_ask()
    print(f"UNSUBSCRIBED:{owner_id}")
    return 0


def cmd_version_check(notify=False):
    """Compare local VERSION with the latest release tag of this
    project's own repo (jaml87/wechat-ilink-muse-bridge — never the
    upstream fork parent). Prints UP_TO_DATE,
    UPDATE_AVAILABLE:<tag>, or VERSION_CHECK_FAILED. No release yet
    (404) and draft/prerelease payloads quietly report UP_TO_DATE;
    a malformed or non-string tag reports VERSION_CHECK_FAILED
    rather than guessing. With --notify and an update available,
    sends one proactive notification to each SUBSCRIBED owner who
    has a cached context_token and was not already notified for
    this tag. Unsubscribed owners are never notified. A failed
    send is not recorded, so the next check retries it (an offline
    bot's notice is deferred, not lost). With --notify, the message
    also carries a release-notes excerpt, and a successful send
    writes an update_offer marker (tag, owners, time) that the
    worker uses to recognize an affirmative reply as 'install it'."""
    rel = _fetch_latest_release()
    if rel == {}:
        print("UP_TO_DATE")
        return 0
    tag = (rel or {}).get("tag_name")
    if not _is_valid_version(tag):
        print("VERSION_CHECK_FAILED")
        return 1
    if rel.get("draft") or rel.get("prerelease"):
        print("UP_TO_DATE")
        return 0
    if _compare_versions(VERSION, tag) >= 0:
        print("UP_TO_DATE")
        return 0
    print(f"UPDATE_AVAILABLE:{tag}")
    if not notify:
        return 0
    return _version_notify_locked(tag, rel)


VERSION_NOTIFY_LOCK_FILE = os.path.join(BRIDGE, "version_notify.lock")


def _do_version_notify(tag, rel):
    """Send one proactive update notice to each subscribed owner not
    yet notified for this tag. Callers must hold the version-notify
    lock across this call (see _version_notify_locked): the
    load → send → save sequence is only once-per-owner-per-tag when
    two concurrent runs cannot both observe the same pending set."""
    state = _load_version_notify()
    subscribed = state.get("subscribed") or []
    notified = state.get("notified") or {}
    if not subscribed:
        print("NO_SUBSCRIBERS")
        return 0  # nobody to notify: quiet success, not a cron failure
    pending = [o for o in subscribed if notified.get(o) != tag]
    if not pending:
        return 0  # everyone already notified for this tag: quiet success
    contacts = load_contacts()
    reachable = [o for o in pending
                 if (contacts.get(o) or {}).get("context_token")]
    if not reachable:
        print("NO_CONTEXT_TOKEN")
        return 1
    sent_any = False
    last_code = 0
    sent_owners = []
    text = _update_notify_text(tag, rel)
    for owner in reachable:
        code = cmd_proactive(owner, text)
        if code == 0:
            notified[owner] = tag
            sent_any = True
            sent_owners.append(owner)
        else:
            last_code = code
    state["subscribed"] = subscribed
    state["notified"] = notified
    state["checked_at"] = int(time.time())
    _save_version_notify(state)
    if sent_any:
        _write_update_offer(tag, sent_owners)
    if not sent_any:
        return last_code or 1
    return 0


def _version_notify_locked(tag, rel):
    """Run _do_version_notify under an inter-process flock so two
    concurrent version-check runs cannot double-send. Falls back to
    unlocked on platforms without fcntl (same policy as the quote
    cache lock)."""
    fd = None
    if fcntl is not None:
        try:
            fd = os.open(VERSION_NOTIFY_LOCK_FILE,
                         os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except Exception:
            fd = None
    try:
        return _do_version_notify(tag, rel)
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


UPDATE_OFFER_FILE = os.path.join(BRIDGE, "update_offer.json")
UPDATE_OFFER_TTL = 86400


def _write_update_offer(tag, owners):
    """Record that these owners were offered this tag, so the worker
    can recognize a fresh affirmative reply as 'install it'.
    Best-effort: a failed write just means no recognition window."""
    try:
        _save_json_atomic(UPDATE_OFFER_FILE,
                          {"tag": tag, "owners": list(owners),
                           "offered_at": int(time.time())})
    except Exception:
        pass


def _clear_update_offer():
    try:
        os.remove(UPDATE_OFFER_FILE)
    except OSError:
        pass


# --- Self-update --------------------------------------------------------------
# update-to installs a RELEASE tag (never main, never an arbitrary URL):
# ilink.py always; hook scripts when --hook-dir names the deployed hook
# directory and the release changed them; AGENTS.md is NEVER applied
# automatically — a changed contract is downloaded to
# BRIDGE/AGENTS.md.new for manual sync, and the post-update message must
# say so (see the worker contract in AGENTS.md). Two phases: download +
# verify everything first, then swap everything (backups kept as
# .bak-<tag>). Any verification failure replaces nothing. State files
# (session, owner, contacts, ledgers, caches) are never touched.
# A deployment's local BRIDGE override is preserved across the swap
# (the release file always carries the repo default); see
# _preserve_bridge.
UPDATE_RAW_BASE = ("https://raw.githubusercontent.com/jaml87/"
                   "wechat-ilink-muse-bridge")
UPDATE_COMPARE_URL = ("https://api.github.com/repos/jaml87/"
                      "wechat-ilink-muse-bridge/compare")
UPDATE_RELEASE_URL = ("https://api.github.com/repos/jaml87/"
                      "wechat-ilink-muse-bridge/releases/tags")


def _release_ilink_sha256(head):
    """Return the ilink.py sha256 published in the release notes for
    <head>, or None when the notes carry none. The notes are the only
    channel: the compare API lists changed files but no hashes. Only
    a line like 'ilink.py sha256: <64 hex>' counts; anything else
    means 'no hash published' (warn, don't fail)."""
    rel = _github_get_json(f"{UPDATE_RELEASE_URL}/{head}")
    body = (rel or {}).get("body") or ""
    m = re.search(r"ilink\.py\s+sha256:\s*([0-9a-fA-F]{64})", body)
    if m:
        return m.group(1).lower()
    return None
HOOK_SCRIPT_FILES = ("ilink-watch.sh", "ilink-warm-wait.sh")
# Watchdog default: the hook runs every ~5s, so a heartbeat older than
# 30 minutes means ~360 missed runs — a near-zero false-positive
# signal, checked by a 15-minute cron.
WATCHDOG_MAX_AGE_MINS = 30


def _github_get_json(url):
    """GET a GitHub URL and parse JSON, or None on any failure."""
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "wechat-ilink-muse-bridge"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data, complete = _read_capped(resp, GITHUB_MAX_BYTES)
            if not complete:
                return None
            return json.loads(data.decode())
    except Exception:
        return None


def _github_get_text(url):
    """GET a URL as text, or None on any failure."""
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "wechat-ilink-muse-bridge"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data, complete = _read_capped(resp, GITHUB_MAX_BYTES)
            if not complete:
                return None
            return data.decode("utf-8")
    except Exception:
        return None


def _extract_version(source):
    """VERSION = "..." from ilink.py source, or None."""
    m = re.search(r"^VERSION\s*=\s*\"([^\"]+)\"", source, re.MULTILINE)
    return m.group(1) if m else None


def _verify_python_source(source):
    """Compile check only (no execution). Returns error string or None."""
    try:
        compile(source, "<downloaded>", "exec")
    except Exception as e:
        return str(e)
    return None


def _verify_shell_source(source):
    """bash -n check via a temp file. Returns error string or None."""
    import subprocess
    import tempfile
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".sh",
                                         delete=False) as f:
            f.write(source)
            tmp = f.name
        try:
            r = subprocess.run(["bash", "-n", tmp],
                               capture_output=True, timeout=30)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        if r.returncode != 0:
            return (r.stderr.decode("utf-8", "replace").strip()
                    or "bash -n failed")
    except Exception as e:
        return str(e)
    return None


def _bridge_block(source):
    """Top-level BRIDGE assignment in <source> as (start, end, text),
    start/end 1-based line numbers (end exclusive), or None when the
    source has no such assignment or does not parse. Found with ast
    so both the single-line production override and the repo's
    multi-line default are extracted exactly."""
    import ast
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "BRIDGE":
                    lines = source.splitlines(keepends=True)
                    start = node.lineno
                    end = (node.end_lineno or node.lineno) + 1
                    return (start, end,
                            "".join(lines[start - 1:end - 1]))
    return None


def _preserve_bridge(old_source, new_source):
    """Return (content, preserved): <new_source> with its BRIDGE
    assignment replaced by the old file's, when the old file carries
    a BRIDGE assignment that differs from the new file's. A missing
    or unparseable BRIDGE in either file, or identical blocks, means
    'nothing to preserve' — the new file installs as-is. This keeps
    a deployment's local BRIDGE override (e.g. a production path
    that differs from the repo default) across updates; without it
    update-to would silently install the repo default and the bridge
    would look for its session in the wrong directory. A deployment
    that never customized BRIDGE is unaffected. (If the repo itself
    ever changes its BRIDGE default, a deployment keeps its old
    value until the operator edits it — still a working BRIDGE.)"""
    old = _bridge_block(old_source)
    new = _bridge_block(new_source)
    if old is None or new is None:
        return new_source, False
    if old[2] == new[2]:
        return new_source, False
    old_text = old[2]
    if not old_text.endswith("\n"):
        old_text += "\n"
    lines = new_source.splitlines(keepends=True)
    start, end = new[0], new[1]
    return ("".join(lines[:start - 1]) + old_text
            + "".join(lines[end - 1:])), True


def _copy_file(src, dst):
    with open(src, "rb") as f_in, open(dst, "wb") as f_out:
        f_out.write(f_in.read())


def cmd_update_to(tag, hook_dir=None, script_path=None):
    """Install release <tag>. Prints UPDATE_OK:<tag> plus per-file
    lines, or UPDATE_FAILED:<reason> (with ROLLED_BACK when a post-swap
    failure restored the backups). UP_TO_DATE when already on the tag;
    refuses older tags (never downgrade) and tags with '/' or '..'.
    script_path defaults to the running script file (tests pass a temp
    path so the repo file is never touched)."""
    # Remote self-modification is opt-in only. Normal Muse deployments use
    # the reviewed, locally supplied bundle and must not replace it from chat.
    if os.environ.get("ILINK_ENABLE_REMOTE_UPDATES") != "1":
        print("UPDATE_DISABLED: remote updates are disabled; install a reviewed bundle")
        return 1
    tag = tag.strip() if isinstance(tag, str) else ""
    if not tag or "/" in tag or ".." in tag or not _is_valid_version(tag):
        print("UPDATE_FAILED:bad_tag")
        return 1
    cmp = _compare_versions(VERSION, tag)
    if cmp >= 0:
        if cmp == 0:
            print("UP_TO_DATE")
            return 0
        print("UPDATE_FAILED:not_newer")
        return 1
    if script_path is None:
        script_path = os.path.abspath(__file__)
    head = tag if tag[:1] in ("v", "V") else "v" + tag
    base = VERSION if VERSION[:1] in ("v", "V") else "v" + VERSION
    compare = _github_get_json(f"{UPDATE_COMPARE_URL}/{base}...{head}")
    changed = set()
    compare_ok = False
    if isinstance(compare, dict) and isinstance(compare.get("files"), list):
        compare_ok = True
        for f in compare["files"]:
            name = f.get("filename")
            if name:
                changed.add(name)
    # Phase 1: download + verify everything.
    plan = []  # (kind, target_path, content)
    src = _github_get_text(f"{UPDATE_RAW_BASE}/{head}/ilink.py")
    if src is None:
        print("UPDATE_FAILED:download")
        return 1
    err = _verify_python_source(src)
    if err:
        print(f"UPDATE_FAILED:verify:ilink.py:{err[:200]}")
        return 1
    file_version = _extract_version(src)
    if file_version is None or _compare_versions(file_version, tag) != 0:
        # Also enforces release discipline: a tag whose ilink.py was
        # not bumped to the tag refuses to install.
        print("UPDATE_FAILED:verify:version_mismatch")
        return 1
    published_hash = _release_ilink_sha256(head)
    if not published_hash:
        print("UPDATE_FAILED:verify:missing_sha256")
        return 1
    import hashlib
    actual_hash = hashlib.sha256(src.encode("utf-8")).hexdigest()
    if actual_hash != published_hash:
        print("UPDATE_FAILED:verify:hash_mismatch")
        return 1
    # Preserve a deployment's local BRIDGE override (see
    # _preserve_bridge): the release file always carries the repo
    # default, and installing it verbatim would move the bridge's
    # data directory. The hash above was checked on the pristine
    # download, so re-verify the spliced source before planning it.
    preserved_bridge = False
    try:
        with open(script_path) as f:
            old_src = f.read()
    except OSError:
        old_src = None
    if old_src is not None:
        src, preserved_bridge = _preserve_bridge(old_src, src)
        if preserved_bridge:
            err = _verify_python_source(src)
            if err:
                print(f"UPDATE_FAILED:verify:ilink.py:{err[:200]}")
                return 1
    plan.append(("ilink.py", script_path, src))
    script_lines = []
    if hook_dir and not compare_ok:
        script_lines.append("SKIPPED:hook-scripts:compare-unavailable")
    elif hook_dir:
        for name in HOOK_SCRIPT_FILES:
            target = os.path.join(hook_dir, name)
            repo_path = f"examples/muse-hook/{name}"
            if repo_path not in changed:
                script_lines.append(f"SKIPPED:{name}:unchanged")
                continue
            if not os.path.isfile(target):
                script_lines.append(f"SKIPPED:{name}:missing")
                continue
            content = _github_get_text(
                f"{UPDATE_RAW_BASE}/{head}/{repo_path}")
            if content is None:
                print("UPDATE_FAILED:download")
                return 1
            err = _verify_shell_source(content)
            if err:
                print(f"UPDATE_FAILED:verify:{name}:{err[:200]}")
                return 1
            plan.append((name, target, content))
    elif compare_ok and any(f"examples/muse-hook/{n}" in changed
                            for n in HOOK_SCRIPT_FILES):
        script_lines.append("SKIPPED:hook-scripts:no-hook-dir")
    contract_line = None
    if compare_ok and "AGENTS.md" in changed:
        content = _github_get_text(f"{UPDATE_RAW_BASE}/{head}/AGENTS.md")
        if content:
            plan.append(("AGENTS.md.new",
                         os.path.join(BRIDGE, "AGENTS.md.new"), content))
            contract_line = "CONTRACT:AGENTS.md.new"
        else:
            # Loud but non-fatal: the contract changed but its new
            # text could not be fetched (a transient failure must not
            # block an otherwise good update), yet the worker must
            # not walk away believing the contract is unchanged.
            print("WARNING: AGENTS.md changed in this release but its "
                  "download failed; contract NOT updated — sync "
                  "AGENTS.md manually", file=sys.stderr, flush=True)
            contract_line = "CONTRACT:AGENTS.md:download-failed"
    # Phase 2: backup + atomic swap, then re-verify from disk.
    backed = []  # (target, backup_path or None)
    try:
        for kind, target, content in plan:
            backup = None
            if os.path.exists(target):
                backup = target + f".bak-{head}"
                _copy_file(target, backup)
            backed.append((target, backup))
            tmp = target + f".tmp-update-{os.getpid()}"
            try:
                mode = os.stat(target).st_mode & 0o777
            except OSError:
                mode = 0o644
            with open(tmp, "w") as f:
                f.write(content)
            os.chmod(tmp, mode)
            os.replace(tmp, target)
        with open(script_path) as f:
            err = _verify_python_source(f.read())
        if err:
            raise RuntimeError(f"post-verify ilink.py: {err}")
        for kind, target, content in plan:
            if kind in HOOK_SCRIPT_FILES:
                with open(target) as f:
                    err = _verify_shell_source(f.read())
                if err:
                    raise RuntimeError(f"post-verify {kind}: {err}")
    except Exception as e:
        for target, backup in backed:
            try:
                if backup:
                    os.replace(backup, target)
                else:
                    os.remove(target)
            except OSError:
                pass
        print(f"UPDATE_FAILED:swap:{e}")
        print("ROLLED_BACK")
        return 1
    _clear_update_offer()
    print(f"UPDATE_OK:{head}")
    for kind, target, content in plan:
        if kind == "AGENTS.md.new":
            continue
        print(f"UPDATED:{kind}")
    if preserved_bridge:
        print("PRESERVED:BRIDGE")
    for line in script_lines:
        print(line)
    if contract_line:
        print(contract_line)
    if not compare_ok:
        print("COMPARE:unavailable")
    return 0


def load_contacts():
    if os.path.exists(CONTACTS_FILE):
        try:
            with open(CONTACTS_FILE) as f:
                data = json.load(f)
        except Exception as e:
            # Corrupt cache must not crash the whole command: warn on
            # stderr (poll's stdout is machine-readable JSON) and fall
            # back to an empty cache; the next poll rebuilds it.
            print(f"WARNING: corrupt contacts file {CONTACTS_FILE}: {e}; "
                  "treating as empty", file=sys.stderr, flush=True)
            return {}
        return data if isinstance(data, dict) else {}
    return {}


def save_contacts(c):
    os.makedirs(BRIDGE, exist_ok=True)
    _atomic_write(CONTACTS_FILE, lambda f: json.dump(c, f))


# --- Quote cache ------------------------------------------------------------
# Why this exists: when the user quotes a message, the server's ref_msg
# carries only the quoted message's id (full quotes) or id plus a
# partial_text fragment (selective quotes) — never the original text.
# Restoring the original therefore needs a local id -> text cache.
# Sources: (1) poll records every inbound owner message and every bot
# message echoed back in getupdates; (2) send/proactive/media record
# their server message_id on confirmed success, so a reply is quotable
# even before the next poll echoes it back.
#
# Deliberately NOT fail-closed like the send ledger: a lost or corrupt
# cache only costs a future quote resolution (the worker sees the new
# text without its quoted original) — it can never cause a duplicate
# send — so a corrupt cache degrades to empty with a stderr warning
# instead of aborting poll or send.

def _load_quote_cache():
    """Return {"by_id": {...}, "by_svr": {...}}. Missing or corrupt
    files read as empty (see above for why this degrades instead of
    failing closed)."""
    try:
        with open(QUOTE_CACHE_FILE) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {"by_id": {}, "by_svr": {}}
    except (OSError, ValueError) as e:
        print(f"WARNING: corrupt quote cache {QUOTE_CACHE_FILE}: {e}; "
              f"treating as empty", file=sys.stderr, flush=True)
        return {"by_id": {}, "by_svr": {}}
    if not isinstance(data, dict):
        print(f"WARNING: quote cache {QUOTE_CACHE_FILE} is not an object; "
              f"treating as empty", file=sys.stderr, flush=True)
        return {"by_id": {}, "by_svr": {}}
    by_id = data.get("by_id") if isinstance(data.get("by_id"), dict) else {}
    by_svr = data.get("by_svr") if isinstance(data.get("by_svr"), dict) else {}
    return {"by_id": by_id, "by_svr": by_svr}


def _trim_quote_cache(cache):
    """Drop expired entries, then oldest-first down to the cap, then
    drop svr mappings that no longer point at a live entry."""
    now = int(time.time())
    by_id = cache["by_id"]
    for mid in [m for m, e in by_id.items()
                if now - int(e.get("at", 0) or 0) > QUOTE_CACHE_TTL]:
        del by_id[mid]
    if len(by_id) > QUOTE_CACHE_CAP:
        ordered = sorted(by_id.items(), key=lambda kv: kv[1].get("at", 0))
        for mid, _ in ordered[:len(by_id) - QUOTE_CACHE_CAP]:
            del by_id[mid]
    cache["by_svr"] = {s: m for s, m in cache["by_svr"].items()
                       if m in by_id}


def _save_quote_cache(cache):
    _trim_quote_cache(cache)
    _atomic_write(QUOTE_CACHE_FILE,
                  lambda f: json.dump(cache, f, ensure_ascii=False))


def _quote_cache_upsert(entries, svr_map=None):
    """Merge entries into the quote cache. Best-effort: never raises,
    so a cache failure cannot change a poll/send outcome. entries maps
    str(msg_id) -> {text, kind, from, at, media_path?}; svr_map maps
    str(svr_id) -> str(msg_id), learned when a ref carries both."""
    if not entries and not svr_map:
        return
    try:
        fd = None
        if fcntl is not None:
            try:
                fd = os.open(QUOTE_CACHE_LOCK_FILE,
                             os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except Exception:
                # Proceed unlocked: a lost cache entry is harmless, and
                # blocking poll/send on a lock would be worse.
                fd = None
        try:
            cache = _load_quote_cache()
            cache["by_id"].update(entries)
            if svr_map:
                cache["by_svr"].update(svr_map)
            _save_quote_cache(cache)
        finally:
            if fd is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
    except Exception as e:
        print(f"WARNING: quote cache upsert failed: {e}",
              file=sys.stderr, flush=True)


def _quote_media_descriptor(t, item):
    if t == 2:
        return "[图片]"
    if t == 4:
        name = (item.get("file_item") or {}).get("file_name", "")
        return f"[文件：{name}]" if name else "[文件]"
    if t == 5:
        return "[视频]"
    return ""


def _quote_resolve(loaded, pending_entries, pending_svr, ref_msg):
    """Resolve a raw ref_msg against the loaded cache plus entries cached
    earlier in this same poll batch. Returns (entry_or_None,
    fragment_or_None). Full quotes carry only the quoted msg_id;
    selective quotes also carry partial_text (start/end characters +
    md5). The captured start/end indices were both 0 and ambiguous, so
    matching uses the characters, not the indices — and the fragment is
    surfaced even on a cache miss, so a selective quote is at least
    partly readable without any cache hit."""
    if not isinstance(ref_msg, dict):
        return None, None
    ref_item = ref_msg.get("message_item") or {}
    target = ref_item.get("msg_id") or ref_msg.get("msg_id")
    if not target and ref_msg.get("svr_id"):
        svr = str(ref_msg["svr_id"])
        target = (pending_svr or {}).get(svr) or \
            (loaded.get("by_svr") or {}).get(svr)
    entry = None
    if target:
        entry = (pending_entries or {}).get(str(target)) or \
            (loaded.get("by_id") or {}).get(str(target))
    fragment = None
    partial = ref_msg.get("partial_text") or {}
    start, end = partial.get("start"), partial.get("end")
    if start or end:
        fragment = {"start": start, "end": end}
    return entry, fragment


# --- Inbound dedupe ---------------------------------------------------------
# getupdates occasionally redelivers the same message (e.g. a response lost
# after the cursor advanced). Processing one message_id twice means the
# user gets two replies. poll is the only inbound path, so filter here and
# both drivers (hook and daemon) are protected. An id is recorded as seen
# when poll returns it — the same semantics as the cursor advancing
# (delivered = returned by poll). Messages without a message_id cannot be
# deduped and pass through.
SEEN_CAP = 500  # keep the most recent 500 ids; older ones roll off

def load_seen():
    try:
        with open(SEEN_FILE) as f:
            ids = json.load(f)
        return ids if isinstance(ids, list) else []
    except Exception:
        return []


def save_seen(ids, keep=SEEN_CAP):
    """Persist seen ids, keeping at most `keep` (default SEEN_CAP).

    keep is max(SEEN_CAP, latest batch size) at the mark_seen call
    site: a single batch larger than the cap must not roll off its
    own early ids before the cursor is even written, or a failed
    cursor write followed by a redelivery would slip past the filter
    and duplicate replies."""
    os.makedirs(BRIDGE, exist_ok=True)
    _atomic_write(SEEN_FILE, lambda f: json.dump(ids[-keep:], f))


def filter_seen(raw_msgs):
    """Split raw msgs into (kept, new_ids) by message_id — READ ONLY.

    Ids are persisted by mark_seen() at commit time, after the caller
    has durably queued the batch. Recording them here would lose
    messages if the process died before queueing: the cursor would
    already be advanced and the id marked, so the server would never
    redeliver and a redelivery would be filtered out.
    """
    seen_set = set(load_seen())
    kept, new_ids = [], []
    for m in raw_msgs:
        mid = m.get("message_id")
        if mid is not None:
            mid = str(mid)
            if mid in seen_set:
                continue
            seen_set.add(mid)
            new_ids.append(mid)
        kept.append(m)
    return kept, new_ids


def mark_seen(ids):
    """Persist message ids as delivered (the commit step of polling)."""
    if not ids:
        return
    seen = load_seen()
    have = set(seen)
    merged = seen + [i for i in (str(x) for x in ids) if i not in have]
    if len(merged) != len(seen) and _json_file_readable(SEEN_FILE):
        # A corrupt seen file is left in place instead of being
        # overwritten with just this batch: wiping the dedupe history
        # could double-reply a redelivery.
        save_seen(merged, keep=max(SEEN_CAP, len(ids)))


def _owner_file_status():
    """(owner_ids, problem) from owner.json, shape-validated.

    A missing file is (empty, None) — not bound yet, deny everyone.
    A present-but-unparseable or wrong-shaped file is (empty,
    problem): fail closed AND say so (health warns), instead of the
    old behavior where valid-JSON-wrong-shape (a list, owner_ids as a
    string) raised inside poll and wedged the whole batch, owner
    messages included. owner_ids must be a list of non-empty string
    ids (ints are coerced, bools/dicts/lists are not ids); the legacy
    single owner_id is merged in. Any shape error empties the whole
    allowlist: a half-trusted allowlist is worse than none."""
    path = os.path.join(BRIDGE, "owner.json")
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return set(), None
    except Exception:
        return set(), "owner.json is corrupt (unparseable JSON)"
    if not isinstance(data, dict):
        return set(), "owner.json is not an object"
    ids = []
    raw_ids = data.get("owner_ids")
    if raw_ids is not None:
        if not isinstance(raw_ids, list):
            return set(), "owner.json owner_ids is not a list"
        for i in raw_ids:
            if isinstance(i, bool) or not isinstance(i, (str, int)) \
                    or not str(i):
                return set(), "owner.json owner_ids holds a non-id entry"
            ids.append(str(i))
    primary = data.get("owner_id")
    if primary is not None:
        if isinstance(primary, bool) \
                or not isinstance(primary, (str, int)) or not str(primary):
            return set(), "owner.json owner_id is not an id"
        ids.append(str(primary))
    return set(ids), None


def load_owner_ids():
    """The owner allowlist: owner.json's `owner_ids` (several accounts of
    the same human are fine), falling back to the legacy single
    `owner_id`. A missing/empty/corrupt/wrong-shaped owner.json yields
    an EMPTY set and poll then denies everyone — deny-by-default is
    deliberate: the bot holds the owner's memories and tools, so an
    unconfigured bridge must fail closed, not open. Never raises:
    shape problems are reported by health via _owner_file_status."""
    return _owner_file_status()[0]


UNKNOWN_SENDER_TTL = 30 * 86400  # pending/rejected entries older than
# this (by last_seen) are pruned on the next write/list, so the
# approval queue cannot accumulate strangers forever.


def _unknown_senders_path():
    return os.path.join(BRIDGE, "unknown_senders.json")


def _valid_unknown_entry(ent):
    """A usable approval-queue entry: dict with int timestamps/count.
    status, when present, is 'pending' or 'rejected'."""
    if not isinstance(ent, dict):
        return False
    for key in ("first_seen", "last_seen", "count"):
        v = ent.get(key)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            return False
    return ent.get("status", "pending") in ("pending", "rejected")


def _load_unknown_senders():
    """(book, problem, bad_entries): shape-validated approval queue.

    Missing file -> ({}, None, 0). Unparseable or non-object top
    level -> ({}, problem, 0) and callers must NOT write over it
    (the file stays for inspection). Individual wrong-shaped
    entries are counted in bad_entries and dropped from the returned
    book, so one hand-edited entry cannot wedge recording for
    everyone else; health reports the count until the next write
    cleans them out."""
    path = _unknown_senders_path()
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}, None, 0
    except Exception:
        return {}, "unknown_senders.json is corrupt (unparseable JSON)", 0
    if not isinstance(data, dict):
        return {}, "unknown_senders.json is not an object", 0
    book, bad = {}, 0
    for sender, ent in data.items():
        if _valid_unknown_entry(ent):
            book[str(sender)] = ent
        else:
            bad += 1
    return book, None, bad


def _prune_unknown_senders(book, now):
    """Drop entries not seen within UNKNOWN_SENDER_TTL. Returns book."""
    return {k: v for k, v in book.items()
            if now - v.get("last_seen", 0) <= UNKNOWN_SENDER_TTL}


def note_unknown_sender(from_id):
    """Record a sender the allowlist turned away, in unknown_senders.json.

    This is the approval queue: the deployer reads the ids here and adds
    their own extra accounts to owner.json by hand. Only ids and counts
    are kept — never message content. Capped at the 100 most recent
    senders so a flood cannot grow the file without bound, and entries
    expire after UNKNOWN_SENDER_TTL. A rejected sender stays rejected
    (health stops nagging) even if they message again. Never raises:
    recording a stranger must never wedge poll — a corrupt queue file
    is left in place and the record is simply skipped."""
    try:
        book, problem, _bad = _load_unknown_senders()
        if problem:
            return  # corrupt queue: preserve for inspection, skip record
        now = int(time.time())
        book = _prune_unknown_senders(book, now)
        ent = book.get(str(from_id)) or {"first_seen": now, "count": 0}
        ent["last_seen"] = now
        ent["count"] = ent.get("count", 0) + 1
        book[str(from_id)] = ent
        if len(book) > 100:
            book = dict(sorted(book.items(),
                               key=lambda kv: kv[1].get("last_seen", 0))[-100:])
        _atomic_write(_unknown_senders_path(),
                      lambda f: json.dump(book, f))
    except Exception:
        pass  # best-effort bookkeeping; poll must go on


def cmd_unknown_senders(action, sender_id=None):
    """Approval-queue CLI: `unknown-senders list|reject <id>`.

    list prints one line per entry (id, status, first/last seen,
    count) after pruning expired entries. reject marks an entry
    rejected so health stops reporting it as awaiting approval; the
    sender is still denied by poll exactly as before — this only
    manages the queue, it grants nothing. Approving stays a manual
    owner.json edit confirmed in the main chat (a CLI here could not
    tell the deployer from a prompt-injected worker anyway)."""
    book, problem, bad = _load_unknown_senders()
    if problem:
        print(f"UNKNOWN_SENDERS_CORRUPT:{problem}")
        return 1
    now = int(time.time())
    pruned = _prune_unknown_senders(book, now)
    if action == "list":
        if pruned != book or bad:
            try:
                _atomic_write(_unknown_senders_path(),
                              lambda f: json.dump(pruned, f))
            except Exception:
                pass
        if not pruned:
            print("UNKNOWN_SENDERS_EMPTY")
            return 0
        for sender in sorted(pruned,
                             key=lambda k: pruned[k].get("last_seen", 0)):
            ent = pruned[sender]
            print(f"{sender} status={ent.get('status', 'pending')} "
                  f"first_seen={ent.get('first_seen')} "
                  f"last_seen={ent.get('last_seen')} "
                  f"count={ent.get('count')}")
        return 0
    if action == "reject":
        if not sender_id or str(sender_id) not in pruned:
            print("UNKNOWN_SENDER_NOT_FOUND")
            return 1
        ent = pruned[str(sender_id)]
        ent["status"] = "rejected"
        ent["rejected_at"] = now
        _atomic_write(_unknown_senders_path(),
                      lambda f: json.dump(pruned, f))
        print(f"UNKNOWN_SENDER_REJECTED:{sender_id}")
        return 0
    print("usage: ilink.py unknown-senders list|reject <id>",
          file=sys.stderr)
    return 2


def _owner_baseline_path():
    return os.path.join(BRIDGE, "owner_baseline.json")


def _owner_set_hash(owner_ids):
    return hashlib.sha256(
        "\n".join(sorted(owner_ids)).encode("utf-8")).hexdigest()


def cmd_owner_baseline():
    """Record the current owner set as the health baseline.

    health compares the live owner set against this hash and warns
    when it changes (manual approval, hand edit, or something worse),
    so an owner-set change is never silent. Run this after any
    intentional owner.json change to acknowledge it. Only the hash
    is stored, never the ids themselves."""
    owners, problem = _owner_file_status()
    if problem:
        print(f"OWNER_BASELINE_FAILED:{problem}")
        return 1
    if not owners:
        print("OWNER_BASELINE_FAILED:no owners configured")
        return 1
    _atomic_write(_owner_baseline_path(),
                  lambda f: json.dump(
                      {"hash": _owner_set_hash(owners),
                       "count": len(owners),
                       "at": int(time.time())}, f))
    print(f"OWNER_BASELINE_OK:{len(owners)} owner(s)")
    return 0


# --- First-owner binding ----------------------------------------------------
# Binding is a dedicated setup command, NOT part of normal polling: regular
# poll stays deny-by-default forever. After QR login the deployer runs
# `ilink.py bind`, which opens ONE bounded window (default 600s) guarded
# by a one-time 6-digit challenge code relayed through the main chat:
# only the account that messages the code back becomes the owner and gets
# the four-part welcome below. If the window lapses, bind exits with
# BIND_TIMEOUT (exit 3) so the deploying agent can remind the human and run
# bind again — an unattended, indefinitely open binding mode would let a
# stranger seize a bridge whose owner file was lost.
BIND_DEFAULT_SECONDS = 600
WELCOME_MESSAGES = [
    "欢迎使用 WeChat iLink Muse Bridge！",
    "绑定成功，当前微信账号已设为 Owner。今后只有 Owner 以及你手动批准的账号可以与我聊天。",
    "现在可以直接给我发送消息了。",
    "顺便问一句：要不要订阅本项目的更新提醒？有新版时我会在微信上告诉你。回复「订阅」就开通，随时回「取消订阅」就能关。",
]


def _owner_path():
    return os.path.join(BRIDGE, "owner.json")


def _bind_state_path():
    return os.path.join(BRIDGE, "bind_state.json")


def _bind_lock_path():
    return os.path.join(BRIDGE, "bind.lock")


def _save_json_atomic(path, data):
    _atomic_write(path, lambda f: json.dump(data, f, ensure_ascii=False))


def save_owner(owner_id):
    _save_json_atomic(_owner_path(),
                      {"owner_id": owner_id, "owner_ids": [owner_id]})


def load_bind_state():
    try:
        with open(_bind_state_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_bind_state(state):
    _save_json_atomic(_bind_state_path(), state)


def clear_bind_state():
    try:
        os.remove(_bind_state_path())
    except FileNotFoundError:
        pass


def _bind_lock_token():
    return f"{os.getpid()}-{random.randint(0, 0xFFFFFFFF):08x}"


def _acquire_bind_lock():
    """Single-window lock: two bind commands must never race for the first
    sender. Returns (fd, token), or None when another window holds the
    lock. A lock older than 15 minutes is treated as stale ONLY when
    its owner pid is dead (or the lock file is unreadable) — a slow
    holder past 900s must not lose its window to a second bind. The
    token is verified on release, so a holder can never delete a lock
    it does not own."""
    path = _bind_lock_path()
    for _ in range(2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(path) > 900:
                    try:
                        with open(path) as f:
                            old = json.load(f)
                        pid = old.get("pid")
                    except Exception:
                        pid = None
                    alive = False
                    if pid:
                        try:
                            os.kill(pid, 0)
                            alive = True
                        except OSError:
                            alive = False
                    if not alive:
                        os.remove(path)
                        continue
            except FileNotFoundError:
                continue
            return None
        token = _bind_lock_token()
        os.write(fd, json.dumps(
            {"pid": os.getpid(), "token": token,
             "started_at": int(time.time())}).encode())
        return (fd, token)
    return None


def _release_bind_lock(lock):
    """Release a lock from _acquire_bind_lock: only remove the lock
    file when its token still matches (a stolen or replaced lock is
    left alone). Accepts the (fd, token) tuple, or a bare fd for
    backward compatibility (token check skipped)."""
    if isinstance(lock, tuple):
        fd, token = lock
    else:
        fd, token = lock, None
    try:
        os.close(fd)
    except Exception:
        pass
    try:
        if token is not None:
            with open(_bind_lock_path()) as f:
                current = json.load(f)
            if current.get("token") != token:
                return
        os.remove(_bind_lock_path())
    except (FileNotFoundError, ValueError, OSError):
        pass


def _send_welcome_segment(to_user_id, context_token, text, token, client_id):
    """Send one welcome bubble. Network failures retry once with the SAME
    client_id (same rule as cmd_send); application failures do not retry."""
    for attempt in (1, 2):
        try:
            data = _send_raw(to_user_id, context_token, text, token,
                             client_id=client_id)
        except Exception as e:
            if attempt == 1:
                time.sleep(1)
                continue
            print(f"BIND_SEND_ERROR:{e}", file=sys.stderr, flush=True)
            return False, None
        outcome = _classify_send_response(data, require_message_id=True)
        if outcome == "ok":
            return True, 0
        if outcome == "token_expired":
            return False, -14
        return False, _send_failure_code(data)
    return False, None


def _deliver_pending_welcome(token):
    """Send any unsent welcome bubbles for a claimed owner, then commit the
    binding batch. Progress is persisted after every bubble, so re-running
    bind after a crash resumes where it stopped instead of re-binding or
    re-sending from scratch."""
    state = load_bind_state()
    owner_id = state.get("owner_id")
    if not owner_id:
        print("BIND_STATE_INVALID")
        return 1
    ctx = state.get("context_token")
    if not ctx:
        print("BIND_NO_CONTEXT_TOKEN")
        return 1
    claim = str(state.get("claim_id") or state.get("claimed_at") or "bind")
    sent = int(state.get("welcome_sent") or 0)
    while sent < len(WELCOME_MESSAGES):
        client_id = f"muse-wechat-bind-{claim}-{sent}"
        ok, code = _send_welcome_segment(owner_id, ctx,
                                         WELCOME_MESSAGES[sent], token,
                                         client_id)
        if code == -14:
            print("TOKEN_EXPIRED")
            return 2
        if not ok:
            print(f"BIND_WELCOME_FAILED:{sent + 1}")
            return 1
        sent += 1
        state["welcome_sent"] = sent
        save_bind_state(state)
    commit = state.get("commit") or {}
    if commit.get("cursor") and _json_file_readable(SESSION_FILE):
        s = load_session()
        s["cursor"] = commit["cursor"]
        save_session(s)
    mark_seen(commit.get("ids") or [])
    # The welcome is fully delivered: open the 24h subscribe-question
    # window. The worker interprets an affirmative owner reply inside
    # the window as opting in (see the worker contract in AGENTS.md);
    # the marker is inert after expiry and is cleared by any
    # subscribe/unsubscribe decision.
    _write_subscribe_ask(owner_id)
    clear_bind_state()
    print(f"BIND_OK:{owner_id}")
    return 0


BIND_CHALLENGE_MAX_WRONG = 10  # wrong 6-digit codes before the window closes
BIND_DRIVER_HEARTBEAT_STALE_SECS = 120  # hook touches every run (~5s
# cadence + up to 35s long-poll hold); fresher than this = driver live


def _driver_heartbeat_fresh(now=None):
    """True when the hook driver's heartbeat is fresh: a running
    driver would consume the challenge-code message as an ordinary
    turned-away sender, so bind must refuse to open its window."""
    hb = os.path.join(_hook_state_dir(), "ilink-heartbeat")
    try:
        age = (now or time.time()) - os.path.getmtime(hb)
    except OSError:
        return False
    return age <= BIND_DRIVER_HEARTBEAT_STALE_SECS


def _preserve_corrupt_owner_file():
    """Rename a present-but-corrupt/wrong-shaped owner.json aside
    (0600) before bind writes a fresh one, so the damaged file stays
    available for inspection instead of being silently overwritten.
    Returns True when there is nothing to preserve or the rename
    succeeded; False when the rename failed (bind must abort)."""
    _owners, problem = _owner_file_status()
    if not problem:
        return True
    path = _owner_path()
    aside = f"{path}.corrupt-{int(time.time())}-{os.getpid()}"
    try:
        os.rename(path, aside)
        os.chmod(aside, 0o600)
    except OSError:
        return False
    print(f"BIND_OWNER_CORRUPT_PRESERVED:{os.path.basename(aside)}",
          flush=True)
    return True


def _bind_message_text(m):
    """Concatenated text items of one inbound message ('' if none)."""
    parts = []
    for item in m.get("item_list") or []:
        if isinstance(item, dict) and item.get("type") == 1:
            text = (item.get("text_item") or {}).get("text")
            if isinstance(text, str):
                parts.append(text)
    return "".join(parts).strip()


def cmd_bind(wait_secs=BIND_DEFAULT_SECONDS, challenge_code=None):
    """Open one owner-binding window and wait for the challenge code.

    The window generates a one-time 6-digit code (memory only, never
    persisted), printed as BIND_CHALLENGE:<code> for the deployer to
    relay to the human through the main chat. Only a sender who
    messages that exact code back over WeChat becomes the owner —
    proving they can see the main chat AND hold the WeChat account.
    Everyone else (including wrong-code senders) joins the approval
    queue and the window stays open; 10 wrong 6-digit codes close
    the window (run bind again for a fresh code). There is no bypass
    switch. Already-bound and welcome-resume paths are unchanged and
    need no code. challenge_code is a test-only injection point; the
    CLI never exposes it.

    Exit codes: 0 bound (or already bound), 1 error / welcome pending,
    2 token expired, 3 window timed out (remind the human, run again),
    4 another bind window is already open, 5 driver heartbeat fresh
    (stop the driver first), 6 challenge locked (too many wrong codes).
    """
    owners = load_owner_ids()
    if owners and not load_bind_state():
        primary = sorted(owners)[0]
        print(f"ALREADY_BOUND:{primary}")
        return 0
    lock = _acquire_bind_lock()
    if lock is None:
        print("BIND_IN_PROGRESS")
        return 4
    try:
        # Re-check under the lock: another window may have just finished.
        owners = load_owner_ids()
        state = load_bind_state()
        s = load_session()
        token = s.get("bot_token")
        if not token:
            print("NO_TOKEN")
            return 1
        if state and state.get("owner_id") in owners:
            return _deliver_pending_welcome(token)
        if owners:
            clear_bind_state()
            print(f"ALREADY_BOUND:{sorted(owners)[0]}")
            return 0
        if state:
            clear_bind_state()  # stale claim whose owner file is gone
        if _driver_heartbeat_fresh():
            print("BIND_DRIVER_ACTIVE: hook driver heartbeat is fresh; "
                  "stop the driver, wait for the heartbeat to go "
                  "stale, then run bind again", flush=True)
            return 5

        wait_secs = max(0, int(wait_secs))
        code = challenge_code or f"{secrets.randbelow(1000000):06d}"
        wrong = 0
        print(f"BIND_WAITING:{wait_secs}", flush=True)
        print(f"BIND_CHALLENGE:{code}", flush=True)
        deadline = time.time() + wait_secs
        buf = s.get("cursor", "")
        while time.time() < deadline:
            try:
                data = api("POST", "ilink/bot/getupdates",
                           {"get_updates_buf": buf,
                            "base_info": _base_info()},
                           token=token, timeout=40)
            except Exception as e:
                print(f"BIND_ERROR:{_single_line(e)}",
                      file=sys.stderr, flush=True)
                time.sleep(min(2, max(0, deadline - time.time())))
                continue
            if _is_session_pause(data):
                print("TOKEN_EXPIRED")
                return 2
            failure = _getupdates_failure(data)
            if failure:
                # Non-zero ret/errcode (not -14): a failed round, not
                # an empty one — never claim/commit from it; retry
                # inside the window like a network error.
                print(f"BIND_ERROR:getupdates {failure[0]}={failure[1]}",
                      file=sys.stderr, flush=True)
                time.sleep(min(2, max(0, deadline - time.time())))
                continue
            new_buf = data.get("get_updates_buf") or buf
            fresh, new_ids = filter_seen(data.get("msgs") or [])
            winner = None
            winner_ctx = None
            last_ctx = {}
            locked = False
            for m in fresh:
                if m.get("message_type") != 1:
                    continue
                sender = m.get("from_user_id")
                if not sender:
                    continue
                sender = str(sender)
                if m.get("context_token"):
                    last_ctx[sender] = m["context_token"]
                if winner is not None:
                    if sender != winner:
                        note_unknown_sender(sender)
                    continue
                text = _bind_message_text(m)
                if hmac.compare_digest(text, code):
                    winner = sender
                else:
                    # Not the code: approval queue, window stays open.
                    # Only a wrong 6-digit code burns an attempt — a
                    # plain "hi" (old habit) must not lock the human
                    # out, and a stranger spamming text cannot either.
                    note_unknown_sender(sender)
                    if re.fullmatch(r"\d{6}", text):
                        wrong += 1
                        if wrong >= BIND_CHALLENGE_MAX_WRONG:
                            locked = True
                            break
            if winner is not None:
                winner_ctx = last_ctx.get(winner)
            if winner is None:
                # Nothing claimable in this batch: commit it and keep
                # waiting, so the normal driver never replays it later.
                if new_buf != buf or new_ids:
                    if new_buf and _json_file_readable(SESSION_FILE):
                        s["cursor"] = new_buf
                        save_session(s)
                    mark_seen(new_ids)
                    buf = new_buf
                if locked:
                    print("BIND_CHALLENGE_LOCKED: too many wrong "
                          "codes; run bind again for a fresh code",
                          flush=True)
                    return 6
                continue
            if not _preserve_corrupt_owner_file():
                print("BIND_OWNER_CORRUPT_RENAME_FAILED: could not "
                      "preserve the damaged owner.json; not binding",
                      flush=True)
                return 1
            # Claim first, welcome second: once owner.json exists the
            # window is closed to everyone else, whatever happens next.
            save_owner(winner)
            if winner_ctx and _json_file_readable(CONTACTS_FILE):
                # A corrupt contacts file is left alone (the winner's
                # token refreshes on their next inbound message);
                # overwriting it would wipe every cached token.
                contacts = load_contacts()
                contacts[winner] = {"context_token": winner_ctx,
                                    "updated_at": int(time.time())}
                save_contacts(contacts)
            source_id = next(
                (str(m.get("message_id")) for m in fresh
                 if str(m.get("from_user_id")) == winner
                 and m.get("message_id") is not None),
                str(int(time.time())))
            save_bind_state({
                "owner_id": winner,
                "context_token": winner_ctx,
                "claim_id": source_id,
                "claimed_at": int(time.time()),
                "welcome_sent": 0,
                "commit": {"cursor": new_buf, "ids": new_ids},
            })
            return _deliver_pending_welcome(token)
        print("BIND_TIMEOUT")
        return 3
    finally:
        _release_bind_lock(lock)

def headers(token=None, app_only=False):
    """Request headers. Normal bot API calls carry the app headers
    plus AuthorizationType / X-WECHAT-UIN (and Authorization when a
    token is given; the get_bot_qrcode POST deliberately has none).
    app_only=True is the QR-code status poll: application headers
    only, no auth material of any kind."""
    if app_only:
        return _app_headers()
    uin = str(random.randint(0, 0xFFFFFFFF))
    h = {
        "Content-Type": "application/json",
        "AuthorizationType": "ilink_bot_token",
        "X-WECHAT-UIN": base64.b64encode(uin.encode()).decode(),
    }
    h.update(_app_headers())
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def api(method, path, body=None, token=None, timeout=40,
        app_only=False, base_url=None):
    # base_url is only ever a validated https://*.weixin.qq.com host
    # (the scaned_but_redirect polling host); _validate_wechat_url
    # below re-checks the full URL either way.
    url = f"{(base_url or BASE_URL).rstrip('/')}/{path.lstrip('/')}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(_validate_wechat_url(url), data=data,
                                 headers=headers(token, app_only=app_only),
                                 method=method)
    # Bearer-authenticated: redirects must stay on the SAME host (see
    # _WeChatRedirectHandler), not merely inside Tencent's allowlist.
    with _wechat_urlopen(req, timeout=timeout, same_host_redirect=True) as r:
        data, complete = _read_capped(r, API_MAX_BYTES)
        if not complete:
            raise ValueError("API response exceeded size cap or truncated")
        return json.loads(data.decode())


def load_session():
    if os.path.exists(SESSION_FILE):
        try:
            with open(SESSION_FILE) as f:
                data = json.load(f)
        except Exception as e:
            # Same rule as load_contacts: a corrupt session file degrades
            # to "not logged in" (the caller's NO_TOKEN path) instead of
            # crashing the command with a traceback.
            print(f"WARNING: corrupt session file {SESSION_FILE}: {e}; "
                  "treating as empty", file=sys.stderr, flush=True)
            return {}
        return data if isinstance(data, dict) else {}
    return {}


def save_session(s):
    os.makedirs(BRIDGE, exist_ok=True)
    _atomic_write(SESSION_FILE, lambda f: json.dump(s, f))


def _local_token_list():
    """Recent local bot tokens for get_bot_qrcode's local_token_list
    (protocol: at most 10, may be empty). This bridge stores one
    session, so the list is that token or empty. The values are
    credentials: they go in the request body only — never printed,
    logged, or included in any diagnostic."""
    token = load_session().get("bot_token")
    if isinstance(token, str) and token:
        return [token]
    return []


def _fetch_qrcode():
    """Fetch a fresh QR code: POST get_bot_qrcode?bot_type=3 with
    {"local_token_list": [...]} and no base_info / Authorization
    (the JSON POST headers still carry AuthorizationType and
    X-WECHAT-UIN). Returns the raw response."""
    return api("POST", "ilink/bot/get_bot_qrcode?bot_type=3",
               {"local_token_list": _local_token_list()})


def _print_qrcode(data):
    """Print a fetched QR code in cmd_qrcode's format. Returns the
    qrcode string, for the login loop's auto-refresh."""
    qrcode = data["qrcode"]
    img = data.get("qrcode_img_content", "")
    if not isinstance(img, str):
        img = ""
    if img.startswith("data:image/"):
        header, b64 = img.split(",", 1)
        m = re.search(r"data:image/(\w+)", header)
        ext = m.group(1) if m else "png"
        path = os.path.join(BRIDGE, f"qrcode.{ext}")
        os.makedirs(BRIDGE, exist_ok=True)
        with open(path, "wb") as f:
            f.write(base64.b64decode(b64))
        os.chmod(path, 0o600)
        print(f"QR_IMAGE:{path}")
    elif img.startswith("http"):
        try:
            _validate_wechat_url(img)
            print(f"QR_URL:{_single_line(img)}")
        except ValueError:
            print("QR_IMAGE_URL_REJECTED: non-allowlisted host", file=sys.stderr)
    print(f"QR_CODE:{_single_line(qrcode)}")
    return qrcode


def _remove_qrcode_images():
    """Remove temporary login QR images after authorization succeeds."""
    for name in os.listdir(BRIDGE):
        if name.startswith("qrcode.") and name.rsplit(".", 1)[-1].lower() in ("png", "jpg", "jpeg", "gif", "webp"):
            try:
                os.remove(os.path.join(BRIDGE, name))
            except OSError:
                pass

def cmd_qrcode():
    _print_qrcode(_fetch_qrcode())


def _save_login_session(st):
    s = load_session()
    s["bot_token"] = st["bot_token"]
    s["baseurl"] = st.get("baseurl", "")
    s["login_at"] = int(time.time())
    save_session(s)


def _validate_redirect_host(host):
    """Validate a scaned_but_redirect redirect_host. It must be a
    bare ilinkai-family host (ilinkai.weixin.qq.com or a numbered IDC
    sibling such as ilinkai2.weixin.qq.com — the redirect exists to
    move polling between iLink IDCs, so an arbitrary *.weixin.qq.com
    host is not acceptable here; no scheme, port, path, userinfo or
    query either — the polling URL is built as https://<host>/...),
    or None when it must not be followed."""
    if not isinstance(host, str):
        return None
    host = host.strip().lower().rstrip(".")
    if (not host or any(c in host for c in "/?#@: \t\r\n")
            or not re.fullmatch(r"ilinkai\d*\.weixin\.qq\.com", host)):
        return None
    try:
        _validate_wechat_url(f"https://{host}/")
    except ValueError:
        return None
    return host


def _read_verify_code(queued=None):
    """Obtain a numeric PIN for a need_verifycode challenge.

    Order: an explicitly queued code (--verify-code /
    ILINK_VERIFY_CODE, passed in by cmd_login), then an interactive
    terminal prompt, then one already-available stdin line (piped
    input). Returns the digit string, or None when no code can be
    obtained without blocking a non-interactive caller — cmd_login
    then exits 4 with instructions instead of polling forever.
    The code itself is never printed."""
    if queued:
        code = str(queued).strip()
        return code if code.isdigit() else None
    stdin = sys.stdin
    try:
        interactive = bool(stdin.isatty())
    except Exception:
        interactive = False
    if not interactive:
        # Piped stdin: read only when a line is already available.
        # A closed/empty pipe is EOF (no code); an open pipe with
        # nothing written must not block an agent-driven login.
        try:
            import select
            ready, _, _ = select.select([stdin], [], [], 0)
            if not ready:
                return None
        except Exception:
            pass  # no fileno (e.g. StringIO in tests): just read
    for _ in range(3 if interactive else 1):
        if interactive:
            print("VERIFY_CODE_REQUIRED: type the numeric code shown "
                  "in WeChat and press Enter", flush=True)
        try:
            code = stdin.readline().strip()
        except Exception:
            return None
        if code.isdigit():
            return code
        if code:
            print("VERIFY_CODE_INVALID: digits only", flush=True)
        if not interactive:
            return None
    return None


def _follow_login_redirect(redirect):
    """Follow one server-driven login redirect. Returns the parsed JSON
    dict, or {} when the follow fails or yields nothing parseable.
    Absolute URLs go direct but only to the exact login host
    ilinkai.weixin.qq.com (a login redirect has no business sending
    the deployer to any other host, Tencent-owned or not); relative
    paths go through api() against the same host."""
    try:
        if not isinstance(redirect, str) or not redirect:
            return {}
        if redirect.startswith("http"):
            from urllib.parse import urlsplit
            _validate_wechat_url(redirect)
            if (urlsplit(redirect).hostname or "").lower() != \
                    "ilinkai.weixin.qq.com":
                return {}
            req = urllib.request.Request(
                redirect, method="GET",
                headers=headers(app_only=True))
            with _wechat_urlopen(req, timeout=35,
                                 same_host_redirect=True) as resp:
                data, complete = _read_capped(resp, API_MAX_BYTES)
                if not complete:
                    return {}
                parsed = json.loads(data.decode())
                return parsed if isinstance(parsed, dict) else {}
        result = api("GET", redirect, timeout=35, app_only=True)
        return result if isinstance(result, dict) else {}
    except Exception:
        return {}


def cmd_login(qrcode, wait_secs=300, verify_code=None):
    """Wait for a QR scan to confirm, following the official
    get_qrcode_status state machine:

    - wait / scaned: keep polling (scaned also clears any PIN: the
      code was accepted, later polls must not resend it);
    - need_verifycode / confirmed_but_need_verifycode (any status
      containing "need_verifycode"): read the numeric PIN shown in
      WeChat and send it as verify_code on the NEXT poll only. The
      PIN comes from --verify-code / ILINK_VERIFY_CODE when given,
      else an interactive prompt / piped stdin line; when none can
      be obtained non-interactively, exit 4 with instructions
      instead of polling forever. A still-need_verifycode reply
      means the PIN was wrong: ask again;
    - verify_code_blocked / expired: clear the PIN and fetch a fresh
      QR code (shared cap of 3 refreshes, original deadline kept);
    - scaned_but_redirect: switch status polling to the returned
      redirect_host, but only after it passes the
      *.weixin.qq.com host validation;
    - binded_redirect: already bound — no new credential is issued;
      say so explicitly (exit 0 only when a local session already
      exists to proceed with, else 1);
    - confirmed: save the session.

    Legacy branches are kept for compatibility: binded (or a
    binded_redirect field) with a bot_token is a success, a
    redirect/redirect_url is followed once per round, and
    need_verify/verify_url challenges surface the URL and keep
    polling. Status polls send application headers only.

    Exit codes: 0 logged in (or already bound with a local
    session), 1 failed/timeout, 4 PIN required but unavailable."""
    from urllib.parse import quote
    deadline = time.time() + wait_secs
    refreshes = 0
    queued_pin = verify_code or os.environ.get("ILINK_VERIFY_CODE") or None
    pending_pin = None  # PIN to attach to the next status poll
    poll_base_url = None  # None = BASE_URL; set by scaned_but_redirect
    while time.time() < deadline:
        try:
            url = ("ilink/bot/get_qrcode_status?qrcode="
                   + quote(str(qrcode), safe=""))
            if pending_pin:
                url += "&verify_code=" + quote(pending_pin, safe="")
            st = api("GET", url, timeout=35, app_only=True,
                     base_url=poll_base_url)
        except Exception as e:
            # Type name only: the exception text could carry the
            # request URL, PIN included.
            print(f"STATUS_ERROR:{type(e).__name__}", flush=True)
            time.sleep(3)
            continue
        if not isinstance(st, dict):
            st = {}
        status = st.get("status")
        if not isinstance(status, str):
            status = None
        print(f"SCAN_STATUS:{_single_line(status)}", flush=True)
        submitted_pin = pending_pin
        pending_pin = None
        # PIN challenge first: confirmed_but_need_verifycode must
        # not save a session before the PIN is accepted.
        if ((status and "need_verifycode" in status)
                or st.get("need_verify_code") or status == "verify_code"):
            if st.get("verify_url"):
                _print_verify_url(st["verify_url"])
            print("VERIFY_CODE_REQUIRED: enter the numeric PIN shown "
                  "in WeChat", flush=True)
            pin = _read_verify_code(queued_pin)
            queued_pin = None
            if pin is None:
                print("LOGIN_FAILED:verify_code_required — WeChat is "
                      "asking for a numeric PIN; re-run login with "
                      "--verify-code <PIN> (or set ILINK_VERIFY_CODE), "
                      "or run it in a terminal to type the PIN",
                      flush=True)
                return 4
            pending_pin = pin
            continue
        if status == "confirmed":
            if not st.get("bot_token"):
                print("LOGIN_FAILED:confirmed_no_token")
                return 1
            _save_login_session(st)
            _remove_qrcode_images()
            print("LOGIN_OK")
            return 0
        if status == "binded_redirect":
            # Already bound: the server issues no new credential.
            # Never save a token from this response.
            _remove_qrcode_images()
            if load_session().get("bot_token"):
                print("LOGIN_ALREADY_BOUND:binded_redirect — this bot "
                      "is already bound and a local session exists; "
                      "no new credential was issued", flush=True)
                return 0
            print("LOGIN_ALREADY_BOUND:binded_redirect — this bot is "
                  "already bound and no new credential was issued; "
                  "there is no local session to proceed with",
                  flush=True)
            return 1
        if status == "binded" or st.get("binded_redirect"):
            if st.get("bot_token"):
                _save_login_session(st)
                _remove_qrcode_images()
                print("LOGIN_OK")
                return 0
            print("LOGIN_FAILED:binded_no_token")
            return 1
        if status == "scaned_but_redirect":
            host = _validate_redirect_host(st.get("redirect_host"))
            if host is None:
                print("LOGIN_FAILED:redirect_host_rejected — "
                      "redirect_host is not an ilinkai*.weixin.qq.com "
                      "host", flush=True)
                return 1
            poll_base_url = f"https://{host}"
            print(f"LOGIN_REDIRECT_HOST:{host}", flush=True)
            continue
        redirect = st.get("redirect") or st.get("redirect_url")
        if redirect:
            # Host/path only, never the query: a redirect URL may
            # carry credential material.
            shown = _single_line(str(redirect).split("?", 1)[0])
            print(f"LOGIN_REDIRECT:{shown}", flush=True)
            followed = _follow_login_redirect(redirect)
            if (isinstance(followed, dict)
                    and followed.get("status") == "confirmed"
                    and followed.get("bot_token")):
                _save_login_session(followed)
                _remove_qrcode_images()
                print("LOGIN_OK")
                return 0
            time.sleep(2)
            continue
        if status in ("need_verify", "verify") or st.get("verify_url"):
            if st.get("verify_url"):
                _print_verify_url(st["verify_url"])
            time.sleep(2)
            continue
        if status in ("expired", "verify_code_blocked"):
            if refreshes >= 3:
                print(f"LOGIN_FAILED:{_single_line(status)} — QR refresh limit "
                      "reached, start login again later", flush=True)
                return 1
            refreshes += 1
            queued_pin = None
            pending_pin = None
            poll_base_url = None
            try:
                data = _fetch_qrcode()
            except Exception as e:
                print(f"QR_REFRESH_ERROR:{type(e).__name__}", flush=True)
                return 1
            qrcode = _print_qrcode(data)
            # Keep the ORIGINAL deadline — refreshing the QR must
            # not silently stretch the wait. The loop exits on the
            # original deadline with LOGIN_TIMEOUT.
            continue
        if status == "canceled":
            print(f"LOGIN_FAILED:{_single_line(status)}")
            return 1
        # wait / scaned / anything unknown: keep polling. A scaned
        # reply after a PIN submission means the PIN was accepted;
        # pending_pin is already cleared, so it is not resent.
        _ = submitted_pin
        time.sleep(2)
    print("LOGIN_TIMEOUT")
    return 1


# --- Token stale backoff ------------------------------------------------------
# The official session-guard treats code -14 as "stale", not "expired":
# pause, retry with the same token, and only declare expiry if -14
# persists. Our previous behavior alerted "rescan now" on the first -14,
# so a transient server-side hiccup would have sent the owner to
# re-scan for nothing. Now a -14 inside the window reports TOKEN_STALE
# (the hook stays silent and keeps polling); only a -14 streak longer
# than the window reports TOKEN_EXPIRED. Any successful call clears the
# marker, so a self-healed token starts a fresh window next time.
TOKEN_STALE_FILE = os.path.join(BRIDGE, "token_stale.json")
TOKEN_STALE_WINDOW = 3600


def _note_token_stale():
    """Record a -14 sighting. Returns seconds since the first -14 in
    the current streak (0 on the first sighting)."""
    now = int(time.time())
    try:
        with open(TOKEN_STALE_FILE) as f:
            first = int(json.load(f).get("first_seen", now))
    except Exception:
        first = now
    try:
        _atomic_write(TOKEN_STALE_FILE,
                      lambda f: json.dump({"first_seen": first}, f))
    except Exception:
        pass
    return now - first


def _clear_token_stale():
    """Drop the stale marker: a successful call proves the token is
    healthy again."""
    try:
        os.remove(TOKEN_STALE_FILE)
    except OSError:
        pass


def _report_token_status():
    """Map a -14 to its report: TOKEN_STALE (exit 3) inside the backoff
    window, TOKEN_EXPIRED (exit 2) once the window elapsed. Prints the
    marker and returns the exit code."""
    if _note_token_stale() < TOKEN_STALE_WINDOW:
        print("TOKEN_STALE")
        return 3
    _clear_token_stale()
    print("TOKEN_EXPIRED")
    return 2


def cmd_poll():
    s = load_session()
    token = s.get("bot_token")
    if not token:
        print("NO_TOKEN")
        return 1
    buf = s.get("cursor", "")
    try:
        data = api("POST", "ilink/bot/getupdates",
                   {"get_updates_buf": buf, "base_info": _base_info()},
                   token=token, timeout=40)
    except Exception as e:
        print(f"POLL_ERROR:{e}")
        return 1
    if _is_session_pause(data):
        # ret / errcode / legacy code -14: session pause. Inside the
        # backoff window this is TOKEN_STALE (hook stays silent and
        # keeps polling); only a streak past the window expires.
        return _report_token_status()
    failure = _getupdates_failure(data)
    if failure:
        # Other non-zero ret/errcode: a failed round. Report it as
        # POLL_ERROR so the hook's poll-failing backoff/alert loop
        # handles retries; never process msgs or advance the cursor
        # from a failed response, and never clear the stale marker.
        print(f"POLL_ERROR:getupdates {failure[0]}={failure[1]}")
        return 1
    _clear_token_stale()
    new_buf = data.get("get_updates_buf") or buf
    fresh, new_ids = filter_seen(data.get("msgs") or [])
    try:
        _dl_respawn_stale()
    except Exception:
        pass  # retry bookkeeping must never break polling
    owners = load_owner_ids()
    filtered_senders = []
    msgs = []
    contacts = load_contacts()
    contacts_dirty = False  # L1: only write contacts when this round changed them
    quote_cache = None  # L2: lazy — loaded on the first ref_msg, not every round
    pending_entries = {}
    pending_svr = {}
    echo_ids = set()  # bot message_ids echoed back this round (delivery confirmations)
    for m in fresh:
        _diag_inbound(m)
        if m.get("message_type") == 2:
            # The bot's own words echoed back: cache only, never queue.
            # No media download here: a descriptor is enough for a
            # future quote lookup, and the send path already records
            # the full text of bot messages it sent.
            parts = []
            kinds = []
            for item in m.get("item_list") or []:
                t = item.get("type") or 0
                if t == 1:
                    tx = (item.get("text_item") or {}).get("text", "")
                    if tx:
                        parts.append(tx)
                        kinds.append("text")
                elif t in (2, 4, 5):
                    parts.append(_quote_media_descriptor(t, item))
                    kinds.append(ITEM_TYPE_NAMES.get(t, "text"))
            if parts and m.get("message_id"):
                pending_entries[str(m["message_id"])] = {
                    "text": "\n".join(parts), "kind": kinds[0],
                    "from": "bot", "at": int(time.time())}
            if m.get("message_id"):
                # Echo of a message this bot sent: the delivery
                # confirmation signal (issue #8, item 3). The id alone
                # confirms it, even when the item list is empty.
                echo_ids.add(str(m["message_id"]))
            continue
        if m.get("message_type") != 1:  # 只要用户发来的消息
            continue
        from_id = m.get("from_user_id")
        if from_id is not None:
            from_id = str(from_id)
        if from_id not in owners:
            # Owner allowlist (code-enforced): a stranger's message is
            # never queued, never wakes the worker and never lands in
            # the contacts cache. Its id stays in new_ids, so the commit
            # step still advances past it — the server will not redeliver
            # it and the queue cannot jam on it. The sender is noted in
            # unknown_senders.json for manual approval (e.g. the owner
            # messaging from a second account).
            if from_id:
                note_unknown_sender(from_id)
                filtered_senders.append(from_id)
            continue
        ctx = m.get("context_token")
        if from_id and ctx:
            # Merge, don't replace: the entry may also carry a cached
            # typing_ticket, which a whole-entry overwrite would drop
            # on every inbound message (forcing a getconfig re-fetch
            # exactly when typing is needed most).
            contacts.setdefault(from_id, {}).update(
                {"context_token": ctx, "updated_at": int(time.time())})
            contacts_dirty = True
        cache_parts = []
        cache_kinds = []
        cache_media_path = None
        for item in m.get("item_list") or []:
            t = item.get("type") or 0
            kind = ITEM_TYPE_NAMES.get(t, f"unknown_{t}")
            entry = {"from_user_id": from_id, "context_token": ctx, "kind": kind,
                     "message_id": m.get("message_id"),
                     "queued_at": int(time.time())}
            if t == 1:  # TEXT
                entry["text"] = (item.get("text_item") or {}).get("text", "")
                if entry["text"]:
                    cache_parts.append(entry["text"])
                    cache_kinds.append("text")
                    try:
                        _dl_cmd = _dl_handle_owner_command(entry["text"], from_id)
                    except Exception:
                        _dl_cmd = None
                    if _dl_cmd:
                        entry["download_command"] = _dl_cmd["action"]
                        entry["download_task_ids"] = _dl_cmd["task_ids"]
                        entry["download_command_handled"] = True
            elif t == 3:  # VOICE: 可能带语音转写文本
                entry["text"] = (item.get("voice_item") or {}).get("text", "")
                entry["voice_duration_ms"] = (item.get("voice_item") or {}).get("playtime", 0)
                if entry["text"]:
                    cache_parts.append(entry["text"])
                    cache_kinds.append("voice")
                try:
                    p = download_media_item(item, t)
                    if p:
                        entry["media_path"] = p
                        cache_media_path = p
                except Exception as e:
                    entry["media_error"] = str(e)[:100]
                    _diag_media(t, "exception", err_type=type(e).__name__,
                                err=str(e)[:120])
            elif t in (2, 4, 5):  # IMAGE / FILE / VIDEO
                if t == 4:
                    entry["file_name"] = (item.get("file_item") or {}).get("file_name", "")
                cache_parts.append(_quote_media_descriptor(t, item))
                cache_kinds.append(ITEM_TYPE_NAMES.get(t, "text"))
                _dl_failed = False
                try:
                    p = download_media_item(item, t)
                    if p:
                        entry["media_path"] = p
                        cache_media_path = p
                    else:
                        _dl_failed = True
                except Exception as e:
                    _dl_failed = True
                    entry["media_error"] = str(e)[:100]
                    _diag_media(t, "exception", err_type=type(e).__name__,
                                err=str(e)[:120])
                if _dl_failed:
                    # r3-p6: one attempt in poll, the rest (to 99) in a
                    # detached background worker; poll never blocks on
                    # the retry storm. Permanent failures (no key/URL)
                    # are not retried.
                    task = None
                    if _dl_item_retryable(item, t):
                        try:
                            task = _dl_start_or_reuse(
                                item, t, from_id, m.get("message_id"), ctx)
                        except Exception:
                            task = None
                    if task and task.get("status") == "done" \
                            and task.get("media_path"):
                        entry["media_path"] = task["media_path"]
                        cache_media_path = task["media_path"]
                        entry.pop("media_error", None)
                    elif task:
                        entry["media_pending"] = True
                        entry["media_task_id"] = task["task_id"]
                        entry["media_error"] = (
                            "download failed; background retry in progress")
                        entry["media_note"] = (
                            "文件下载失败，桥已在后台自动重试（最多99次，"
                            "第3次失败会主动微信通知用户，成功后会再发一条"
                            "带 media_path 的消息）。请简短告诉用户正在重试，"
                            "不要说无法接收文件。")
                    else:
                        entry.setdefault("media_error", "download failed")
            else:
                # Unknown item type: never drop silently. The worker
                # must at least see that something arrived; the id
                # still flows into the commit block, so the cursor
                # advances exactly as before — only the loss is fixed.
                entry["text"] = f"[未知消息类型 {t}]"
            ref_msg = item.get("ref_msg")
            if isinstance(ref_msg, dict) and ref_msg:
                ref_item = ref_msg.get("message_item") or {}
                if ref_item.get("msg_id"):
                    entry["ref_msg_id"] = str(ref_item["msg_id"])
                if ref_msg.get("svr_id"):
                    entry["ref_svr_id"] = str(ref_msg["svr_id"])
                    if ref_item.get("msg_id"):
                        # Learn the svr -> msg mapping for later quotes
                        # that carry only svr_id.
                        pending_svr[str(ref_msg["svr_id"])] = str(ref_item["msg_id"])
                if ref_msg.get("title"):
                    entry["quoted_title"] = ref_msg["title"]
                if quote_cache is None:
                    quote_cache = _load_quote_cache()
                resolved, fragment = _quote_resolve(
                    quote_cache, pending_entries, pending_svr, ref_msg)
                if resolved:
                    if resolved.get("text"):
                        entry["quoted_text"] = resolved["text"]
                    entry["quoted_kind"] = resolved.get("kind", "text")
                    if resolved.get("media_path"):
                        entry["quoted_media_path"] = resolved["media_path"]
                if fragment:
                    entry["quoted_fragment"] = fragment
            msgs.append(entry)
        if (cache_parts or cache_media_path) and m.get("message_id"):
            cache_entry = {"text": "\n".join(cache_parts),
                           "kind": cache_kinds[0] if cache_kinds else "text",
                           "from": "user", "at": int(time.time())}
            if cache_media_path:
                cache_entry["media_path"] = cache_media_path
            pending_entries[str(m["message_id"])] = cache_entry
    if pending_entries or pending_svr:
        _quote_cache_upsert(pending_entries, pending_svr)
    if contacts_dirty and _json_file_readable(CONTACTS_FILE):
        # Skip the save when the file on disk is corrupt: the merged
        # dict would otherwise overwrite every cached context token
        # with just this round's sender. The tokens refresh on the
        # next inbound message; the corrupt file stays for inspection.
        save_contacts(contacts)
    # Async echo check (issue #8, item 3): confirm sent messages
    # against this round's echoes; never raises, never resends.
    _check_delivery_pending(echo_ids)
    # Two-phase commit: do NOT advance the cursor or record seen ids
    # here. The caller (hook script / daemon) queues the batch durably,
    # then submits the commit block below via `ilink.py commit`. A crash
    # before that simply re-fetches the same batch next poll — messages
    # may duplicate, but they are never lost.
    print(json.dumps({"msgs": msgs,
                      "filtered": {"dropped": len(filtered_senders),
                                   "senders": sorted(set(filtered_senders))},
                      "commit": {"cursor": new_buf, "ids": new_ids}},
                     ensure_ascii=False))
    return 0


def cmd_commit():
    """Commit one poll round: record delivered ids + advance the cursor.
    Reads the commit block from stdin: {"cursor": ..., "ids": [...]}.
    Call only after the batch is durably queued. Idempotent.

    Order matters: seen ids are persisted BEFORE the cursor. If the
    process dies between the two writes, the un-advanced cursor makes
    the server redeliver the batch, and the recorded seen ids filter
    the redelivery out — a duplicate poll, not a duplicate reply. The
    old order (cursor first) could lose the seen write and let a
    redelivery through as a fresh message."""
    try:
        payload = json.load(sys.stdin)
    except Exception as e:
        print(f"COMMIT_ERROR:bad stdin: {e}")
        return 1
    if not isinstance(payload, dict):
        print("COMMIT_ERROR:payload must be an object")
        return 1
    ids = payload.get("ids") or []
    if not isinstance(ids, list):
        # A string id list would otherwise be recorded char by char
        # into seen_ids, polluting the dedupe filter.
        print("COMMIT_ERROR:ids must be a list")
        return 1
    cursor = payload.get("cursor")
    if cursor is not None and not isinstance(cursor, str):
        print("COMMIT_ERROR:cursor must be a string")
        return 1
    mark_seen(ids)
    if cursor and _json_file_readable(SESSION_FILE):
        # A corrupt session file must never be overwritten with a
        # cursor-only dict (that would wipe bot_token): skip the
        # cursor save, the next poll re-fetches the batch and the
        # seen ids filter it.
        s = load_session()
        s["cursor"] = cursor
        save_session(s)
    print("COMMIT_OK")
    return 0


def _send_raw(to_user_id, context_token, text, token, client_id=None):
    if client_id is None:
        client_id = f"muse-wechat-{random.randint(0, 0xFFFFFFFF):08x}"
    body = {
        "msg": {
            "from_user_id": "",
            "to_user_id": to_user_id,
            "client_id": client_id,
            "message_type": 2,
            "message_state": 2,
            "item_list": [{"type": 1, "text_item": {"text": text}}],
        },
        "base_info": _base_info(),
    }
    if context_token:
        body["msg"]["context_token"] = context_token
    return api("POST", "ilink/bot/sendmessage", body, token=token, timeout=40)


# --- Send audit log + idempotency ledger ------------------------------------
# The 2026-10-23 duplicate-send diagnosis showed the failure mode is a
# second, independent send invocation (fresh client_id), which server-side
# client_id dedupe cannot stop. The audit log makes the next incident
# provable in minutes; the ledger makes a repeated invocation with the
# same key a no-op. Neither file ever carries message text or tokens —
# only ids, outcomes and error type names.

def _audit_send(direction, to_user_id, client_id, result, error=None,
                attempt=1, elapsed_ms=None):
    """Append one JSON line to the send audit log. Never raises: a logging
    failure must not change the outcome of the send itself."""
    try:
        entry = {"ts": int(time.time()), "direction": direction,
                 "to": to_user_id, "client_id": client_id,
                 "result": result, "attempt": attempt}
        if error:
            entry["error"] = error
        if elapsed_ms is not None:
            entry["elapsed_ms"] = elapsed_ms
        with open(SEND_AUDIT_FILE, "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        try:
            os.chmod(SEND_AUDIT_FILE, 0o600)
        except Exception:
            pass
        try:
            with open(SEND_AUDIT_FILE) as f:
                lines = f.readlines()
        except Exception:
            return
        if len(lines) > SEND_AUDIT_CAP:
            _atomic_write(SEND_AUDIT_FILE,
                          lambda f: f.writelines(lines[-SEND_AUDIT_CAP:]))
    except Exception:
        pass


class LedgerCorrupt(Exception):
    """Send ledger file exists but is unusable: unparseable JSON, a
    non-object top level, or unreadable for a reason other than
    'not there yet'. Callers must fail closed on this — never fall
    back to an empty ledger, because an empty ledger forgets every
    recorded success and the next retry of an old key would send with
    a fresh client_id the server cannot dedupe against."""


def _load_delivery_pending():
    """Pending echo confirmations: {message_id: {to, client_id, at, kind}}.
    Fail-open on purpose: a damaged file reads as empty instead of
    aborting the poll round — a missed confirmation is a lost signal,
    never a lost message."""
    try:
        with open(DELIVERY_PENDING_FILE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError, OSError):
        return {}


def _record_delivery_pending(message_id, to_user_id, client_id, kind):
    """Note a successfully sent message for echo confirmation.
    Never raises and never changes the send outcome: a failure to
    record only loses the confirmation signal."""
    try:
        pending = _load_delivery_pending()
        pending[str(message_id)] = {
            "to": to_user_id, "client_id": client_id,
            "at": int(time.time()), "kind": kind}
        if len(pending) > DELIVERY_PENDING_CAP:
            for mid in sorted(pending,
                              key=lambda m: pending[m].get("at", 0)
                              )[:len(pending) - DELIVERY_PENDING_CAP]:
                del pending[mid]
        _atomic_write(DELIVERY_PENDING_FILE,
                      lambda f: json.dump(pending, f))
    except Exception:
        pass


def _check_delivery_pending(echo_ids, now=None):
    """Match this poll round's bot echoes against pending sends.
    Returns (confirmed, unconfirmed) message_id lists. An echo within
    the timeout confirms the send; an entry older than
    DELIVERY_ECHO_TIMEOUT with no echo is reported no_echo in the
    audit log and dropped. Never raises: a failure here must not
    break the poll round. Never resends: an unconfirmed message may
    still have been delivered, so the only action is the audit line."""
    now = int(now if now is not None else time.time())
    try:
        pending = _load_delivery_pending()
    except Exception:
        return [], []
    if not pending:
        return [], []
    confirmed = [mid for mid in pending if mid in echo_ids]
    unconfirmed = [mid for mid, ent in pending.items()
                   if mid not in echo_ids
                   and now - int(ent.get("at", 0)) > DELIVERY_ECHO_TIMEOUT]
    if not confirmed and not unconfirmed:
        return [], []
    try:
        for mid in unconfirmed:
            ent = pending.get(mid) or {}
            _audit_send("delivery", ent.get("to") or "",
                        ent.get("client_id") or "", "no_echo")
        for mid in confirmed + unconfirmed:
            pending.pop(mid, None)
        _atomic_write(DELIVERY_PENDING_FILE,
                      lambda f: json.dump(pending, f))
    except Exception:
        pass
    return confirmed, unconfirmed


def _load_send_ledger():
    """key -> {client_id, at, result}. A missing file reads as empty
    (fresh deploy). Anything else unusable raises LedgerCorrupt.

    The corrupt file is deliberately left in place for operator
    inspection — do NOT auto-quarantine-and-continue: quarantining and
    then proceeding would make the very next send see an empty ledger
    again, which is exactly the silent fallback this refuses. Manual
    recovery: inspect the file, then move it away; the ledger rebuilds
    empty, and the old keys' dedupe history is lost with it — the
    accepted cost of a human intervening on a damaged file."""
    try:
        with open(SEND_LEDGER_FILE) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise LedgerCorrupt(f"send ledger unreadable: {e}")
    if not isinstance(data, dict):
        raise LedgerCorrupt("send ledger is not an object")
    return data


def _record_send_ledger(key, client_id):
    """Backwards-compatible alias: record a successful send under key.
    New code uses _mark_send_ledger_sent; both write the same entry,
    and both propagate a write failure instead of swallowing it."""
    _mark_send_ledger_sent(key, client_id)


def _ledger_entry_is_sent(ent):
    """A fresh 'sent' entry counts as delivered. Entries written before
    the intent upgrade carry no status field but result 'ok': those are
    legacy successes and count the same, so old ledger files stay valid."""
    if not ent:
        return False
    if ent.get("status") == "sent":
        return True
    return ent.get("status") is None and ent.get("result") == "ok"


def _ledger_entry_is_fresh(ent):
    try:
        return int(time.time()) - int(ent.get("at", 0)) < SEND_LEDGER_TTL
    except (TypeError, ValueError):
        return False


def _check_send_ledger(key):
    """Return the recorded entry for key if it is a fresh success, else None.
    Propagates LedgerCorrupt: no current caller uses this (sends go
    through _resolve_send_intent), but a corrupt ledger must never be
    reported as 'not sent' from any entry point."""
    if not key:
        return None
    ent = _load_send_ledger().get(key)
    if not _ledger_entry_is_sent(ent) or not _ledger_entry_is_fresh(ent):
        return None
    return ent


def _write_send_ledger(book):
    """Atomic ledger write (tmp + replace). Raises on failure, on
    purpose: a ledger write is a correctness gate, not a best-effort
    log — callers must not treat a failed write as success (a lost
    intent means a later retry gets a fresh client_id and the server
    dedupe can no longer cover it). tmp+replace already gives
    atomicity; no fsync by design (a torn write is impossible, a lost
    write is reported loudly instead)."""
    _atomic_write(SEND_LEDGER_FILE, lambda f: json.dump(book, f))


def _prune_send_ledger(book, now):
    # now is kept for call-site clarity; freshness itself is judged
    # against the current clock (a few seconds of skew is immaterial
    # next to a 24h TTL). Non-dict entries are dropped as malformed.
    return {k: v for k, v in book.items()
            if isinstance(v, dict) and _ledger_entry_is_fresh(v)}


_ledger_lock_state = threading.local()


@contextlib.contextmanager
def _send_ledger_lock():
    """Inter-process lock for a keyed send, held across check, intent
    write, API call and result marking — so two processes racing on the
    same key cannot both decide 'not sent yet'. Re-entrant within one
    thread (the decorator below and the helpers share it); across
    processes/threads fcntl serializes.

    Fail-closed, with one platform exception: where fcntl is
    unavailable (non-POSIX platforms) the lock is a no-op and only the
    intent/client_id reuse still applies — documented, not silent, and
    the only case that degrades. Where fcntl IS available but opening
    the lock file or flock fails, this raises instead of proceeding
    unlocked: an unlocked keyed send could race another process into
    the same 'not sent yet' decision the lock exists to prevent."""
    state = _ledger_lock_state
    if getattr(state, "depth", 0) > 0:
        state.depth += 1
        try:
            yield
        finally:
            state.depth -= 1
        return
    fd = None
    if fcntl is not None:
        try:
            fd = os.open(SEND_LEDGER_LOCK_FILE,
                         os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except Exception:
            if fd is not None:
                os.close(fd)
            raise
    state.depth = 1
    try:
        yield
    finally:
        state.depth = 0
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _keyed_send_locked(func):
    """Decorator: a call carrying a --key runs entirely inside the
    ledger lock; keyless sends are untouched (no lock, no behaviour
    change). The key is the function's `key` argument, positional or
    keyword. A lock-acquire failure aborts the send before any ledger
    read or API call: LOCK_ERROR, exit 1, audit row — never an
    unlocked send. (Only the acquire step is converted; exceptions
    from the send itself are the function's own to report, and
    release-step failures are best-effort — the lock was held for
    the whole critical section either way.)"""
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            bound = inspect.signature(func).bind_partial(*args, **kwargs)
            key = bound.arguments.get("key")
        except Exception:
            key = kwargs.get("key")
        if not key:
            return func(*args, **kwargs)
        lock = _send_ledger_lock()
        try:
            lock.__enter__()
        except Exception as e:
            direction = {"cmd_send": "send", "cmd_proactive": "proactive",
                         "cmd_send_media": "media",
                         "cmd_proactive_media": "media"}.get(
                             func.__name__, "send")
            to_user_id = args[0] if args else None
            _audit_send(direction, to_user_id, None, "lock_error",
                        error=type(e).__name__)
            print(f"LOCK_ERROR:{e}")
            return 1
        try:
            return func(*args, **kwargs)
        finally:
            try:
                lock.__exit__(None, None, None)
            except Exception:
                pass
    return wrapper


def _resolve_send_intent(key):
    """Under the ledger lock: return (client_id, already_sent).

    First call for a key persists an intent {client_id, at, status}
    BEFORE any API call; a later call with the same key reuses that
    client_id. Only a confirmed success flips the entry to 'sent'.
    Application failures and exceptions leave the intent in place, so a
    retry reuses the same client_id — and the server dedupes by
    client_id (verified live 2026-10-23), so a 'sent but unconfirmed'
    retry does not deliver twice. One accepted semantic: if a retry
    carries different text under the same key, the user keeps at most
    the first text, because the deduped retry never re-delivers.
    Raises if the intent itself cannot be persisted: the caller must
    abort BEFORE any API call, or the send would go out with a
    client_id no retry could ever reuse."""
    now = int(time.time())
    book = _load_send_ledger()
    ent = book.get(key)
    if ent and _ledger_entry_is_fresh(ent):
        if _ledger_entry_is_sent(ent):
            return ent.get("client_id"), True
        if ent.get("status") == "intent" and ent.get("client_id"):
            return ent["client_id"], False
    client_id = f"muse-wechat-{random.randint(0, 0xFFFFFFFF):08x}"
    book = _prune_send_ledger(book, now)
    book[key] = {"client_id": client_id, "at": now, "status": "intent"}
    _write_send_ledger(book)
    return client_id, False


def _mark_send_ledger_sent(key, client_id):
    """Flip a key's intent to 'sent' after a confirmed success.
    Raises on write failure, and also on a corrupt ledger load (the
    load happens here too, so a damaged file surfaces through the
    same caller path): either way the caller reports LEDGER_WRITE_FAILED,
    not success, per the unconfirmed-send semantics below.
    Raises on write failure: the caller must NOT report success then,
    because the ledger still says 'intent'. The caller reports the
    send as unconfirmed (nonzero exit, no SEND_OK), so its driver does
    not commit the batch and a later retry reuses the same client_id —
    and the server's client_id dedupe then covers the resend, so the
    user still receives exactly one message. A silent success here
    would be worse than a loud retry: the next invocation would send
    again believing nothing was recorded, and only the dedupe would
    (usually) save it."""
    now = int(time.time())
    book = _prune_send_ledger(_load_send_ledger(), now)
    book[key] = {"client_id": client_id, "at": now,
                 "status": "sent", "result": "ok"}
    _write_send_ledger(book)


def _send_failure_code(data):
    """The first non-zero protocol code in a send response
    (ret, then errcode, then legacy code), else 0. Diagnostics
    only — classification is _classify_send_response."""
    if not isinstance(data, dict):
        return 0
    for field in ("ret", "errcode", "code"):
        value = _numeric_code(data.get(field))
        if value:
            return value
    return 0


def _classify_send_response(data, require_message_id=False):
    """Shared send/proactive outcome rule: 'ok' | 'token_expired' | 'app_error'.
    Per the official protocol, sendMessage fails on a non-zero ret;
    a missing ret does not trigger that check. The legacy code
    field keeps its old meaning (non-zero = application failure),
    and -14 in ret/errcode/code is always the session-pause/token
    case. A present-but-non-numeric ret/code is malformed and
    fails closed. When require_message_id is set, a success-coded
    response with no message_id is also an application failure,
    not a success.
    Contract note (S5, decided 2026-11-23, issue #8): text sends now
    also require message_id, like media sends. A code-0 reply without
    one is a silent drop — the server accepted nothing — and must
    surface as an application failure instead of being recorded as
    sent. The standing contract is that the server always returns
    message_id for a successful send."""
    if not isinstance(data, dict):
        return "app_error"
    if _is_session_pause(data):
        return "token_expired"
    for field in ("ret", "code"):
        if field not in data or data[field] is None:
            continue
        value = _numeric_code(data[field])
        if value is None or value != 0:
            return "app_error"
    if require_message_id and not data.get("message_id"):
        return "app_error"
    return "ok"


def _proactive_needs_tokenless_retry(data, require_message_id=False):
    """proactive's retry-without-token trigger, on top of the shared rule:
    any non-ok outcome — which now includes the ret == -2
    stale-context_token signature, since a non-zero ret is an
    application failure — or a 'prepare failed' errmsg on an
    otherwise-ok response. (cmd_proactive still checks
    token_expired first, so a -14 never tokenless-retries.)"""
    if _classify_send_response(data, require_message_id) != "ok":
        return True
    return "prepare failed" in str(data.get("errmsg", ""))


def _validate_send_text(text):
    """发送正文守卫：空正文、或以 -- 开头的正文一律拒绝。
    2026-10-27 00:11 事故：worker 的 send 命令丢了正文占位符 '-'，
    '--key' 滑进正文位置被原样发出。桥此前对正文无任何校验，
    于是标志被当成消息发给了用户。本守卫让这类传错只报错、不发出。
    返回 None 表示通过，否则返回错误码。"""
    if text is None or text.strip() == "":
        return "SEND_TEXT_EMPTY"
    if text.strip().startswith("--"):
        return "SEND_TEXT_LOOKS_LIKE_FLAG"
    return None


# --- Outbound authorization (P0) -------------------------------------------
# Inbound messages are owner-allowlisted, but historically the outbound
# commands trusted whoever could invoke them: a prompt-injected worker
# with shell access could send text or ANY local file (including
# session.json) to ANY WeChat user. These guards run before any token
# use, ledger intent, file read, upload or API call, and fail closed:
# an empty/missing owner allowlist denies every recipient.
_SENSITIVE_SEND_BASENAMES = {
    "session.json", "owner.json", "contacts.json", "chatlog.md",
    "version_notify.json", "unknown_senders.json", "send_ledger.json",
    "send_audit.jsonl", "seen_ids.json", "quote_cache.json",
    "delivery_pending.json", "bind_state.json", "token_stale.json",
    "subscribe_ask.json", "update_offer.json", "download_done.json",
    "llm_history.json", "owner_baseline.json",
    ".env", "credentials", "credentials.json", "id_rsa", "id_ed25519",
    "id_ecdsa", "id_dsa", ".netrc", ".npmrc", ".pypirc",
}
_SENSITIVE_SEND_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore")
_SENSITIVE_SEND_DIRS = (
    "/etc", "/proc", "/sys", "/dev",
    os.path.join(os.path.expanduser("~"), ".ssh"),
    os.path.join(os.path.expanduser("~"), ".aws"),
    os.path.join(os.path.expanduser("~"), ".gnupg"),
    os.path.join(os.path.expanduser("~"), ".kube"),
    os.path.join(os.path.expanduser("~"), ".docker"),
)


def _validate_recipient(to_user_id):
    """None if to_user_id is an allowlisted owner, else an error code."""
    if not to_user_id or str(to_user_id) not in load_owner_ids():
        return "RECIPIENT_NOT_OWNER"
    return None


def _validate_send_file_path(path):
    """None if path may be sent, else an error code. Resolves symlinks
    first, so a link into a sensitive location is judged by its target.
    Denies bridge state/credential files by name anywhere, key material
    by suffix, and system/credential directories. Ordinary files --
    including media previously downloaded into the data dir --
    remain sendable to the owner."""
    try:
        real = os.path.realpath(path)
    except Exception:
        return "SEND_FILE_FORBIDDEN"
    base = os.path.basename(real).lower()
    if base in _SENSITIVE_SEND_BASENAMES or base.endswith(
            _SENSITIVE_SEND_SUFFIXES):
        return "SEND_FILE_FORBIDDEN"
    # History tmp files (llm_history.json.tmp-<pid>) hold the same
    # recent conversation text as llm_history.json itself.
    if base.startswith("llm_history.json.tmp"):
        return "SEND_FILE_FORBIDDEN"
    # Bridge state files, wherever the data dir currently points
    # (tests and deployments may reassign these globals).
    for state in (SESSION_FILE, CONTACTS_FILE, SEEN_FILE,
                  SEND_AUDIT_FILE, SEND_LEDGER_FILE,
                  DELIVERY_PENDING_FILE, QUOTE_CACHE_FILE):
        try:
            if real == os.path.realpath(state):
                return "SEND_FILE_FORBIDDEN"
        except Exception:
            pass
    # Download-retry task files carry aes_key/CDN URL of inbound media.
    if os.path.basename(os.path.dirname(real)) == "download_tasks":
        return "SEND_FILE_FORBIDDEN"
    # Chatlog archives (chatlog-YYYY-MM.md) are as private as chatlog.md.
    if base.startswith("chatlog") and base.endswith(".md"):
        return "SEND_FILE_FORBIDDEN"
    for d in _SENSITIVE_SEND_DIRS:
        d_real = os.path.realpath(d)
        if real == d_real or real.startswith(d_real + os.sep):
            return "SEND_FILE_FORBIDDEN"
    return None


def _refuse_send(direction, to_user_id, error):
    _audit_send(direction, to_user_id, None, "refused", error=error)
    print(f"{error}: refusing outbound send")
    return 1


@_keyed_send_locked
def cmd_proactive(to_user_id, text, key=None):
    """主动推送：先用缓存的 context_token，失败则去掉 token 重试一次。"""
    _rcpt_err = _validate_recipient(to_user_id)
    if _rcpt_err:
        return _refuse_send("proactive", to_user_id, _rcpt_err)
    s = load_session()
    token = s.get("bot_token")
    if not token:
        print("NO_TOKEN")
        return 1
    if text == "-":
        text = sys.stdin.read()
    _text_err = _validate_send_text(text)
    if _text_err:
        # 拒绝在任何 API 调用之前：不落账本意图、不发消息，只记审计。
        _audit_send("proactive", to_user_id, None, "refused", error=_text_err)
        print(f"{_text_err}: refusing to send empty or flag-like text")
        return 1
    if key:
        try:
            client_id, already_sent = _resolve_send_intent(key)
        except LedgerCorrupt as e:
            # Ledger unusable: fail closed BEFORE any API call.
            # Falling back to an empty ledger here would forget
            # recorded successes and let a retry resend under a
            # fresh client_id the server cannot dedupe against.
            _audit_send("proactive", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_CORRUPT:{e}")
            return 1
        except Exception as e:
            # Intent not persisted: abort BEFORE any API call. Sending
            # now would use a client_id no retry could reuse.
            _audit_send("proactive", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_ERROR:{e}")
            return 1
        if already_sent:
            print("SEND_ALREADY_SENT")
            return 0
    else:
        client_id = f"muse-wechat-{random.randint(0, 0xFFFFFFFF):08x}"
    contacts = load_contacts()
    ctx = (contacts.get(to_user_id) or {}).get("context_token")
    if not ctx:
        print("NO_CONTEXT_TOKEN")
        return 1
    try:
        t0 = time.time()
        data = _send_raw(to_user_id, ctx, text, token, client_id=client_id)
    except Exception as e:
        _audit_send("proactive", to_user_id, client_id, "exception",
                    error=type(e).__name__, attempt=1)
        print(f"SEND_ERROR:{e}")
        return 1
    retry = _proactive_needs_tokenless_retry(data, require_message_id=True)
    _audit_send("proactive", to_user_id, client_id,
                "app_error" if retry else "ok",
                elapsed_ms=int((time.time() - t0) * 1000), attempt=1)
    if _classify_send_response(data, require_message_id=True) == "token_expired":
        return _report_token_status()
    if retry:
        # context_token 可能过期，去掉 token 重试一次
        print(f"RETRY_WITHOUT_TOKEN:{str(data.get('errmsg', ''))[:80]}", flush=True)
        try:
            t0 = time.time()
            data = _send_raw(to_user_id, None, text, token, client_id=client_id)
        except Exception as e:
            _audit_send("proactive", to_user_id, client_id, "exception",
                        error=type(e).__name__, attempt=2)
            print(f"SEND_ERROR:{e}")
            return 1
        outcome2 = _classify_send_response(data, require_message_id=True)
        _audit_send("proactive", to_user_id, client_id,
                    "ok" if outcome2 == "ok" else "app_error",
                    elapsed_ms=int((time.time() - t0) * 1000), attempt=2)
        if outcome2 == "token_expired":
            return _report_token_status()
        if outcome2 != "ok":
            print(f"PROACTIVE_FAILED:{str(data)[:200]}")
            return 1
    if key:
        try:
            _mark_send_ledger_sent(key, client_id)
        except Exception as e:
            # Message may already be delivered, but the ledger cannot
            # confirm it: report unconfirmed, not success. The driver
            # will not commit the batch, and a retry reuses the same
            # client_id, which the server dedupes — one delivery.
            _audit_send("proactive", to_user_id, client_id, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_WRITE_FAILED:{e}")
            return 1
    if data.get("message_id"):
        # Confirmed success: the push is quotable from now on, even
        # before the next poll echoes it back.
        _quote_cache_upsert({str(data["message_id"]): {
            "text": text, "kind": "text", "from": "bot",
            "at": int(time.time())}})
        _record_delivery_pending(str(data["message_id"]), to_user_id,
                                 client_id, "text")
    _clear_token_stale()
    print("PROACTIVE_OK")
    return 0


@_keyed_send_locked
def cmd_send(to_user_id, context_token, text, key=None):
    """发送回复。网络层失败时用相同 client_id 最多重试一次；应用层明确失败不重试。
    key 不为空时：账本已有该 key 的成功记录直接返回已发送，不再调用 API；
    否则先落意图（含固定 client_id）再发送，成功后标记已发送——重试复用
    同一 client_id，服务端去重兜底，崩溃窗口也不重复投递。"""
    _rcpt_err = _validate_recipient(to_user_id)
    if _rcpt_err:
        return _refuse_send("send", to_user_id, _rcpt_err)
    s = load_session()
    token = s.get("bot_token")
    if not token:
        print("NO_TOKEN")
        return 1
    if text == "-":
        text = sys.stdin.read()
    _text_err = _validate_send_text(text)
    if _text_err:
        # 拒绝在任何 API 调用之前：不落账本意图、不发消息，只记审计。
        _audit_send("send", to_user_id, None, "refused", error=_text_err)
        print(f"{_text_err}: refusing to send empty or flag-like text")
        return 1
    if key:
        try:
            client_id, already_sent = _resolve_send_intent(key)
        except LedgerCorrupt as e:
            # Ledger unusable: fail closed BEFORE any API call.
            # Falling back to an empty ledger here would forget
            # recorded successes and let a retry resend under a
            # fresh client_id the server cannot dedupe against.
            _audit_send("send", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_CORRUPT:{e}")
            return 1
        except Exception as e:
            # Intent not persisted: abort BEFORE any API call. Sending
            # now would use a client_id no retry could reuse.
            _audit_send("send", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_ERROR:{e}")
            return 1
        if already_sent:
            print("SEND_ALREADY_SENT")
            return 0
    else:
        client_id = f"muse-wechat-{random.randint(0, 0xFFFFFFFF):08x}"
    body = {
        "msg": {
            "from_user_id": "",
            "to_user_id": to_user_id,
            "client_id": client_id,
            "message_type": 2,
            "message_state": 2,
            "item_list": [{"type": 1, "text_item": {"text": text}}],
        },
        "base_info": _base_info(),
    }
    if context_token:
        # L15: align with _send_raw, which only sends a truthy
        # context_token; a null key used to be sent unconditionally.
        body["msg"]["context_token"] = context_token
    for attempt in (1, 2):
        try:
            t0 = time.time()
            data = api("POST", "ilink/bot/sendmessage", body, token=token, timeout=40)
        except Exception as e:
            _audit_send("send", to_user_id, client_id, "exception",
                        error=type(e).__name__, attempt=attempt)
            if attempt == 1:
                time.sleep(5)
                continue
            print(f"SEND_ERROR:{e}")
            return 1
        outcome = _classify_send_response(data, require_message_id=True)
        _audit_send("send", to_user_id, client_id,
                    "ok" if outcome == "ok" else "app_error",
                    elapsed_ms=int((time.time() - t0) * 1000), attempt=attempt)
        if outcome == "token_expired":
            return _report_token_status()
        if outcome != "ok":
            print(f"SEND_FAILED:{str(data)[:200]}")
            return 1
        if key:
            try:
                _mark_send_ledger_sent(key, client_id)
            except Exception as e:
                # Message may already be delivered, but the ledger
                # cannot confirm it: report unconfirmed, not success.
                # The driver will not commit the batch, and a retry
                # reuses the same client_id, which the server dedupes.
                _audit_send("send", to_user_id, client_id, "ledger_error",
                            error=type(e).__name__, attempt=attempt)
                print(f"LEDGER_WRITE_FAILED:{e}")
                return 1
        if data.get("message_id"):
            # Confirmed success: the reply is quotable from now on, even
            # before the next poll echoes it back.
            _quote_cache_upsert({str(data["message_id"]): {
                "text": text, "kind": "text", "from": "bot",
                "at": int(time.time())}})
            _record_delivery_pending(str(data["message_id"]), to_user_id,
                                     client_id, "text")
        _clear_token_stale()
        print("SEND_OK")
        return 0


def _typing_ticket(to_user_id, token, force=False):
    """取（或刷新）某用户的 typing_ticket，缓存在 contacts 里（TTL 9 分钟）。

    getConfig 只接受 ret === 0：失败（含缺 ret）时不采信、不缓存
    响应里的 ticket，改用已有缓存（可能已过期）或 None 降级，并把
    缓存时间清零安排下一次调用重试刷新。"""
    contacts = load_contacts()
    entry = contacts.get(to_user_id) or {}
    if not isinstance(entry, dict):
        entry = {}
    now = int(time.time())
    cached = entry.get("typing_ticket") or None
    if (not force and cached
            and now - entry.get("typing_ticket_at", 0) < 540):
        return cached
    ctx = entry.get("context_token")
    if not ctx:
        return cached
    data = api("POST", "ilink/bot/getconfig",
               {"ilink_user_id": to_user_id, "context_token": ctx,
                "base_info": _base_info()},
               token=token, timeout=20)
    if _getconfig_ok(data) and data.get("typing_ticket"):
        entry["typing_ticket"] = data["typing_ticket"]
        entry["typing_ticket_at"] = now
        contacts[to_user_id] = entry
        if _json_file_readable(CONTACTS_FILE):
            save_contacts(contacts)
        return entry["typing_ticket"]
    # Failed or ticket-less config: keep the cached ticket as the
    # degraded fallback, but mark it stale so the next call retries
    # getConfig instead of trusting the cache for another TTL.
    if cached and entry.get("typing_ticket_at"):
        entry["typing_ticket_at"] = 0
        contacts[to_user_id] = entry
        if _json_file_readable(CONTACTS_FILE):
            save_contacts(contacts)
    return cached


def cmd_typing(to_user_id, status_word):
    """显示/取消"正在输入"状态：status_word = start | stop。这是装饰性功能，
    失败绝不影响正常回复流程（调用方应忽略失败）。"""
    status = {"start": 1, "stop": 2}.get(status_word)
    if status is None:
        print("TYPING_BAD_STATUS")
        return 2
    if _validate_recipient(to_user_id):
        print("RECIPIENT_NOT_OWNER: refusing outbound send")
        return 1
    s = load_session()
    token = s.get("bot_token")
    if not token:
        print("NO_TOKEN")
        return 1
    try:
        ticket = _typing_ticket(to_user_id, token)
        if not ticket:
            print("NO_TYPING_TICKET")
            return 1
        data = api("POST", "ilink/bot/sendtyping",
                   {"ilink_user_id": to_user_id, "typing_ticket": ticket,
                    "status": status,
                    "base_info": _base_info()},
                   token=token, timeout=20)
        if data.get("ret", 0) != 0:
            # ticket 可能已失效，强制刷新后重试一次；刷新仍无票据时
            # 直接报错，不要发一次必然失败的请求。
            ticket = _typing_ticket(to_user_id, token, force=True)
            if not ticket:
                print("NO_TYPING_TICKET")
                return 1
            data = api("POST", "ilink/bot/sendtyping",
                       {"ilink_user_id": to_user_id, "typing_ticket": ticket,
                        "status": status,
                        "base_info": _base_info()},
                       token=token, timeout=20)
            if data.get("ret", 0) != 0:
                print(f"TYPING_FAILED:{str(data)[:200]}")
                return 1
    except Exception as e:
        print(f"TYPING_ERROR:{e}")
        return 1
    print("TYPING_OK")
    return 0


def _aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7
    padder = PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(padded) + enc.finalize()


def _send_item_raw(to_user_id, context_token, item, token, client_id=None):
    """sendmessage 的通用封装：item 是任意 MessageItem（文本/图片/文件）。"""
    if client_id is None:
        client_id = f"muse-wechat-{random.randint(0, 0xFFFFFFFF):08x}"
    body = {
        "msg": {
            "from_user_id": "",
            "to_user_id": to_user_id,
            "client_id": client_id,
            "message_type": 2,
            "message_state": 2,
            "item_list": [item],
        },
        "base_info": _base_info(),
    }
    if context_token:
        body["msg"]["context_token"] = context_token
    return api("POST", "ilink/bot/sendmessage", body, token=token, timeout=40)


def _upload_media(to_user_id, data, media_type, token):
    """把媒体字节加密上传到微信 CDN。返回构造消息 item 所需的字段 dict。
    协议要点（实测）：getuploadurl 的 aeskey 传 hex 字符串；消息里
    CDNMedia.aes_key 用 base64(hex 字符串)；CDN 上传响应头 x-encrypted-param
    即下载参数。"""
    import hashlib
    from urllib.parse import quote
    key = os.urandom(16)
    aeskey_hex = key.hex()
    filekey = "%032x" % random.getrandbits(128)
    ciphertext = _aes_ecb_encrypt(data, key)
    # 注意：getuploadurl 的 media_type 是另一套枚举（1=IMG, 2=VID, 3=FILE, 4=VOICE），
    # 与消息 item 类型（2=IMAGE, 4=FILE）不同，必须映射。
    upload_type = {2: 1, 3: 4, 4: 3, 5: 2}[media_type]
    body = {
        "filekey": filekey,
        "media_type": upload_type,
        "to_user_id": to_user_id,
        "rawsize": len(data),
        "rawfilemd5": hashlib.md5(data).hexdigest(),
        "filesize": len(ciphertext),
        "aeskey": aeskey_hex,
        "no_need_thumb": True,
        "base_info": _base_info(),
    }
    r = api("POST", "ilink/bot/getuploadurl", body, token=token, timeout=20)
    upload_param = r.get("upload_param")
    full_url = r.get("upload_full_url")
    if not upload_param and not full_url:
        raise RuntimeError(f"getuploadurl no upload_param: {str(r)[:200]}")
    # Prefer a server-provided full upload URL when present; fall back
    # to the constructed CDN URL otherwise.
    url = full_url or (
        f"{CDN_BASE_URL}/upload?encrypted_query_param="
        f"{quote(upload_param, safe='')}&filekey={filekey}")
    req = urllib.request.Request(_validate_wechat_url(url), data=ciphertext, method="POST",
                                 headers={"Content-Type": "application/octet-stream"})
    with _wechat_urlopen(req, timeout=120) as resp:
        download_param = resp.headers.get("x-encrypted-param")
    if not download_param:
        raise RuntimeError("CDN upload: no x-encrypted-param header")
    return {
        "media": {"encrypt_query_param": download_param,
                  "aes_key": base64.b64encode(aeskey_hex.encode("ascii")).decode("ascii"),
                  "encrypt_type": 1},
        "md5": body["rawfilemd5"],
        "rawsize": len(data),
        "cipher_size": len(ciphertext),
    }


def _media_item(path, up, media_type, playtime_ms=0):
    if media_type == 2:  # IMAGE
        return {"type": 2, "image_item": {"media": up["media"],
                                          "mid_size": up["cipher_size"]}}
    if media_type == 3:  # VOICE (experimental): audio must be SILK@24kHz
        # NOTE: the iLink channel silently drops outbound voice items —
        # the API returns success but the client never shows them
        # (verified live 2026-10-22; other SDKs document the same).
        # Kept for completeness; send audio as FILE (wav) instead.
        return {"type": 3, "voice_item": {"media": up["media"],
                                          "encode_type": 6,
                                          "bits_per_sample": 16,
                                          "sample_rate": 24000,
                                          "playtime": int(playtime_ms)}}
    if media_type == 5:  # VIDEO (thumb optional: getuploadurl says no_need_thumb)
        return {"type": 5, "video_item": {"media": up["media"],
                                          "video_size": up["cipher_size"]}}
    # FILE
    return {"type": 4, "file_item": {"media": up["media"],
                                     "file_name": os.path.basename(path),
                                     "md5": up["md5"],
                                     "len": str(up["rawsize"])}}


@_keyed_send_locked
def cmd_send_media(to_user_id, context_token, path, media_type, playtime_ms=0, key=None):
    """发送图片/视频/文件（回复模式，需 context_token）。"""
    _rcpt_err = _validate_recipient(to_user_id) or _validate_send_file_path(path)
    if _rcpt_err:
        return _refuse_send("media", to_user_id, _rcpt_err)
    s = load_session()
    token = s.get("bot_token")
    if not token:
        print("NO_TOKEN")
        return 1
    if key:
        try:
            client_id, already_sent = _resolve_send_intent(key)
        except LedgerCorrupt as e:
            # Ledger unusable: fail closed BEFORE any API call.
            # Falling back to an empty ledger here would forget
            # recorded successes and let a retry resend under a
            # fresh client_id the server cannot dedupe against.
            _audit_send("media", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_CORRUPT:{e}")
            return 1
        except Exception as e:
            # Intent not persisted: abort BEFORE any read or API call.
            _audit_send("media", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_ERROR:{e}")
            return 1
        if already_sent:
            print("SEND_ALREADY_SENT")
            return 0
    try:
        if os.path.getsize(path) > MEDIA_MAX_BYTES:
            print(f"MEDIA_TOO_LARGE:{os.path.basename(path)} exceeds "
                  f"{MEDIA_MAX_BYTES} bytes, refusing to read it fully "
                  f"into memory")
            return 1
    except OSError as e:
        print(f"MEDIA_READ_ERROR:{e}")
        return 1
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception as e:
        print(f"MEDIA_READ_ERROR:{e}")
        return 1
    if not key:
        client_id = f"muse-wechat-{random.randint(0, 0xFFFFFFFF):08x}"
    try:
        up = _upload_media(to_user_id, data, media_type, token)
        item = _media_item(path, up, media_type, playtime_ms)
        t0 = time.time()
        data_resp = _send_item_raw(to_user_id, context_token, item, token,
                                   client_id=client_id)
    except Exception as e:
        _audit_send("media", to_user_id, client_id, "exception",
                    error=type(e).__name__)
        print(f"SEND_ERROR:{e}")
        return 1
    outcome = _classify_send_response(data_resp, require_message_id=True)
    _audit_send("media", to_user_id, client_id,
                "ok" if outcome == "ok" else "app_error",
                elapsed_ms=int((time.time() - t0) * 1000))
    if outcome == "token_expired":
        return _report_token_status()
    if outcome != "ok":
        print(f"SEND_FAILED:{str(data_resp)[:200]}")
        return 1
    if key:
        try:
            _mark_send_ledger_sent(key, client_id)
        except Exception as e:
            # Message may already be delivered, but the ledger cannot
            # confirm it: report unconfirmed, not success. The driver
            # will not commit the batch, and a retry reuses the same
            # client_id, which the server dedupes.
            _audit_send("media", to_user_id, client_id, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_WRITE_FAILED:{e}")
            return 1
    if data_resp.get("message_id"):
        # Confirmed success: the media message is quotable from now on.
        _quote_cache_upsert({str(data_resp["message_id"]): {
            "text": os.path.basename(path),
            "kind": ITEM_TYPE_NAMES.get(media_type, "file"),
            "from": "bot", "at": int(time.time()),
            "media_path": path}})
        _record_delivery_pending(str(data_resp["message_id"]), to_user_id,
                                 client_id, "media")
    _clear_token_stale()
    print("SEND_OK")
    return 0


@_keyed_send_locked
def cmd_proactive_media(to_user_id, path, media_type, playtime_ms=0, key=None):
    """主动推送图片/视频/文件：用缓存的 context_token，失败则去掉 token 重试一次。"""
    _rcpt_err = _validate_recipient(to_user_id) or _validate_send_file_path(path)
    if _rcpt_err:
        return _refuse_send("media", to_user_id, _rcpt_err)
    s = load_session()
    token = s.get("bot_token")
    if not token:
        print("NO_TOKEN")
        return 1
    if key:
        try:
            client_id, already_sent = _resolve_send_intent(key)
        except LedgerCorrupt as e:
            # Ledger unusable: fail closed BEFORE any API call.
            # Falling back to an empty ledger here would forget
            # recorded successes and let a retry resend under a
            # fresh client_id the server cannot dedupe against.
            _audit_send("media", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_CORRUPT:{e}")
            return 1
        except Exception as e:
            # Intent not persisted: abort BEFORE any read or API call.
            _audit_send("media", to_user_id, None, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_ERROR:{e}")
            return 1
        if already_sent:
            print("SEND_ALREADY_SENT")
            return 0
    contacts = load_contacts()
    ctx = (contacts.get(to_user_id) or {}).get("context_token")
    if not ctx:
        print("NO_CONTEXT_TOKEN")
        return 1
    if not key:
        client_id = f"muse-wechat-{random.randint(0, 0xFFFFFFFF):08x}"
    try:
        if os.path.getsize(path) > MEDIA_MAX_BYTES:
            print(f"MEDIA_TOO_LARGE:{os.path.basename(path)} exceeds "
                  f"{MEDIA_MAX_BYTES} bytes, refusing to read it fully "
                  f"into memory")
            return 1
    except OSError as e:
        print(f"MEDIA_READ_ERROR:{e}")
        return 1
    try:
        with open(path, "rb") as f:
            data = f.read()
        up = _upload_media(to_user_id, data, media_type, token)
        item = _media_item(path, up, media_type, playtime_ms)
        t0 = time.time()
        data_resp = _send_item_raw(to_user_id, ctx, item, token, client_id=client_id)
    except Exception as e:
        _audit_send("media", to_user_id, client_id, "exception",
                    error=type(e).__name__, attempt=1)
        print(f"SEND_ERROR:{e}")
        return 1
    outcome = _classify_send_response(data_resp, require_message_id=True)
    _audit_send("media", to_user_id, client_id,
                "ok" if outcome == "ok" else "app_error",
                elapsed_ms=int((time.time() - t0) * 1000), attempt=1)
    if outcome == "token_expired":
        return _report_token_status()
    if outcome != "ok":
        try:
            t0 = time.time()
            data_resp = _send_item_raw(to_user_id, None, item, token,
                                       client_id=client_id)
        except Exception as e:
            _audit_send("media", to_user_id, client_id, "exception",
                        error=type(e).__name__, attempt=2)
            print(f"SEND_ERROR:{e}")
            return 1
        outcome = _classify_send_response(data_resp, require_message_id=True)
        _audit_send("media", to_user_id, client_id,
                    "ok" if outcome == "ok" else "app_error",
                    elapsed_ms=int((time.time() - t0) * 1000), attempt=2)
        if outcome == "token_expired":
            return _report_token_status()
        if outcome != "ok":
            print(f"PROACTIVE_FAILED:{str(data_resp)[:200]}")
            return 1
    if key:
        try:
            _mark_send_ledger_sent(key, client_id)
        except Exception as e:
            # Message may already be delivered, but the ledger cannot
            # confirm it: report unconfirmed, not success. The driver
            # will not commit the batch, and a retry reuses the same
            # client_id, which the server dedupes.
            _audit_send("media", to_user_id, client_id, "ledger_error",
                        error=type(e).__name__)
            print(f"LEDGER_WRITE_FAILED:{e}")
            return 1
    if data_resp.get("message_id"):
        # Confirmed success: the media message is quotable from now on.
        _quote_cache_upsert({str(data_resp["message_id"]): {
            "text": os.path.basename(path),
            "kind": ITEM_TYPE_NAMES.get(media_type, "file"),
            "from": "bot", "at": int(time.time()),
            "media_path": path}})
        _record_delivery_pending(str(data_resp["message_id"]), to_user_id,
                                 client_id, "media")
    _clear_token_stale()
    print("PROACTIVE_OK")
    return 0


def _fmt_age(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds}s"
    if seconds < 5400:
        return f"{seconds // 60}m"
    if seconds < 172800:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def _queue_count(path):
    """(count, corrupt): a queue file that exists but does not
    parse is corrupt — never report it as empty, or a stuck batch
    looks like a drained queue. Same strict shape rule as the hook
    script's queue_count: top level must be an object and .msgs
    must be an array. A parseable-but-misshapen file (e.g.
    {"msgs": "invalid"}) is corrupt too — counting a string's
    length as a message count used to report phantom backlog.
    Shared by health and stats."""
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return 0, False
    except Exception:
        return 0, True
    if not isinstance(data, dict) or not isinstance(data.get("msgs"), list):
        return 0, True
    return len(data["msgs"]), False


def _queue_oldest_wait(path, now):
    """Age in seconds of the oldest queued entry, or None.

    Uses each entry's queued_at when present and sane; entries from
    before queued_at existed fall back to the queue file's mtime.
    Counts and ages only — never ids or content."""
    msgs, corrupt = _read_queue_file(path)
    if corrupt or not msgs:
        return None
    stamps = []
    for m in msgs:
        if isinstance(m, dict):
            q = m.get("queued_at")
            if isinstance(q, int) and not isinstance(q, bool) \
                    and 0 < q <= now + 300:
                stamps.append(q)
    if stamps:
        return max(0, now - min(stamps))
    try:
        return max(0, now - int(os.stat(path).st_mtime))
    except OSError:
        return None


def _download_summary():
    """Desensitized download-retry counts for health/stats.

    Counts by status plus corrupt task files and done-queue depth.
    Never file names, ids, URLs or keys — a task file holds the raw
    media item, so only its existence and status are reported."""
    counts = {"active": 0, "awaiting_decision": 0, "done": 0,
              "cancelled": 0, "other": 0, "corrupt": 0}
    try:
        names = os.listdir(_dl_tasks_dir())
    except OSError:
        names = []
    for name in names:
        if not name.endswith(".json"):
            continue
        task = _dl_load(name[:-5])
        if not task:
            counts["corrupt"] += 1
        elif task.get("status") in counts:
            counts[task["status"]] += 1
        else:
            counts["other"] += 1
    done_n = 0
    done_corrupt = False
    try:
        with open(_dl_done_file()) as f:
            done_entries = json.load(f)
        if isinstance(done_entries, list):
            done_n = len(done_entries)
        else:
            done_corrupt = True
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        done_corrupt = True
    return counts, done_n, done_corrupt


def _download_summary_line():
    counts, done_n, done_corrupt = _download_summary()
    line = (f"downloads: active={counts['active']} "
            f"awaiting={counts['awaiting_decision']} "
            f"done={counts['done']} cancelled={counts['cancelled']} "
            f"corrupt={counts['corrupt']} done_queue={done_n}")
    if done_corrupt:
        line += " done_queue=CORRUPT"
    return line, counts, done_corrupt


def _cryptography_status():
    """(version_or_None, ok, detail): installed cryptography version,
    whether it is inside the supported >=41,<52 range, and an
    AES-ECB encrypt/decrypt round-trip self-check (media decryption
    depends on exactly this path; importable-but-broken must fail)."""
    try:
        import cryptography
        version = str(cryptography.__version__)
    except Exception:
        return None, False, "not installed (pip install -r requirements.txt)"
    try:
        major = int(version.split(".")[0])
    except (ValueError, IndexError):
        return version, False, f"{version} (unparseable version)"
    if not 41 <= major < 52:
        return version, False, f"{version} (outside supported >=41,<52)"
    try:
        key = bytes(range(16))
        plain = b"ilink-preflight-aes-check"
        if _aes_ecb_decrypt(_aes_ecb_encrypt(plain, key), key) != plain:
            return version, False, f"{version} (AES round-trip mismatch)"
    except Exception as e:
        return version, False, f"{version} (AES self-check failed: {type(e).__name__})"
    return version, True, f"{version} (AES round-trip OK)"


# Shared-context snapshot freshness (design C6): health reports the
# snapshot's version and age, and warns when it has not been refreshed
# for over 12 hours — otherwise a silently dead generator is invisible.
# Missing is only a line, not a warning: a deploy without the snapshot
# generator is a valid state, and the Worker silently skips a missing
# snapshot anyway. A present-but-unreadable header is a warning: the
# file exists, so something is wrong with it.
SNAPSHOT_STALE_SECONDS = 12 * 3600


def _shared_context_snapshot_status(state_dir, now):
    """(line, warning): one health line for the shared-context snapshot
    plus a warning string (or None). Never raises."""
    path = os.path.join(state_dir, "shared-context.md")
    try:
        with open(path) as f:
            header = f.read(4096)
    except FileNotFoundError:
        return ("snapshot: missing (shared-context.md not found)", None)
    except Exception:
        return ("snapshot: unreadable (shared-context.md could not be read)",
                "shared-context snapshot could not be read")
    version = None
    updated_at = None
    for ln in header.splitlines():
        if ln.startswith("version:"):
            version = ln.split(":", 1)[1].strip()
        elif ln.startswith("updated_at:"):
            updated_at = ln.split(":", 1)[1].strip()
    if not updated_at:
        return ("snapshot: unreadable (no updated_at in header)",
                "shared-context snapshot header has no usable updated_at")
    try:
        ts = datetime.fromisoformat(
            updated_at.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return ("snapshot: unreadable (updated_at is not ISO-8601)",
                "shared-context snapshot updated_at is not parseable: "
                f"{updated_at[:40]}")
    age = max(0, now - int(ts))
    ver = f"v{version}" if version else "unversioned"
    line = f"snapshot: {ver}, {_fmt_age(age)} old"
    if age > SNAPSHOT_STALE_SECONDS:
        return (line,
                "shared-context snapshot is stale: last updated "
                f"{_fmt_age(age)} ago (> 12h) — the generator may have stopped")
    return (line, None)


def cmd_health(offline=False):
    """Self-check: auth, live token probe, message queue, last poll error.
    Exit code 0 = healthy, 1 = warnings, 2 = broken."""
    now = int(time.time())
    lines, warnings, problems = [], [], []
    lines.append(f"version: v{VERSION}")
    s = load_session()
    token = s.get("bot_token")
    if not token:
        problems.append("not logged in: no bot_token in session, QR login needed")
    elif s.get("login_at"):
        lines.append(f"auth: logged in (QR scanned {_fmt_age(now - s['login_at'])} ago)")
    else:
        lines.append("auth: logged in (login time unknown)")

    owner = None
    try:
        with open(os.path.join(BRIDGE, "owner.json")) as f:
            owner = json.load(f).get("owner_id")
    except Exception:
        pass

    # Live probe: getconfig for a typing ticket — no side effects, does not
    # touch the message cursor.
    if token and not offline:
        ctx = (load_contacts().get(owner) or {}).get("context_token") if owner else None
        if not ctx:
            lines.append("probe: skipped (no cached owner context_token)")
        else:
            try:
                data = api("POST", "ilink/bot/getconfig",
                           {"ilink_user_id": owner, "context_token": ctx,
                            "base_info": _base_info()},
                           token=token, timeout=12)
                if _getconfig_ok(data) and data.get("typing_ticket"):
                    lines.append("probe: token valid (getconfig OK)")
                elif _is_session_pause(data):
                    problems.append("token expired (getconfig -14), re-scan needed")
                else:
                    warnings.append(f"probe result unclear: {str(data)[:80]}")
            except Exception as e:
                warnings.append(f"probe failed (network?): {type(e).__name__}")
    elif token:
        lines.append("probe: skipped (--offline)")

    # Message queue (hook state dir — same canonical variable and default
    # as the example hook script; ILINK_HOOK_STATE is a legacy alias)
    state_dir = (os.environ.get("ILINK_HOOK_STATE_DIR")
                 or os.environ.get("ILINK_HOOK_STATE")
                 or os.path.expanduser("~/hooks/state"))
    pend = os.path.join(state_dir, "ilink-pending.json")
    proc = os.path.join(state_dir, "ilink-processing.json")

    pend_n, pend_corrupt = _queue_count(pend)
    if pend_corrupt:
        warnings.append(
            f"pending queue is corrupt (unparseable JSON): {pend} — "
            "the hook quarantines it on its next run; inspect it there")
    elif pend_n > 0:
        oldest = _queue_oldest_wait(pend, now)
        lines.append(f"queue: {pend_n} message(s) pending"
                     + (f", oldest waiting {_fmt_age(oldest)}"
                        if oldest is not None else ""))
        if oldest is not None and oldest > 600:
            warnings.append(
                f"oldest pending message has waited {_fmt_age(oldest)} "
                "(worker may be stuck or down)")
    else:
        lines.append("queue: nothing pending")
    if os.path.exists(proc):
        proc_n, proc_corrupt = _queue_count(proc)
        claimed_age = now - int(os.stat(proc).st_ctime)  # ctime = claim time
        if proc_corrupt:
            warnings.append(
                f"processing queue is corrupt (unparseable or "
                f"wrong-shaped JSON): {proc} — inspect it there; "
                "the hook will not merge or overwrite it")
        elif claimed_age > 600:
            warnings.append(
                f"processing claimed {_fmt_age(claimed_age)} ago, still not done "
                f"({proc_n} message(s); worker may be stuck)")
        else:
            lines.append(f"queue: processing in flight "
                         f"({proc_n} message(s), {_fmt_age(claimed_age)})")
    else:
        lines.append("queue: nothing processing")
    dl_line, dl_counts, dl_done_corrupt = _download_summary_line()
    lines.append(dl_line)
    if dl_counts["corrupt"] or dl_done_corrupt:
        warnings.append(
            "download-retry state has corrupt file(s) "
            f"(tasks={dl_counts['corrupt']}, "
            f"done_queue={'corrupt' if dl_done_corrupt else 'ok'}) — "
            "those downloads will not resume until inspected")
    dep_version, dep_ok, dep_detail = _cryptography_status()
    lines.append(f"dependencies: cryptography {dep_detail}")
    if not dep_ok:
        warnings.append(
            "cryptography dependency problem: media decryption "
            f"will fail ({dep_detail})")

    # Shared-context snapshot freshness (design C6): same state dir as
    # the queue above. A stale snapshot means the hourly generator has
    # stopped refreshing it, which the Worker would silently tolerate.
    snap_line, snap_warn = _shared_context_snapshot_status(state_dir, now)
    lines.append(snap_line)
    if snap_warn:
        warnings.append(snap_warn)

    try:
        lines.append(f"dedupe: {len(load_seen())} message ids recorded")
    except Exception:
        pass

    owners, owner_problem = _owner_file_status()
    lines.append(f"owners: {len(owners)} allowlisted")
    if owner_problem:
        warnings.append(
            f"{owner_problem} — allowlist is empty, everyone is denied "
            "until owner.json is fixed")
    elif owners:
        # Owner-set change detection: compare against the recorded
        # baseline hash. First sighting records the baseline (a fresh
        # bind must not warn); a later difference warns until the
        # operator acknowledges it with `ilink.py owner-baseline`.
        try:
            with open(_owner_baseline_path()) as f:
                baseline = json.load(f)
            baseline_hash = baseline.get("hash") \
                if isinstance(baseline, dict) else None
        except FileNotFoundError:
            baseline_hash = None
            try:
                _atomic_write(_owner_baseline_path(),
                              lambda f: json.dump(
                                  {"hash": _owner_set_hash(owners),
                                   "count": len(owners),
                                   "at": now}, f))
                lines.append("owners: baseline recorded")
            except Exception:
                pass
        except Exception:
            baseline_hash = "unreadable"
        if baseline_hash and baseline_hash != _owner_set_hash(owners):
            warnings.append(
                "owner set changed since the recorded baseline — if "
                "this was an intentional approval/edit, acknowledge "
                "with `ilink.py owner-baseline`; otherwise inspect "
                "owner.json now")
    unknown_book, unknown_problem, unknown_bad = _load_unknown_senders()
    if unknown_problem:
        warnings.append(
            f"{unknown_problem} — approval queue is not being "
            "recorded until it is fixed or moved away")
    else:
        pending_unknown = [e for e in unknown_book.values()
                           if e.get("status", "pending") == "pending"]
        if pending_unknown:
            lines.append(
                f"unknown senders: {len(pending_unknown)} awaiting "
                "approval (unknown_senders.json)")
        if unknown_bad:
            warnings.append(
                f"unknown_senders.json holds {unknown_bad} "
                "wrong-shaped entr"
                f"{'y' if unknown_bad == 1 else 'ies'} (ignored; "
                "cleaned on next write)")
    try:
        _load_send_ledger()
    except LedgerCorrupt:
        # Keyed sends fail closed while the ledger is damaged, so this
        # is a warning, not a snapshot detail: the file is left in
        # place for inspection, and sends resume only once an operator
        # has inspected or moved it away.
        warnings.append(
            "send ledger is corrupt (unparseable or not an object): "
            f"{SEND_LEDGER_FILE} — keyed sends abort until it is "
            "inspected or moved away")

    poll_log = os.path.join(BRIDGE, "poll.log")
    if os.path.exists(poll_log):
        try:
            # L4: read only the tail — poll.log is append-only and
            # unbounded, and health only needs its last line.
            with open(poll_log, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 8192))
                tail = [ln.strip() for ln in
                        f.read().decode("utf-8", "replace").splitlines()
                        if ln.strip()]
            if tail:
                lines.append(f"poll: last error {tail[-1][:90]}")
        except Exception:
            pass

    for w in warnings:
        lines.append(f"WARN: {w}")
    for p in problems:
        lines.append(f"BAD: {p}")
    if problems:
        lines.append("verdict: BAD")
        print("\n".join(lines))
        return 2
    if warnings:
        lines.append("verdict: WARNINGS")
        print("\n".join(lines))
        return 1
    lines.append("verdict: OK")
    print("\n".join(lines))
    return 0


# 1x1 transparent PNG (base64) for the smoke-test media leg: a real
# image upload through the encrypted CDN path, nearly invisible to the
# owner, and self-describing via the text leg sent just before it.
_SMOKE_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"
    "+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)
_SMOKE_TEXT = ("🔥 冒烟测试：这条是 ilink.py smoke-test 发出的测试消息，"
               "下一条是测试图片，收到请忽略。")


def cmd_smoke_test(no_send=False, to_user_id=None):
    """End-to-end chain check, beyond health's local-state snapshot:
    login probe, local receive readiness, a real proactive text +
    image to the owner (unless --no-send), and send-ledger
    readability. Prints one SMOKE line per check and SMOKE_OK /
    SMOKE_FAILED; exit 0 only when nothing FAILED (SKIP does not
    fail). The send legs deliberately reuse cmd_proactive /
    cmd_proactive_media — the exact production paths, including the
    tokenless retry — so a PASS means the real chain works, not a
    rehearsal of it. No --key: every run must really send, or a
    repeat run would print SEND_ALREADY_SENT and prove nothing. The
    test image lives in a temp dir (not MEDIA_DIR) so it never enters
    media retention; the quote-cache entry it leaves behind points at
    a deleted path, same as any pruned media."""
    results = []  # (name, status, detail)

    def _check(name, status, detail=""):
        results.append((name, status, detail))

    # -- target: explicit --to wins, else the primary owner.
    target = to_user_id
    if not target:
        try:
            with open(os.path.join(BRIDGE, "owner.json")) as f:
                target = json.load(f).get("owner_id")
        except Exception:
            target = None
        if not target:
            owners = load_owner_ids()
            target = sorted(owners)[0] if owners else None

    # -- login: session token + the same live getconfig probe health
    # uses (no side effects, does not touch the message cursor).
    # Deliberately NOT getupdates: that is a ~35s long-poll hold, and
    # a fetch that is never committed would just be redelivered.
    # A diagnostic reports only: on -14 it must NOT call
    # _report_token_status, which would flip the token-stale state
    # machine as a side effect.
    s = load_session()
    token = s.get("bot_token")
    if not token:
        _check("login", "FAIL", "not logged in: no bot_token in session")
    else:
        ctx = (load_contacts().get(target) or {}).get("context_token") if target else None
        if not ctx:
            _check("login", "SKIP", "no cached owner context_token for probe")
        else:
            try:
                data = api("POST", "ilink/bot/getconfig",
                           {"ilink_user_id": target, "context_token": ctx,
                            "base_info": _base_info()},
                           token=token, timeout=12)
            except Exception as e:
                _check("login", "FAIL", f"probe failed: {type(e).__name__}")
            else:
                if _getconfig_ok(data) and data.get("typing_ticket"):
                    _check("login", "PASS", "getconfig OK")
                elif _is_session_pause(data):
                    _check("login", "FAIL", "token expired (getconfig -14)")
                else:
                    _check("login", "FAIL", f"probe unclear: {str(data)[:80]}")

    # -- receive: local readiness of the inbound path (dirs writable,
    # session parses). The live poll loop is exercised by the hook
    # every few seconds; poll.log carries its errors.
    recv_problems = []
    if not (os.path.isdir(BRIDGE) and os.access(BRIDGE, os.W_OK)):
        recv_problems.append("data dir not writable")
    if not (os.path.isdir(MEDIA_DIR) and os.access(MEDIA_DIR, os.W_OK)):
        recv_problems.append("media dir not writable")
    try:
        with open(SESSION_FILE) as f:
            sdata = json.load(f)
        if not isinstance(sdata, dict):
            recv_problems.append("session is not an object")
    except FileNotFoundError:
        recv_problems.append("no session file")
    except Exception as e:
        recv_problems.append(f"session unreadable: {type(e).__name__}")
    if recv_problems:
        _check("receive", "FAIL", "; ".join(recv_problems))
    else:
        _check("receive", "PASS", "dirs writable, session parses")

    # -- send / media: real proactive legs, their stdout swallowed so
    # the report stays one line per check; return codes decide, with
    # the swallowed last line as the failure detail when present.
    def _run_leg(func, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = func(*args)
        out = buf.getvalue().strip().splitlines()
        return code, (out[-1][:80] if out else f"exited {code}")

    if no_send:
        _check("send", "SKIP", "--no-send")
        _check("media", "SKIP", "--no-send")
    elif not target:
        _check("send", "FAIL", "no owner configured (bind first)")
        _check("media", "SKIP", "no target to send to")
    else:
        code, detail = _run_leg(cmd_proactive, target, _SMOKE_TEXT)
        if code == 0:
            _check("send", "PASS", f"PROACTIVE_OK to {target}")
        else:
            _check("send", "FAIL", detail)
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(suffix=".png", prefix="ilink-smoke-")
            with os.fdopen(fd, "wb") as f:
                f.write(base64.b64decode(_SMOKE_PNG_B64))
            code, detail = _run_leg(cmd_proactive_media, target, tmp_path, 2)
            if code == 0:
                _check("media", "PASS", "proactive image OK")
            else:
                _check("media", "FAIL", detail)
        except Exception as e:
            _check("media", "FAIL", f"media leg error: {type(e).__name__}")
        finally:
            if tmp_path:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)

    # -- ledger: a corrupt ledger fail-closes every keyed send, so it
    # is a chain failure here, not health's warning.
    try:
        book = _load_send_ledger()
    except LedgerCorrupt as e:
        _check("ledger", "FAIL", f"ledger corrupt: {e}")
    except Exception as e:
        _check("ledger", "FAIL", f"ledger unreadable: {type(e).__name__}")
    else:
        _check("ledger", "PASS", f"{len(book)} entries")

    for name, status, detail in results:
        print(f"SMOKE {name}: {status}" + (f" ({detail})" if detail else ""))
    failed = [n for n, st, _ in results if st == "FAIL"]
    if failed:
        print(f"SMOKE_FAILED: {', '.join(failed)}")
        return 1
    print("SMOKE_OK")
    return 0


def _hook_state_dir():
    """Canonical hook state dir — same expression and default as
    cmd_health and the example hook script (ILINK_HOOK_STATE is the
    legacy alias)."""
    return (os.environ.get("ILINK_HOOK_STATE_DIR")
            or os.environ.get("ILINK_HOOK_STATE")
            or os.path.expanduser("~/hooks/state"))


def cmd_watchdog(max_age_mins=WATCHDOG_MAX_AGE_MINS):
    """Dead-man's switch for the hook driver. The hook touches
    ilink-heartbeat on every run (quiet runs included — they write
    nothing to poll.log, so the heartbeat is the only proof the hook
    is alive). If the heartbeat is older than max_age_mins, or has
    never existed, the hook is presumed dead. Alert transitions are
    tracked in ilink-watchdog-state.json so a cron driver stays
    silent on healthy runs, reports the first stale sighting once
    (WATCHDOG_ALERT), repeats only as WATCHDOG_STALE, and reports
    recovery once (WATCHDOG_RECOVERED). A maintenance flag file
    ilink-watchdog-off silences everything — touch it while the
    bridge is intentionally stopped, remove it after. Exit 0 when
    fresh, recovered or disabled; 1 when stale."""
    state_dir = _hook_state_dir()
    if os.path.exists(os.path.join(state_dir, "ilink-watchdog-off")):
        print("WATCHDOG_DISABLED")
        return 0
    hb = os.path.join(state_dir, "ilink-heartbeat")
    now = int(time.time())
    try:
        age = now - int(os.stat(hb).st_mtime)
    except OSError:
        age = None
    state_path = os.path.join(state_dir, "ilink-watchdog-state.json")
    try:
        with open(state_path) as f:
            alerted = bool(json.load(f).get("alerted"))
    except Exception:
        alerted = False

    def _set_alerted(value):
        try:
            _atomic_write(state_path,
                          lambda f: json.dump({"alerted": value}, f),
                          mode=None)
        except Exception:
            pass

    if age is None or age > max_age_mins * 60:
        detail = ("no heartbeat yet" if age is None
                  else f"heartbeat {_fmt_age(age)} old")
        if not alerted:
            _set_alerted(True)
            print(f"WATCHDOG_ALERT:{detail}")
        else:
            print(f"WATCHDOG_STALE:{detail}")
        return 1
    if alerted:
        _set_alerted(False)
        print("WATCHDOG_RECOVERED")
        return 0
    print(f"WATCHDOG_OK:heartbeat {_fmt_age(age)} old")
    return 0


def _append_archive_dedup(path, lines):
    """Append lines to a month archive, skipping the part already
    there. Rotation writes archives before replacing chatlog.md, so a
    crash/failure between the two steps used to re-append the same
    block on retry (duplicated history). If the archive already ends
    with the whole block, append nothing; if it ends with a prefix of
    the block (crash mid-append), append only the remainder. The
    archive is forced 0600 either way."""
    block = "".join(lines)
    existing = ""
    try:
        with open(path) as f:
            existing = f.read()
    except FileNotFoundError:
        pass
    if existing.endswith(block):
        remainder = ""
    else:
        remainder = block
        # Longest prefix of block that is already the archive suffix.
        tail = existing[-len(block):] if block else ""
        for k in range(min(len(block), len(tail)), 0, -1):
            if tail.endswith(block[:k]):
                remainder = block[k:]
                break
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        if remainder:
            os.write(fd, remainder.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def cmd_rotate_chatlog():
    """Archive chatlog.md lines from past months into per-month files
    (chatlog-YYYY-MM.md), keeping current-month and undated lines in
    place. Idempotent and retry-safe: archives are appended with
    suffix dedupe (a retry after a mid-rotation failure never
    duplicates lines), archive and chatlog files are forced 0600,
    and the chatlog rewrite goes through a unique tmp name. The
    worker reads the last 30 lines of chatlog.md, which rotation
    never breaks — current-month lines stay, and archives are named
    by month for manual lookup. A missing chatlog is ROTATE_NOTHING,
    not an error. Exit 0 on success or nothing to do, 1 only on a
    write failure."""
    path = os.path.join(BRIDGE, "chatlog.md")
    try:
        with open(path) as f:
            lines = f.readlines()
    except FileNotFoundError:
        print("ROTATE_NOTHING:no chatlog")
        return 0
    cur_month = time.strftime("%Y-%m", time.localtime())
    keep = []
    archived = {}
    for line in lines:
        m = re.match(r"\[(\d{4}-\d{2})-\d{2}", line)
        month = m.group(1) if m else None
        if month and month != cur_month:
            archived.setdefault(month, []).append(line)
        else:
            keep.append(line)
    if not archived:
        print("ROTATE_NOTHING:nothing from past months")
        return 0
    try:
        for month, mls in sorted(archived.items()):
            _append_archive_dedup(
                os.path.join(BRIDGE, f"chatlog-{month}.md"), mls)
        tmp = (f"{path}.tmp-rotate-{os.getpid()}-"
               f"{random.randint(0, 0xFFFFFF):06x}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, "".join(keep).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except OSError as e:
        print(f"ROTATE_FAILED:{type(e).__name__}")
        return 1
    total = sum(len(v) for v in archived.values())
    print(f"ROTATE_OK:archived {total} line(s) into "
          f"{len(archived)} month file(s)")
    return 0

def _newest_backup(target):
    """Newest '<target>.bak-*' file by mtime, or None. Covers both
    backup schemes: update-to's '.bak-<tag>' and the port script's
    '.bak-<date>-<label>'. Pre-rollback copies ('.bak-pre-rollback-*')
    are valid sources too — rolling back twice returns to the state
    before the first rollback."""
    d = os.path.dirname(target) or "."
    base = os.path.basename(target) + ".bak-"
    try:
        names = os.listdir(d)
    except OSError:
        return None
    cands = [os.path.join(d, n) for n in names
             if n.startswith(base) and os.path.isfile(os.path.join(d, n))]
    if not cands:
        return None
    return max(cands, key=lambda p: os.stat(p).st_mtime)


def cmd_rollback(hook_dir=None, script_path=None):
    """Restore ilink.py (and, with --hook-dir, the hook scripts) from
    the newest .bak-* backup next to each file — the backups update-to
    and the port script leave behind. All-or-nothing: every target
    must have a backup and every backup must verify (compile check
    for ilink.py, bash -n for hook scripts) before anything is
    swapped. Current files are first copied to
    '.bak-pre-rollback-<epoch>' so a rollback is itself reversible.
    State files are never touched (same rule as update-to), and the
    worker contract (AGENTS.md) is not rolled back — it is manual
    anyway. After swapping, the restored script's health --offline
    runs best-effort and its verdict is reported (HEALTH:<verdict>)
    without changing the exit code. Prints ROLLBACK_OK:<backup> plus
    RESTORED lines, or ROLLBACK_FAILED:<reason>. Exit 0/1."""
    if script_path is None:
        script_path = os.path.abspath(__file__)
    targets = [("ilink.py", script_path)]
    if hook_dir:
        for name in HOOK_SCRIPT_FILES:
            targets.append((name, os.path.join(hook_dir, name)))
    plan = []  # (kind, target, backup, content)
    for kind, target in targets:
        backup = _newest_backup(target)
        if backup is None:
            print(f"ROLLBACK_FAILED:no-backup:{kind}")
            return 1
        try:
            with open(backup) as f:
                content = f.read()
        except OSError as e:
            print(f"ROLLBACK_FAILED:read:{kind}:{type(e).__name__}")
            return 1
        err = (_verify_python_source(content) if kind == "ilink.py"
               else _verify_shell_source(content))
        if err:
            print(f"ROLLBACK_FAILED:verify:{kind}:{err[:200]}")
            return 1
        plan.append((kind, target, backup, content))
    for kind, target, backup, content in plan:
        if os.path.exists(target):
            _copy_file(target,
                       target + f".bak-pre-rollback-{int(time.time())}")
        tmp = target + f".tmp-rollback-{os.getpid()}"
        try:
            mode = os.stat(target).st_mode & 0o777
        except OSError:
            mode = 0o644
        with open(tmp, "w") as f:
            f.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    # Best-effort health check of the restored script: it proves the
    # restored file not only compiles but runs. Informational only —
    # a stale token makes health return 2, which must not fail a
    # restore that itself succeeded, so the verdict never changes
    # this command's exit code.
    health_verdict = None
    try:
        import subprocess
        proc = subprocess.run(
            [sys.executable, script_path, "health", "--offline"],
            capture_output=True, text=True, timeout=30)
        for line in proc.stdout.splitlines():
            if line.startswith("verdict: "):
                health_verdict = line.split("verdict: ", 1)[1]
                break
    except Exception:
        pass
    print(f"ROLLBACK_OK:{os.path.basename(plan[0][2])}")
    for kind, target, backup, content in plan:
        print(f"RESTORED:{kind} from {os.path.basename(backup)}")
    if health_verdict:
        print(f"HEALTH:{health_verdict}")
    return 0


def cmd_stats():
    """Offline snapshot from local files only (no server calls, so it
    works while the bridge is down). Today's chatlog exchanges and
    send-audit outcomes (local-midnight boundary), send-ledger size,
    quote-cache size, media dir usage, session age, and queue backlog
    (same strict queue rule as health). A missing file is a zero,
    never a failure — stats is a diagnostic, so exit code is always
    0."""
    today = time.strftime("%Y-%m-%d", time.localtime())
    try:
        today_start = int(time.mktime(time.strptime(today, "%Y-%m-%d")))
    except Exception:
        today_start = 0
    out = ["STATS", f"version: v{VERSION}"]
    user_n = bot_n = 0
    try:
        with open(os.path.join(BRIDGE, "chatlog.md")) as f:
            for line in f:
                if line.startswith(f"[{today}"):
                    if "] 用户：" in line:
                        user_n += 1
                    elif "] 我：" in line:
                        bot_n += 1
    except OSError:
        pass
    out.append(f"chatlog today: {user_n} user / {bot_n} bot lines")
    ok_n = fail_n = 0
    try:
        with open(SEND_AUDIT_FILE) as f:
            for line in f:
                try:
                    entry = json.loads(line)
                    if int(entry.get("ts", 0) or 0) < today_start:
                        continue
                    if entry.get("result") == "ok":
                        ok_n += 1
                    else:
                        fail_n += 1
                except (ValueError, AttributeError, TypeError):
                    # A corrupt audit line (non-numeric ts, a JSON
                    # array instead of an object, ...) must never
                    # crash stats: skip it and keep counting.
                    continue
    except OSError:
        pass
    out.append(f"sends today: {ok_n} ok / {fail_n} failed")
    try:
        out.append(f"ledger: {len(_load_send_ledger())} entries")
    except LedgerCorrupt:
        out.append("ledger: CORRUPT (fail-closed, see health)")
    except Exception:
        out.append("ledger: unreadable")
    try:
        cache = _load_quote_cache()
        out.append(f"quote cache: {len(cache['by_id'])} entries, "
                   f"{len(cache['by_svr'])} svr mappings")
    except Exception:
        out.append("quote cache: unreadable")
    try:
        names = os.listdir(MEDIA_DIR)
        total = 0
        for name in names:
            try:
                total += os.path.getsize(os.path.join(MEDIA_DIR, name))
            except OSError:
                pass
        out.append(f"media: {len(names)} file(s), "
                   f"{total / (1024 * 1024):.1f} MB")
    except OSError:
        out.append("media: no dir yet")
    try:
        sess = load_session()
        if sess and sess.get("login_at"):
            out.append("session: logged in "
                       f"({_fmt_age(int(time.time()) - int(sess['login_at']))} ago)")
        elif sess:
            out.append("session: present (no login_at)")
        else:
            out.append("session: none")
    except Exception:
        out.append("session: unreadable")
    pend_path = os.path.join(_hook_state_dir(), "ilink-pending.json")
    pend_n, pend_corrupt = _queue_count(pend_path)
    if pend_corrupt:
        out.append("queue: pending CORRUPT (hook quarantines it)")
    else:
        oldest = _queue_oldest_wait(pend_path, int(time.time()))
        out.append(f"queue: {pend_n} pending"
                   + (f", oldest waiting {_fmt_age(oldest)}"
                      if oldest is not None and pend_n else ""))
    proc_path = os.path.join(_hook_state_dir(), "ilink-processing.json")
    if os.path.exists(proc_path):
        proc_n, proc_corrupt = _queue_count(proc_path)
        out.append("queue: processing CORRUPT" if proc_corrupt
                   else f"queue: {proc_n} processing")
    else:
        out.append("queue: 0 processing")
    out.append(_download_summary_line()[0])
    _dep_version, _dep_ok, dep_detail = _cryptography_status()
    out.append(f"dependencies: cryptography {dep_detail}")
    unknown_book, unknown_problem, _bad = _load_unknown_senders()
    if unknown_problem:
        out.append("unknown senders: CORRUPT")
    else:
        out.append("unknown senders: "
                   f"{sum(1 for e in unknown_book.values() if e.get('status', 'pending') == 'pending')} "
                   "awaiting approval")
    for line in out:
        print(line if line == "STATS" else f"STATS {line}")
    return 0


def cmd_preflight():
    """Pre-login environment check for first-time deployers: Python
    version (>= 3.10), cryptography inside the supported >=41,<52
    range with a passing AES round-trip (media decryption depends on
    it — a missing module once broke decryption silently),
    network reachability to the iLink API host (any HTTP response at
    all, even an error status, proves network + TLS work), and data /
    media dir writability. No login needed, no state touched.
    Prints PREFLIGHT lines + PREFLIGHT_OK / PREFLIGHT_FAILED.
    Exit 0/1."""
    results = []

    def _check(name, ok, detail):
        results.append((name, ok, detail))

    if sys.version_info >= (3, 10):
        _check("python", True, ".".join(map(str, sys.version_info[:3])))
    else:
        _check("python", False,
               f"{'.'.join(map(str, sys.version_info[:3]))} < 3.10")
    _dep_version, dep_ok, dep_detail = _cryptography_status()
    _check("cryptography", dep_ok, dep_detail)
    try:
        urllib.request.urlopen(BASE_URL, timeout=8)
        _check("network", True, "ilinkai reachable")
    except urllib.error.HTTPError:
        _check("network", True, "ilinkai answered (HTTP error status)")
    except Exception as e:
        _check("network", False, f"unreachable: {type(e).__name__}")
    for name, path in (("data dir", BRIDGE), ("media dir", MEDIA_DIR)):
        if os.path.isdir(path) and os.access(path, os.W_OK):
            _check(name, True, path)
        else:
            _check(name, False, f"{path} not writable")
    for name, ok, detail in results:
        print(f"PREFLIGHT {name}: {'PASS' if ok else 'FAIL'} ({detail})")
    failed = [n for n, ok, _ in results if not ok]
    if failed:
        print(f"PREFLIGHT_FAILED: {', '.join(failed)}")
        return 1
    print("PREFLIGHT_OK")
    return 0


def _pop_key(args):
    """Extract a trailing '--key <id>' pair from an argv tail.
    Returns (key_or_None, remaining_args). A '--key' with no following
    value is ignored rather than crashing."""
    rest = list(args)
    key = None
    if "--key" in rest:
        i = rest.index("--key")
        if i + 1 < len(rest):
            key = rest[i + 1]
            del rest[i:i + 2]
    return key, rest


def _int_arg(value, usage):
    """Parse an int CLI arg; on failure print usage and return None
    (callers return exit 2) instead of an uncaught ValueError."""
    try:
        return int(value)
    except (TypeError, ValueError):
        print(f"usage: {usage}", file=sys.stderr)
        return None


def _need(argv, n, usage):
    """Arg-count guard: missing args print usage to stderr and exit 2
    instead of raising a bare IndexError traceback."""
    if len(argv) < n:
        print(f"usage: {usage}", file=sys.stderr)
        return False
    return True


def main(argv):
    """CLI dispatch. Returns an exit code (does not call sys.exit itself,
    so tests can call it directly)."""
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "qrcode":
        cmd_qrcode()
        return 0
    if cmd == "login":
        usage = ("ilink.py login <qrcode> [wait_secs] "
                 "[--verify-code <PIN>]")
        if not _need(argv, 3, usage):
            return 2
        wait = 300
        verify_code = None
        args = argv[3:]
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--verify-code" and i + 1 < len(args):
                verify_code = args[i + 1]
                i += 2
            elif arg.startswith("--verify-code="):
                verify_code = arg.split("=", 1)[1]
                i += 1
            elif arg.isdigit():
                wait = _int_arg(arg, usage)
                if wait is None:
                    return 2
                i += 1
            else:
                print(f"usage: {usage}", file=sys.stderr)
                return 2
        return cmd_login(argv[2], wait, verify_code=verify_code)
    if cmd == "bind":
        if len(argv) > 2:
            secs = _int_arg(argv[2], "ilink.py bind [seconds]")
            if secs is None:
                return 2
        else:
            secs = BIND_DEFAULT_SECONDS
        return cmd_bind(secs)
    if cmd == "unknown-senders":
        if len(argv) > 2 and argv[2] == "list":
            return cmd_unknown_senders("list")
        if len(argv) > 3 and argv[2] == "reject":
            return cmd_unknown_senders("reject", argv[3])
        print("usage: ilink.py unknown-senders list|reject <id>",
              file=sys.stderr)
        return 2
    if cmd == "owner-baseline":
        return cmd_owner_baseline()
    if cmd == "poll":
        return cmd_poll()
    if cmd == "commit":
        return cmd_commit()
    if cmd == "download-worker":
        if not _need(argv, 3, "ilink.py download-worker <task_id>"):
            return 2
        return cmd_download_worker(argv[2])
    if cmd == "queue-merge-processing":
        if not _need(argv, 4, "ilink.py queue-merge-processing "
                              "<pending_path> <processing_path>"):
            return 2
        return cmd_queue_merge_processing(argv[2], argv[3])
    if cmd == "download-done-merge":
        if not _need(argv, 3, "ilink.py download-done-merge <pending_path>"):
            return 2
        return cmd_download_done_merge(argv[2])
    if cmd == "health":
        return cmd_health(offline="--offline" in argv)
    if cmd == "smoke-test":
        no_send = "--no-send" in argv
        to = None
        args = [a for a in argv[2:] if a != "--no-send"]
        for i, a in enumerate(args):
            if a == "--to" and i + 1 < len(args):
                to = args[i + 1]
        return cmd_smoke_test(no_send=no_send, to_user_id=to)
    if cmd == "watchdog":
        age = WATCHDOG_MAX_AGE_MINS
        args = argv[2:]
        for i, a in enumerate(args):
            if a == "--max-age-mins" and i + 1 < len(args):
                parsed = _int_arg(args[i + 1],
                                  "ilink.py watchdog [--max-age-mins N]")
                if parsed is None:
                    return 2
                age = parsed
        return cmd_watchdog(age)
    if cmd == "rotate-chatlog":
        return cmd_rotate_chatlog()
    if cmd == "rollback":
        hook_dir = None
        args = argv[2:]
        for i, a in enumerate(args):
            if a == "--hook-dir" and i + 1 < len(args):
                hook_dir = args[i + 1]
        return cmd_rollback(hook_dir=hook_dir)
    if cmd == "stats":
        return cmd_stats()
    if cmd == "preflight":
        return cmd_preflight()
    if cmd == "prune-media":
        # Strict parsing: this command deletes files, so an unknown
        # flag, a missing value, or an out-of-range number must be a
        # usage error (exit 2, nothing deleted), never a silent
        # fall-back to defaults.
        usage = ("ilink.py prune-media [--max-age-days N>=1] "
                 "[--max-total-mb N>=1] [--dry-run]")
        dry_run = False
        age = MEDIA_PRUNE_MAX_AGE_DAYS
        total_mb = MEDIA_PRUNE_MAX_TOTAL_BYTES // (1024 * 1024)
        args = argv[2:]
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--dry-run":
                dry_run = True
                i += 1
            elif arg in ("--max-age-days", "--max-total-mb"):
                if i + 1 >= len(args):
                    print(f"usage: {usage}", file=sys.stderr)
                    return 2
                parsed = _int_arg(args[i + 1], usage)
                if parsed is None or parsed < 1:
                    print(f"usage: {usage}", file=sys.stderr)
                    return 2
                if arg == "--max-age-days":
                    age = parsed
                else:
                    total_mb = parsed
                i += 2
            else:
                print(f"usage: {usage}", file=sys.stderr)
                return 2
        return cmd_prune_media(age, total_mb * 1024 * 1024, dry_run)
    if cmd == "version-check":
        return cmd_version_check(notify="--notify" in argv)
    if cmd == "update-to":
        if not _need(argv, 3, "ilink.py update-to <tag> [--hook-dir <dir>]"):
            return 2
        hook_dir = None
        args = argv[3:]
        for i, a in enumerate(args):
            if a == "--hook-dir" and i + 1 < len(args):
                hook_dir = args[i + 1]
        return cmd_update_to(argv[2], hook_dir=hook_dir)
    if cmd == "subscribe":
        if not _need(argv, 3, "ilink.py subscribe <owner_id>"):
            return 2
        return cmd_subscribe(argv[2])
    if cmd == "unsubscribe":
        if not _need(argv, 3, "ilink.py unsubscribe <owner_id>"):
            return 2
        return cmd_unsubscribe(argv[2])
    if cmd == "send":
        if not _need(argv, 5, "ilink.py send <to> <ctx> <text> [--key <id>]"):
            return 2
        key, _ = _pop_key(argv[5:])
        return cmd_send(argv[2], argv[3], argv[4], key=key)
    if cmd == "proactive":
        if not _need(argv, 4, "ilink.py proactive <to> <text> [--key <id>]"):
            return 2
        key, _ = _pop_key(argv[4:])
        return cmd_proactive(argv[2], argv[3], key=key)
    if cmd == "typing":
        if not _need(argv, 4, "ilink.py typing <to> <start|stop>"):
            return 2
        return cmd_typing(argv[2], argv[3])
    if cmd in ("send-image", "send-file", "send-video"):
        if not _need(argv, 5, f"ilink.py {cmd} <to> <ctx> <path> [--key <id>]"):
            return 2
        key, _ = _pop_key(argv[5:])
        return cmd_send_media(argv[2], argv[3], argv[4],
                              {"send-image": 2, "send-file": 4,
                               "send-video": 5}[cmd], key=key)
    if cmd == "send-voice":
        if not _need(argv, 5, "ilink.py send-voice <to> <ctx> <path> [playtime_ms] [--key <id>]"):
            return 2
        key, rest = _pop_key(argv[5:])
        if rest:
            playtime = _int_arg(rest[0], "ilink.py send-voice <to> <ctx> <path> [playtime_ms]")
            if playtime is None:
                return 2
        else:
            playtime = 0
        return cmd_send_media(argv[2], argv[3], argv[4], 3, playtime, key=key)
    if cmd in ("proactive-image", "proactive-file", "proactive-video"):
        if not _need(argv, 4, f"ilink.py {cmd} <to> <path> [--key <id>]"):
            return 2
        key, _ = _pop_key(argv[4:])
        return cmd_proactive_media(argv[2], argv[3],
                                   {"proactive-image": 2, "proactive-file": 4,
                                    "proactive-video": 5}[cmd], key=key)
    if cmd == "proactive-voice":
        if not _need(argv, 4, "ilink.py proactive-voice <to> <path> [playtime_ms] [--key <id>]"):
            return 2
        key, rest = _pop_key(argv[4:])
        if rest:
            playtime = _int_arg(rest[0], "ilink.py proactive-voice <to> <path> [playtime_ms]")
            if playtime is None:
                return 2
        else:
            playtime = 0
        return cmd_proactive_media(argv[2], argv[3], 3, playtime, key=key)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
