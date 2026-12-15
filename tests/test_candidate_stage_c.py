#!/usr/bin/env python3
"""Stage C low-risk candidates from the 2026-12-14/15 inventory
rounds: state-file shape validation, locks/merges, download chain,
media/API/diag hardening, CLI strictness, diagnostics and env parsing.
"""
import base64
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-stagec-")
STATE_DIR = tempfile.mkdtemp(prefix="ilink-test-stagec-state-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR
import ilink  # noqa: E402

_ATTRS = (
    ("session.json", "SESSION_FILE"), ("contacts.json", "CONTACTS_FILE"),
    ("seen_ids.json", "SEEN_FILE"), ("quote_cache.json", "QUOTE_CACHE_FILE"),
    ("quote_cache.lock", "QUOTE_CACHE_LOCK_FILE"),
    ("send_ledger.json", "SEND_LEDGER_FILE"),
    ("send_ledger.lock", "SEND_LEDGER_LOCK_FILE"),
    ("send_audit.jsonl", "SEND_AUDIT_FILE"),
    ("inbound_diag.log", "INBOUND_DIAG_FILE"),
    ("delivery_pending.json", "DELIVERY_PENDING_FILE"),
    ("version_notify.json", "VERSION_NOTIFY_FILE"),
    ("subscribe_ask.json", "SUBSCRIBE_ASK_FILE"),
    ("token_stale.json", "TOKEN_STALE_FILE"),
    ("update_offer.json", "UPDATE_OFFER_FILE"),
)


def pin():
    ilink.BRIDGE = DATA_DIR
    ilink.MEDIA_DIR = os.path.join(DATA_DIR, "media")
    for name, attr in _ATTRS:
        setattr(ilink, attr, os.path.join(DATA_DIR, name))
    ilink.DELIVERY_PENDING_LOCK_FILE = os.path.join(
        DATA_DIR, "delivery_pending.lock")
    os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR
    os.makedirs(ilink.MEDIA_DIR, exist_ok=True)


def write(name, content):
    path = os.path.join(DATA_DIR, name)
    mode = "wb" if isinstance(content, bytes) else "w"
    with open(path, mode) as f:
        f.write(content if isinstance(content, (str, bytes))
                else json.dumps(content))
    return path


def read(name):
    with open(os.path.join(DATA_DIR, name)) as f:
        return json.load(f)


def run(fn, *args, **kw):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = fn(*args, **kw)
    return code, buf.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        pin()
        for base in (DATA_DIR, STATE_DIR):
            for name in os.listdir(base):
                path = os.path.join(base, name)
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    os.remove(path)
        os.makedirs(ilink.MEDIA_DIR, exist_ok=True)
        write("owner.json", {"owner_id": "owner-1",
                             "owner_ids": ["owner-1"]})
        write("session.json", {"bot_token": "tok",
                               "login_at": int(time.time())})


class PrimitiveTest(Base):
    def test_read_capped_truncates_greedy_chunk_and_deadline(self):
        class Greedy:
            def read(self, n):
                return b"x" * 5000
        data, complete = ilink._read_capped(Greedy(), 1000)
        self.assertEqual(len(data), 1001)
        self.assertFalse(complete)
        data, complete = ilink._read_capped(
            io.BytesIO(b"hello"), 100,
            deadline=time.monotonic() - 1)
        self.assertFalse(complete)

    def test_atomic_write_no_symlink_follow_no_residue(self):
        victim = write("victim.txt", "keep")
        target = os.path.join(DATA_DIR, "state.json")
        # Predictable-name symlink attack no longer applies; also a
        # writer failure leaves no tmp behind.
        def bad_writer(f):
            f.write('{"bot_token": "secret"')
            raise ValueError("boom")
        with self.assertRaises(ValueError):
            ilink._atomic_write(target, bad_writer)
        self.assertEqual([n for n in os.listdir(DATA_DIR)
                          if ".tmp-" in n], [])
        ilink._atomic_write(target, lambda f: f.write("{}"))
        self.assertEqual(oct(os.stat(target).st_mode & 0o777), "0o600")
        with open(victim) as f:
            self.assertEqual(f.read(), "keep")

    def test_diag_malformed_and_sanitized(self):
        ilink._diag_inbound({"message_type": "secret-value",
                             "item_list": [{"type": [1],
                                            "weird key!": 1},
                                           {"type": 4, "file_item": {
                                               "file_name": 123}}]})
        ilink._diag_media(4, "x", event="forged", ts=1,
                          last_err="HTTPError:https://x/?token=abc")
        with open(ilink.INBOUND_DIAG_FILE) as f:
            text = f.read()
        self.assertNotIn("secret-value", text)
        self.assertNotIn("weird key", text)
        self.assertNotIn("forged", text)
        self.assertNotIn("token=abc", text)
        for line in text.splitlines():
            json.loads(line)

    def test_diag_byte_trim(self):
        with open(ilink.INBOUND_DIAG_FILE, "w") as f:
            for i in range(400):
                f.write(json.dumps({"i": i, "pad": "x" * 1000}) + "\n")
        ilink._diag_write({"event": "new"})
        self.assertLessEqual(os.path.getsize(ilink.INBOUND_DIAG_FILE),
                             ilink.INBOUND_DIAG_CAP_BYTES)


class MediaDownloadTest(Base):
    def test_aes_key_strict_and_retryable(self):
        good = base64.b64encode(bytes(range(16))).decode()
        self.assertEqual(ilink._parse_aes_key(good), bytes(range(16)))
        hexkey = base64.b64encode(b"0123456789abcdef" * 2).decode()
        self.assertEqual(len(ilink._parse_aes_key(hexkey)), 16)
        for bad in (123, "!!!not-base64!!!",
                    base64.b64encode(b"0123456789abcdef0123456789abcde ").decode(),
                    base64.b64encode(b"short").decode()):
            with self.assertRaises(ValueError):
                ilink._parse_aes_key(bad)
        item = {"file_item": {"media": {
            "aes_key": "!!!", "full_url": "https://x.weixin.qq.com/a"}}}
        self.assertFalse(ilink._dl_item_retryable(item, 4))
        item["file_item"]["media"] = {
            "aes_key": good, "encrypt_type": 2,
            "full_url": "https://x.weixin.qq.com/a"}
        self.assertFalse(ilink._dl_item_retryable(item, 4))
        self.assertIsNone(ilink.download_media_item(item, 4))
        self.assertFalse(ilink._dl_item_retryable("nope", 4))
        self.assertFalse(ilink._dl_item_retryable(
            {"file_item": "nope"}, 4))

    def test_range_start_mismatch_rejected(self):
        class Resp:
            status = 206
            headers = {"Content-Range": "bytes 0-99/200",
                       "Content-Length": "100"}
            def read(self, n=-1):
                return b"x" * 100
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        with mock.patch.object(ilink, "_wechat_urlopen",
                               return_value=Resp()):
            status, data, total, complete = ilink._http_get_range(
                "https://novac2c.cdn.weixin.qq.com/c2c/x", start=100,
                end=199)
        self.assertEqual((data, complete), (b"", False))

    def test_outbound_media_guards(self):
        empty = write("empty.jpg", b"")
        code, out = run(ilink.cmd_send_media, "owner-1", "ctx",
                        empty, 2)
        self.assertIn("MEDIA_EMPTY", out)
        text = write("note.jpg", b"hello")
        code, out = run(ilink.cmd_send_media, "owner-1", "ctx",
                        text, 2)
        self.assertIn("MEDIA_TYPE_MISMATCH", out)
        fifo = os.path.join(DATA_DIR, "pipe.jpg")
        os.mkfifo(fifo)
        code, out = run(ilink.cmd_send_media, "owner-1", "ctx",
                        fifo, 2)
        self.assertIn("MEDIA_NOT_REGULAR_FILE", out)
        data, err = ilink._read_send_file(
            write("ok.png", b"\x89PNG\r\n\x1a\nrest"), 2)
        self.assertIsNone(err)
        self.assertTrue(data.startswith(b"\x89PNG"))


class DownloadChainTest(Base):
    def _item(self, name="a.pdf"):
        return {"type": 4, "file_item": {
            "file_name": name,
            "media": {"aes_key": base64.b64encode(
                bytes(range(16))).decode(),
                "full_url": "https://novac2c.cdn.weixin.qq.com/x"}}}

    def test_task_id_distinct_per_item_index(self):
        with mock.patch.object(ilink, "_spawn_download_worker"):
            t1 = ilink._dl_start_or_reuse(self._item(), 4, "owner-1",
                                          "m1", "ctx", item_index=0)
            t2 = ilink._dl_start_or_reuse(self._item(), 4, "owner-1",
                                          "m1", "ctx", item_index=1)
            t1b = ilink._dl_start_or_reuse(self._item(), 4, "owner-1",
                                           "m1", "ctx", item_index=0)
        self.assertNotEqual(t1["task_id"], t2["task_id"])
        self.assertEqual(t1["task_id"], t1b["task_id"])

    def test_decline_stops_active_and_awaiting(self):
        with mock.patch.object(ilink, "_spawn_download_worker"):
            active = ilink._dl_start_or_reuse(self._item(), 4,
                                              "owner-1", "m1", "ctx")
            waiting = ilink._dl_start_or_reuse(self._item(), 4,
                                               "owner-1", "m2", "ctx")
        task = ilink._dl_load(waiting["task_id"])
        task["status"] = "awaiting_decision"
        ilink._dl_save(task)
        result = ilink._dl_handle_owner_command("不用了", "owner-1")
        self.assertEqual(result["action"], "decline")
        self.assertEqual(set(result["task_ids"]),
                         {active["task_id"], waiting["task_id"]})
        self.assertTrue(ilink._dl_load(active["task_id"])
                        ["stop_requested"])
        cancelled = ilink._dl_load(waiting["task_id"])
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertNotIn("item", cancelled)  # scrubbed

    def test_awaiting_expires_and_terminal_cleanup(self):
        with mock.patch.object(ilink, "_spawn_download_worker"):
            waiting = ilink._dl_start_or_reuse(self._item(), 4,
                                               "owner-1", "m1", "ctx")
        task = ilink._dl_load(waiting["task_id"])
        task["status"] = "awaiting_decision"
        ilink._dl_save(task)
        task = ilink._dl_load(waiting["task_id"])
        task["updated_at"] = int(time.time()) - 8 * 86400
        # _dl_save refreshes updated_at; write directly.
        with open(ilink._dl_task_path(task["task_id"]), "w") as f:
            json.dump(task, f)
        self.assertIsNone(
            ilink._dl_handle_owner_command("继续", "owner-1"))
        self.assertEqual(ilink._dl_load(waiting["task_id"])["status"],
                         "cancelled")

    def test_worker_single_instance_and_shape(self):
        with mock.patch.object(ilink, "_spawn_download_worker"):
            task = ilink._dl_start_or_reuse(self._item(), 4,
                                            "owner-1", "m1", "ctx")
        lock_path = os.path.join(ilink._dl_tasks_dir(),
                                 f"{task['task_id']}.worker.lock")
        with ilink._best_effort_file_lock(lock_path) as locked:
            self.assertTrue(locked)
            attempts = []
            code = ilink.cmd_download_worker(
                task["task_id"], sleep_fn=lambda s: None,
                attempt_fn=lambda i, t: attempts.append(1))
            self.assertEqual(code, 0)
            self.assertEqual(attempts, [])
        # Wrong-shaped task reads as corrupt, never crashes.
        bad = ilink._dl_load(task["task_id"])
        bad["round_attempts"] = "three"
        with open(ilink._dl_task_path(task["task_id"]), "w") as f:
            json.dump(bad, f)
        self.assertIsNone(ilink._dl_load(task["task_id"]))

    def test_notify_failure_retries_third_notice(self):
        with mock.patch.object(ilink, "_spawn_download_worker"):
            task = ilink._dl_start_or_reuse(self._item(), 4,
                                            "owner-1", "m1", "ctx")
        t = ilink._dl_load(task["task_id"])
        t["round_attempts"] = 2
        ilink._dl_save(t)
        calls = []
        def fake_notify(task_, text, key):
            calls.append(key)
            return len(calls) >= 2  # first fails, second lands
        attempts = {"n": 0}
        def attempt(item, item_type):
            attempts["n"] += 1
            if attempts["n"] >= 3:
                return "/tmp/done.pdf"
            return None
        with mock.patch.object(ilink, "_dl_notify",
                               side_effect=fake_notify), \
                mock.patch.object(ilink, "_dl_append_done"):
            ilink.cmd_download_worker(task["task_id"],
                                      sleep_fn=lambda s: None,
                                      attempt_fn=attempt)
        self.assertEqual(len(calls), 2)
        self.assertTrue(ilink._dl_load(task["task_id"])
                        ["notified_third"])

    def test_append_done_preserves_corrupt_queue(self):
        write("download_done.json", "{corrupt")
        task = {"task_id": "abc", "owner_id": "owner-1",
                "item_type": 4, "file_name": "a.pdf",
                "message_id": "m1", "attempts_total": 3}
        ilink._dl_append_done(task, "/tmp/a.pdf")
        names = os.listdir(DATA_DIR)
        self.assertTrue(any(n.startswith("download_done.json.corrupt-")
                            for n in names))
        self.assertEqual(len(read("download_done.json")), 1)
        # Quote cache backfilled with the late media path.
        cache = ilink._load_quote_cache()
        self.assertEqual(cache["by_id"]["m1"]["media_path"], "/tmp/a.pdf")


class StateShapeTest(Base):
    def test_ledger_shape_fail_closed_and_client_id(self):
        now = int(time.time())
        for entry in ("x", {"client_id": {"a": 1}, "at": now},
                      {"client_id": "c", "at": now + 10 ** 7},
                      {"client_id": "c", "at": now, "status": "weird"},
                      {"at": now, "status": "sent"}):
            write("send_ledger.json", {"k": entry})
            with self.assertRaises(ilink.LedgerCorrupt):
                ilink._load_send_ledger()
        cid = ilink._new_client_id()
        self.assertRegex(cid, r"^muse-wechat-[0-9a-f]{16}$")

    def test_audit_concurrent_trim_loses_nothing(self):
        with open(ilink.SEND_AUDIT_FILE, "w") as f:
            for i in range(1000):
                f.write(json.dumps({"ts": i, "result": "old"}) + "\n")
        def writer(n):
            for i in range(30):
                ilink._audit_send("send", "owner-1", f"new-{n}-{i}", "ok")
        threads = [threading.Thread(target=writer, args=(n,))
                   for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        with open(ilink.SEND_AUDIT_FILE) as f:
            rows = [json.loads(ln) for ln in f]
        self.assertLessEqual(len(rows), ilink.SEND_AUDIT_CAP)
        self.assertEqual(
            sum(1 for r in rows
                if str(r.get("client_id", "")).startswith("new-")), 240)

    def test_delivery_shape_kind_and_prune_audit(self):
        write("delivery_pending.json",
              {"bad": "x", "bad2": {"at": "soon"},
               "old": {"to": "owner-1", "client_id": "c1",
                       "at": int(time.time()) - 1000, "kind": "media"}})
        confirmed, unconfirmed = ilink._check_delivery_pending(set())
        self.assertEqual(unconfirmed, ["old"])
        with open(ilink.SEND_AUDIT_FILE) as f:
            row = json.loads(f.readline())
        self.assertEqual((row["result"], row["kind"]),
                         ("no_echo", "media"))

    def test_quote_shape_and_echo_no_downgrade(self):
        now = int(time.time())
        write("quote_cache.json", {
            "by_id": {"m1": {"text": "[文件：a.pdf]", "kind": "file",
                             "at": now, "media_path": "/tmp/a.pdf"},
                      "bad": "x", "bad2": {"text": 1, "at": now}},
            "by_svr": {"s1": "m1", "s2": ["x"]}})
        cache = ilink._load_quote_cache()
        self.assertEqual(set(cache["by_id"]), {"m1"})
        self.assertEqual(cache["by_svr"], {"s1": "m1"})
        ilink._quote_cache_upsert({"m1": {
            "text": "[文件：a.pdf]", "kind": "file", "from": "bot",
            "at": now + 1}})  # echo descriptor, no media_path
        entry = ilink._load_quote_cache()["by_id"]["m1"]
        self.assertEqual(entry["media_path"], "/tmp/a.pdf")

    def test_contacts_shape_and_merge_preserves_ticket(self):
        write("contacts.json", {
            "owner-1": {"context_token": "ctx", "updated_at": 1,
                        "typing_ticket": "ticket",
                        "typing_ticket_at": int(time.time())},
            "bad": "x",
            "bad2": {"context_token": {"a": 1}}})
        contacts, bad = ilink._load_contacts_checked()
        self.assertGreaterEqual(bad, 2)
        self.assertNotIn("bad", contacts)
        ilink._merge_contacts("owner-1",
                              {"context_token": "ctx2",
                               "updated_at": int(time.time())})
        entry = ilink.load_contacts()["owner-1"]
        self.assertEqual(entry["context_token"], "ctx2")
        self.assertEqual(entry["typing_ticket"], "ticket")

    def test_session_shape_merge_and_stale_future(self):
        write("session.json", {"bot_token": {"x": 1}, "cursor": 5,
                               "login_at": "yesterday"})
        session, problems = ilink._load_session_checked()
        self.assertEqual(session, {})
        self.assertEqual(len(problems), 3)
        write("session.json", {"bot_token": "newtok", "cursor": "c1",
                               "login_at": int(time.time())})
        ilink._update_session({"cursor": "c2"})
        session = ilink.load_session()
        self.assertEqual((session["bot_token"], session["cursor"]),
                         ("newtok", "c2"))
        write("token_stale.json",
              {"first_seen": int(time.time()) + 10 ** 7})
        self.assertEqual(ilink._note_token_stale(), 0)

    def test_seen_shape_and_commit_validation(self):
        write("seen_ids.json", [[1]])
        ids, corrupt = ilink._load_seen_checked()
        self.assertTrue(corrupt)
        kept, new = ilink.filter_seen([{"message_id": 1}, "junk",
                                       {"message_id": "1"}])
        self.assertEqual(len(kept), 1)
        write("seen_ids.json", [1, "2"])
        self.assertEqual(ilink.load_seen(), ["1", "2"])
        for payload in ({"ids": [{"x": 1}]}, {"ids": ["a"] * 10001}):
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(json.dumps(payload))):
                code, out = run(ilink.cmd_commit)
            self.assertEqual(code, 1)
            self.assertIn("COMMIT_ERROR", out)

    def test_bind_state_validation_ctx_and_cursor(self):
        write("bind_state.json", {"owner_id": "owner-1",
                                  "welcome_sent": 99})
        code, out = run(ilink._deliver_pending_welcome, "tok")
        self.assertIn("BIND_STATE_INVALID", out)
        # Contacts ctx resumes; cursor already advanced is not rewound.
        write("contacts.json", {"owner-1": {
            "context_token": "fresh-ctx",
            "updated_at": int(time.time())}})
        write("session.json", {"bot_token": "tok", "cursor": "BUF-NEW",
                               "login_at": int(time.time())})
        write("bind_state.json", {
            "owner_id": "owner-1", "context_token": None,
            "claim_id": "c1", "claimed_at": int(time.time()) - 10,
            "welcome_sent": 3,
            "commit": {"cursor": "BUF-OLD", "pre_cursor": "BUF-0",
                       "ids": ["m1"]}})
        sent = []
        with mock.patch.object(
                ilink, "_send_welcome_segment",
                side_effect=lambda to, ctx, text, tok, cid:
                (sent.append(ctx), (True, 0))[1]):
            code, out = run(ilink._deliver_pending_welcome, "tok")
        self.assertEqual(code, 0)
        self.assertEqual(sent, ["fresh-ctx"])
        self.assertEqual(ilink.load_session()["cursor"], "BUF-NEW")

    def test_subscribe_guards_and_ask_status(self):
        code, out = run(ilink.cmd_unsubscribe, "stranger")
        self.assertEqual(code, 1)
        self.assertIn("RECIPIENT_NOT_OWNER", out)
        with mock.patch.object(ilink, "_save_version_notify",
                               return_value=False):
            code, out = run(ilink.cmd_subscribe, "owner-1")
        self.assertEqual(code, 1)
        self.assertIn("SUBSCRIBE_SAVE_FAILED", out)
        write("subscribe_ask.json", {"owner_id": "owner-1",
                                     "asked_at": int(time.time())})
        code, out = run(ilink.cmd_subscribe_ask_status, "owner-1")
        self.assertIn("ASK_OPEN", out)
        code, out = run(ilink.cmd_subscribe_ask_status, "other")
        self.assertIn("ASK_NONE", out)
        write("subscribe_ask.json",
              {"owner_id": "owner-1",
               "asked_at": int(time.time()) + 10 ** 6})
        code, out = run(ilink.cmd_subscribe_ask_status, "owner-1")
        self.assertIn("ASK_STALE", out)

    def test_sensitive_patterns_and_bom_text(self):
        for name in (".env.local", "foo.env", "session.json.bak",
                     "owner.json.corrupt-123", "send_ledger.json.tmp-1",
                     "inbound_diag.log", "shared-context.md",
                     "ilink-pending.json", "authorized_keys",
                     "qrcode.svg"):
            path = write(name, "x")
            self.assertEqual(ilink._validate_send_file_path(path),
                             "SEND_FILE_FORBIDDEN", name)
        git_dir = os.path.join(DATA_DIR, ".git")
        os.makedirs(git_dir)
        with open(os.path.join(git_dir, "config"), "w") as f:
            f.write("x")
        self.assertEqual(
            ilink._validate_send_file_path(
                os.path.join(git_dir, "config")), "SEND_FILE_FORBIDDEN")
        self.assertEqual(ilink._validate_send_text("\ufeff--key x"),
                         "SEND_TEXT_LOOKS_LIKE_FLAG")


class ApiAndLoginTest(Base):
    def test_api_non_dict_and_classify(self):
        class Resp:
            def read(self, n=-1):
                return b"[1,2]"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        with mock.patch.object(ilink, "_wechat_urlopen",
                               return_value=Resp()):
            with self.assertRaises(ValueError):
                ilink.api("POST", "ilink/bot/getupdates", {})
        self.assertEqual(ilink._classify_send_response(
            {"code": 0, "errcode": 5, "message_id": "m"},
            require_message_id=True), "app_error")
        self.assertEqual(ilink._classify_send_response(
            {"code": 0, "message_id": {"x": 1}},
            require_message_id=True), "app_error")
        self.assertEqual(ilink._classify_send_response(
            {"code": 0, "ret": 0, "message_id": 123},
            require_message_id=True), "ok")

    def test_login_clears_stale_and_qrcode_ext(self):
        write("token_stale.json",
              {"first_seen": int(time.time()) - 7200})
        ilink._save_login_session({"bot_token": "tok2"})
        self.assertFalse(os.path.exists(ilink.TOKEN_STALE_FILE))
        img = base64.b64encode(b"png-bytes").decode()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ilink._print_qrcode({
                "qrcode": "QR1",
                "qrcode_img_content": f"data:image/svg+xml;base64,{img}"})
        self.assertTrue(os.path.exists(
            os.path.join(DATA_DIR, "qrcode.png")))
        ilink._remove_qrcode_images()
        self.assertFalse(os.path.exists(
            os.path.join(DATA_DIR, "qrcode.png")))
        with self.assertRaises(ValueError):
            ilink._print_qrcode({"nope": 1})

    def test_long_text_audit_records_length(self):
        write("contacts.json", {"owner-1": {
            "context_token": "ctx", "updated_at": int(time.time())}})
        with mock.patch.object(
                ilink, "_send_raw",
                return_value={"code": 0, "message_id": "m1"}):
            code, _out = run(ilink.cmd_proactive, "owner-1", "x" * 5000)
        self.assertEqual(code, 0)
        with open(ilink.SEND_AUDIT_FILE) as f:
            rows = [json.loads(ln) for ln in f]
        self.assertEqual(rows[-1]["text_len"], 5000)
        self.assertNotIn("x" * 100, json.dumps(rows))

    def test_github_url_validation(self):
        self.assertTrue(ilink._validate_github_url(
            "https://api.github.com/repos/a/b"))
        for bad in ("https://evil.example.com/x",
                    "http://api.github.com/x",
                    "https://api.github.com@evil.example.com/x"):
            with self.assertRaises(ValueError):
                ilink._validate_github_url(bad)


class CliAndDiagTest(Base):
    def test_cli_strict(self):
        cases = [
            ["ilink.py", "smoke-test", "--no-sned"],
            ["ilink.py", "health", "--offlin"],
            ["ilink.py", "version-check", "--notfy"],
            ["ilink.py", "proactive", "owner-1", "hello", "world"],
            ["ilink.py", "send", "owner-1", "ctx", "hi", "--key"],
            ["ilink.py", "send", "owner-1", "ctx", "hi",
             "--key", "a", "--key", "b"],
            ["ilink.py", "watchdog", "--max-age-mins"],
            ["ilink.py", "watchdog", "--max-age-mins", "0"],
            ["ilink.py", "rollback", "--hook-dri", "/tmp"],
            ["ilink.py", "poll", "extra"],
            ["ilink.py", "prune-media", "--dry-rn"],
            ["ilink.py", "send-voice", "owner-1", "ctx", "p", "-5"],
        ]
        for argv in cases:
            with contextlib.redirect_stderr(io.StringIO()):
                code = ilink.main(argv)
            self.assertEqual(code, 2, argv)

    def test_watchdog_future_heartbeat(self):
        hb = os.path.join(STATE_DIR, "ilink-heartbeat")
        with open(hb, "w") as f:
            f.write("")
        future = time.time() + 10 ** 6
        os.utime(hb, (future, future))
        code, out = run(ilink.cmd_watchdog)
        self.assertEqual(code, 1)
        self.assertIn("future", out)
        code, _out = run(ilink.cmd_watchdog, 0)
        self.assertEqual(code, 2)

    def test_health_no_owner_and_snapshot_guards(self):
        os.remove(os.path.join(DATA_DIR, "owner.json"))
        code, out = run(ilink.cmd_health, offline=True)
        self.assertEqual(code, 1)
        self.assertIn("no owner bound", out)
        # Snapshot: body updated_at cannot fake freshness; naive and
        # future timestamps warn.
        snap = os.path.join(STATE_DIR, "shared-context.md")
        with open(snap, "w") as f:
            f.write("version: 1\nupdated_at: 2020-01-01T00:00:00+00:00\n"
                    "\nupdated_at: 2999-01-01T00:00:00+00:00\n")
        _line, warn = ilink._shared_context_snapshot_status(
            STATE_DIR, int(time.time()))
        self.assertIn("stale", warn)
        with open(snap, "w") as f:
            f.write("version: 1\nupdated_at: 2026-12-15T00:00:00\n")
        _line, warn = ilink._shared_context_snapshot_status(
            STATE_DIR, int(time.time()))
        self.assertIn("timezone", warn)

    def test_stats_robustness_and_grouping(self):
        today = time.strftime("%Y-%m-%d", time.localtime())
        now = int(time.time())
        write("chatlog.md",
              f"[{today} 10:00] 我：引用 ] 用户：x\n"
              f"[{today} 10:01] 用户：hi\n".encode()
              + b"\xff\xfe bad utf8\n")
        audit = [{"ts": now, "result": "ok"},
                 {"ts": now, "result": "refused"},
                 {"ts": now, "result": "no_echo"},
                 {"ts": float("inf"), "result": "ok"}]
        write("send_audit.jsonl",
              "".join(json.dumps(e) + "\n" for e in audit)
              .replace("Infinity", "1e999").encode() + b"\xff\n")
        os.makedirs(os.path.join(ilink.MEDIA_DIR, "subdir"))
        write(os.path.join("media", "a.jpg"), b"x" * 10)
        code, out = run(ilink.cmd_stats)
        self.assertEqual(code, 0)
        self.assertIn("chatlog today: 1 user / 1 bot", out)
        self.assertIn("sends today: 1 ok / 0 failed", out)
        self.assertIn("refused=1", out)
        self.assertIn("no_echo=1", out)
        self.assertIn("media: 1 file(s)", out)

    def test_env_config_error_and_daemon_parse(self):
        repo = os.path.join(os.path.dirname(
            os.path.abspath(__file__)), "..")
        env = dict(os.environ, ILINK_DATA_DIR=write("afile", "x"))
        proc = subprocess.run(
            [sys.executable, os.path.join(repo, "ilink.py"),
             "health", "--offline"],
            capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("CONFIG_ERROR:ILINK_DATA_DIR", proc.stderr)
        env = dict(os.environ, MERGE_WINDOW="abc",
                   ILINK_DATA_DIR=DATA_DIR)
        proc = subprocess.run(
            [sys.executable, "-c",
             "import daemon; print(daemon.MERGE_WINDOW)"],
            capture_output=True, text=True, env=env, cwd=repo,
            timeout=30)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("25", proc.stdout)
        self.assertIn("MERGE_WINDOW", proc.stderr)


if __name__ == "__main__":
    unittest.main()
