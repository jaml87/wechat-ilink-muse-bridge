#!/usr/bin/env python3
"""Candidate p7/p8 security items: shape validation, VERIFY_URL
trust labelling + single-line login output, same-host API redirects,
ilinkai-only login redirects, bind challenge code, unknown-senders
CLI and the owner-set baseline warning."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-candsec-")
STATE_DIR = tempfile.mkdtemp(prefix="ilink-test-candsec-state-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR
import ilink  # noqa: E402


def pin():
    ilink.BRIDGE = DATA_DIR
    ilink.MEDIA_DIR = os.path.join(DATA_DIR, "media")
    for name, attr in (("session.json", "SESSION_FILE"),
                       ("contacts.json", "CONTACTS_FILE"),
                       ("seen_ids.json", "SEEN_FILE"),
                       ("quote_cache.json", "QUOTE_CACHE_FILE"),
                       ("quote_cache.lock", "QUOTE_CACHE_LOCK_FILE"),
                       ("send_ledger.json", "SEND_LEDGER_FILE"),
                       ("delivery_pending.json", "DELIVERY_PENDING_FILE")):
        setattr(ilink, attr, os.path.join(DATA_DIR, name))
    os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR
    os.makedirs(ilink.MEDIA_DIR, exist_ok=True)


def write(name, content):
    path = os.path.join(DATA_DIR, name)
    with open(path, "w") as f:
        f.write(content if isinstance(content, str) else json.dumps(content))
    return path


def msg(mid, sender, text="hi", ctx=None):
    return {"message_id": mid, "message_type": 1, "from_user_id": sender,
            "context_token": ctx or f"ctx-{sender}",
            "item_list": [{"type": 1, "text_item": {"text": text}}]}


class Base(unittest.TestCase):
    def setUp(self):
        pin()
        for base in (DATA_DIR, STATE_DIR):
            for name in os.listdir(base):
                path = os.path.join(base, name)
                if os.path.isfile(path):
                    os.remove(path)
        self._orig_api = ilink.api
        self.addCleanup(lambda: setattr(ilink, "api", self._orig_api))


class ShapeValidationTest(Base):
    def test_owner_wrong_shape_fails_closed_not_crash(self):
        for content in ('[]', '"owner-1"', '{"owner_ids": "owner-1"}',
                        '{"owner_ids": [{}]}', '{"owner_id": ["x"]}',
                        '{corrupt'):
            write("owner.json", content)
            self.assertEqual(ilink.load_owner_ids(), set(), content)
            _ids, problem = ilink._owner_file_status()
            self.assertTrue(problem, content)

    def test_owner_valid_shapes(self):
        write("owner.json", {"owner_id": "a", "owner_ids": ["a", "b"]})
        self.assertEqual(ilink.load_owner_ids(), {"a", "b"})
        write("owner.json", {"owner_id": "a"})
        self.assertEqual(ilink.load_owner_ids(), {"a"})

    def test_unknown_wrong_shape_never_raises(self):
        for content in ('[]', '"abc"', '5', '{corrupt'):
            write("unknown_senders.json", content)
            ilink.note_unknown_sender("stranger")  # must not raise
            with open(os.path.join(DATA_DIR, "unknown_senders.json")) as f:
                self.assertEqual(f.read(), content)  # preserved untouched

    def test_unknown_bad_entry_dropped_good_kept(self):
        now = int(time.time())
        write("unknown_senders.json", {
            "good": {"first_seen": now, "last_seen": now, "count": 2},
            "bad": "oops",
            "badcount": {"first_seen": now, "last_seen": now,
                         "count": "3"}})
        ilink.note_unknown_sender("newcomer")
        with open(os.path.join(DATA_DIR, "unknown_senders.json")) as f:
            book = json.load(f)
        self.assertIn("good", book)
        self.assertIn("newcomer", book)
        self.assertNotIn("bad", book)
        self.assertNotIn("badcount", book)

    def _poll(self, msgs):
        write("session.json", {"bot_token": "tok", "cursor": "B1"})
        ilink.api = lambda *a, **k: {"msgs": msgs,
                                     "get_updates_buf": "B2"}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ilink.cmd_poll()
        return code, json.loads(buf.getvalue())

    def test_poll_survives_wrong_shaped_owner_and_unknown(self):
        write("owner.json", "[]")
        write("unknown_senders.json", "[]")
        code, out = self._poll([msg(1, "owner-1"), msg(2, "stranger")])
        self.assertEqual(code, 0)
        self.assertEqual(out["msgs"], [])  # fail closed: nobody queued
        self.assertEqual(out["commit"]["ids"], ["1", "2"])

    def test_poll_owner_message_not_blocked_by_unknown_shape(self):
        write("owner.json", {"owner_id": "owner-1",
                             "owner_ids": ["owner-1"]})
        write("unknown_senders.json",
              {"x": {"first_seen": 1, "last_seen": 1, "count": "NaN"}})
        code, out = self._poll([msg(1, "stranger"), msg(2, "owner-1")])
        self.assertEqual(code, 0)
        self.assertEqual([m["message_id"] for m in out["msgs"]], [2])
        # queued_at stamped for queue-age observability
        self.assertIsInstance(out["msgs"][0]["queued_at"], int)

    def test_health_warns_on_shape_problems(self):
        write("session.json", {"bot_token": "tok",
                               "login_at": int(time.time())})
        write("owner.json", "[]")
        write("unknown_senders.json", '"abc"')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ilink.cmd_health(offline=True)
        out = buf.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("owner.json is not an object", out)
        self.assertIn("unknown_senders.json is not an object", out)


class VerifyUrlAndSingleLineTest(Base):
    def _print(self, url):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ilink._print_verify_url(url)
        return buf.getvalue()

    def test_trusted_verify_url(self):
        out = self._print("https://ilinkai.weixin.qq.com/verify?x=1")
        self.assertEqual(
            out, "VERIFY_URL:https://ilinkai.weixin.qq.com/verify?x=1\n")

    def test_untrusted_verify_url_labelled_and_escaped(self):
        out = self._print("https://evil.example.com/v\nLOGIN_OK")
        self.assertTrue(out.startswith("VERIFY_URL_UNTRUSTED:"))
        self.assertNotIn("\nLOGIN_OK", out)
        self.assertEqual(out.count("\n"), 1)

    def test_single_line_strips_controls(self):
        self.assertEqual(ilink._single_line("a\r\nb\x00c"), "a  b c")


class RedirectPolicyTest(Base):
    def _redirect(self, handler, old, new):
        req = urllib.request.Request(old, method="POST", data=b"{}",
                                     headers={"Authorization": "Bearer t"})
        return handler.redirect_request(req, None, 302, "Found", {}, new)

    def test_api_redirect_cross_host_refused(self):
        handler = ilink._WeChatRedirectHandler(same_host=True)
        with self.assertRaises(ValueError):
            self._redirect(handler,
                           "https://ilinkai.weixin.qq.com/ilink/bot/x",
                           "https://other.weixin.qq.com/ilink/bot/x")

    def test_api_redirect_same_host_ok(self):
        handler = ilink._WeChatRedirectHandler(same_host=True)
        req = self._redirect(handler,
                             "https://ilinkai.weixin.qq.com/a",
                             "https://ilinkai.weixin.qq.com/b")
        self.assertEqual(req.full_url, "https://ilinkai.weixin.qq.com/b")

    def test_media_redirect_cross_wechat_host_still_ok(self):
        handler = ilink._WeChatRedirectHandler(same_host=False)
        req = self._redirect(handler,
                             "https://novac2c.cdn.weixin.qq.com/c2c/x",
                             "https://other.cdn.weixin.qq.com/c2c/x")
        self.assertIn("other.cdn", req.full_url)

    def test_redirect_outside_allowlist_refused(self):
        handler = ilink._WeChatRedirectHandler()
        with self.assertRaises(ValueError):
            self._redirect(handler,
                           "https://ilinkai.weixin.qq.com/a",
                           "https://evil.example.com/b")

    def test_login_redirect_host_ilinkai_family_only(self):
        self.assertEqual(
            ilink._validate_redirect_host("ilinkai.weixin.qq.com"),
            "ilinkai.weixin.qq.com")
        self.assertEqual(
            ilink._validate_redirect_host("ilinkai12.weixin.qq.com"),
            "ilinkai12.weixin.qq.com")
        for host in ("cdn.weixin.qq.com", "evililinkai.weixin.qq.com",
                     "ilinkai.weixin.qq.com.evil.com",
                     "novac2c.cdn.weixin.qq.com"):
            self.assertIsNone(ilink._validate_redirect_host(host), host)

    def test_follow_login_redirect_absolute_non_ilinkai_refused(self):
        self.assertEqual(
            ilink._follow_login_redirect(
                "https://cdn.weixin.qq.com/redirect"), {})


class FakeBindAPI:
    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.sent = []

    def __call__(self, method, path, body=None, token=None, timeout=None):
        if "getupdates" in path:
            if self.payloads:
                return self.payloads.pop(0)
            return {"msgs": [], "get_updates_buf": "BUF-9"}
        if "sendmessage" in path:
            self.sent.append(body["msg"]["to_user_id"])
            return {"code": 0, "message_id": 1000 + len(self.sent)}
        raise AssertionError(path)


class BindChallengeTest(Base):
    def setUp(self):
        super().setUp()
        write("session.json", {"bot_token": "tok", "cursor": "BUF-1"})

    def _bind(self, payloads, wait=5):
        ilink.api = FakeBindAPI(payloads)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ilink.cmd_bind(wait, challenge_code="654321")
        return code, buf.getvalue()

    def test_stranger_first_does_not_bind_code_sender_does(self):
        code, out = self._bind([
            {"msgs": [msg(1, "stranger", "654321".replace("6", "9", 1)),
                      msg(2, "stranger", "hi")],
             "get_updates_buf": "BUF-2"},
            {"msgs": [msg(3, "owner-1", "654321")],
             "get_updates_buf": "BUF-3"},
        ])
        self.assertEqual(code, 0)
        self.assertIn("BIND_OK:owner-1", out)
        with open(os.path.join(DATA_DIR, "owner.json")) as f:
            self.assertEqual(json.load(f)["owner_id"], "owner-1")
        with open(os.path.join(DATA_DIR, "unknown_senders.json")) as f:
            self.assertIn("stranger", json.load(f))

    def test_plain_text_does_not_burn_attempts(self):
        payloads = [{"msgs": [msg(i, "owner-1", "hi")],
                     "get_updates_buf": f"BUF-{i}"} for i in range(1, 15)]
        payloads.append({"msgs": [msg(99, "owner-1", "654321")],
                         "get_updates_buf": "BUF-99"})
        code, out = self._bind(payloads)
        self.assertEqual(code, 0)
        self.assertIn("BIND_OK:owner-1", out)

    def test_ten_wrong_codes_lock_window(self):
        payloads = [{"msgs": [msg(i, "stranger", "000000")],
                     "get_updates_buf": f"BUF-{i}"} for i in range(1, 12)]
        code, out = self._bind(payloads)
        self.assertEqual(code, 6)
        self.assertIn("BIND_CHALLENGE_LOCKED", out)
        self.assertFalse(os.path.exists(os.path.join(DATA_DIR,
                                                     "owner.json")))

    def test_fresh_driver_heartbeat_refuses_window(self):
        with open(os.path.join(STATE_DIR, "ilink-heartbeat"), "w") as f:
            f.write("")
        code, out = self._bind([])
        self.assertEqual(code, 5)
        self.assertIn("BIND_DRIVER_ACTIVE", out)
        self.assertNotIn("BIND_CHALLENGE", out)

    def test_corrupt_owner_preserved_before_bind(self):
        write("owner.json", "{corrupt-owner")
        code, out = self._bind([
            {"msgs": [msg(1, "owner-1", "654321")],
             "get_updates_buf": "BUF-2"}])
        self.assertEqual(code, 0)
        self.assertIn("BIND_OWNER_CORRUPT_PRESERVED", out)
        preserved = [n for n in os.listdir(DATA_DIR)
                     if n.startswith("owner.json.corrupt-")]
        self.assertEqual(len(preserved), 1)
        path = os.path.join(DATA_DIR, preserved[0])
        with open(path) as f:
            self.assertEqual(f.read(), "{corrupt-owner")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(os.path.join(DATA_DIR, "owner.json")) as f:
            self.assertEqual(json.load(f)["owner_id"], "owner-1")


class UnknownCliAndBaselineTest(Base):
    def test_list_reject_and_expiry(self):
        now = int(time.time())
        write("unknown_senders.json", {
            "fresh": {"first_seen": now, "last_seen": now, "count": 3},
            "stale": {"first_seen": now - 40 * 86400,
                      "last_seen": now - 40 * 86400, "count": 1}})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(ilink.cmd_unknown_senders("list"), 0)
        out = buf.getvalue()
        self.assertIn("fresh status=pending", out)
        self.assertNotIn("stale", out)  # expired pruned
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(
                ilink.cmd_unknown_senders("reject", "fresh"), 0)
        self.assertIn("UNKNOWN_SENDER_REJECTED:fresh", buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(
                ilink.cmd_unknown_senders("reject", "nobody"), 1)
        # Rejected sender messaging again stays rejected.
        ilink.note_unknown_sender("fresh")
        with open(os.path.join(DATA_DIR, "unknown_senders.json")) as f:
            self.assertEqual(json.load(f)["fresh"]["status"], "rejected")

    def test_owner_baseline_change_warns_in_health(self):
        write("session.json", {"bot_token": "tok",
                               "login_at": int(time.time())})
        write("owner.json", {"owner_id": "a", "owner_ids": ["a"]})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(ilink.cmd_health(offline=True), 0)
        self.assertIn("baseline recorded", buf.getvalue())
        write("owner.json", {"owner_id": "a", "owner_ids": ["a", "b"]})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(ilink.cmd_health(offline=True), 1)
        self.assertIn("owner set changed", buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(ilink.cmd_owner_baseline(), 0)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(ilink.cmd_health(offline=True), 0)


if __name__ == "__main__":
    unittest.main()
