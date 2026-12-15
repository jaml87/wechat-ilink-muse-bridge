#!/usr/bin/env python3
"""Tests for the v2.0.0 protocol alignment (official iLink protocol):

- app headers (iLink-App-Id / iLink-App-ClientVersion) on every
  request, application-headers-only QR status polling, base_info
  channel_version + bot_agent;
- ret/errcode criteria: sendMessage non-zero ret fails (missing ret
  does not), getUpdates ret/errcode -14 is the session pause, other
  non-zero ret/errcode is a failed poll round, getConfig accepts
  only ret === 0;
- login: POST get_bot_qrcode with local_token_list, PIN states
  (need_verifycode / confirmed_but_need_verifycode /
  verify_code_blocked), scaned_but_redirect host validation,
  binded_redirect, expired refresh.

Run from the repo root:

    python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-protocol-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = tempfile.mkdtemp(prefix="ilink-test-state-")
import ilink  # noqa: E402


def pin_paths():
    ilink.BRIDGE = DATA_DIR
    ilink.SESSION_FILE = os.path.join(DATA_DIR, "session.json")
    ilink.CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")
    ilink.SEEN_FILE = os.path.join(DATA_DIR, "seen_ids.json")
    ilink.QUOTE_CACHE_FILE = os.path.join(DATA_DIR, "quote_cache.json")
    ilink.QUOTE_CACHE_LOCK_FILE = os.path.join(DATA_DIR, "quote_cache.lock")
    ilink.SEND_AUDIT_FILE = os.path.join(DATA_DIR, "send_audit.jsonl")
    ilink.SEND_LEDGER_FILE = os.path.join(DATA_DIR, "send_ledger.json")
    ilink.TOKEN_STALE_FILE = os.path.join(DATA_DIR, "token_stale.json")


class ProtocolBase(unittest.TestCase):
    def setUp(self):
        pin_paths()
        self._orig_api = ilink.api
        self.addCleanup(setattr, ilink, "api", self._orig_api)
        self._orig_env = os.environ.pop("ILINK_VERIFY_CODE", None)
        if self._orig_env is not None:
            self.addCleanup(os.environ.__setitem__,
                            "ILINK_VERIFY_CODE", self._orig_env)
        for name in os.listdir(DATA_DIR):
            path = os.path.join(DATA_DIR, name)
            if os.path.isfile(path):
                os.remove(path)
        self.calls = []

    def write_session(self, obj):
        with open(ilink.SESSION_FILE, "w") as f:
            json.dump(obj, f)

    def read_session(self):
        with open(ilink.SESSION_FILE) as f:
            return json.load(f)


class HeadersTest(ProtocolBase):
    def test_channel_version_and_bot_agent(self):
        self.assertEqual(ilink.CHANNEL_VERSION,
                         "3.0.1/wechat-bridge-2.0.0")
        self.assertEqual(ilink.BOT_AGENT, "wechat-bridge/2.0.0")
        self.assertEqual(ilink._base_info(), {
            "channel_version": "3.0.1/wechat-bridge-2.0.0",
            "bot_agent": "wechat-bridge/2.0.0"})

    def test_client_version_encoding(self):
        # 0x00MMNNPP as a decimal string.
        self.assertEqual(ilink._client_version_header(), "196609")
        self.assertEqual(ilink._client_version_header("2.4.10"),
                         str(0x0002040A))
        self.assertEqual(ilink._client_version_header("v1.2.3-rc"),
                         str(0x00010203))
        self.assertEqual(ilink._client_version_header("nope"), "0")
        self.assertEqual(ilink._client_version_header(None), "0")

    def test_normal_headers_carry_app_and_auth(self):
        h = ilink.headers(token="tok")
        self.assertEqual(h["iLink-App-Id"], "bot")
        self.assertEqual(h["iLink-App-ClientVersion"], "196609")
        self.assertEqual(h["AuthorizationType"], "ilink_bot_token")
        self.assertEqual(h["Authorization"], "Bearer tok")
        self.assertIn("X-WECHAT-UIN", h)

    def test_qrcode_fetch_headers_have_no_authorization(self):
        h = ilink.headers()
        self.assertNotIn("Authorization", h)
        self.assertEqual(h["AuthorizationType"], "ilink_bot_token")
        self.assertIn("X-WECHAT-UIN", h)
        self.assertEqual(h["iLink-App-Id"], "bot")

    def test_app_only_headers_are_exactly_the_app_headers(self):
        h = ilink.headers(token="tok", app_only=True)
        self.assertEqual(set(h),
                         {"iLink-App-Id", "iLink-App-ClientVersion"})
        self.assertEqual(h["iLink-App-Id"], "bot")


class FetchQrcodeTest(ProtocolBase):
    def _capture(self):
        def fake_api(*args, **kwargs):
            self.calls.append((args, kwargs))
            return {"qrcode": "QR-1", "qrcode_img_content": ""}
        ilink.api = fake_api

    def test_post_with_local_token_list(self):
        self.write_session({"bot_token": "fake-local-token"})
        self._capture()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ilink.cmd_qrcode()
        (args, kwargs), = self.calls
        self.assertEqual(args[0], "POST")
        self.assertEqual(args[1], "ilink/bot/get_bot_qrcode?bot_type=3")
        self.assertEqual(args[2],
                         {"local_token_list": ["fake-local-token"]})
        self.assertNotIn("base_info", args[2])
        self.assertNotIn("token", kwargs)
        # The token goes in the request body only, never to stdout.
        self.assertNotIn("fake-local-token", buf.getvalue())
        self.assertIn("QR_CODE:QR-1", buf.getvalue())

    def test_empty_local_token_list_without_session(self):
        self.write_session({})
        self._capture()
        ilink._fetch_qrcode()
        (args, _kwargs), = self.calls
        self.assertEqual(args[2], {"local_token_list": []})


class SendClassifyTest(ProtocolBase):
    def test_ret_criteria(self):
        cases = [
            ({"ret": 0, "message_id": 1}, "ok"),
            ({"message_id": 1}, "ok"),          # missing ret: no check
            ({"ret": None, "message_id": 1}, "ok"),
            ({"ret": -2, "message_id": 1}, "app_error"),
            ({"ret": 5}, "app_error"),
            ({"ret": "0", "message_id": 1}, "app_error"),  # malformed
            ({"ret": -14}, "token_expired"),
            ({"errcode": -14}, "token_expired"),
            ({"code": -14}, "token_expired"),
            ({"code": 9, "message_id": 1}, "app_error"),
            ({"ret": 0}, "app_error"),  # require_message_id below
        ]
        for data, expected in cases:
            with self.subTest(data=data):
                self.assertEqual(
                    ilink._classify_send_response(
                        data, require_message_id=True), expected)

    def test_proactive_ret_minus2_still_tokenless_retries(self):
        self.assertTrue(ilink._proactive_needs_tokenless_retry(
            {"code": 0, "ret": -2, "message_id": 1},
            require_message_id=True))
        self.assertFalse(ilink._proactive_needs_tokenless_retry(
            {"code": 0, "ret": 0, "message_id": 1},
            require_message_id=True))
        self.assertTrue(ilink._proactive_needs_tokenless_retry(
            {"code": 0, "message_id": 1, "errmsg": "prepare failed"},
            require_message_id=True))


class PollRetTest(ProtocolBase):
    def setUp(self):
        super().setUp()
        self.write_session({"bot_token": "tok", "cursor": "BUF-1"})
        self.payload = {}

        def fake_api(*args, **kwargs):
            self.calls.append((args, kwargs))
            return dict(self.payload)
        ilink.api = fake_api

    def run_poll(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ilink.cmd_poll()
        return code, buf.getvalue()

    def test_ret_minus14_is_session_pause(self):
        self.payload = {"ret": -14, "msgs": []}
        code, out = self.run_poll()
        self.assertEqual(code, 3)
        self.assertTrue(out.startswith("TOKEN_STALE"))

    def test_errcode_minus14_is_session_pause(self):
        self.payload = {"errcode": -14, "msgs": []}
        code, out = self.run_poll()
        self.assertEqual(code, 3)
        self.assertTrue(out.startswith("TOKEN_STALE"))

    def test_nonzero_ret_is_poll_error_and_keeps_cursor(self):
        self.payload = {"ret": 7, "msgs": [{"message_id": 1}],
                        "get_updates_buf": "BUF-2"}
        code, out = self.run_poll()
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("POLL_ERROR:getupdates ret=7"))
        self.assertEqual(self.read_session()["cursor"], "BUF-1")

    def test_nonzero_errcode_is_poll_error(self):
        self.payload = {"ret": 0, "errcode": 3, "msgs": []}
        code, out = self.run_poll()
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("POLL_ERROR:getupdates errcode=3"))

    def test_ret_zero_processes_normally(self):
        self.payload = {"ret": 0, "msgs": [], "get_updates_buf": "BUF-2"}
        code, out = self.run_poll()
        self.assertEqual(code, 0)
        self.assertIn('"msgs"', out)
        # base_info carries channel_version + bot_agent.
        body = self.calls[0][0][2]
        self.assertEqual(body["base_info"], ilink._base_info())


class BindRetTest(ProtocolBase):
    def test_bind_ret_minus14_and_failure_then_winner(self):
        self.write_session({"bot_token": "tok", "cursor": "BUF-1"})
        payloads = [
            {"ret": 5, "msgs": []},  # failed round: retry, do not claim
            {"ret": 0, "msgs": [{
                "message_id": 1, "message_type": 1,
                "from_user_id": "owner-1", "context_token": "ctx",
                "item_list": [{"type": 1,
                               "text_item": {"text": "123456"}}]}],
             "get_updates_buf": "BUF-2"},
        ]

        def fake_api(*args, **kwargs):
            path = args[1]
            if "getupdates" in path:
                return payloads.pop(0)
            return {"ret": 0, "message_id": 99}
        ilink.api = fake_api
        buf = io.StringIO()
        with mock.patch.object(ilink.time, "sleep"), \
                contextlib.redirect_stdout(buf), \
                contextlib.redirect_stderr(io.StringIO()):
            code = ilink.cmd_bind(30, challenge_code="123456")
        self.assertEqual(code, 0)
        self.assertIn("BIND_OK:owner-1", buf.getvalue())


class GetConfigTest(ProtocolBase):
    def setUp(self):
        super().setUp()
        with open(ilink.CONTACTS_FILE, "w") as f:
            json.dump({"u1": {"context_token": "ctx",
                              "typing_ticket": "OLD",
                              "typing_ticket_at": int(time.time()) - 1000}},
                      f)
        self.response = {}

        def fake_api(*args, **kwargs):
            self.calls.append((args, kwargs))
            return dict(self.response)
        ilink.api = fake_api

    def contacts(self):
        with open(ilink.CONTACTS_FILE) as f:
            return json.load(f)

    def test_ret_zero_ticket_is_cached(self):
        self.response = {"ret": 0, "typing_ticket": "NEW"}
        self.assertEqual(ilink._typing_ticket("u1", "tok"), "NEW")
        entry = self.contacts()["u1"]
        self.assertEqual(entry["typing_ticket"], "NEW")
        self.assertGreater(entry["typing_ticket_at"], 0)

    def test_nonzero_ret_ticket_is_not_accepted(self):
        self.response = {"ret": 3, "typing_ticket": "BAD"}
        # Degraded fallback is the cached ticket, marked stale so
        # the next call retries getConfig.
        self.assertEqual(ilink._typing_ticket("u1", "tok"), "OLD")
        entry = self.contacts()["u1"]
        self.assertEqual(entry["typing_ticket"], "OLD")
        self.assertEqual(entry["typing_ticket_at"], 0)

    def test_missing_ret_is_not_accepted(self):
        self.response = {"typing_ticket": "BAD"}
        self.assertEqual(ilink._typing_ticket("u1", "tok"), "OLD")
        self.assertEqual(self.contacts()["u1"]["typing_ticket"], "OLD")

    def test_failure_without_cache_returns_none(self):
        with open(ilink.CONTACTS_FILE, "w") as f:
            json.dump({"u1": {"context_token": "ctx"}}, f)
        self.response = {"ret": -1, "typing_ticket": "BAD"}
        self.assertIsNone(ilink._typing_ticket("u1", "tok"))


class LoginProtocolTest(ProtocolBase):
    def setUp(self):
        super().setUp()
        self.write_session({})
        self.statuses = []
        self.qrcodes = []

        def fake_api(*args, **kwargs):
            self.calls.append((args, kwargs))
            path = args[1] if len(args) > 1 else ""
            if "get_bot_qrcode" in path:
                if self.qrcodes:
                    return self.qrcodes.pop(0)
                return {"qrcode": "QR-NEW", "qrcode_img_content": ""}
            if "get_qrcode_status" in path:
                if self.statuses:
                    return self.statuses.pop(0)
                return {"status": "canceled"}
            raise AssertionError(f"unexpected api call: {path}")
        ilink.api = fake_api

    def run_login(self, qrcode="QR-1", verify_code=None, stdin_text=""):
        old_stdin = sys.stdin
        sys.stdin = io.StringIO(stdin_text)
        try:
            buf = io.StringIO()
            with mock.patch.object(ilink.time, "sleep"), \
                    contextlib.redirect_stdout(buf):
                code = ilink.cmd_login(qrcode, 30,
                                       verify_code=verify_code)
        finally:
            sys.stdin = old_stdin
        return code, buf.getvalue()

    def status_paths(self):
        return [args[1] for args, _ in self.calls
                if "get_qrcode_status" in args[1]]

    def test_status_poll_is_app_only(self):
        self.statuses = [{"status": "confirmed", "bot_token": "tok-1"}]
        code, _ = self.run_login()
        self.assertEqual(code, 0)
        _args, kwargs = self.calls[0]
        self.assertTrue(kwargs.get("app_only"))
        self.assertNotIn("token", kwargs)

    def test_need_verifycode_pin_sent_on_next_poll_only(self):
        self.statuses = [
            {"status": "need_verifycode"},
            {"status": "scaned"},
            {"status": "confirmed", "bot_token": "tok-2"}]
        code, out = self.run_login(verify_code="123456")
        self.assertEqual(code, 0)
        paths = self.status_paths()
        self.assertNotIn("verify_code", paths[0])
        self.assertIn("verify_code=123456", paths[1])
        # scaned = PIN accepted: never resent afterwards.
        self.assertNotIn("verify_code", paths[2])
        self.assertNotIn("123456", out)
        self.assertEqual(self.read_session()["bot_token"], "tok-2")

    def test_confirmed_but_need_verifycode_waits_for_pin(self):
        self.statuses = [
            {"status": "confirmed_but_need_verifycode",
             "bot_token": "tok-early"},
            {"status": "confirmed", "bot_token": "tok-3"}]
        code, _ = self.run_login(verify_code="654321")
        self.assertEqual(code, 0)
        self.assertIn("verify_code=654321", self.status_paths()[1])
        self.assertEqual(self.read_session()["bot_token"], "tok-3")

    def test_wrong_pin_asks_again(self):
        self.statuses = [
            {"status": "need_verifycode"},
            {"status": "need_verifycode"},
            {"status": "confirmed", "bot_token": "tok-4"}]
        code, _ = self.run_login(stdin_text="111111\n222222\n")
        self.assertEqual(code, 0)
        paths = self.status_paths()
        self.assertIn("verify_code=111111", paths[1])
        self.assertIn("verify_code=222222", paths[2])

    def test_pin_unavailable_noninteractive_exits_4(self):
        self.statuses = [{"status": "need_verifycode"}]
        code, out = self.run_login(stdin_text="")
        self.assertEqual(code, 4)
        self.assertIn("verify_code_required", out)
        self.assertIn("--verify-code", out)

    def test_env_pin_is_used(self):
        os.environ["ILINK_VERIFY_CODE"] = "999888"
        self.addCleanup(os.environ.pop, "ILINK_VERIFY_CODE", None)
        self.statuses = [
            {"status": "need_verifycode"},
            {"status": "confirmed", "bot_token": "tok-5"}]
        code, out = self.run_login()
        self.assertEqual(code, 0)
        self.assertIn("verify_code=999888", self.status_paths()[1])
        self.assertNotIn("999888", out)

    def test_verify_code_blocked_refreshes_and_clears_pin(self):
        self.statuses = [
            {"status": "need_verifycode"},
            {"status": "verify_code_blocked"},
            {"status": "confirmed", "bot_token": "tok-6"}]
        self.qrcodes = [{"qrcode": "QR-2", "qrcode_img_content": ""}]
        code, out = self.run_login(verify_code="123456")
        self.assertEqual(code, 0)
        self.assertIn("QR_CODE:QR-2", out)
        paths = self.status_paths()
        self.assertIn("verify_code=123456", paths[1])
        self.assertIn("qrcode=QR-2", paths[2])
        self.assertNotIn("verify_code", paths[2])

    def test_blocked_refresh_capped(self):
        self.statuses = [{"status": "verify_code_blocked"}] * 5
        self.qrcodes = [{"qrcode": f"QR-{i}", "qrcode_img_content": ""}
                        for i in range(3)]
        code, out = self.run_login()
        self.assertEqual(code, 1)
        self.assertIn("LOGIN_FAILED:verify_code_blocked", out)
        self.assertEqual(self.qrcodes, [])

    def test_scaned_but_redirect_switches_host(self):
        self.statuses = [
            {"status": "scaned_but_redirect",
             "redirect_host": "ilinkai2.weixin.qq.com"},
            {"status": "confirmed", "bot_token": "tok-7"}]
        code, out = self.run_login()
        self.assertEqual(code, 0)
        self.assertIn("LOGIN_REDIRECT_HOST:ilinkai2.weixin.qq.com", out)
        _args, kwargs = self.calls[1]
        self.assertEqual(kwargs.get("base_url"),
                         "https://ilinkai2.weixin.qq.com")
        self.assertTrue(kwargs.get("app_only"))

    def test_scaned_but_redirect_rejects_bad_hosts(self):
        for host in ("evil.example.com", "weixin.qq.com.evil.com",
                     "https://ilinkai.weixin.qq.com",
                     "ilinkai.weixin.qq.com:8443",
                     "ilinkai.weixin.qq.com/path", "", None):
            with self.subTest(host=host):
                self.calls.clear()
                self.statuses = [{"status": "scaned_but_redirect",
                                  "redirect_host": host}]
                code, out = self.run_login()
                self.assertEqual(code, 1)
                self.assertIn("redirect_host_rejected", out)

    def test_binded_redirect_no_new_credential(self):
        self.statuses = [{"status": "binded_redirect",
                          "bot_token": "tok-must-not-save"}]
        code, out = self.run_login()
        self.assertEqual(code, 1)
        self.assertIn("LOGIN_ALREADY_BOUND", out)
        self.assertNotIn("bot_token", self.read_session())

    def test_binded_redirect_with_local_session_is_ok(self):
        self.write_session({"bot_token": "tok-existing"})
        self.statuses = [{"status": "binded_redirect"}]
        code, out = self.run_login()
        self.assertEqual(code, 0)
        self.assertIn("LOGIN_ALREADY_BOUND", out)
        self.assertEqual(self.read_session()["bot_token"], "tok-existing")

    def test_cli_verify_code_flag_parsing(self):
        self.statuses = [
            {"status": "need_verifycode"},
            {"status": "confirmed", "bot_token": "tok-8"}]
        buf = io.StringIO()
        with mock.patch.object(ilink.time, "sleep"), \
                contextlib.redirect_stdout(buf):
            code = ilink.main(["ilink.py", "login", "QR-1", "30",
                               "--verify-code", "135790"])
        self.assertEqual(code, 0)
        self.assertIn("verify_code=135790", self.status_paths()[1])
        self.assertNotIn("135790", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
