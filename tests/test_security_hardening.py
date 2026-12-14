#!/usr/bin/env python3
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("ILINK_DATA_DIR", tempfile.mkdtemp(prefix="ilink-security-test-"))
import ilink
import daemon
import contextlib
import io

class URLPolicyTests(unittest.TestCase):
    def test_accepts_official_https_hosts(self):
        self.assertEqual(ilink._validate_wechat_url(
            "https://novac2c.cdn.weixin.qq.com/c2c/download"),
            "https://novac2c.cdn.weixin.qq.com/c2c/download")

    def test_rejects_http(self):
        with self.assertRaises(ValueError):
            ilink._validate_wechat_url("http://ilinkai.weixin.qq.com/path")

    def test_rejects_lookalike_host(self):
        with self.assertRaises(ValueError):
            ilink._validate_wechat_url("https://weixin.qq.com.attacker.invalid/x")

    def test_rejects_credentials_and_nonstandard_ports(self):
        for url in ("https://user:pass@ilinkai.weixin.qq.com/x",
                    "https://ilinkai.weixin.qq.com:8443/x"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                ilink._validate_wechat_url(url)

    def test_rejects_non_tencent_upload_url_before_network(self):
        with mock.patch.object(ilink, "api", return_value={
                "upload_full_url": "https://attacker.invalid/upload"}), \
             mock.patch.object(ilink, "_wechat_urlopen") as open_mock:
            with self.assertRaises(ValueError):
                ilink._upload_media("u1", b"payload", 4, "token")
            open_mock.assert_not_called()

class PrivacyLogTests(unittest.TestCase):
    def test_daemon_log_omits_sender_and_message_body(self):
        msg = {"from_user_id": "private-sender-id", "kind": "text",
               "text": "secret message body", "context_token": "secret-context"}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            daemon.handle_burst([msg], echo=False, llm=False)
        logged = out.getvalue()
        self.assertNotIn("private-sender-id", logged)
        self.assertNotIn("secret message body", logged)
        self.assertNotIn("secret-context", logged)
        self.assertIn("1 message(s)", logged)

class UpdatePolicyTests(unittest.TestCase):
    def test_remote_update_disabled_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ILINK_ENABLE_REMOTE_UPDATES", None)
            with mock.patch.object(ilink, "_github_get_json") as get_json, \
                 mock.patch.object(ilink, "_github_get_text") as get_text:
                import contextlib, io
                out=io.StringIO()
                with contextlib.redirect_stdout(out):
                    result=ilink.cmd_update_to("v99.0.0", script_path=__file__)
                self.assertEqual(result, 1)
                self.assertIn("UPDATE_DISABLED", out.getvalue())
                get_json.assert_not_called()
                get_text.assert_not_called()

if __name__ == "__main__":
    unittest.main()
