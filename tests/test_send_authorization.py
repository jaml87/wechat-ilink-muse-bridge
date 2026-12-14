#!/usr/bin/env python3
"""P0 outbound authorization: recipient must be an allowlisted owner and
sensitive local files must never be sendable. Guards run before any
token use, ledger intent, file read, upload or API call."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-sendauth-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
import ilink  # noqa: E402


def _run(func, *args, **kwargs):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = func(*args, **kwargs)
    return code, buf.getvalue()


class SendAuthorizationTest(unittest.TestCase):
    def setUp(self):
        ilink.BRIDGE = DATA_DIR
        ilink.SESSION_FILE = os.path.join(DATA_DIR, "session.json")
        ilink.CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")
        ilink.SEEN_FILE = os.path.join(DATA_DIR, "seen_ids.json")
        ilink.SEND_AUDIT_FILE = os.path.join(DATA_DIR, "send_audit.jsonl")
        ilink.SEND_LEDGER_FILE = os.path.join(DATA_DIR, "send_ledger.json")
        ilink.SEND_LEDGER_LOCK_FILE = os.path.join(DATA_DIR, "send_ledger.lock")
        ilink.DELIVERY_PENDING_FILE = os.path.join(DATA_DIR, "delivery_pending.json")
        ilink.QUOTE_CACHE_FILE = os.path.join(DATA_DIR, "quote_cache.json")
        os.makedirs(os.path.join(DATA_DIR, "media"), exist_ok=True)
        with open(ilink.SESSION_FILE, "w") as f:
            json.dump({"bot_token": "tok"}, f)
        with open(os.path.join(DATA_DIR, "owner.json"), "w") as f:
            json.dump({"owner_ids": ["owner-1"]}, f)
        with open(ilink.CONTACTS_FILE, "w") as f:
            json.dump({"owner-1": {"context_token": "ctx"},
                       "stranger": {"context_token": "ctx2"}}, f)

    def test_send_to_non_owner_refused_before_api(self):
        with mock.patch.object(ilink, "api") as api:
            code, out = _run(ilink.cmd_send, "stranger", "ctx2", "hi")
        self.assertEqual(code, 1)
        self.assertIn("RECIPIENT_NOT_OWNER", out)
        api.assert_not_called()

    def test_proactive_to_non_owner_refused_before_api(self):
        with mock.patch.object(ilink, "_send_raw") as raw:
            code, out = _run(ilink.cmd_proactive, "stranger", "hi")
        self.assertEqual(code, 1)
        self.assertIn("RECIPIENT_NOT_OWNER", out)
        raw.assert_not_called()

    def test_empty_owner_list_denies_everyone(self):
        os.remove(os.path.join(DATA_DIR, "owner.json"))
        with mock.patch.object(ilink, "api") as api:
            code, out = _run(ilink.cmd_send, "owner-1", "ctx", "hi")
        self.assertEqual(code, 1)
        self.assertIn("RECIPIENT_NOT_OWNER", out)
        api.assert_not_called()

    def test_owner_send_still_works(self):
        with mock.patch.object(ilink, "api",
                               return_value={"code": 0, "message_id": "m1"}), \
             mock.patch.object(ilink, "_quote_cache_upsert"):
            code, out = _run(ilink.cmd_send, "owner-1", "ctx", "hi")
        self.assertEqual(code, 0)
        self.assertIn("SEND_OK", out)

    def test_sensitive_files_refused_even_to_owner(self):
        secret = os.path.join(DATA_DIR, "session.json")
        with mock.patch.object(ilink, "_upload_media") as up:
            code, out = _run(ilink.cmd_send_media, "owner-1", "ctx",
                             secret, 4)
        self.assertEqual(code, 1)
        self.assertIn("SEND_FILE_FORBIDDEN", out)
        up.assert_not_called()

    def test_symlink_to_sensitive_file_refused(self):
        link = os.path.join(tempfile.mkdtemp(), "innocent.txt")
        os.symlink(os.path.join(DATA_DIR, "owner.json"), link)
        self.assertEqual(ilink._validate_send_file_path(link),
                         "SEND_FILE_FORBIDDEN")

    def test_key_material_and_system_paths_refused(self):
        for path in ("/tmp/server.pem", "/home/x/.ssh/id_rsa",
                     "/etc/shadow", "/tmp/.env"):
            with self.subTest(path=path):
                self.assertEqual(ilink._validate_send_file_path(path),
                                 "SEND_FILE_FORBIDDEN")

    def test_ordinary_and_downloaded_media_files_allowed(self):
        self.assertIsNone(ilink._validate_send_file_path("/tmp/report.pdf"))
        media = os.path.join(DATA_DIR, "media", "photo.jpg")
        self.assertIsNone(ilink._validate_send_file_path(media))

    def test_typing_and_subscribe_to_non_owner_refused(self):
        code, out = _run(ilink.cmd_typing, "stranger", "start")
        self.assertEqual(code, 1)
        self.assertIn("RECIPIENT_NOT_OWNER", out)
        code, out = _run(ilink.cmd_subscribe, "stranger")
        self.assertEqual(code, 1)
        self.assertIn("RECIPIENT_NOT_OWNER", out)

    def test_update_notice_no_longer_promises_remote_install(self):
        text = ilink._update_notify_text("v9.9.9", {"body": "x"})
        self.assertNotIn("我就在后台装好", text)
        self.assertIn("已禁用微信内远程安装更新", text)


if __name__ == "__main__":
    unittest.main()
