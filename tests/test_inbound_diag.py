#!/usr/bin/env python3
"""Tests for the desensitized inbound diagnostic log (r3-p3).

The log records message structure only: types, key names, file
extension. It must never contain sender/message ids, message text,
file names, URLs, or tokens.
"""
import json
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-diag-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
import ilink  # noqa: E402

ilink.BRIDGE = DATA_DIR
ilink.INBOUND_DIAG_FILE = os.path.join(DATA_DIR, "inbound_diag.log")


class TestInboundDiag(unittest.TestCase):
    def setUp(self):
        if os.path.exists(ilink.INBOUND_DIAG_FILE):
            os.remove(ilink.INBOUND_DIAG_FILE)

    def read_records(self):
        with open(ilink.INBOUND_DIAG_FILE) as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_file_item_shape_without_sensitive_fields(self):
        ilink._diag_inbound({
            "message_id": "secret-msg-id",
            "message_type": 1,
            "from_user_id": "secret-sender@im.wechat",
            "context_token": "secret-token",
            "item_list": [{
                "type": 4,
                "file_item": {
                    "file_name": "private-notes.txt",
                    "len": "123",
                    "media": {"aes_key": "secret", "full_url": "https://x/y"},
                },
            }],
        })
        raw = open(ilink.INBOUND_DIAG_FILE).read()
        for secret in ("secret-msg-id", "secret-sender", "secret-token",
                       "private-notes", "https://x/y"):
            self.assertNotIn(secret, raw)
        rec = self.read_records()[0]
        self.assertEqual(rec["message_type"], 1)
        self.assertEqual(rec["item_count"], 1)
        item = rec["items"][0]
        self.assertEqual(item["type"], 4)
        self.assertEqual(item["file_ext"], "txt")
        self.assertTrue(item["has_aes_key"])
        self.assertTrue(item["has_download_url"])
        self.assertTrue(item["file_len_present"])

    def test_empty_item_list_is_logged(self):
        ilink._diag_inbound({"message_type": 1, "item_list": []})
        rec = self.read_records()[0]
        self.assertEqual(rec["item_count"], 0)

    def test_media_diag_records_reason_without_url(self):
        ilink._diag_media(4, "incomplete", got=10, total=99,
                          last_err="short read 10/99")
        rec = self.read_records()[0]
        self.assertEqual(rec["event"], "media_error")
        self.assertEqual(rec["reason"], "incomplete")
        self.assertEqual(rec["got"], 10)

    def test_log_permissions_0600(self):
        ilink._diag_inbound({"message_type": 1, "item_list": []})
        mode = stat.S_IMODE(os.stat(ilink.INBOUND_DIAG_FILE).st_mode)
        self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
