#!/usr/bin/env python3
"""Candidate item 12: daemon example-driver gaps — llm_history on the
sensitive-send list, Authorization stripped on cross-host redirect,
non-https base-url warning, history shape validation, typing before
composing, data-dir default, history tmp permissions."""
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-canddaemon-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["LLM_API_KEY"] = "test-key"

import daemon  # noqa: E402
import ilink  # noqa: E402


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def fake_urlopen(req, timeout=0):
    body = {"choices": [{"message": {"content": "好的"}}]}
    return FakeResponse(json.dumps(body).encode())


class DaemonCandidateTest(unittest.TestCase):
    def setUp(self):
        daemon.DATA_DIR = DATA_DIR
        daemon.HISTORY_FILE = os.path.join(DATA_DIR, "llm_history.json")
        daemon._history = None
        daemon._warned_base_url = True  # keep test output quiet
        if os.path.exists(daemon.HISTORY_FILE):
            os.remove(daemon.HISTORY_FILE)
        self._orig = daemon._llm_urlopen
        daemon._llm_urlopen = fake_urlopen
        self.addCleanup(self._restore)

    def _restore(self):
        daemon._llm_urlopen = self._orig
        daemon._history = None

    def test_llm_history_is_sensitive_send(self):
        for name in ("llm_history.json", "llm_history.json.tmp-123",
                     "owner_baseline.json"):
            path = os.path.join(DATA_DIR, name)
            with open(path, "w") as f:
                f.write("{}")
            self.assertEqual(ilink._validate_send_file_path(path),
                             "SEND_FILE_FORBIDDEN", name)

    def test_redirect_strips_authorization_cross_host(self):
        handler = daemon._LLMRedirectHandler()
        req = urllib.request.Request(
            "https://api.example.com/v1/chat/completions",
            data=b"{}", method="POST",
            headers={"Authorization": "Bearer secret"})
        new = handler.redirect_request(
            req, None, 302, "Found", {},
            "https://evil.example.net/collect")
        self.assertFalse(new.has_header("Authorization"))

    def test_redirect_same_host_keeps_authorization(self):
        handler = daemon._LLMRedirectHandler()
        req = urllib.request.Request(
            "https://api.example.com/v1/chat/completions",
            data=b"{}", method="POST",
            headers={"Authorization": "Bearer secret"})
        new = handler.redirect_request(
            req, None, 302, "Found", {},
            "https://api.example.com/v2/chat/completions")
        self.assertTrue(new.has_header("Authorization"))

    def test_redirect_https_downgrade_strips_authorization(self):
        handler = daemon._LLMRedirectHandler()
        req = urllib.request.Request(
            "https://api.example.com/v1/chat/completions",
            data=b"{}", method="POST",
            headers={"Authorization": "Bearer secret"})
        new = handler.redirect_request(
            req, None, 302, "Found", {},
            "http://api.example.com/v1/chat/completions")
        self.assertFalse(new.has_header("Authorization"))

    def test_base_url_warning(self):
        self.assertIsNotNone(
            daemon.llm_base_url_warning("http://api.example.com/v1"))
        self.assertIsNone(
            daemon.llm_base_url_warning("https://api.example.com/v1"))
        self.assertIsNone(
            daemon.llm_base_url_warning("http://localhost:11434/v1"))
        self.assertIsNone(
            daemon.llm_base_url_warning("http://127.0.0.1:11434/v1"))

    def test_history_wrong_shape_dropped_not_poison(self):
        with open(daemon.HISTORY_FILE, "w") as f:
            json.dump({
                "u1": "not-a-list",
                "u2": [{"role": "user", "content": "甲"},
                       {"role": "bogus", "content": "乙"},
                       {"content": "no role"},
                       "junk",
                       {"role": "assistant", "content": 42}],
            }, f)
        daemon._history = None
        self.assertEqual(daemon.llm_reply("u1", "hi"), "好的")
        self.assertEqual(daemon.llm_reply("u2", "hi"), "好的")
        hist = daemon._load_history()
        self.assertEqual(hist["u2"][0],
                         {"role": "user", "content": "甲"})

    def test_typing_starts_before_llm_reply(self):
        order = []
        orig_typing = daemon._typing
        orig_reply = daemon.llm_reply
        orig_run = daemon.subprocess.run
        daemon._typing = lambda user, word: order.append(f"typing-{word}")
        daemon.llm_reply = lambda user, text: (
            order.append("llm"), "回复")[1]

        class R:
            returncode = 0
            stdout = ""
            stderr = ""
        daemon.subprocess.run = lambda *a, **k: (
            order.append("send"), R())[1]
        try:
            daemon.handle_burst(
                [{"from_user_id": "u1", "text": "hi", "kind": "text",
                  "context_token": "ctx", "message_id": 1}], llm=True)
        finally:
            daemon._typing = orig_typing
            daemon.llm_reply = orig_reply
            daemon.subprocess.run = orig_run
        self.assertEqual(order,
                         ["typing-start", "llm", "send", "typing-stop"])

    def test_history_file_permissions_0600(self):
        daemon.llm_reply("u1", "你好")
        self.assertEqual(
            os.stat(daemon.HISTORY_FILE).st_mode & 0o777, 0o600)
        leftovers = [n for n in os.listdir(DATA_DIR)
                     if n.startswith("llm_history.json.tmp")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
