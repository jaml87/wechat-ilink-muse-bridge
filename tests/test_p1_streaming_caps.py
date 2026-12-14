#!/usr/bin/env python3
"""r3-p1: network responses are stream-read with hard caps, and inbound
file extensions are whitelist-sanitized.

Before this, _http_get_range / api() / GitHub fetches / the daemon LLM
call did an unbounded read() and only checked size afterwards, so an
oversized or endless body could exhaust memory before any cap fired.
"""
import io
import os
import sys
import tempfile
import unittest
from http.client import IncompleteRead
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ["ILINK_DATA_DIR"] = tempfile.mkdtemp(prefix="ilink-test-p1-")
os.environ["ILINK_HOOK_STATE_DIR"] = tempfile.mkdtemp(prefix="ilink-test-p1-state-")
import ilink  # noqa: E402


class EndlessStream:
    """Yields bytes forever; records how much was actually pulled."""

    def __init__(self):
        self.pulled = 0

    def read(self, n=-1):
        if n is None or n < 0:
            n = 65536
        self.pulled += n
        return b"x" * n


class ReadCappedTest(unittest.TestCase):
    def test_endless_body_stops_at_cap_plus_one(self):
        stream = EndlessStream()
        data, complete = ilink._read_capped(stream, 1000)
        self.assertEqual(len(data), 1001)
        self.assertFalse(complete)
        self.assertLessEqual(stream.pulled, 1001)

    def test_exact_cap_body_is_complete(self):
        data, complete = ilink._read_capped(io.BytesIO(b"x" * 1000), 1000)
        self.assertEqual(len(data), 1000)
        self.assertTrue(complete)

    def test_small_body(self):
        data, complete = ilink._read_capped(io.BytesIO(b"hello"), 1000)
        self.assertEqual((data, complete), (b"hello", True))

    def test_incomplete_read_returns_partial(self):
        class Dropping:
            def read(self, n=-1):
                raise IncompleteRead(b"partial", 100)

        data, complete = ilink._read_capped(Dropping(), 1000)
        self.assertEqual((data, complete), (b"partial", False))


class FakeHTTPResponse(io.BytesIO):
    def __init__(self, body, headers=None, status=200):
        super().__init__(body)
        self.headers = headers or {}
        self.status = status
        self.pulled = 0

    def read(self, n=-1):
        data = super().read(n)
        self.pulled += len(data)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class HttpGetRangeCapTest(unittest.TestCase):
    def setUp(self):
        self._old_cap = ilink.MEDIA_MAX_BYTES
        ilink.MEDIA_MAX_BYTES = 1000
        self.addCleanup(setattr, ilink, "MEDIA_MAX_BYTES", self._old_cap)

    def _get(self, resp, start=0):
        with mock.patch.object(ilink, "_wechat_urlopen", return_value=resp):
            return ilink._http_get_range(
                "https://novac2c.cdn.weixin.qq.com/x", start=start)

    def test_declared_oversize_body_is_not_read(self):
        resp = FakeHTTPResponse(b"x" * 5000, {"Content-Length": "5000"})
        status, data, total, complete = self._get(resp)
        self.assertEqual((total, data, complete), (5000, b"", False))
        self.assertEqual(resp.pulled, 0)  # body never pulled

    def test_lying_length_still_capped(self):
        resp = FakeHTTPResponse(b"x" * 5000, {"Content-Length": "10"})
        status, data, total, complete = self._get(resp)
        self.assertEqual(len(data), 1001)
        self.assertFalse(complete)

    def test_resume_allowance_shrinks_with_start(self):
        resp = FakeHTTPResponse(b"x" * 5000, {}, status=206)
        status, data, total, complete = self._get(resp, start=900)
        self.assertEqual(len(data), 101)  # 1000-900 allowance + sentinel
        self.assertFalse(complete)


class ShortReadTest(unittest.TestCase):
    # Chunked read(n) returns short bytes instead of raising
    # IncompleteRead when a connection drops; expected= is what keeps
    # the media resume path working.
    def test_short_body_is_incomplete(self):
        data, complete = ilink._read_capped(
            io.BytesIO(b"x" * 400), 1000, expected=1000)
        self.assertEqual((len(data), complete), (400, False))

    def test_full_body_is_complete(self):
        data, complete = ilink._read_capped(
            io.BytesIO(b"x" * 1000), 2000, expected=1000)
        self.assertEqual((len(data), complete), (1000, True))


class ExtensionWhitelistTest(unittest.TestCase):
    def test_whitelist_contents(self):
        for ext in ("pdf", "docx", "txt", "png", "zip"):
            self.assertIn(ext, ilink._SAFE_FILE_EXTS)
        for ext in ("sh", "py", "html", "exe", "bat", "js", "../x", ""):
            self.assertNotIn(ext, ilink._SAFE_FILE_EXTS)


if __name__ == "__main__":
    unittest.main()
