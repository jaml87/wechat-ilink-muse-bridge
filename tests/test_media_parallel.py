#!/usr/bin/env python3
"""Parallel range download for large inbound media (r3-p5).

Single-stream CDN downloads were observed truncating near completion;
large ciphertext is fetched in parallel byte ranges with per-range
retry, falling back to the sequential resume loop.
"""
import base64
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-parallel-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
import ilink  # noqa: E402

ilink.BRIDGE = DATA_DIR
ilink.MEDIA_DIR = os.path.join(DATA_DIR, "media")
ilink.INBOUND_DIAG_FILE = os.path.join(DATA_DIR, "inbound_diag.log")


def encrypt(plaintext, key):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(padded) + enc.finalize()


class TestParallelDownload(unittest.TestCase):
    def test_large_file_via_parallel_ranges_with_truncation(self):
        key = b"0123456789abcdef"
        plaintext = (b"wechat-bridge-parallel-test!" * 50000)[:1_300_000]
        ciphertext = encrypt(plaintext, key)
        total = len(ciphertext)
        self.assertGreaterEqual(total, ilink.MEDIA_PARALLEL_MIN_BYTES)
        truncated_once = set()

        def fake_range(url, start=0, timeout=60, end=None):
            if end is None:
                end = total - 1
            chunk = ciphertext[start:end + 1]
            # Truncate the first attempt of each multi-byte range.
            if end > start and start not in truncated_once:
                truncated_once.add(start)
                half = chunk[:len(chunk) // 2]
                return 206, half, total, False
            return 206, chunk, total, True

        item = {"type": 4, "file_item": {
            "file_name": "big.jpg", "len": str(len(plaintext)),
            "media": {"aes_key": base64.b64encode(key).decode(),
                      "full_url": "https://novac2c.cdn.weixin.qq.com/c2c/x"}}}
        with mock.patch.object(ilink, "_http_get_range", side_effect=fake_range):
            path = ilink.download_media_item(item, 4)
        self.assertIsNotNone(path)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), plaintext)


if __name__ == "__main__":
    unittest.main()
