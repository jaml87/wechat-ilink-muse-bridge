#!/usr/bin/env python3
"""Candidate p7/p8 ops items: rotate-chatlog dedupe, queue merge
helper, prune-media deletion safety, queue/download observability,
dependency range + preflight AES self-check."""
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
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-candops-")
STATE_DIR = tempfile.mkdtemp(prefix="ilink-test-candops-state-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR
import ilink  # noqa: E402

DAY = 86400


def pin():
    ilink.BRIDGE = DATA_DIR
    ilink.MEDIA_DIR = os.path.join(DATA_DIR, "media")
    for name, attr in (("session.json", "SESSION_FILE"),
                       ("contacts.json", "CONTACTS_FILE"),
                       ("seen_ids.json", "SEEN_FILE"),
                       ("quote_cache.json", "QUOTE_CACHE_FILE"),
                       ("quote_cache.lock", "QUOTE_CACHE_LOCK_FILE"),
                       ("send_ledger.json", "SEND_LEDGER_FILE"),
                       ("send_audit.jsonl", "SEND_AUDIT_FILE"),
                       ("delivery_pending.json", "DELIVERY_PENDING_FILE")):
        setattr(ilink, attr, os.path.join(DATA_DIR, name))
    os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR
    os.makedirs(ilink.MEDIA_DIR, exist_ok=True)


class Base(unittest.TestCase):
    def setUp(self):
        pin()
        for base in (DATA_DIR, STATE_DIR):
            for name in os.listdir(base):
                path = os.path.join(base, name)
                if os.path.isfile(path) or os.path.islink(path):
                    os.remove(path)
        for name in os.listdir(ilink.MEDIA_DIR):
            path = os.path.join(ilink.MEDIA_DIR, name)
            if os.path.isdir(path) and not os.path.islink(path):
                os.rmdir(path)
            else:
                os.remove(path)
        tasks = os.path.join(DATA_DIR, "download_tasks")
        if os.path.isdir(tasks):
            for name in os.listdir(tasks):
                os.remove(os.path.join(tasks, name))

    def run_out(self, fn, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = fn(*args, **kwargs)
        return code, buf.getvalue()

    def write_media(self, name, size, age_days):
        path = os.path.join(ilink.MEDIA_DIR, name)
        with open(path, "wb") as f:
            f.write(b"x" * size)
        old = int(time.time()) - int(age_days * DAY)
        os.utime(path, (old, old))
        return path


class RotateTest(Base):
    def test_retry_after_archive_written_does_not_duplicate(self):
        today = time.strftime("%Y-%m-%d", time.localtime())
        old_line = "[2000-01-05 10:00] 用户：old\n"
        with open(os.path.join(DATA_DIR, "chatlog.md"), "w") as f:
            f.write(old_line + f"[{today} 10:00] 用户：new\n")
        # Simulate a previous rotation that appended the archive but
        # crashed before replacing chatlog.md.
        archive = os.path.join(DATA_DIR, "chatlog-2000-01.md")
        with open(archive, "w") as f:
            f.write(old_line)
        os.chmod(archive, 0o644)
        code, out = self.run_out(ilink.cmd_rotate_chatlog)
        self.assertEqual(code, 0)
        with open(archive) as f:
            self.assertEqual(f.read(), old_line)  # not duplicated
        self.assertEqual(os.stat(archive).st_mode & 0o777, 0o600)
        chatlog = os.path.join(DATA_DIR, "chatlog.md")
        with open(chatlog) as f:
            self.assertNotIn("old", f.read())
        self.assertEqual(os.stat(chatlog).st_mode & 0o777, 0o600)

    def test_partial_archive_append_is_completed_not_duplicated(self):
        old_lines = ("[2000-01-05 10:00] 用户：one\n"
                     "[2000-01-06 10:00] 我：two\n")
        with open(os.path.join(DATA_DIR, "chatlog.md"), "w") as f:
            f.write(old_lines)
        archive = os.path.join(DATA_DIR, "chatlog-2000-01.md")
        with open(archive, "w") as f:
            f.write(old_lines[:20])  # crash mid-append
        code, _out = self.run_out(ilink.cmd_rotate_chatlog)
        self.assertEqual(code, 0)
        with open(archive) as f:
            self.assertEqual(f.read(), old_lines)


class QueueMergeTest(Base):
    def _queue(self, name, msgs):
        path = os.path.join(STATE_DIR, name)
        with open(path, "w") as f:
            json.dump({"msgs": msgs}, f)
        return path

    def test_merge_prepends_and_dedupes(self):
        pend = self._queue("ilink-pending.json",
                           [{"message_id": 2}, {"message_id": 3}])
        proc = self._queue("ilink-processing.json",
                           [{"message_id": 1}, {"message_id": 2},
                            {"text": "no id"}])
        code, out = self.run_out(ilink.cmd_queue_merge_processing,
                                 pend, proc)
        self.assertEqual((code, out.strip()), (0, "2"))
        with open(pend) as f:
            msgs = json.load(f)["msgs"]
        self.assertEqual([m.get("message_id") for m in msgs],
                         [1, None, 2, 3])
        self.assertFalse(os.path.exists(proc))
        self.assertEqual(os.stat(pend).st_mode & 0o777, 0o600)

    def test_merge_corrupt_touches_nothing(self):
        pend = self._queue("ilink-pending.json", [{"message_id": 2}])
        proc = os.path.join(STATE_DIR, "ilink-processing.json")
        with open(proc, "w") as f:
            f.write("{corrupt")
        code, out = self.run_out(ilink.cmd_queue_merge_processing,
                                 pend, proc)
        self.assertEqual(out.strip(), "-1")
        with open(pend) as f:
            self.assertEqual(json.load(f)["msgs"], [{"message_id": 2}])
        self.assertTrue(os.path.exists(proc))


class PruneSafetyTest(Base):
    def test_corrupt_quote_cache_aborts_deleting_nothing(self):
        old = self.write_media("old.jpg", 10, 40)
        with open(ilink.QUOTE_CACHE_FILE, "w") as f:
            f.write("{corrupt")
        code, out = self.run_out(ilink.cmd_prune_media)
        self.assertEqual(code, 1)
        self.assertIn("PRUNE_FAILED:quote_cache_corrupt", out)
        self.assertTrue(os.path.exists(old))

    def test_wrong_shaped_entries_skipped_and_counted(self):
        self.write_media("old.jpg", 10, 40)
        quoted = self.write_media("quoted.jpg", 10, 40)
        with open(ilink.QUOTE_CACHE_FILE, "w") as f:
            json.dump({"by_id": {
                "1": "oops",
                "2": {"media_path": 42, "at": int(time.time())},
                "3": {"media_path": quoted, "at": int(time.time())},
            }, "by_svr": {}}, f)
        code, out = self.run_out(ilink.cmd_prune_media)
        self.assertEqual(code, 0)
        self.assertIn("invalid_refs=2", out)
        self.assertTrue(os.path.exists(quoted))
        self.assertFalse(os.path.exists(
            os.path.join(ilink.MEDIA_DIR, "old.jpg")))

    def test_cli_rejects_unknown_and_out_of_range(self):
        old = self.write_media("old.jpg", 10, 40)
        for argv in (["ilink.py", "prune-media", "--bogus"],
                     ["ilink.py", "prune-media", "--max-age-days"],
                     ["ilink.py", "prune-media", "--max-age-days", "-1"],
                     ["ilink.py", "prune-media", "--max-age-days", "0"],
                     ["ilink.py", "prune-media", "--max-total-mb", "0"],
                     ["ilink.py", "prune-media", "--max-total-mb", "x"]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ilink.main(argv), 2, argv)
            self.assertTrue(os.path.exists(old), argv)

    def test_symlink_and_dir_skipped_not_counted_as_freed(self):
        target = self.write_media("target.jpg", 100, 1)
        link = os.path.join(ilink.MEDIA_DIR, "link.jpg")
        os.symlink(target, link)
        old = int(time.time()) - 40 * DAY
        os.utime(link, (old, old), follow_symlinks=False)
        os.makedirs(os.path.join(ilink.MEDIA_DIR, "subdir"))
        code, out = self.run_out(ilink.cmd_prune_media)
        self.assertEqual(code, 0)
        self.assertIn("deleted=0", out)
        self.assertIn("freed=0", out)
        self.assertIn("skipped=2", out)
        self.assertTrue(os.path.islink(link))
        self.assertTrue(os.path.exists(target))

    def test_queue_and_done_references_exempt(self):
        queued = self.write_media("queued.jpg", 10, 40)
        done = self.write_media("done.jpg", 10, 40)
        self.write_media("plain-old.jpg", 10, 40)
        with open(os.path.join(STATE_DIR, "ilink-pending.json"), "w") as f:
            json.dump({"msgs": [{"message_id": 1,
                                 "media_path": queued}]}, f)
        with open(os.path.join(DATA_DIR, "download_done.json"), "w") as f:
            json.dump([{"message_id": "d1", "media_path": done}], f)
        code, out = self.run_out(ilink.cmd_prune_media)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(queued))
        self.assertTrue(os.path.exists(done))
        self.assertFalse(os.path.exists(
            os.path.join(ilink.MEDIA_DIR, "plain-old.jpg")))

    def test_size_cap_grace_and_over_cap_report(self):
        fresh = self.write_media("fresh.jpg", 100, 0)
        code, out = self.run_out(ilink.cmd_prune_media,
                                 max_age_days=365, max_total_bytes=50)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(fresh))  # 24h grace
        self.assertIn("over_cap=50", out)

    def test_expired_quote_reference_released(self):
        old = self.write_media("old.jpg", 10, 40)
        with open(ilink.QUOTE_CACHE_FILE, "w") as f:
            json.dump({"by_id": {"1": {
                "media_path": old,
                "at": int(time.time()) - 40 * DAY}}, "by_svr": {}}, f)
        code, _out = self.run_out(ilink.cmd_prune_media)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(old))

    def test_basename_exemption_narrowed(self):
        # A reference to /elsewhere/same.jpg that EXISTS there must not
        # exempt media/same.jpg by basename alone.
        elsewhere = os.path.join(DATA_DIR, "elsewhere-same.jpg")
        with open(elsewhere, "w") as f:
            f.write("x")
        victim = self.write_media("elsewhere-same.jpg", 10, 40)
        with open(ilink.QUOTE_CACHE_FILE, "w") as f:
            json.dump({"by_id": {"1": {
                "media_path": elsewhere,
                "at": int(time.time())}}, "by_svr": {}}, f)
        code, _out = self.run_out(ilink.cmd_prune_media)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(victim))


class ObservabilityTest(Base):
    def _session_owner(self):
        with open(ilink.SESSION_FILE, "w") as f:
            json.dump({"bot_token": "tok",
                       "login_at": int(time.time())}, f)
        with open(os.path.join(DATA_DIR, "owner.json"), "w") as f:
            json.dump({"owner_id": "a", "owner_ids": ["a"]}, f)

    def test_health_oldest_wait_and_download_counts_only(self):
        self._session_owner()
        now = int(time.time())
        with open(os.path.join(STATE_DIR, "ilink-pending.json"), "w") as f:
            json.dump({"msgs": [{"message_id": 1,
                                 "queued_at": now - 900}]}, f)
        tasks = os.path.join(DATA_DIR, "download_tasks")
        os.makedirs(tasks, exist_ok=True)
        with open(os.path.join(tasks, "t1.json"), "w") as f:
            json.dump({"task_id": "t1", "status": "active",
                       "item_type": 4, "owner_id": "a", "item": {},
                       "file_name": "secret-name.pdf"}, f)
        with open(os.path.join(tasks, "t2.json"), "w") as f:
            f.write("{corrupt")
        code, out = self.run_out(ilink.cmd_health, offline=True)
        self.assertIn("oldest waiting 15m", out)
        self.assertIn("downloads: active=1", out)
        self.assertIn("corrupt=1", out)
        self.assertNotIn("secret-name", out)  # counts only, no names
        self.assertIn("dependencies: cryptography", out)
        self.assertEqual(code, 1)  # oldest-wait + corrupt warnings

    def test_stats_queue_downloads_dependencies(self):
        now = int(time.time())
        with open(os.path.join(STATE_DIR, "ilink-pending.json"), "w") as f:
            json.dump({"msgs": [{"message_id": 1,
                                 "queued_at": now - 120}]}, f)
        code, out = self.run_out(ilink.cmd_stats)
        self.assertEqual(code, 0)
        self.assertIn("STATS queue: 1 pending, oldest waiting 2m", out)
        self.assertIn("STATS queue: 0 processing", out)
        self.assertIn("STATS downloads: active=0", out)
        self.assertIn("STATS dependencies: cryptography", out)


class DependencyTest(Base):
    def test_requirements_range(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "..")
        with open(os.path.join(root, "requirements.txt")) as f:
            self.assertEqual(f.read().strip(), "cryptography>=41,<52")

    def test_preflight_reports_version_and_aes(self):
        with mock.patch("urllib.request.urlopen",
                        return_value=object()):
            code, out = self.run_out(ilink.cmd_preflight)
        self.assertEqual(code, 0)
        self.assertIn("PREFLIGHT cryptography: PASS", out)
        self.assertIn("AES round-trip OK", out)


if __name__ == "__main__":
    unittest.main()
