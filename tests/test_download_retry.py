#!/usr/bin/env python3
"""Background download retry (r3-p6).

Poll makes one attempt; failures become persisted tasks retried by a
detached worker up to 99 attempts/round, with one owner notice after
the 3rd failure, an ask after 99, owner stop/continue phrases, and a
done-queue entry merged into pending on success. All network/send
paths are mocked; backoff sleep is injected.
"""
import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-dlretry-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
import ilink  # noqa: E402

OWNER = "u1"
ITEM = {"type": 4, "file_item": {
    "file_name": "report.pdf", "len": "12345",
    "media": {"aes_key": base64.b64encode(b"0123456789abcdef").decode(),
              "full_url": "https://novac2c.cdn.weixin.qq.com/c2c/x"}}}


def pin():
    ilink.BRIDGE = DATA_DIR
    ilink.MEDIA_DIR = os.path.join(DATA_DIR, "media")
    ilink.SESSION_FILE = os.path.join(DATA_DIR, "session.json")
    ilink.CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")
    ilink.SEEN_FILE = os.path.join(DATA_DIR, "seen_ids.json")
    ilink.INBOUND_DIAG_FILE = os.path.join(DATA_DIR, "inbound_diag.log")
    ilink.QUOTE_CACHE_FILE = os.path.join(DATA_DIR, "quote_cache.json")


class DownloadRetryTest(unittest.TestCase):
    def setUp(self):
        pin()
        shutil.rmtree(os.path.join(DATA_DIR, "download_tasks"),
                      ignore_errors=True)
        for name in ("download_done.json", "seen_ids.json",
                     "quote_cache.json", "contacts.json"):
            try:
                os.remove(os.path.join(DATA_DIR, name))
            except OSError:
                pass
        with open(ilink.SESSION_FILE, "w") as f:
            json.dump({"bot_token": "tok", "cursor": "BUF-1"}, f)
        with open(os.path.join(DATA_DIR, "owner.json"), "w") as f:
            json.dump({"owner_id": OWNER}, f)
        self.sent = []
        self.spawned = []
        patchers = [
            mock.patch.object(ilink, "cmd_proactive",
                              side_effect=self._fake_proactive),
            mock.patch.object(ilink, "_spawn_download_worker",
                              side_effect=lambda tid: self.spawned.append(tid)),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def _fake_proactive(self, to, text, key=None):
        self.sent.append({"to": to, "text": text, "key": key})
        print("PROACTIVE_OK")
        return 0

    def make_task(self, message_id=1001):
        return ilink._dl_start_or_reuse(ITEM, 4, OWNER, message_id, "ctx-1")

    def run_worker(self, task_id, attempt_fn):
        return ilink.cmd_download_worker(
            task_id, sleep_fn=lambda s: None, attempt_fn=attempt_fn)

    def test_third_failure_notifies_once_then_success_queues_done(self):
        task = self.make_task()
        self.assertEqual(self.spawned, [task["task_id"]])
        # Poll already failed attempt 1; worker attempts 2,3 fail,
        # attempt 4 succeeds.
        outcomes = iter([None, None, "/tmp/media/report.pdf"])
        self.run_worker(task["task_id"], lambda i, t: next(outcomes))
        self.assertEqual(len(self.sent), 1)
        self.assertIn("report.pdf", self.sent[0]["text"])
        self.assertIn("停止重试", self.sent[0]["text"])
        self.assertEqual(self.sent[0]["to"], OWNER)
        saved = ilink._dl_load(task["task_id"])
        self.assertEqual(saved["status"], "done")
        self.assertEqual(saved["attempts_total"], 4)
        with open(ilink._dl_done_file()) as f:
            done = json.load(f)
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0]["media_path"], "/tmp/media/report.pdf")
        self.assertEqual(done[0]["kind"], "file")
        # Hook merge puts it in pending and clears the done queue.
        pending = os.path.join(DATA_DIR, "pending.json")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ilink.cmd_download_done_merge(pending)
        self.assertEqual(buf.getvalue().strip(), "1")
        with open(pending) as f:
            msgs = json.load(f)["msgs"]
        self.assertEqual(msgs[0]["media_path"], "/tmp/media/report.pdf")
        self.assertFalse(os.path.exists(ilink._dl_done_file()))

    def test_99_exhausted_asks_then_continue_runs_99_without_third_notice(self):
        task = self.make_task()
        calls = {"n": 0}

        def always_fail(item, t):
            calls["n"] += 1
            return None

        self.run_worker(task["task_id"], always_fail)
        saved = ilink._dl_load(task["task_id"])
        self.assertEqual(saved["status"], "awaiting_decision")
        self.assertEqual(saved["round_attempts"], 99)
        self.assertEqual(calls["n"], 98)  # +1 poll attempt = 99
        # One 3rd-attempt notice + one exhausted ask.
        self.assertEqual(len(self.sent), 2)
        self.assertIn("继续重试", self.sent[1]["text"])

        cmd = ilink._dl_handle_owner_command("继续重试", OWNER)
        self.assertEqual(cmd["action"], "continue")
        saved = ilink._dl_load(task["task_id"])
        self.assertEqual((saved["status"], saved["round"]), ("active", 2))

        self.sent.clear()
        self.run_worker(task["task_id"], always_fail)
        saved = ilink._dl_load(task["task_id"])
        self.assertEqual(saved["status"], "awaiting_decision")
        self.assertEqual(saved["round_attempts"], 99)
        # Round 2: only the exhausted ask, no 3rd-attempt notice.
        self.assertEqual(len(self.sent), 1)
        self.assertIn("继续重试", self.sent[0]["text"])

    def test_stop_retry_during_backoff(self):
        task = self.make_task()
        tid = task["task_id"]

        def stop_then_sleep(_seconds):
            with ilink._dl_lock(tid):
                cur = ilink._dl_load(tid)
                cur["stop_requested"] = True
                ilink._dl_save(cur)

        ilink.cmd_download_worker(tid, sleep_fn=stop_then_sleep,
                                  attempt_fn=lambda i, t: None)
        saved = ilink._dl_load(tid)
        self.assertEqual(saved["status"], "cancelled")
        self.assertLess(saved["round_attempts"], 99)

    def test_owner_stop_and_decline_phrases_need_matching_task(self):
        # No task: phrase is ordinary chat, not a command.
        self.assertIsNone(ilink._dl_handle_owner_command("停止重试", OWNER))
        self.assertIsNone(ilink._dl_handle_owner_command("继续重试", OWNER))
        task = self.make_task()
        cmd = ilink._dl_handle_owner_command("停止重试。", OWNER)
        self.assertEqual(cmd["action"], "stop")
        self.assertTrue(ilink._dl_load(task["task_id"])["stop_requested"])
        # Worker finalizes cancellation without another attempt.
        calls = {"n": 0}
        self.run_worker(task["task_id"],
                        lambda i, t: calls.__setitem__("n", calls["n"] + 1))
        self.assertEqual(calls["n"], 0)
        self.assertEqual(ilink._dl_load(task["task_id"])["status"], "cancelled")

    def test_poll_failure_goes_background_not_blocking(self):
        msg = {"message_id": 2002, "message_type": 1, "from_user_id": OWNER,
               "context_token": "ctx-1", "item_list": [ITEM]}
        with mock.patch.object(ilink, "api", return_value={
                "msgs": [msg], "get_updates_buf": "BUF-2"}), \
                mock.patch.object(ilink, "download_media_item",
                                  return_value=None) as dl:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(ilink.cmd_poll(), 0)
        out = json.loads(buf.getvalue())
        entry = out["msgs"][0]
        self.assertTrue(entry["media_pending"])
        self.assertIn("media_task_id", entry)
        self.assertEqual(dl.call_count, 1)  # exactly one poll attempt
        self.assertEqual(self.spawned, [entry["media_task_id"]])
        task = ilink._dl_load(entry["media_task_id"])
        self.assertEqual(task["status"], "active")
        self.assertEqual(task["round_attempts"], 1)
        # Task file is 0600 (holds aes_key/URL).
        mode = os.stat(ilink._dl_task_path(task["task_id"])).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_permanent_failure_not_retried(self):
        item = {"type": 4, "file_item": {"file_name": "x.txt", "media": {}}}
        self.assertFalse(ilink._dl_item_retryable(item, 4))
        self.assertTrue(ilink._dl_item_retryable(ITEM, 4))


if __name__ == "__main__":
    unittest.main()
