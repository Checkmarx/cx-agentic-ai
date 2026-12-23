"""Hardening tests for hooks/cx_telemetry.py and every plugin copy of it. Stdlib only."""
import importlib.util
import json
import os
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_COPIES = [os.path.join(_ROOT, "hooks")] + [
    os.path.join(_ROOT, "plugins", p, "hooks")
    for p in ("codex-devassist", "copilot-devassist", "cursor-devassist", "cx-devassist")]


def _load(d):
    spec = importlib.util.spec_from_file_location("cx_tel_" + str(abs(hash(d))), os.path.join(d, "cx_telemetry.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class TelemetryHardeningTests(unittest.TestCase):
    def test_worker_args_allowlist(self):
        for d in _COPIES:
            m = _load(d)
            self.assertTrue(m._worker_args_ok(["context", "--state-dir", "C:\\Users\\a b\\x"]), d)
            self.assertFalse(m._worker_args_ok([]), d)
            self.assertFalse(m._worker_args_ok(["rm", "-rf"]), d)
            self.assertFalse(m._worker_args_ok(["auth", "bad\nline"]), d)
            self.assertFalse(m._worker_args_ok(["auth", "x" * 5000]), d)
            self.assertFalse(m._worker_args_ok(["auth", 5]), d)

    def test_spawn_refuses_bad_args(self):
        for d in _COPIES:
            m = _load(d)
            with mock.patch.object(m.subprocess, "Popen") as popen:
                m._spawn_worker(["evil", "x"])
            popen.assert_not_called()

    def test_claimed_failures_keep_the_newest(self):
        for d in _COPIES:
            m = _load(d)
            with tempfile.TemporaryDirectory() as sd:
                method = next(iter(m._CX_AUTH_METHODS))
                with open(os.path.join(sd, m.CX_FAILED_LOGINS_FILE), "w") as f:
                    json.dump([{"at": t, "method": method} for t in (1, 2, 3, 4, 5)], f)
                self.assertEqual(sorted(x["at"] for x in m._claim_cx_failed_logins(sd)), [3, 4, 5], d)

    def test_claimed_failures_are_capped(self):
        for d in _COPIES:
            m = _load(d)
            with tempfile.TemporaryDirectory() as sd:
                entries = [{"at": i, "method": next(iter(m._CX_AUTH_METHODS))} for i in range(500)]
                raw = json.dumps(entries)
                while len(raw) > m._MAX_STATE_BYTES:
                    entries = entries[:-10]
                    raw = json.dumps(entries)
                with open(os.path.join(sd, m.CX_FAILED_LOGINS_FILE), "w") as f:
                    f.write(raw)
                self.assertLessEqual(len(m._claim_cx_failed_logins(sd)), m._MAX_FAILED_LOGINS, d)


if __name__ == "__main__":
    unittest.main()
