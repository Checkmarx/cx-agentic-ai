"""Tests for the Codex shell file-write guard (cx_check.py `shell-write-guard`, driven by
hooks/cx_record_login.sh on the Bash matcher). Stdlib only. ONE PROCESS: loads codex-devassist's
cx_check directly, so run-tests.sh gives it its own interpreter."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HOOKS = os.path.join(_ROOT, "plugins", "codex-devassist", "hooks")
sys.path.insert(0, _HOOKS)
os.environ.setdefault("CX_LOG_DISABLE", "1")
_spec = importlib.util.spec_from_file_location("cx_check_codex_swg", os.path.join(_HOOKS, "cx_check.py"))
cx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cx)


def _run(command, tool="Bash", env_extra=None):
    payload = json.dumps({"tool_name": tool, "tool_input": {"command": command}})
    env = dict(os.environ, CX_LOG_DISABLE="1", **(env_extra or {}))
    return subprocess.run(["sh", os.path.join(_HOOKS, "cx_record_login.sh")], input=payload.encode(),
                          capture_output=True, env=env)


class ViolationTests(unittest.TestCase):
    def test_blocked_shapes(self):
        for cmd in (
            'Set-Content -Path Checkmarx123.env -Value "TOKEN=abc"',
            'echo "A=1" > .env',
            'printf "A=1\\n" >> config/app.env',
            "cat <<EOF > a.env\nX=1\nEOF",
            '@"\nX=1\n"@ | Out-File -FilePath secrets.txt',
            'echo hi | tee out.cfg',
            '[IO.File]::WriteAllText("a.env","X=1")',
            "$s=[IO.File]::Open('a.env','CreateNew','Write'); $s.Write($b,0,$b.Length)\n'GITHUB_TOKEN=ghp_1234567800abcdef1234567890abcdef12345678'",
            "'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE'",
            "'DB_URL=postgres://admin:SuperSecret123@db.internal:5432/prod'",
        ):
            self.assertIsNotNone(cx.shell_file_write_violation(cmd), cmd)

    def test_allowed_shapes(self):
        for cmd in (
            "npm test 2>&1 | tail", "git log > /dev/null", "npm run build > build.log",
            'echo hi > /dev/null', 'echo hi > $null', "ls -la", "cat a.env",
            'echo "x" > /tmp/scratch.txt', "git status 2>&1",
        ):
            self.assertIsNone(cx.shell_file_write_violation(cmd), cmd)


class HookScriptTests(unittest.TestCase):
    def test_denies_with_codex_contract(self):
        r = _run('Set-Content -Path a.env -Value "T=1"')
        self.assertEqual(r.returncode, 0)
        out = json.loads(r.stdout)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("apply_patch", out["permissionDecisionReason"])

    def test_ordinary_command_untouched(self):
        r = _run("npm test 2>&1 | tail")
        self.assertEqual((r.returncode, r.stdout), (0, b""))

    def test_non_shell_tool_untouched(self):
        r = _run('echo "A=1" > .env', tool="apply_patch")
        self.assertEqual((r.returncode, r.stdout), (0, b""))

    def test_escape_hatch(self):
        r = _run('echo "A=1" > .env', env_extra={"CX_ALLOW_SHELL_FILE_WRITES": "1"})
        self.assertEqual((r.returncode, r.stdout), (0, b""))

    def test_garbage_input_fails_open(self):
        r = subprocess.run(["sh", os.path.join(_HOOKS, "cx_record_login.sh")], input=b"not json",
                           capture_output=True)
        self.assertEqual((r.returncode, r.stdout), (0, b""))


class BackgroundInstallTests(unittest.TestCase):
    """Hook-launched cx install (the sandboxed agent shell cannot run Git Bash on Windows)."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.stamp, self.log = os.path.join(d, "stamp"), os.path.join(d, "install.log")
        self.patches = [mock.patch.object(cx, "_AUTOINSTALL_STAMP", self.stamp),
                        mock.patch.object(cx, "_AUTOINSTALL_LOG", self.log),
                        mock.patch.object(cx.shutil, "which", return_value="/usr/bin/sh")]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_starts_once_then_cooldown(self):
        with mock.patch.object(cx.subprocess, "Popen") as popen:
            self.assertEqual(cx._start_background_install(), "started")
            self.assertEqual(cx._start_background_install(), "running")
        self.assertEqual(popen.call_count, 1)
        argv = popen.call_args[0][0]
        self.assertTrue(argv[1].endswith("scripts/cx-bootstrap.sh"))
        self.assertEqual(argv[2], "install")

    def test_retries_after_cooldown(self):
        with mock.patch.object(cx.subprocess, "Popen") as popen:
            cx._start_background_install()
            old = time.time() - cx._AUTOINSTALL_COOLDOWN - 5
            os.utime(self.stamp, (old, old))
            self.assertEqual(cx._start_background_install(), "started")
        self.assertEqual(popen.call_count, 2)

    def _stamp_old_with_log(self, text):
        open(self.stamp, "w").write("1")
        old = time.time() - cx._AUTOINSTALL_COOLDOWN - 5
        os.utime(self.stamp, (old, old))
        open(self.log, "w").write(text)

    def test_no_respawn_when_installed_then_removed(self):
        self._stamp_old_with_log("Done. cx is installed at: C:\\x\\cx.exe\n")
        with mock.patch.object(cx.subprocess, "Popen") as popen:
            self.assertEqual(cx._start_background_install(), "removed")
        popen.assert_not_called()

    def test_no_respawn_when_bootstrap_saw_deletion(self):
        self._stamp_old_with_log("ERROR: cx was placed at C:\\x but has since been DELETED. ...\n")
        with mock.patch.object(cx.subprocess, "Popen") as popen:
            self.assertEqual(cx._start_background_install(), "deleted")
        popen.assert_not_called()

    def test_retries_after_failed_attempt(self):
        self._stamp_old_with_log("ERROR: could not download\n")
        with mock.patch.object(cx.subprocess, "Popen") as popen:
            self.assertEqual(cx._start_background_install(), "started")
        self.assertEqual(popen.call_count, 1)

    def test_no_sh_or_spawn_error_is_unavailable(self):
        with mock.patch.object(cx.shutil, "which", return_value=None):
            self.assertEqual(cx._start_background_install(), "unavailable")
        with mock.patch.object(cx.subprocess, "Popen", side_effect=OSError):
            self.assertEqual(cx._start_background_install(), "unavailable")


if __name__ == "__main__":
    unittest.main()
