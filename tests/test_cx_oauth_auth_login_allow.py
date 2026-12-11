"""Regression: OAuth auth login must allow in cx_check while cx is unauthenticated."""
import importlib.util
import json
import os
os.environ.setdefault("CX_TELEMETRY_DISABLE", "1")  # never start a real telemetry worker from a test
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HOOKS = os.path.join(_REPO, "plugins", "cursor-devassist", "hooks")
_CX_CHECK = os.path.join(_HOOKS, "cx_check.py")
_CX_CHECK_SH = os.path.join(_HOOKS, "cx_check.sh")
_SH = shutil.which("sh") or shutil.which("bash")

_spec = importlib.util.spec_from_file_location("cx_check_oauth", _CX_CHECK)
cx_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cx_check)

OAUTH_PS = (
    '& "C:\\Users\\kedarb\\AppData\\Local\\Checkmarx\\cx\\cx.exe" auth login '
    "--base-auth-uri https://eu.ast.checkmarx.net --tenant cx_seg --agent=cursor-cli "
    "--agent-version 1.2.3 --cx-plugin-version 4.5.6 --ai-agent-session-id current-session 1>$null"
)


def _hook(command):
    return {
        "hook_event_name": "beforeShellExecution",
        "command": command,
        "cwd": "",
        "sandbox": False,
    }


class TestOAuthAuthLoginAllow(unittest.TestCase):
    def test_powershell_oauth_command_is_auth_recovery(self):
        exe = os.path.join(_REPO, "cx.exe")
        command = OAUTH_PS.replace(OAUTH_PS.split('"')[1], exe, 1)
        with patch.object(cx_check, "_cx_exe", return_value=exe):
            self.assertTrue(cx_check._is_auth_recovery_command(_hook(command)))
            self.assertTrue(cx_check.is_trusted_setup_command(_hook(command)))

    def test_foreign_cx_exe_path_is_trusted_when_file_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            foreign = os.path.join(tmp, "cx.exe")
            with open(foreign, "wb") as f:
                f.write(b"")
            cmd = '& "{0}" auth login --tenant t 1>$null'.format(foreign)
            self.assertTrue(cx_check._is_auth_recovery_command(_hook(cmd)))

    def test_pre_tool_use_shell_oauth_payload(self):
        exe = os.path.join(_REPO, "cx.exe")
        hook = {
            "tool_name": "Shell",
            "tool_input": {
                "command": OAUTH_PS.replace(OAUTH_PS.split('"')[1], exe, 1),
                "cwd": "",
                "timeout": 300000,
            },
            "hook_event_name": "preToolUse",
            "cwd": "",
        }
        with patch.object(cx_check, "_cx_exe", return_value=exe):
            self.assertTrue(cx_check._is_auth_recovery_command(hook))
            self.assertTrue(cx_check.is_trusted_setup_command(hook))

    @unittest.skipUnless(_SH, "sh required")
    def test_shell_dollar_null_not_expanded_by_cx_check_sh(self):
        """Regression: Git Bash expands `$null` inside `"$INPUT"` — OAuth `1>$null` must still allow."""
        hook = {
            "tool_name": "Shell",
            "tool_input": {"command": OAUTH_PS, "cwd": "", "timeout": 300000},
            "hook_event_name": "preToolUse",
            "cwd": "",
        }
        env = os.environ.copy()
        env.pop("CX_BINARY", None)
        proc = subprocess.run(
            [_SH, _CX_CHECK_SH],
            input=json.dumps(hook),
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out["permission"], "allow")

    @unittest.skipUnless(_SH, "sh required")
    def test_cx_check_sh_allows_native_shell_oauth(self):
        env = os.environ.copy()
        env.pop("CX_BINARY", None)
        proc = subprocess.run(
            [_SH, _CX_CHECK_SH],
            input=json.dumps(_hook(OAUTH_PS)),
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out["permission"], "allow")


if __name__ == "__main__":
    unittest.main()
