"""Tests for the Codex plugin's shell-write measures (codex-devassist).

The apply_patch gate cannot see a shell command that writes the same content, so two best-effort measures cover
it: `cx_check.py shell-write-guard` (PreToolUse on Bash, reached through cx_record_login.sh) denies a shell write
whose TARGET is a scannable file, and `cx_check.py stop-sweep` (Stop) scans NEW untracked scannable files and
blocks the stop on a finding. Both stand down in VS Code while Self-Healing is off.

Run: python3 tests/test_cx_check_shell_write_codex.py    (stdlib only)
"""
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock


def _norm(path):
    return os.path.abspath(os.path.normpath(path))


_REPO_ROOT = _norm(os.path.join(os.path.dirname(__file__), os.pardir))
_HOOKS_DIR = _norm(os.path.join(_REPO_ROOT, "plugins", "codex-devassist", "hooks"))

_log_spec = importlib.util.spec_from_file_location("cx_log_codex_shell", os.path.join(_HOOKS_DIR, "cx_log.py"))
cx_log = importlib.util.module_from_spec(_log_spec)
_log_spec.loader.exec_module(cx_log)
_prev_cx_log = sys.modules.get("cx_log")
sys.modules["cx_log"] = cx_log
_spec = importlib.util.spec_from_file_location("cx_check_codex_shell", os.path.join(_HOOKS_DIR, "cx_check.py"))
cx_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cx_check)
if _prev_cx_log is None:
    sys.modules.pop("cx_log", None)
else:
    sys.modules["cx_log"] = _prev_cx_log

CX_CHECK_PY = os.path.join(_HOOKS_DIR, "cx_check.py")
RECORD_LOGIN_SH = os.path.join(_HOOKS_DIR, "cx_record_login.sh").replace("\\", "/")
_SH = shutil.which("sh")

_IDE_ON = "cx_schema_version=1\ncx_self_healing_enabled=true\n"
_IDE_OFF = "cx_schema_version=1\ncx_self_healing_enabled=false\n"
_VSCODE = "codex_vscode"
_TERMINAL = "codex-tui"


def bash(command, **extra):
    payload = {"tool_name": "Bash", "tool_input": {"command": command}, "hook_event_name": "PreToolUse",
               "session_id": "s1", "cwd": "/w", "tool_use_id": "t1", "turn_id": "u1"}
    payload.update(extra)
    return payload


class Targets(unittest.TestCase):
    def targets(self, command):
        return cx_check._shell_write_targets(command)

    def test_redirects(self):
        self.assertEqual(self.targets("echo x > Demo.java"), ["Demo.java"])
        self.assertEqual(self.targets("cat <<EOF >> src/App.java\nclass A {}\nEOF"), ["src/App.java"])
        self.assertEqual(self.targets('echo x > "dir with space/Demo.java"'), ["dir with space/Demo.java"])

    def test_noise_is_not_a_target(self):
        for command in ("javac Demo.java 2>&1", "ls > /dev/null", "dir > NUL", "echo hi > $null", "echo x > $OUT",
                        "git status", "cat Demo.java | grep Runtime", "npm test 2>&1 | tail -5"):
            self.assertEqual(self.targets(command), [], command)

    def test_tee(self):
        self.assertEqual(self.targets("echo x | tee -a Demo.java"), ["Demo.java"])

    def test_powershell_cmdlets(self):
        self.assertEqual(self.targets('Set-Content -Path Demo.java -Value "class A {}"'), ["Demo.java"])
        self.assertEqual(self.targets("Set-Content Demo.java 'class A {}'"), ["Demo.java"])
        self.assertEqual(self.targets("'x' | Out-File -FilePath main.tf -Encoding utf8"), ["main.tf"])
        self.assertEqual(self.targets("Copy-Item template.java Demo.java"), ["Demo.java"])
        self.assertEqual(self.targets("New-Item -ItemType File -Path Demo.java"), ["Demo.java"])

    def test_dotnet_and_python_writes(self):
        self.assertEqual(self.targets("[IO.File]::WriteAllText('Demo.java','class A {}')"), ["Demo.java"])
        self.assertEqual(self.targets("python -c \"open('Demo.java','w').write('x')\""), ["Demo.java"])
        self.assertEqual(self.targets("python -c \"from pathlib import Path; Path('Demo.java').write_text('x')\""),
                         ["Demo.java"])
        self.assertEqual(self.targets("python -c \"print(open('Demo.java').read())\""), [])

    def test_copy_move_and_sed(self):
        self.assertEqual(self.targets("cp a.txt Demo.java"), ["Demo.java"])
        self.assertEqual(self.targets("mv -f old.java New.java"), ["New.java"])
        self.assertEqual(self.targets("sed -i 's/a/b/' Demo.java"), ["Demo.java"])

    def test_never_raises(self):
        self.assertEqual(self.targets(None), [])
        self.assertEqual(self.targets(""), [])


class ScannablePath(unittest.TestCase):
    def test_scannable_and_not(self):
        for path in ("Demo.java", "src/App.PY", "infra/main.tf", "C:\\w\\Dockerfile", "package.json"):
            self.assertTrue(cx_check._is_scannable_path(path), path)
        for path in ("notes.md", "out.log", "image.png", ""):
            self.assertFalse(cx_check._is_scannable_path(path), path)

    def test_unreadable_table_never_blocks(self):
        with unittest.mock.patch.object(cx_check, "_load_scannable_files", return_value=None):
            self.assertFalse(cx_check._is_scannable_path("Demo.java"))


class _Home(unittest.TestCase):
    def setUp(self):
        self.home = _norm(tempfile.mkdtemp(prefix="cx-codex-shell-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(os.path.join(self.home, ".checkmarx"))
        self.ide = _norm(os.path.join(self.home, ".checkmarx", "cx-onboarding-ide.properties"))

    def env(self, originator=None, ide=None):
        env = dict(os.environ)
        for name in ("CX_BINARY", "CX_CODEX_HOST", "CODEX_INTERNAL_ORIGINATOR_OVERRIDE", "CX_GATE_ALL_FILES"):
            env.pop(name, None)
        env.update({"HOME": self.home, "USERPROFILE": self.home, "LOCALAPPDATA": self.home, "CX_LOG_DISABLE": "1",
                    "CX_LOG_DIR": self.home})
        if originator:
            env["CODEX_INTERNAL_ORIGINATOR_OVERRIDE"] = originator
        if ide is not None:
            with open(self.ide, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(ide)
        return env

    def run_mode(self, mode, payload, env):
        return subprocess.run([sys.executable, CX_CHECK_PY, mode], input=json.dumps(payload).encode("utf-8"),
                              capture_output=True, timeout=60, env=env)


class Guard(_Home):
    def decision(self, command, **env_args):
        proc = self.run_mode("shell-write-guard", bash(command), self.env(**env_args))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        out = proc.stdout.decode("utf-8", "replace").strip()
        return json.loads(out) if out else None

    def test_denies_a_shell_write_to_a_scannable_file(self):
        out = self.decision("echo 'class A {}' > Demo.java")
        specific = out["hookSpecificOutput"]
        self.assertEqual(specific["hookEventName"], "PreToolUse")
        self.assertEqual(specific["permissionDecision"], "deny")
        self.assertIn("Demo.java", specific["permissionDecisionReason"])
        self.assertIn("apply_patch", specific["permissionDecisionReason"])

    def test_allows_everything_else(self):
        for command in ("javac Demo.java", "git status", "echo hi > notes.md", "npm test 2>&1 | tail -3",
                        "cat Demo.java > out.log", "ls"):
            self.assertIsNone(self.decision(command), command)

    def test_not_a_shell_tool_is_ignored(self):
        payload = {"tool_name": "apply_patch", "tool_input": {"command": "x > Demo.java"}}
        proc = self.run_mode("shell-write-guard", payload, self.env())
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, b""))

    def test_vscode_with_self_healing_off_stands_down(self):
        self.assertIsNone(self.decision("echo x > Demo.java", originator=_VSCODE))
        self.assertIsNone(self.decision("echo x > Demo.java", originator=_VSCODE, ide=_IDE_OFF))

    def test_vscode_with_self_healing_on_denies(self):
        self.assertIsNotNone(self.decision("echo x > Demo.java", originator=_VSCODE, ide=_IDE_ON))

    def test_other_hosts_never_read_the_ide_file(self):
        self.assertIsNotNone(self.decision("echo x > Demo.java", originator=_TERMINAL, ide=_IDE_OFF))
        self.assertIsNotNone(self.decision("echo x > Demo.java"))

    def test_garbage_input_is_silent(self):
        proc = subprocess.run([sys.executable, CX_CHECK_PY, "shell-write-guard"], input=b"not json",
                              capture_output=True, timeout=60, env=self.env())
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, b""))


@unittest.skipUnless(_SH, "sh not found on PATH")
class RecordLoginShell(_Home):
    """cx_record_login.sh: relays the guard's deny, stays silent otherwise, and still exits 0."""

    def run_sh(self, command, **env_args):
        proc = subprocess.run([_SH, RECORD_LOGIN_SH], input=json.dumps(bash(command)).encode("utf-8"),
                              capture_output=True, timeout=60, env=self.env(**env_args))
        return proc.returncode, proc.stdout.decode("utf-8", "replace").strip()

    def test_deny_is_relayed(self):
        code, out = self.run_sh("Set-Content -Path Demo.java -Value 'class A {}'")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_ordinary_commands_print_nothing(self):
        for command in ("git status", "echo hi > notes.md", "javac Demo.java 2>&1"):
            self.assertEqual(self.run_sh(command), (0, ""), command)

    def test_vscode_off_prints_nothing(self):
        self.assertEqual(self.run_sh("echo x > Demo.java", originator=_VSCODE), (0, ""))


class StopSweep(_Home):
    def setUp(self):
        super().setUp()
        self.cwd = _norm(tempfile.mkdtemp(prefix="cx-codex-sweep-"))
        self.addCleanup(shutil.rmtree, self.cwd, True)
        os.makedirs(os.path.join(self.home, "state"))
        patches = [
            unittest.mock.patch.object(cx_check, "_AGENT_LOG_DIR", os.path.join(self.home, "state")),
            unittest.mock.patch.object(cx_check, "_cx_exe", return_value="cx"),
            unittest.mock.patch.dict(os.environ, {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _TERMINAL}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, name, body="class A {}\n"):
        pathlib.Path(self.cwd, name).write_text(body, encoding="utf-8")

    def sweep(self, scan, untracked, **payload):
        data = {"hook_event_name": "Stop", "session_id": "s1", "cwd": self.cwd}
        data.update(payload)
        out = []
        with unittest.mock.patch.object(cx_check, "_read_hook_input", return_value=data), \
                unittest.mock.patch.object(cx_check, "_untracked_files", return_value=untracked), \
                unittest.mock.patch.object(cx_check, "_scan_new_file", side_effect=scan) as scanner, \
                unittest.mock.patch("builtins.print", side_effect=lambda text="": out.append(text)):
            cx_check.cx_stop_sweep()
        return (json.loads(out[0]) if out else None), scanner

    def test_blocks_the_stop_on_a_finding(self):
        self.write("Demo.java", "class Demo {}\n")
        decision, scanner = self.sweep(lambda *_: "Command Injection (High) at line 3", ["Demo.java"])
        self.assertEqual(decision["decision"], "block")
        self.assertIn("Demo.java", decision["reason"])
        self.assertIn("Command Injection", decision["reason"])
        self.assertIn("apply_patch", decision["reason"])
        self.assertEqual(scanner.call_count, 1)

    def test_clean_files_are_scanned_once(self):
        self.write("Demo.java")
        decision, scanner = self.sweep(lambda *_: "", ["Demo.java"])
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 1)
        decision, scanner = self.sweep(lambda *_: "", ["Demo.java"])
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 0)

    def test_unscannable_missing_and_oversized_files_are_skipped(self):
        self.write("notes.md")
        self.write("big.java", "x" * (cx_check._SWEEP_MAX_BYTES + 1))
        decision, scanner = self.sweep(lambda *_: "finding", ["notes.md", "big.java", "gone.java"])
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 0)

    def test_stale_files_are_skipped(self):
        self.write("Old.java")
        target = os.path.join(self.cwd, "Old.java")
        old = os.stat(target).st_mtime - cx_check._SWEEP_WINDOW_SECONDS - 60
        os.utime(target, (old, old))
        decision, scanner = self.sweep(lambda *_: "finding", ["Old.java"])
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 0)

    def test_stop_hook_active_never_blocks_again(self):
        self.write("Demo.java")
        decision, scanner = self.sweep(lambda *_: "finding", ["Demo.java"], stop_hook_active=True)
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 0)

    def test_blocks_are_capped_per_session(self):
        self.write("Demo.java")
        for _ in range(cx_check._SWEEP_MAX_BLOCKS):
            decision, _scanner = self.sweep(lambda *_: "finding", ["Demo.java"])
            self.assertEqual(decision["decision"], "block")
        decision, scanner = self.sweep(lambda *_: "finding", ["Demo.java"])
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 0)

    def test_vscode_with_self_healing_off_stands_down(self):
        self.write("Demo.java")
        with unittest.mock.patch.dict(os.environ, {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _VSCODE, "HOME": self.home,
                                                   "USERPROFILE": self.home}):
            decision, scanner = self.sweep(lambda *_: "finding", ["Demo.java"])
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 0)

    def test_no_cx_or_no_working_directory_is_silent(self):
        self.write("Demo.java")
        with unittest.mock.patch.object(cx_check, "_cx_exe", return_value=""):
            decision, scanner = self.sweep(lambda *_: "finding", ["Demo.java"])
        self.assertIsNone(decision)
        decision, scanner = self.sweep(lambda *_: "finding", ["Demo.java"], cwd=os.path.join(self.cwd, "missing"))
        self.assertIsNone(decision)
        self.assertEqual(scanner.call_count, 0)


class ScanNewFile(unittest.TestCase):
    def test_patch_is_a_v4a_add_file(self):
        patch = cx_check._add_file_patch("src\\Demo.java", "class A {\r\n}\r\n")
        self.assertEqual(patch, "*** Begin Patch\n*** Add File: src/Demo.java\n+class A {\n+}\n*** End Patch")

    def test_deny_reason_is_returned_and_failures_fail_open(self):
        deny = json.dumps({"hookSpecificOutput": {"permissionDecision": "deny", "permissionDecisionReason": "bad"}})
        with unittest.mock.patch.object(subprocess, "run",
                                        return_value=subprocess.CompletedProcess([], 0, deny.encode(), b"")) as run:
            self.assertEqual(cx_check._scan_new_file("cx", "/w", "s1", "Demo.java", "class A {}"), "bad")
            sent = json.loads(run.call_args.kwargs["input"].decode("utf-8"))
            self.assertEqual(sent["tool_name"], "apply_patch")
            self.assertEqual(run.call_args.args[0], ["cx", "hooks", "codex-pre-file-write"])
        with unittest.mock.patch.object(subprocess, "run",
                                        return_value=subprocess.CompletedProcess([], 0, b"{}", b"")):
            self.assertEqual(cx_check._scan_new_file("cx", "/w", "s1", "Demo.java", "x"), "")
        with unittest.mock.patch.object(subprocess, "run", side_effect=OSError("no cx")):
            self.assertEqual(cx_check._scan_new_file("cx", "/w", "s1", "Demo.java", "x"), "")


if __name__ == "__main__":
    unittest.main()
