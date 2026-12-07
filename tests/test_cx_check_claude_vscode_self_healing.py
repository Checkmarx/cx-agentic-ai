"""Tests for "Checkmarx Self-Healing in VS Code" in the Claude Code plugin (cx-devassist).

Claude Code in the VS Code extension loads the same plugin as the terminal `claude` CLI and runs the same
hooks, from the same ~/.claude/plugins folder. Covered here: VS Code host detection (CLAUDE_CODE_ENTRYPOINT
plus the extension's own path; VS Code forks and the terminal are never VS Code), the IDE state file
(~/.checkmarx/cx-onboarding-ide.properties) validity rules, Self-Healing OFF -> the file-write gate allows
before any readiness check while the Checkmarx MCP gate keeps running, the terminal staying unchanged, and
the shell stages (hooks/_cx_ide_host.sh, hooks/cx_run.sh).

Dependency-free (stdlib unittest). Run from the repo root:
    python -m unittest discover -s tests -t tests -p test_cx_check_claude_vscode_self_healing.py -v

ONE PROCESS: imports cx-devassist's cx_check, so run-tests.sh gives it its own interpreter.
"""

import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HOOKS_DIR = os.path.join(_REPO_ROOT, "plugins", "cx-devassist", "hooks")

# Unique module names (not a bare `import cx_check`): every plugin ships a same-named cx_check.py.
_log_spec = importlib.util.spec_from_file_location(
    "cx_log_claude_vscode", os.path.join(_HOOKS_DIR, "cx_log.py"))
cx_log = importlib.util.module_from_spec(_log_spec)
_log_spec.loader.exec_module(cx_log)
_prev_cx_log = sys.modules.get("cx_log")
sys.modules["cx_log"] = cx_log
_spec = importlib.util.spec_from_file_location(
    "cx_check_claude_vscode", os.path.join(_HOOKS_DIR, "cx_check.py"))
cx_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cx_check)
if _prev_cx_log is None:
    sys.modules.pop("cx_log", None)
else:
    sys.modules["cx_log"] = _prev_cx_log

# Forward slashes: cx_run.sh derives its own directory from $0 by splitting on "/".
CX_RUN_SH = os.path.join(_HOOKS_DIR, "cx_run.sh").replace("\\", "/")
IDE_HOST_SH = os.path.join(_HOOKS_DIR, "_cx_ide_host.sh").replace("\\", "/")
HOOKS_JSON = os.path.join(_HOOKS_DIR, "hooks.json")
_BASH = shutil.which("bash")

_IDE_ON = "cx_schema_version=1\ncx_self_healing_enabled=true\n"
_IDE_OFF = "cx_schema_version=1\ncx_self_healing_enabled=false\n"

# CLAUDE_CODE_EXECPATH values as the Claude Code VS Code extension reports them (read from a live session).
_EXEC_VSCODE = (r"C:\Users\u\.vscode\extensions\anthropic.claude-code-2.1.332-win32-x64"
                r"\resources\native-binary\claude.exe")
_EXEC_VSCODE_INSIDERS = ("/home/u/.vscode-insiders/extensions/anthropic.claude-code-2.1.332-linux-x64"
                         "/resources/native-binary/claude")
_EXEC_CURSOR = (r"C:\Users\u\.cursor\extensions\anthropic.claude-code-2.1.332-win32-x64"
                r"\resources\native-binary\claude.exe")
_EXEC_WINDSURF = "/home/u/.windsurf/extensions/anthropic.claude-code-2.1.332-linux-x64/resources/native-binary/claude"
_EXEC_CUSTOM = "/opt/ext/anthropic.claude-code-2.1.332-linux-x64/resources/native-binary/claude"

# The hook environment Claude Code gives the plugin inside VS Code, and in a terminal.
_VSCODE_ENV = {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE}
_CLI_ENV = {"CLAUDE_CODE_ENTRYPOINT": "cli", "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE}
_CURSOR_ENV = {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "CLAUDE_CODE_EXECPATH": _EXEC_CURSOR}


def claude(tool, tool_input):
    """Claude Code's PreToolUse stdin."""
    return {"tool_name": tool, "tool_input": tool_input, "hook_event_name": "PreToolUse",
            "session_id": "s1", "cwd": "/w", "tool_use_id": "t1"}


def write_py():
    return claude("Write", {"file_path": "/w/app.py", "content": "print(1)\n"})


def mcp_call():
    return claude("mcp__Checkmarx__codeRemediation", {"language": "python"})


class _IdeHome(unittest.TestCase):
    """Throwaway ~/.checkmarx; cx_check's IDE-config path is pointed into it."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="cx-claude-vscode-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.cfg_dir = os.path.join(self.home, ".checkmarx")
        os.makedirs(self.cfg_dir)
        self.ide = os.path.join(self.cfg_dir, "cx-onboarding-ide.properties")
        orig = cx_check._ide_config_path
        cx_check._ide_config_path = lambda: self.ide
        self.addCleanup(lambda: setattr(cx_check, "_ide_config_path", orig))

    def write_ide(self, body, mode="w", encoding="utf-8", newline="\n"):
        if mode == "wb":
            with open(self.ide, "wb") as f:
                f.write(body)
        else:
            with open(self.ide, mode, encoding=encoding, newline=newline) as f:
                f.write(body)

    def gate(self, hook_input, *, which=None, authed=True, log_dir=None, env=None):
        """Run cx_check() with cx stubbed. Returns (raw_stdout, parsed_or_None, exit_code)."""
        orig = (cx_check._read_hook_input, cx_check.shutil.which, cx_check._cx_exe_with_tier,
                cx_check._version_state, cx_check._is_authenticated, cx_check._scanner_state,
                cx_check.os.environ, sys.argv)
        cx_check._read_hook_input = lambda: hook_input
        cx_check.shutil.which = lambda name: which
        cx_check._cx_exe_with_tier = lambda: ("cx", "path")
        cx_check._version_state = lambda identity=None: "ok"
        cx_check._is_authenticated = lambda identity=None: authed
        cx_check._scanner_state = lambda identity=None: cx_check._SCANNER_SCAN
        environ = {"CX_LOG_DIR": log_dir} if log_dir else {"CX_LOG_DISABLE": "1"}
        environ.update(env or {})
        cx_check.os.environ = environ
        sys.argv = ["cx_check.py"]
        buf = io.StringIO()
        code = 0
        try:
            with redirect_stdout(buf), redirect_stderr(io.StringIO()):
                try:
                    cx_check.cx_check()
                except SystemExit as e:
                    code = e.code if isinstance(e.code, int) else 1
        finally:
            (cx_check._read_hook_input, cx_check.shutil.which, cx_check._cx_exe_with_tier,
             cx_check._version_state, cx_check._is_authenticated, cx_check._scanner_state,
             cx_check.os.environ, sys.argv) = orig
        raw = buf.getvalue().strip()
        return raw, (json.loads(raw) if raw else None), code


# --- host detection ------------------------------------------------------------------------------

class HostDetection(unittest.TestCase):
    def test_vscode_extension_paths(self):
        for exe in (_EXEC_VSCODE, _EXEC_VSCODE_INSIDERS,
                    "/Users/u/.vscode/extensions/anthropic.claude-code-2.1.332-darwin-arm64/resources/native-binary/claude"):
            self.assertTrue(cx_check._in_vscode({"CLAUDE_CODE_ENTRYPOINT": "claude-vscode",
                                                 "CLAUDE_CODE_EXECPATH": exe}), exe)

    def test_entrypoint_is_trimmed_and_case_insensitive(self):
        self.assertTrue(cx_check._in_vscode({"CLAUDE_CODE_ENTRYPOINT": " Claude-VSCode ",
                                             "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE}))

    def test_terminal_and_other_entrypoints_are_not_vscode(self):
        for entry in ("cli", "sdk-ts", "sdk-py", "claude-desktop", "mcp", "", None):
            env = {"CLAUDE_CODE_EXECPATH": _EXEC_VSCODE}
            if entry is not None:
                env["CLAUDE_CODE_ENTRYPOINT"] = entry
            self.assertFalse(cx_check._in_vscode(env), entry)

    def test_vscode_forks_and_custom_folders_are_not_vscode(self):
        for exe in (_EXEC_CURSOR, _EXEC_WINDSURF, _EXEC_CUSTOM, "",
                    r"C:\Users\u\.vscode\extensions\someone.other-1.0.0\claude.exe"):
            self.assertFalse(cx_check._in_vscode({"CLAUDE_CODE_ENTRYPOINT": "claude-vscode",
                                                  "CLAUDE_CODE_EXECPATH": exe}), exe)

    def test_vscode_terminal_env_vars_are_ignored(self):
        env = {"TERM_PROGRAM": "vscode", "VSCODE_PID": "123", "VSCODE_IPC_HOOK": "x",
               "CLAUDE_CODE_ENTRYPOINT": "cli", "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE}
        self.assertFalse(cx_check._in_vscode(env))

    def test_plugin_root_is_not_a_signal(self):
        env = {"CLAUDE_PLUGIN_ROOT": r"C:\Users\u\.claude\plugins\cache\m\cx-devassist\1.0.4"}
        self.assertFalse(cx_check._in_vscode(env))
        env.update(_VSCODE_ENV)
        self.assertTrue(cx_check._in_vscode(env))

    def test_never_raises(self):
        self.assertFalse(cx_check._in_vscode(object()))


# --- the IDE state file ----------------------------------------------------------------------------

class IdeConfigValidity(_IdeHome):
    def test_missing_file_is_invalid_and_off(self):
        self.assertIsNone(cx_check._load_ide_config())
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_off_values(self):
        for value in ("false", "FALSE", " False ", "0", "no", "off", "disabled"):
            self.write_ide("cx_self_healing_enabled=%s\n" % value)
            self.assertTrue(cx_check._ide_self_healing_disabled(), value)

    def test_other_values_are_on(self):
        for value in ("true", "1", "yes", "on", "", "banana", "flase"):
            self.write_ide("cx_self_healing_enabled=%s\n" % value)
            self.assertFalse(cx_check._ide_self_healing_disabled(), value)

    def test_missing_key_is_off(self):
        self.write_ide("cx_schema_version=1\ncx_asca_scanner_enabled=false\n")
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_schema_absent_or_1_is_valid(self):
        self.write_ide("cx_self_healing_enabled=false\n")
        self.assertTrue(cx_check._ide_self_healing_disabled())
        self.write_ide(_IDE_OFF)
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_unknown_schema_is_invalid_and_off(self):
        self.write_ide("cx_schema_version=2\ncx_self_healing_enabled=true\n")
        self.assertIsNone(cx_check._load_ide_config())
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_oversized_file_is_invalid(self):
        self.write_ide("# " + "x" * 9000 + "\ncx_self_healing_enabled=true\n")
        self.assertIsNone(cx_check._load_ide_config())
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_exactly_8kb_is_valid(self):
        body = "cx_self_healing_enabled=false\n"
        body += "#" * (8192 - len(body.encode("utf-8")))
        self.assertEqual(len(body.encode("utf-8")), 8192)
        self.write_ide(body)
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_undecodable_file_is_invalid(self):
        self.write_ide(b"\xff\xfe\x00cx_self_healing_enabled=true\n", mode="wb")
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_bom_crlf_comments_and_last_wins(self):
        self.write_ide("\ufeff# header\r\ncx_self_healing_enabled=true\r\n  cx_self_healing_enabled = off \r\n",
                       newline="")
        self.assertTrue(cx_check._ide_self_healing_disabled())
        self.write_ide("cx_self_healing_enabled=false\ncx_self_healing_enabled=true\n")
        self.assertFalse(cx_check._ide_self_healing_disabled())

    def test_default_path(self):
        self.assertTrue(cx_check.__dict__["_IDE_CONFIG_NAME"].endswith(".properties"))
        self.assertEqual(cx_check._IDE_CONFIG_MAX_BYTES, 8192)


# --- the gate ----------------------------------------------------------------------------------------

class SelfHealingOff(_IdeHome):
    """cx absent (which=None) makes every non-stood-down call a deny, so an allow proves the stand-down."""

    def test_off_allows_file_write_in_vscode_with_cx_absent(self):
        self.write_ide(_IDE_OFF)
        raw, _parsed, code = self.gate(write_py(), env=_VSCODE_ENV)
        self.assertEqual((raw, code), ("", 0))

    def test_off_allows_every_file_write_tool(self):
        self.write_ide(_IDE_OFF)
        for tool, payload in (("Write", {"file_path": "/w/a.py", "content": "x"}),
                              ("Edit", {"file_path": "/w/a.py", "old_string": "a", "new_string": "b"}),
                              ("MultiEdit", {"file_path": "/w/a.py", "edits": []}),
                              ("NotebookEdit", {"notebook_path": "/w/a.ipynb", "new_source": "x"})):
            raw, _p, code = self.gate(claude(tool, payload), env=_VSCODE_ENV)
            self.assertEqual((raw, code), ("", 0), tool)

    def test_off_allows_insiders(self):
        self.write_ide(_IDE_OFF)
        env = {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE_INSIDERS}
        self.assertEqual(self.gate(write_py(), env=env)[::2], ("", 0))

    def test_off_skips_every_readiness_check(self):
        self.write_ide(_IDE_OFF)
        calls = []
        orig = (cx_check._cx_binary, cx_check._cx_exe_with_tier, cx_check._version_state, cx_check._is_authenticated)
        cx_check._cx_binary = lambda: calls.append("binary") or (None, "bad CX_BINARY")
        self.addCleanup(lambda: (setattr(cx_check, "_cx_binary", orig[0])))
        raw, _p, code = self.gate(write_py(), authed=False, env=_VSCODE_ENV)
        self.assertEqual((raw, code), ("", 0))
        self.assertEqual(calls, [])

    def test_off_logs_self_healing_disabled(self):
        self.write_ide(_IDE_OFF)
        log_dir = tempfile.mkdtemp(prefix="cx-claude-vscode-log-")
        self.addCleanup(shutil.rmtree, log_dir, True)
        self.gate(write_py(), log_dir=log_dir, env=_VSCODE_ENV)
        with open(os.path.join(log_dir, "cx-devassist.jsonl"), encoding="utf-8") as f:
            records = [json.loads(line) for line in f if line.strip()]
        gate = [r for r in records if r.get("event") == "gate_decision"]
        self.assertEqual(len(gate), 1, records)
        self.assertEqual(gate[0].get("decision"), "allow")
        self.assertEqual(gate[0].get("reason_code"), "self_healing_disabled")
        self.assertEqual(gate[0].get("tool_name"), "Write")

    def test_off_does_not_affect_the_terminal_cli(self):
        self.write_ide(_IDE_OFF)
        raw, parsed, code = self.gate(write_py(), env=_CLI_ENV)
        self.assertEqual(code, 2, raw)
        self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_off_does_not_affect_a_vscode_fork(self):
        self.write_ide(_IDE_OFF)
        raw, parsed, code = self.gate(write_py(), env=_CURSOR_ENV)
        self.assertEqual(code, 2, raw)
        self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_off_with_no_claude_environment_still_gates(self):
        self.write_ide(_IDE_OFF)
        raw, _p, code = self.gate(write_py(), env={})
        self.assertEqual(code, 2, raw)

    def test_off_does_not_stand_down_the_checkmarx_mcp_gate(self):
        self.write_ide(_IDE_OFF)
        raw, parsed, code = self.gate(mcp_call(), env=_VSCODE_ENV)
        self.assertEqual(code, 2, raw)
        self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_off_by_default_without_a_valid_file_that_turns_it_on(self):
        for body in (None, "cx_schema_version=2\ncx_self_healing_enabled=true\n", "cx_schema_version=1\n"):
            if body is not None:
                self.write_ide(body)
            elif os.path.exists(self.ide):
                os.remove(self.ide)
            raw, _p, code = self.gate(write_py(), env=_VSCODE_ENV)
            self.assertEqual((code, raw), (0, ""), body)

    def test_on_when_the_file_turns_it_on_keeps_gating(self):
        for body in (_IDE_ON, "cx_self_healing_enabled=flase\n"):
            self.write_ide(body)
            raw, _p, code = self.gate(write_py(), env=_VSCODE_ENV)
            self.assertEqual(code, 2, (body, raw))


# --- shell stages -----------------------------------------------------------------------------------

def _shell_env(home, **extra):
    env = dict(os.environ)
    env.update({"HOME": home, "USERPROFILE": home, "LOCALAPPDATA": home, "CX_LOG_DISABLE": "1"})
    for name in ("CX_BINARY", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH", "CLAUDE_PLUGIN_ROOT"):
        env.pop(name, None)
    env.update(extra)
    return env


class _ShellHome(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="cx-claude-vscode-sh-")
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(os.path.join(self.home, ".checkmarx"))
        self.ide = os.path.join(self.home, ".checkmarx", "cx-onboarding-ide.properties")

    def write_ide(self, body):
        with open(self.ide, "w", encoding="utf-8", newline="") as f:
            f.write(body)


@unittest.skipUnless(_BASH, "bash not found on PATH")
class IdeHostHelper(_ShellHome):
    """hooks/_cx_ide_host.sh must agree with cx_check.py on host + validity rules."""

    def _call(self, fn, **env):
        proc = subprocess.run([_BASH, "-c", '. "$0"; %s' % fn, IDE_HOST_SH],
                              env=_shell_env(self.home, **env), capture_output=True, timeout=30)
        return proc.returncode == 0

    def test_in_vscode_matches_python(self):
        cases = [
            _VSCODE_ENV,
            {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE_INSIDERS},
            {"CLAUDE_CODE_ENTRYPOINT": " Claude-VSCode ", "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE},
            _CLI_ENV,
            _CURSOR_ENV,
            {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "CLAUDE_CODE_EXECPATH": _EXEC_WINDSURF},
            {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "CLAUDE_CODE_EXECPATH": _EXEC_CUSTOM},
            {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"},
            {"CLAUDE_CODE_EXECPATH": _EXEC_VSCODE},
            {"TERM_PROGRAM": "vscode", "VSCODE_PID": "1"},
            {},
        ]
        for env in cases:
            self.assertEqual(self._call("cx_in_vscode", **env), cx_check._in_vscode(env), env)

    def test_self_healing_matches_python(self):
        cases = [
            (None, True), (_IDE_OFF, True), (_IDE_ON, False),
            ("cx_self_healing_enabled=false\n", True),
            ("cx_schema_version=2\ncx_self_healing_enabled=true\n", True),
            ("cx_schema_version=1\n", True),
            ("cx_self_healing_enabled=OFF\r\n", True),
            ("\ufeff# h\r\ncx_self_healing_enabled=true\r\ncx_self_healing_enabled = Disabled \r\n", True),
            ("cx_self_healing_enabled=false\ncx_self_healing_enabled=true\n", False),
            ("cx_self_healing_enabled=flase\n", False),
            ("# " + "x" * 9000 + "\ncx_self_healing_enabled=true\n", True),
        ]
        for body, want in cases:
            if os.path.exists(self.ide):
                os.remove(self.ide)
            if body is not None:
                self.write_ide(body)
            self.assertEqual(self._call("cx_ide_self_healing_off"), want, repr(body)[:60])


@unittest.skipUnless(_BASH, "bash not found on PATH")
class CxRunSh(_ShellHome):
    """cx_run.sh: Self-Healing OFF short-circuits ONLY the file-write scan in VS Code."""

    def setUp(self):
        super().setUp()
        self.mark = os.path.join(self.home, "called")
        self.stdin_copy = os.path.join(self.home, "stdin")
        self.stub = os.path.join(self.home, "cx-stub")
        with open(self.stub, "w", newline="\n") as f:
            f.write('#!/bin/sh\necho "$*" >> "$STUB_MARK"\ncat > "$STUB_STDIN"\nexit 0\n')
        os.chmod(self.stub, os.stat(self.stub).st_mode | stat.S_IXUSR)

    def run_cx(self, sub, stdin, **extra):
        env = _shell_env(self.home, CX_BINARY=self.stub.replace("\\", "/"), STUB_MARK=self.mark,
                         STUB_STDIN=self.stdin_copy, **extra)
        proc = subprocess.run([_BASH, CX_RUN_SH, "hooks", sub], input=stdin.encode(), env=env,
                              capture_output=True, timeout=60)
        return proc.returncode, proc.stdout.decode("utf-8", "replace")

    def called(self):
        return os.path.exists(self.mark)

    def stdin_seen(self):
        with open(self.stdin_copy, encoding="utf-8") as f:
            return f.read()

    def test_off_vscode_skips_cx_on_file_write(self):
        self.write_ide(_IDE_OFF)
        code, out = self.run_cx("claude-pre-file-write", json.dumps(write_py()), **_VSCODE_ENV)
        self.assertEqual((code, out), (0, ""))
        self.assertFalse(self.called())

    def test_off_vscode_insiders_skips_cx_on_file_write(self):
        self.write_ide(_IDE_OFF)
        env = {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode", "CLAUDE_CODE_EXECPATH": _EXEC_VSCODE_INSIDERS}
        self.assertEqual(self.run_cx("claude-pre-file-write", json.dumps(write_py()), **env), (0, ""))
        self.assertFalse(self.called())

    def test_off_vscode_still_runs_cx_for_the_mcp_gate(self):
        self.write_ide(_IDE_OFF)
        self.run_cx("claude-pre-tool-use", json.dumps(mcp_call()), **_VSCODE_ENV)
        self.assertTrue(self.called())

    def test_off_vscode_still_runs_cx_for_stop(self):
        self.write_ide(_IDE_OFF)
        self.run_cx("claude-stop", json.dumps(claude("Stop", {})), **_VSCODE_ENV)
        self.assertTrue(self.called())

    def test_off_terminal_still_runs_cx_with_stdin_replayed(self):
        self.write_ide(_IDE_OFF)
        payload = json.dumps(write_py())
        self.run_cx("claude-pre-file-write", payload, **_CLI_ENV)
        self.assertTrue(self.called())
        self.assertEqual(json.loads(self.stdin_seen()), write_py())

    def test_off_vscode_fork_still_runs_cx(self):
        self.write_ide(_IDE_OFF)
        self.run_cx("claude-pre-file-write", json.dumps(write_py()), **_CURSOR_ENV)
        self.assertTrue(self.called())

    def test_off_without_claude_environment_still_runs_cx(self):
        self.write_ide(_IDE_OFF)
        self.run_cx("claude-pre-file-write", json.dumps(write_py()))
        self.assertTrue(self.called())

    def test_on_vscode_runs_cx(self):
        for body in (_IDE_ON, "cx_self_healing_enabled=flase\n"):
            if os.path.exists(self.mark):
                os.remove(self.mark)
            if os.path.exists(self.ide):
                os.remove(self.ide)
            if body is not None:
                self.write_ide(body)
            self.run_cx("claude-pre-file-write", json.dumps(write_py()), **_VSCODE_ENV)
            self.assertTrue(self.called(), body)

    def test_missing_helper_leaves_self_healing_on(self):
        # A broken install without _cx_ide_host.sh must keep scanning, never silently stand down.
        self.write_ide(_IDE_OFF)
        plugin = os.path.join(self.home, "plugin")
        shutil.copytree(os.path.dirname(HOOKS_JSON), os.path.join(plugin, "hooks"))
        os.remove(os.path.join(plugin, "hooks", "_cx_ide_host.sh"))
        env = _shell_env(self.home, CX_BINARY=self.stub.replace("\\", "/"), STUB_MARK=self.mark,
                         STUB_STDIN=self.stdin_copy, **_VSCODE_ENV)
        subprocess.run([_BASH, os.path.join(plugin, "hooks", "cx_run.sh").replace("\\", "/"),
                        "hooks", "claude-pre-file-write"], input=json.dumps(write_py()).encode(),
                       env=env, capture_output=True, timeout=60)
        self.assertTrue(self.called())


if __name__ == "__main__":
    unittest.main()
