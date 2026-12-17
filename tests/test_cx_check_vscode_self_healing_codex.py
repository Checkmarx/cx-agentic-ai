"""Tests for "Checkmarx Self-Healing in VS Code" in the Codex plugin (codex-devassist).

Codex in the VS Code extension loads the same plugin as the terminal CLI, IntelliJ and the desktop app, from
the same ~/.codex/plugins/cache folder, so PLUGIN_ROOT cannot tell the hosts apart. Covered here: host
detection from Codex's "originator" (CODEX_INTERNAL_ORIGINATOR_OVERRIDE, else the first line of the rollout
the payload's transcript_path names), the IDE state file (~/.checkmarx/cx-onboarding-ide.properties) validity
rules, Self-Healing OFF -> the apply_patch and Checkmarx MCP gate allow before any readiness check, every
other host staying unchanged, and the shell stages (hooks/_cx_ide_host.sh, hooks/cx_run.sh).

The originator is an undocumented Codex internal (the docs call the transcript format "not a stable
interface"), so the three observed values are pinned here: a Codex release that changes them fails these
tests loudly instead of silently turning scanning off.

Dependency-free (stdlib unittest). Run from the repo root:
    python -m unittest discover -s tests -t tests -p test_cx_check_vscode_self_healing_codex.py -v

ONE PROCESS: imports codex-devassist's cx_check, so run-tests.sh gives it its own interpreter.
"""

import importlib.util
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout


def _norm(path):
    """Every path this suite touches is normalised to an absolute path first (it only ever points into a
    temp dir or the plugin's own hooks folder)."""
    return os.path.abspath(os.path.normpath(path))


def _remove(path):
    """Delete a file under a temp dir if it is there."""
    pathlib.Path(_norm(path)).unlink(missing_ok=True)


_REPO_ROOT = _norm(os.path.dirname(os.path.dirname(__file__)))
_HOOKS_DIR = _norm(os.path.join(_REPO_ROOT, "plugins", "codex-devassist", "hooks"))

# Unique module names (not a bare `import cx_check`): every plugin ships a same-named cx_check.py.
_log_spec = importlib.util.spec_from_file_location(
    "cx_log_codex_vscode", os.path.join(_HOOKS_DIR, "cx_log.py"))
cx_log = importlib.util.module_from_spec(_log_spec)
_log_spec.loader.exec_module(cx_log)
_prev_cx_log = sys.modules.get("cx_log")
sys.modules["cx_log"] = cx_log
_spec = importlib.util.spec_from_file_location(
    "cx_check_codex_vscode", os.path.join(_HOOKS_DIR, "cx_check.py"))
cx_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cx_check)
if _prev_cx_log is None:
    sys.modules.pop("cx_log", None)
else:
    sys.modules["cx_log"] = _prev_cx_log

# Forward slashes: cx_run.sh derives its own directory from $0 by splitting on "/".
CX_RUN_SH = os.path.join(_HOOKS_DIR, "cx_run.sh").replace("\\", "/")
IDE_HOST_SH = os.path.join(_HOOKS_DIR, "_cx_ide_host.sh").replace("\\", "/")
_BASH = shutil.which("bash")

_IDE_ON = "cx_schema_version=1\ncx_self_healing_enabled=true\n"
_IDE_OFF = "cx_schema_version=1\ncx_self_healing_enabled=false\n"

# The three originators observed on Windows 11 (Codex 0.170.0 - 0.177.4).
_VSCODE = "codex_vscode"
_TERMINAL = "codex-tui"
_INTELLIJ = "JetBrains.IntelliJ IDEA"


def rollout(originator, source="vscode", filler=0):
    """First line of a Codex rollout. `source` is "vscode" in EVERY host, so it must never be used.
    `filler` pads the base instructions (the real first line is large) and plants a fake escaped
    "originator" that the reader must not pick up."""
    meta = {"id": "s1", "cwd": "/w", "originator": originator, "cli_version": "0.177.4", "source": source,
            "base_instructions": {"text": 'x' * filler + ' "originator":"codex_vscode" '}}
    return json.dumps({"timestamp": "t", "type": "session_meta", "payload": meta}, separators=(",", ":")) + "\n"


def codex(tool, tool_input, transcript_path=None):
    """Codex's PreToolUse stdin."""
    payload = {"tool_name": tool, "tool_input": tool_input, "hook_event_name": "PreToolUse",
               "session_id": "s1", "cwd": "/w", "tool_use_id": "t1", "turn_id": "u1", "model": "m",
               "permission_mode": "default"}
    if transcript_path is not None:
        payload["transcript_path"] = transcript_path
    return payload


def _write_text(path, body, newline="\n"):
    with open(_norm(path), "w", encoding="utf-8", newline=newline) as f:
        f.write(body)


def _read_text(path):
    with open(_norm(path), "r", encoding="utf-8") as f:
        return f.read()


_PATCH = "*** Begin Patch\n*** Add File: app.py\n+print(1)\n*** End Patch\n"


class _Home(unittest.TestCase):
    """Throwaway home with ~/.checkmarx and rollout files; cx_check's IDE-config path points into it."""

    def setUp(self):
        self.home = _norm(tempfile.mkdtemp(prefix="cx-codex-vscode-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.cfg_dir = os.path.join(self.home, ".checkmarx")
        os.makedirs(self.cfg_dir)
        self.ide = os.path.join(self.cfg_dir, "cx-onboarding-ide.properties")
        orig = cx_check._ide_config_path
        cx_check._ide_config_path = lambda: self.ide
        self.addCleanup(lambda: setattr(cx_check, "_ide_config_path", orig))

    def write_ide(self, body, newline="\n"):
        _write_text(self.ide, body, newline)

    def write_ide_bytes(self, body):
        with open(_norm(self.ide), "wb") as f:
            f.write(body)

    def write_rollout(self, originator, name="rollout.jsonl", **kw):
        path = os.path.join(self.home, name)
        _write_text(path, rollout(originator, **kw), newline="")
        return path

    def patch(self, originator=None, **kw):
        """An apply_patch payload whose transcript_path names a rollout with this originator."""
        path = self.write_rollout(originator, **kw) if originator is not None else None
        return codex("apply_patch", {"command": _PATCH}, path)

    def gate(self, hook_input, *, which=None, authed=True, env=None):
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
        environ = {"CX_LOG_DISABLE": "1"}
        environ.update(env or {})
        cx_check.os.environ = environ
        sys.argv = ["cx_check.py", "--codex"]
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

class HostDetection(_Home):
    def test_originator_env_codex_vscode_is_vscode(self):
        self.assertEqual(cx_check._codex_host({}, {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _VSCODE}), "vscode")

    def test_originator_env_is_trimmed_and_case_insensitive(self):
        self.assertEqual(cx_check._codex_host({}, {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": " Codex_VSCode "}), "vscode")

    def test_other_originator_env_is_not_vscode(self):
        for value in ("codex_exec", _TERMINAL, _INTELLIJ):
            self.assertEqual(cx_check._codex_host({}, {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": value}), "other", value)

    def test_rollout_originator_vscode(self):
        self.assertEqual(cx_check._codex_host(self.patch(_VSCODE), {}), "vscode")

    def test_rollout_originator_terminal_and_intellij_are_not_vscode(self):
        self.assertEqual(cx_check._codex_host(self.patch(_TERMINAL), {}), "other")
        self.assertEqual(cx_check._codex_host(self.patch(_INTELLIJ), {}), "other")

    def test_telemetry_client_follows_the_host(self):
        # The analytics event must carry the same agent value (Codex-VSCode) as the scans cx hooks sends.
        with unittest.mock.patch.dict(os.environ, {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _VSCODE}):
            self.assertEqual(cx_check._telemetry_client({}), "codex-vscode")
        with unittest.mock.patch.dict(os.environ, {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _TERMINAL}):
            self.assertEqual(cx_check._telemetry_client({}), "codex")
        self.assertEqual(cx_check._telemetry_client(self.patch(_INTELLIJ)), "codex")

    def test_rollout_source_is_not_a_signal(self):
        # The terminal and IntelliJ both report source=vscode; only the originator may decide.
        self.assertEqual(cx_check._codex_host(self.patch(_TERMINAL, source="vscode"), {}), "other")
        self.assertEqual(cx_check._codex_host(self.patch(_INTELLIJ, source="vscode"), {}), "other")

    def test_env_wins_over_the_rollout(self):
        self.assertEqual(cx_check._codex_host(self.patch(_VSCODE), {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": "codex_exec"}), "other")

    def test_large_first_line_and_fake_originator_in_the_instructions(self):
        # The real first line embeds big base instructions; a fake "originator" inside them is ignored.
        self.assertEqual(cx_check._codex_host(self.patch(_TERMINAL, filler=200000), {}), "other")
        self.assertEqual(cx_check._codex_host(self.patch(_VSCODE, filler=200000), {}), "vscode")

    def test_unknown_is_empty(self):
        self.assertEqual(cx_check._codex_host({}, {}), "")
        self.assertEqual(cx_check._codex_host(codex("apply_patch", {}), {}), "")
        self.assertEqual(cx_check._codex_host(codex("apply_patch", {}, os.path.join(self.home, "missing.jsonl")), {}), "")
        self.assertEqual(cx_check._codex_host(codex("apply_patch", {}, ""), {}), "")
        self.assertEqual(cx_check._codex_host(codex("apply_patch", {}, 7), {}), "")

    def test_a_directory_is_not_a_rollout(self):
        self.assertEqual(cx_check._codex_host(codex("apply_patch", {}, self.home), {}), "")

    def test_rollout_without_an_originator_is_unknown(self):
        path = os.path.join(self.home, "r.jsonl")
        _write_text(path, '{"type":"session_meta","payload":{"source":"vscode"}}\n')
        self.assertEqual(cx_check._codex_host(codex("apply_patch", {}, path), {}), "")

    def test_garbage_rollout_is_unknown(self):
        path = os.path.join(self.home, "r.jsonl")
        with open(_norm(path), "wb") as f:
            f.write(b"\xff\xfe\x00not json at all\n")
        self.assertEqual(cx_check._codex_host(codex("apply_patch", {}, path), {}), "")

    def test_vscode_terminal_env_vars_and_plugin_root_are_ignored(self):
        env = {"TERM_PROGRAM": "vscode", "VSCODE_PID": "1", "VSCODE_IPC_HOOK": "x", "ELECTRON_RUN_AS_NODE": "1",
               "PLUGIN_ROOT": "/home/u/.codex/plugins/cache/cx-devassist-marketplace/cx-devassist/1.0.2"}
        self.assertEqual(cx_check._codex_host({}, env), "")

    def test_never_raises(self):
        for hook_input in (None, [], "x", 3):
            self.assertEqual(cx_check._codex_host(hook_input, {}), "")
        self.assertIn(cx_check._codex_host({}, None), ("", "vscode", "other"))


# --- IDE state file ------------------------------------------------------------------------------

class IdeConfigValidity(_Home):
    def test_missing_file_is_invalid_and_off(self):
        self.assertIsNone(cx_check._load_ide_config())
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_on_and_off_values(self):
        for value in ("false", "0", "no", "off", "disabled", " OFF ", "Disabled"):
            self.write_ide("cx_self_healing_enabled=%s\n" % value)
            self.assertTrue(cx_check._ide_self_healing_disabled(), value)
        for value in ("true", "1", "yes", "on", "anything"):
            self.write_ide("cx_self_healing_enabled=%s\n" % value)
            self.assertFalse(cx_check._ide_self_healing_disabled(), value)

    def test_missing_key_and_unknown_schema_are_off(self):
        self.write_ide("cx_schema_version=1\n")
        self.assertTrue(cx_check._ide_self_healing_disabled())
        self.write_ide("cx_schema_version=2\ncx_self_healing_enabled=true\n")
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_oversized_file_is_off(self):
        self.write_ide("# " + "x" * 9000 + "\ncx_self_healing_enabled=true\n")
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_bom_crlf_comments_and_last_wins(self):
        self.write_ide("﻿# h\r\ncx_self_healing_enabled=false\r\ncx_self_healing_enabled=true\r\n", newline="")
        self.assertFalse(cx_check._ide_self_healing_disabled())

    def test_undecodable_file_is_off(self):
        self.write_ide_bytes(b"\xff\xfe\x00cx_self_healing_enabled=true")
        self.assertTrue(cx_check._ide_self_healing_disabled())


# --- the gate ------------------------------------------------------------------------------------

_VSCODE_ENV = {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _VSCODE}


class SelfHealingOff(_Home):
    """cx absent (which=None) makes every non-stood-down call a deny, so an allow proves the stand-down."""

    def test_off_allows_apply_patch_in_vscode_via_env_with_cx_absent(self):
        self.write_ide(_IDE_OFF)
        raw, _parsed, code = self.gate(codex("apply_patch", {"command": _PATCH}), env=_VSCODE_ENV)
        self.assertEqual((raw, code), ("", 0))

    def test_off_allows_apply_patch_in_vscode_via_rollout(self):
        self.write_ide(_IDE_OFF)
        raw, _parsed, code = self.gate(self.patch(_VSCODE))
        self.assertEqual((raw, code), ("", 0))

    def test_off_skips_every_readiness_check(self):
        self.write_ide(_IDE_OFF)
        calls = []
        orig = cx_check._cx_binary
        cx_check._cx_binary = lambda: calls.append("binary") or (None, "bad CX_BINARY")
        self.addCleanup(lambda: setattr(cx_check, "_cx_binary", orig))
        raw, _p, code = self.gate(self.patch(_VSCODE), authed=False)
        self.assertEqual((raw, code), ("", 0))
        self.assertEqual(calls, [])

    def test_off_stands_down_the_checkmarx_mcp_gate(self):
        self.write_ide(_IDE_OFF)
        raw, _p, code = self.gate(codex("mcp__Checkmarx__codeRemediation", {"language": "python"}), env=_VSCODE_ENV)
        self.assertEqual((raw, code), ("", 0))

    def test_on_still_gates_in_vscode(self):
        self.write_ide(_IDE_ON)
        raw, parsed, _code = self.gate(self.patch(_VSCODE))
        self.assertTrue(raw)
        self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_off_by_default_without_a_valid_file_that_turns_it_on(self):
        for body in (None, "cx_schema_version=1\n", "cx_schema_version=2\ncx_self_healing_enabled=true\n"):
            _remove(self.ide)
            if body is not None:
                self.write_ide(body)
            raw, _p, code = self.gate(self.patch(_VSCODE))
            self.assertEqual((raw, code), ("", 0), repr(body))

    def test_off_does_not_affect_other_hosts(self):
        self.write_ide(_IDE_OFF)
        for originator in (_TERMINAL, _INTELLIJ, "codex_exec"):
            raw, parsed, _code = self.gate(self.patch(originator))
            self.assertTrue(raw, originator)
            self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny", originator)

    def test_off_with_an_unknown_host_still_gates(self):
        self.write_ide(_IDE_OFF)
        for hook_input in (codex("apply_patch", {"command": _PATCH}),
                           codex("apply_patch", {"command": _PATCH}, os.path.join(self.home, "missing.jsonl"))):
            raw, parsed, _code = self.gate(hook_input)
            self.assertTrue(raw)
            self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_off_terminal_still_gates_the_checkmarx_mcp_call(self):
        self.write_ide(_IDE_OFF)
        raw, parsed, _code = self.gate(codex("mcp__Checkmarx__codeRemediation", {}),
                                       env={"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _TERMINAL})
        self.assertTrue(raw)
        self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_only_apply_patch_and_checkmarx_mcp_are_self_healing_gated(self):
        self.assertFalse(cx_check._is_self_healing_gated_tool("Bash"))
        self.assertFalse(cx_check._is_self_healing_gated_tool(None))
        self.assertFalse(cx_check._is_self_healing_gated_tool("mcp__other__tool"))
        self.assertTrue(cx_check._is_self_healing_gated_tool("apply_patch"))
        self.assertTrue(cx_check._is_self_healing_gated_tool("mcp__Checkmarx__x"))


# --- shell stages --------------------------------------------------------------------------------

def _shell_env(home, **extra):
    env = dict(os.environ)
    env.update({"HOME": home, "USERPROFILE": home, "LOCALAPPDATA": home, "CX_LOG_DISABLE": "1"})
    for name in ("CX_BINARY", "CX_CODEX_HOST", "CODEX_INTERNAL_ORIGINATOR_OVERRIDE", "TERM_PROGRAM", "PLUGIN_ROOT"):
        env.pop(name, None)
    env.update(extra)
    return env


class _ShellHome(unittest.TestCase):
    def setUp(self):
        self.home = _norm(tempfile.mkdtemp(prefix="cx-codex-vscode-sh-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(os.path.join(self.home, ".checkmarx"))
        self.ide = os.path.join(self.home, ".checkmarx", "cx-onboarding-ide.properties")

    def write_ide(self, body):
        _write_text(self.ide, body, newline="")

    def rollout_path(self, originator, **kw):
        path = os.path.join(self.home, "rollout.jsonl")
        _write_text(path, rollout(originator, **kw), newline="")
        return path.replace("\\", "/")


@unittest.skipUnless(_BASH, "bash not found on PATH")
class IdeHostHelper(_ShellHome):
    """hooks/_cx_ide_host.sh must agree with cx_check.py on host + validity rules."""

    def _host(self, payload, **env):
        # The payload travels in the environment: Windows argv quoting mangles backslashes next to quotes.
        proc = subprocess.run([_BASH, "-c", '. "$0"; cx_codex_host "$CX_TEST_PAYLOAD"', IDE_HOST_SH],
                              env=_shell_env(self.home, CX_TEST_PAYLOAD=payload, **env),
                              capture_output=True, timeout=30)
        return proc.stdout.decode("utf-8", "replace").strip()

    def _off(self):
        proc = subprocess.run([_BASH, "-c", '. "$0"; cx_ide_self_healing_off', IDE_HOST_SH],
                              env=_shell_env(self.home), capture_output=True, timeout=30)
        return proc.returncode == 0

    def test_host_matches_python(self):
        cases = [
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _VSCODE},
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": " Codex_VSCode "},
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": "codex_exec"},
            {"TERM_PROGRAM": "vscode"},
            {},
        ]
        for env in cases:
            want = cx_check._codex_host({}, env)
            self.assertEqual(self._host("{}", **env), want, env)

    def test_rollout_host_matches_python(self):
        for originator, kw in ((_VSCODE, {}), (_TERMINAL, {}), (_INTELLIJ, {}), (_TERMINAL, {"filler": 200000}),
                               (_VSCODE, {"filler": 200000})):
            path = self.rollout_path(originator, **kw)
            payload = json.dumps(codex("apply_patch", {}, path))
            self.assertEqual(self._host(payload), cx_check._codex_host(json.loads(payload), {}), originator)

    def test_windows_style_escaped_transcript_path(self):
        path = self.rollout_path(_VSCODE)
        # JSON-escaped backslashes, as a Windows hook payload carries them.
        escaped = path.replace("/", "\\\\")
        self.assertEqual(self._host('{"transcript_path":"%s"}' % escaped), "vscode")

    def test_unknown_when_unreadable(self):
        self.assertEqual(self._host('{"transcript_path":"%s/missing.jsonl"}' % self.home.replace("\\", "/")), "")
        self.assertEqual(self._host(""), "")
        self.assertEqual(self._host("not json"), "")

    def test_self_healing_matches_python(self):
        cases = [
            (None, True), (_IDE_OFF, True), (_IDE_ON, False),
            ("cx_self_healing_enabled=false\n", True),
            ("cx_schema_version=2\ncx_self_healing_enabled=true\n", True),
            ("cx_schema_version=1\n", True),
            ("cx_self_healing_enabled=OFF\r\n", True),
            ("﻿# h\r\ncx_self_healing_enabled=true\r\ncx_self_healing_enabled = Disabled \r\n", True),
            ("cx_self_healing_enabled=false\ncx_self_healing_enabled=true\n", False),
            ("cx_self_healing_enabled=flase\n", False),
            ("# " + "x" * 9000 + "\ncx_self_healing_enabled=true\n", True),
        ]
        for body, want in cases:
            _remove(self.ide)
            if body is not None:
                self.write_ide(body)
            self.assertEqual(self._off(), want, repr(body)[:60])


@unittest.skipUnless(_BASH, "bash not found on PATH")
class CxRunSh(_ShellHome):
    """cx_run.sh: Self-Healing OFF short-circuits ONLY the apply_patch and MCP scans, ONLY in VS Code."""

    def setUp(self):
        super().setUp()
        self.mark = os.path.join(self.home, "called")
        self.stdin_copy = os.path.join(self.home, "stdin")
        self.env_copy = os.path.join(self.home, "host")
        self.stub = os.path.join(self.home, "cx-stub")
        _write_text(self.stub, '#!/bin/sh\necho "$*" >> "$STUB_MARK"\ncat > "$STUB_STDIN"\n'
                               'echo "${CX_CODEX_HOST:-unset}" > "$STUB_HOST"\nexit 0\n')
        os.chmod(_norm(self.stub), os.stat(_norm(self.stub)).st_mode | stat.S_IXUSR)

    def run_cx(self, sub, stdin, **extra):
        env = _shell_env(self.home, CX_BINARY=self.stub.replace("\\", "/"), STUB_MARK=self.mark,
                         STUB_STDIN=self.stdin_copy, STUB_HOST=self.env_copy, **extra)
        proc = subprocess.run([_BASH, CX_RUN_SH, "hooks", sub], input=stdin.encode(), env=env,
                              capture_output=True, timeout=60)
        return proc.returncode, proc.stdout.decode("utf-8", "replace")

    def called(self):
        return os.path.exists(_norm(self.mark))

    def stdin_seen(self):
        return _read_text(self.stdin_copy)

    def host_seen(self):
        return _read_text(self.env_copy).strip()

    def payload(self, originator=None):
        path = self.rollout_path(originator) if originator is not None else None
        return json.dumps(codex("apply_patch", {"command": _PATCH}, path))

    def test_off_vscode_skips_cx_on_apply_patch(self):
        self.write_ide(_IDE_OFF)
        code, out = self.run_cx("codex-pre-file-write", self.payload(), CODEX_INTERNAL_ORIGINATOR_OVERRIDE=_VSCODE)
        self.assertEqual((code, out), (0, ""))
        self.assertFalse(self.called())

    def test_off_vscode_via_rollout_skips_cx(self):
        self.write_ide(_IDE_OFF)
        code, out = self.run_cx("codex-pre-file-write", self.payload(_VSCODE))
        self.assertEqual((code, out), (0, ""))
        self.assertFalse(self.called())

    def test_off_vscode_skips_cx_for_the_mcp_gate(self):
        self.write_ide(_IDE_OFF)
        code, out = self.run_cx("codex-pre-tool-use", json.dumps(codex("mcp__Checkmarx__x", {})),
                                CODEX_INTERNAL_ORIGINATOR_OVERRIDE=_VSCODE)
        self.assertEqual((code, out), (0, ""))
        self.assertFalse(self.called())

    def test_on_vscode_runs_cx_with_stdin_replayed_and_host_handed_over(self):
        self.write_ide(_IDE_ON)
        payload = self.payload(_VSCODE)
        code, _out = self.run_cx("codex-pre-file-write", payload)
        self.assertEqual(code, 0)
        self.assertTrue(self.called())
        self.assertEqual(json.loads(self.stdin_seen()), json.loads(payload))
        self.assertEqual(self.host_seen(), "vscode")

    def test_off_vscode_still_runs_cx_for_stop(self):
        self.write_ide(_IDE_OFF)
        code, _out = self.run_cx("codex-stop", "{}", CODEX_INTERNAL_ORIGINATOR_OVERRIDE=_VSCODE)
        self.assertEqual(code, 0)
        self.assertTrue(self.called())

    def test_off_other_hosts_still_run_cx_with_stdin_replayed(self):
        self.write_ide(_IDE_OFF)
        for originator in (_TERMINAL, _INTELLIJ):
            _remove(self.mark)
            payload = self.payload(originator)
            code, _out = self.run_cx("codex-pre-file-write", payload)
            self.assertEqual(code, 0, originator)
            self.assertTrue(self.called(), originator)
            self.assertEqual(json.loads(self.stdin_seen()), json.loads(payload), originator)
            self.assertEqual(self.host_seen(), "other", originator)

    def test_off_unknown_host_still_runs_cx_and_clears_a_preset_host(self):
        self.write_ide(_IDE_OFF)
        code, _out = self.run_cx("codex-pre-file-write", self.payload(), CX_CODEX_HOST="vscode")
        self.assertEqual(code, 0)
        self.assertTrue(self.called())
        self.assertEqual(self.host_seen(), "unset")

    def test_missing_helper_leaves_self_healing_on(self):
        helper = os.path.join(_HOOKS_DIR, "_cx_ide_host.sh")
        backup = helper + ".bak-test"
        os.replace(_norm(helper), _norm(backup))
        try:
            self.write_ide(_IDE_OFF)
            code, _out = self.run_cx("codex-pre-file-write", self.payload(), CODEX_INTERNAL_ORIGINATOR_OVERRIDE=_VSCODE)
        finally:
            os.replace(_norm(backup), _norm(helper))
        self.assertEqual(code, 0)
        self.assertTrue(self.called())


if __name__ == "__main__":
    unittest.main()
