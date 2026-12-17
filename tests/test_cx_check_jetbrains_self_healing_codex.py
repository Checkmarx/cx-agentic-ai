"""Tests for "Checkmarx Self-Healing in JetBrains" in the Codex plugin (codex-devassist).

Codex runs in a JetBrains IDE on two surfaces, told apart from the standalone `codex` CLI by what the IDE and
Codex put in the hook's environment (values observed live on Windows 11, Codex 0.177.4):

  JetBrains AI chat (Air):   IJ_MCP_LAUNCH_ORIGIN=air-chat, rollout originator "air-plugin:idea" or "IntelliJ Air"
  JetBrains terminal:        TERMINAL_EMULATOR=JetBrains-JediTerm, rollout originator "codex-tui"
  standalone terminal:       originator "codex-tui", neither marker set (WT_SESSION is set in Windows Terminal)

Covered here: host detection (hooks/cx_check.py _codex_host and hooks/_cx_ide_host.sh cx_codex_host agree), the
JetBrains state file (~/.checkmarx/cx-onboarding-jetbrains.properties) and its default when it is missing
(OFF on both surfaces, as for Claude Code), Self-Healing OFF -> the apply_patch and Checkmarx MCP gate
allow before any readiness check, the standalone CLI and VS Code staying unchanged, and cx_run.sh.

Dependency-free (stdlib unittest). Run from the repo root:
    python -m unittest discover -s tests -t tests -p test_cx_check_jetbrains_self_healing_codex.py -v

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
from contextlib import redirect_stderr, redirect_stdout


def _norm(path):
    """Every path this suite touches is normalised to an absolute path first (it only ever points into a
    temp dir or the plugin's own hooks folder)."""
    return os.path.abspath(os.path.normpath(path))


def _remove(path):
    pathlib.Path(_norm(path)).unlink(missing_ok=True)


_REPO_ROOT = _norm(os.path.dirname(os.path.dirname(__file__)))
_HOOKS_DIR = _norm(os.path.join(_REPO_ROOT, "plugins", "codex-devassist", "hooks"))

# Unique module names (not a bare `import cx_check`): every plugin ships a same-named cx_check.py.
_log_spec = importlib.util.spec_from_file_location(
    "cx_log_codex_jetbrains", os.path.join(_HOOKS_DIR, "cx_log.py"))
cx_log = importlib.util.module_from_spec(_log_spec)
_log_spec.loader.exec_module(cx_log)
_prev_cx_log = sys.modules.get("cx_log")
sys.modules["cx_log"] = cx_log
_spec = importlib.util.spec_from_file_location(
    "cx_check_codex_jetbrains", os.path.join(_HOOKS_DIR, "cx_check.py"))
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

_ON = "cx_schema_version=1\ncx_self_healing_enabled=true\n"
_OFF = "cx_schema_version=1\ncx_self_healing_enabled=false\n"

_VSCODE = "codex_vscode"
_TERMINAL = "codex-tui"
_AIR_PLUGIN = "air-plugin:idea"
_INTELLIJ_AIR = "IntelliJ Air"
_INTELLIJ = "JetBrains.IntelliJ IDEA"

_CHAT_ENV = {"IJ_MCP_LAUNCH_ORIGIN": "air-chat"}
_TERMINAL_ENV = {"TERMINAL_EMULATOR": "JetBrains-JediTerm"}
_PATCH = "*** Begin Patch\n*** Add File: app.py\n+print(1)\n*** End Patch\n"

_HOST_ENV_NAMES = ("IJ_MCP_LAUNCH_ORIGIN", "TERMINAL_EMULATOR", "TERM_PROGRAM", "CX_BINARY", "CX_CODEX_HOST",
                   "CODEX_INTERNAL_ORIGINATOR_OVERRIDE", "PLUGIN_ROOT")


def rollout(originator):
    meta = {"id": "s1", "cwd": "/w", "originator": originator, "cli_version": "0.177.4", "source": "vscode"}
    return json.dumps({"timestamp": "t", "type": "session_meta", "payload": meta}, separators=(",", ":")) + "\n"


def codex(tool, tool_input, transcript_path=None):
    payload = {"tool_name": tool, "tool_input": tool_input, "hook_event_name": "PreToolUse",
               "session_id": "s1", "cwd": "/w", "tool_use_id": "t1", "turn_id": "u1", "model": "m",
               "permission_mode": "default"}
    if transcript_path is not None:
        payload["transcript_path"] = transcript_path
    return payload


def _write_text(path, body, newline="\n"):
    with open(_norm(path), "w", encoding="utf-8", newline=newline) as f:
        f.write(body)


class _Home(unittest.TestCase):
    """Throwaway home with ~/.checkmarx; both IDE-config paths in cx_check point into it."""

    def setUp(self):
        self.home = _norm(tempfile.mkdtemp(prefix="cx-codex-jetbrains-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.cfg_dir = os.path.join(self.home, ".checkmarx")
        os.makedirs(self.cfg_dir)
        self.ide = os.path.join(self.cfg_dir, "cx-onboarding-ide.properties")
        self.jb = os.path.join(self.cfg_dir, "cx-onboarding-jetbrains.properties")
        for name, path in (("_ide_config_path", self.ide), ("_jetbrains_config_path", self.jb)):
            orig = getattr(cx_check, name)
            setattr(cx_check, name, lambda path=path: path)
            self.addCleanup(lambda name=name, orig=orig: setattr(cx_check, name, orig))

    def write_jb(self, body, newline="\n"):
        _write_text(self.jb, body, newline)

    def write_ide(self, body):
        _write_text(self.ide, body)

    def write_rollout(self, originator, name="rollout.jsonl"):
        path = os.path.join(self.home, name)
        _write_text(path, rollout(originator), newline="")
        return path

    def patch(self, originator=None):
        path = self.write_rollout(originator) if originator is not None else None
        return codex("apply_patch", {"command": _PATCH}, path)

    def gate(self, hook_input, *, authed=False, env=None):
        """Run cx_check() with cx stubbed. Returns (raw_stdout, parsed_or_None, exit_code)."""
        orig = (cx_check._read_hook_input, cx_check.shutil.which, cx_check._cx_exe_with_tier,
                cx_check._version_state, cx_check._is_authenticated, cx_check._scanner_state,
                cx_check.os.environ, sys.argv)
        cx_check._read_hook_input = lambda: hook_input
        cx_check.shutil.which = lambda name: None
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

    def assertAllowed(self, hook_input, env, msg=None):
        raw, _parsed, code = self.gate(hook_input, env=env)
        self.assertEqual((raw, code), ("", 0), msg)

    def assertGated(self, hook_input, env, msg=None):
        raw, parsed, _code = self.gate(hook_input, env=env)
        self.assertTrue(raw, msg)
        self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny", msg)


# --- host detection ------------------------------------------------------------------------------

class HostDetection(_Home):
    def host(self, originator=None, env=None):
        return cx_check._codex_host(self.patch(originator) if originator is not None else {}, env or {})

    def test_chat_from_the_ide_marker_alone(self):
        self.assertEqual(self.host(env=_CHAT_ENV), "jetbrains-chat")

    def test_chat_from_each_observed_originator(self):
        for originator in (_AIR_PLUGIN, _INTELLIJ_AIR, _INTELLIJ):
            self.assertEqual(self.host(originator), "jetbrains-chat", originator)

    def test_chat_marker_and_originator_agree(self):
        self.assertEqual(self.host(_AIR_PLUGIN, _CHAT_ENV), "jetbrains-chat")

    def test_chat_values_are_trimmed_and_case_insensitive(self):
        self.assertEqual(self.host(env={"IJ_MCP_LAUNCH_ORIGIN": " Air-Chat "}), "jetbrains-chat")
        self.assertEqual(self.host("AIR-PLUGIN:IDEA"), "jetbrains-chat")

    def test_chat_originator_from_the_env_override(self):
        env = {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _AIR_PLUGIN}
        self.assertEqual(cx_check._codex_host({}, env), "jetbrains-chat")

    def test_terminal_needs_codex_tui_and_a_jetbrains_emulator(self):
        self.assertEqual(self.host(_TERMINAL, _TERMINAL_ENV), "jetbrains-terminal")

    def test_terminal_emulator_is_case_insensitive(self):
        self.assertEqual(self.host(_TERMINAL, {"TERMINAL_EMULATOR": "jetbrains-jediterm"}), "jetbrains-terminal")
        self.assertEqual(self.host(" CODEX-TUI ".strip(), {"TERMINAL_EMULATOR": "JETBRAINS-JEDITERM"}),
                         "jetbrains-terminal")

    def test_standalone_terminal_is_not_jetbrains(self):
        self.assertEqual(self.host(_TERMINAL, {"WT_SESSION": "7df4cbc3"}), "other")

    def test_other_emulator_is_not_jetbrains(self):
        self.assertEqual(self.host(_TERMINAL, {"TERMINAL_EMULATOR": "WezTerm"}), "other")

    def test_vscode_terminal_started_from_a_jetbrains_terminal_is_vetoed(self):
        env = dict(_TERMINAL_ENV, TERM_PROGRAM="vscode")
        self.assertEqual(self.host(_TERMINAL, env), "other")
        env = dict(_TERMINAL_ENV, TERM_PROGRAM=" VSCode ")
        self.assertEqual(self.host(_TERMINAL, env), "other")

    def test_terminal_emulator_without_the_codex_tui_originator_is_not_jetbrains(self):
        self.assertEqual(self.host("codex_exec", _TERMINAL_ENV), "other")
        self.assertEqual(self.host(env=_TERMINAL_ENV), "")

    def test_the_vscode_extension_wins_even_with_jetbrains_markers(self):
        env = dict(_CHAT_ENV, **_TERMINAL_ENV)
        self.assertEqual(self.host(_VSCODE, env), "vscode")

    def test_nothing_known_is_unknown(self):
        self.assertEqual(self.host(env={}), "")
        self.assertEqual(self.host(None, {"WT_SESSION": "x"}), "")

    def test_never_raises_on_a_bad_payload(self):
        self.assertEqual(cx_check._codex_host({"transcript_path": 5}, {}), "")
        self.assertEqual(cx_check._codex_host("not a dict", {}), "")

    def test_telemetry_client_stays_codex_in_jetbrains(self):
        self.assertEqual(cx_check._telemetry_client(self.patch(_AIR_PLUGIN)), "codex")


# --- the JetBrains state file and its default --------------------------------------------

class SelfHealingState(_Home):
    def test_defaults_when_the_file_is_missing(self):
        self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-chat"))
        self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-terminal"))
        self.assertTrue(cx_check._ide_self_healing_disabled("vscode"))
        self.assertTrue(cx_check._ide_self_healing_disabled())

    def test_a_valid_file_decides_for_both_jetbrains_surfaces(self):
        self.write_jb(_ON)
        self.assertFalse(cx_check._ide_self_healing_disabled("jetbrains-chat"))
        self.assertFalse(cx_check._ide_self_healing_disabled("jetbrains-terminal"))
        self.write_jb(_OFF)
        self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-chat"))
        self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-terminal"))

    def test_every_false_value_turns_it_off(self):
        for value in ("false", "0", "no", "off", "disabled", " OFF ", "Disabled"):
            self.write_jb("cx_self_healing_enabled=%s\n" % value)
            self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-terminal"), value)

    def test_an_unknown_value_is_on(self):
        self.write_jb("cx_self_healing_enabled=flase\n")
        self.assertFalse(cx_check._ide_self_healing_disabled("jetbrains-chat"))

    def test_an_invalid_file_means_off(self):
        for body in ("cx_schema_version=2\ncx_self_healing_enabled=false\n", "cx_schema_version=1\n",
                     "# " + "x" * 9000 + "\ncx_self_healing_enabled=true\n"):
            self.write_jb(body)
            self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-chat"), repr(body)[:40])
            self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-terminal"), repr(body)[:40])

    def test_crlf_bom_and_last_key_wins(self):
        self.write_jb("﻿# h\r\ncx_self_healing_enabled=false\r\ncx_self_healing_enabled = true\r\n", newline="")
        self.assertFalse(cx_check._ide_self_healing_disabled("jetbrains-chat"))

    def test_each_ide_reads_only_its_own_file(self):
        self.write_ide(_ON)
        self.assertTrue(cx_check._ide_self_healing_disabled("jetbrains-chat"))
        self.write_jb(_ON)
        self.write_ide(_OFF)
        self.assertFalse(cx_check._ide_self_healing_disabled("jetbrains-chat"))
        self.assertTrue(cx_check._ide_self_healing_disabled("vscode"))


# --- the gate ---------------------------------------------------------------------------------------

class GateInJetBrains(_Home):
    def test_chat_with_no_file_allows_at_once(self):
        self.assertAllowed(self.patch(_AIR_PLUGIN), _CHAT_ENV)

    def test_chat_off_allows_at_once_before_any_readiness_check(self):
        self.write_jb(_OFF)
        self.assertAllowed(self.patch(_AIR_PLUGIN), _CHAT_ENV)

    def test_chat_on_reaches_the_gate(self):
        self.write_jb(_ON)
        self.assertGated(self.patch(_AIR_PLUGIN), _CHAT_ENV)

    def test_chat_on_through_the_ide_marker_alone(self):
        self.write_jb(_ON)
        self.assertGated(codex("apply_patch", {"command": _PATCH}), _CHAT_ENV)

    def test_terminal_with_no_file_allows_at_once(self):
        self.assertAllowed(self.patch(_TERMINAL), _TERMINAL_ENV)

    def test_terminal_on_reaches_the_gate(self):
        self.write_jb(_ON)
        self.assertGated(self.patch(_TERMINAL), _TERMINAL_ENV)

    def test_terminal_off_allows_at_once(self):
        self.write_jb(_OFF)
        self.assertAllowed(self.patch(_TERMINAL), _TERMINAL_ENV)

    def test_the_checkmarx_mcp_gate_stands_down_with_it(self):
        self.write_jb(_OFF)
        payload = codex("mcp__Checkmarx__scan", {}, self.write_rollout(_TERMINAL))
        self.assertAllowed(payload, _TERMINAL_ENV)

    def test_another_servers_mcp_tool_is_not_stood_down_for(self):
        self.write_jb(_OFF)
        payload = codex("mcp__other__tool", {}, self.write_rollout(_AIR_PLUGIN))
        raw, _parsed, _code = self.gate(payload, env=_CHAT_ENV)
        self.assertTrue(raw)

    def test_a_standalone_terminal_ignores_the_jetbrains_file(self):
        self.write_jb(_OFF)
        self.assertGated(self.patch(_TERMINAL), {"WT_SESSION": "7df4cbc3"})

    def test_the_vscode_terminal_veto_keeps_gating(self):
        self.write_jb(_OFF)
        self.assertGated(self.patch(_TERMINAL), dict(_TERMINAL_ENV, TERM_PROGRAM="vscode"))

    def test_the_vscode_extension_still_reads_only_its_own_file(self):
        self.write_jb(_ON)
        self.assertAllowed(self.patch(_VSCODE), {})
        self.write_ide(_ON)
        self.assertGated(self.patch(_VSCODE), {})

    def test_an_unknown_host_still_gates(self):
        self.write_jb(_OFF)
        self.assertGated(codex("apply_patch", {"command": _PATCH}), {})


# --- shell stages --------------------------------------------------------------------------------

def _shell_env(home, **extra):
    env = dict(os.environ)
    env.update({"HOME": home, "USERPROFILE": home, "LOCALAPPDATA": home, "CX_LOG_DISABLE": "1"})
    for name in _HOST_ENV_NAMES:
        env.pop(name, None)
    env.update(extra)
    return env


class _ShellHome(unittest.TestCase):
    def setUp(self):
        self.home = _norm(tempfile.mkdtemp(prefix="cx-codex-jetbrains-sh-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(os.path.join(self.home, ".checkmarx"))
        self.jb = os.path.join(self.home, ".checkmarx", "cx-onboarding-jetbrains.properties")

    def write_jb(self, body):
        _write_text(self.jb, body, newline="")

    def rollout_path(self, originator):
        path = os.path.join(self.home, "rollout.jsonl")
        _write_text(path, rollout(originator), newline="")
        return path.replace("\\", "/")


@unittest.skipUnless(_BASH, "bash not found on PATH")
class IdeHostHelper(_ShellHome):
    """hooks/_cx_ide_host.sh must agree with cx_check.py on host and file."""

    def _host(self, payload, **env):
        proc = subprocess.run([_BASH, "-c", '. "$0"; cx_codex_host "$CX_TEST_PAYLOAD"', IDE_HOST_SH],
                              env=_shell_env(self.home, CX_TEST_PAYLOAD=payload, **env),
                              capture_output=True, timeout=30)
        return proc.stdout.decode("utf-8", "replace").strip()

    def _off(self, name):
        proc = subprocess.run([_BASH, "-c", '. "$0"; cx_ide_self_healing_off "$1"', IDE_HOST_SH, name],
                              env=_shell_env(self.home), capture_output=True, timeout=30)
        return proc.returncode == 0

    def _file(self, host):
        proc = subprocess.run([_BASH, "-c", '. "$0"; cx_codex_host_file "$1" && echo "$_cxide_name"',
                               IDE_HOST_SH, host], env=_shell_env(self.home), capture_output=True, timeout=30)
        return proc.returncode, proc.stdout.decode("utf-8", "replace").strip()

    def test_environment_hosts_match_python(self):
        cases = [
            _CHAT_ENV,
            {"IJ_MCP_LAUNCH_ORIGIN": " Air-Chat "},
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _AIR_PLUGIN},
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": "IntelliJ Air"},
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _VSCODE},
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": "codex_exec"},
            dict(_TERMINAL_ENV, CODEX_INTERNAL_ORIGINATOR_OVERRIDE=_TERMINAL),
            dict(_TERMINAL_ENV, CODEX_INTERNAL_ORIGINATOR_OVERRIDE=_TERMINAL, TERM_PROGRAM="vscode"),
            {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": _TERMINAL},
            _TERMINAL_ENV,
            {},
        ]
        for env in cases:
            want = cx_check._codex_host({}, env)
            self.assertEqual(self._host("{}", **env), want, env)

    def test_rollout_hosts_match_python(self):
        cases = [(_AIR_PLUGIN, {}), (_INTELLIJ_AIR, {}), (_INTELLIJ, {}), (_VSCODE, _CHAT_ENV),
                 (_TERMINAL, _TERMINAL_ENV), (_TERMINAL, dict(_TERMINAL_ENV, TERM_PROGRAM="vscode")),
                 (_TERMINAL, {"WT_SESSION": "x"}), ("codex_exec", _TERMINAL_ENV)]
        for originator, env in cases:
            path = self.rollout_path(originator)
            payload = json.dumps(codex("apply_patch", {}, path))
            self.assertEqual(self._host(payload, **env), cx_check._codex_host(json.loads(payload), env),
                             (originator, env))

    def test_host_to_file(self):
        self.assertEqual(self._file("vscode"), (0, "cx-onboarding-ide.properties"))
        self.assertEqual(self._file("jetbrains-chat"), (0, "cx-onboarding-jetbrains.properties"))
        self.assertEqual(self._file("jetbrains-terminal"), (0, "cx-onboarding-jetbrains.properties"))
        self.assertEqual(self._file("other")[0], 1)
        self.assertEqual(self._file("")[0], 1)

    def test_self_healing_matches_python(self):
        cases = [
            (None, "jetbrains-chat", True), (None, "jetbrains-terminal", True),
            (_OFF, "jetbrains-chat", True), (_OFF, "jetbrains-terminal", True),
            (_ON, "jetbrains-chat", False), (_ON, "jetbrains-terminal", False),
            ("cx_schema_version=2\ncx_self_healing_enabled=true\n", "jetbrains-terminal", True),
            ("cx_schema_version=1\n", "jetbrains-chat", True),
            ("cx_self_healing_enabled=OFF\r\n", "jetbrains-terminal", True),
            ("cx_self_healing_enabled=flase\n", "jetbrains-chat", False),
            ("# " + "x" * 9000 + "\ncx_self_healing_enabled=true\n", "jetbrains-terminal", True),
        ]
        for body, host, want in cases:
            _remove(self.jb)
            if body is not None:
                self.write_jb(body)
            self.assertEqual(self._off("cx-onboarding-jetbrains.properties"), want, (body, host))


@unittest.skipUnless(_BASH, "bash not found on PATH")
class CxRunSh(_ShellHome):
    """cx_run.sh: Self-Healing OFF short-circuits ONLY the apply_patch and MCP scans, ONLY in JetBrains."""

    def setUp(self):
        super().setUp()
        self.mark = os.path.join(self.home, "called")
        self.stdin_copy = os.path.join(self.home, "stdin")
        self.host_copy = os.path.join(self.home, "host")
        self.stub = os.path.join(self.home, "cx-stub")
        _write_text(self.stub, '#!/bin/sh\necho "$*" >> "$STUB_MARK"\ncat > "$STUB_STDIN"\n'
                               'echo "${CX_CODEX_HOST:-unset}" > "$STUB_HOST"\nexit 0\n')
        os.chmod(_norm(self.stub), os.stat(_norm(self.stub)).st_mode | stat.S_IXUSR)

    def run_cx(self, sub, stdin, **extra):
        env = _shell_env(self.home, CX_BINARY=self.stub.replace("\\", "/"), STUB_MARK=self.mark,
                         STUB_STDIN=self.stdin_copy, STUB_HOST=self.host_copy, **extra)
        proc = subprocess.run([_BASH, CX_RUN_SH, "hooks", sub], input=stdin.encode(), env=env,
                              capture_output=True, timeout=60)
        return proc.returncode, proc.stdout.decode("utf-8", "replace")

    def called(self):
        return os.path.exists(_norm(self.mark))

    def host_seen(self):
        with open(_norm(self.host_copy), "r", encoding="utf-8") as f:
            return f.read().strip()

    def payload(self, originator, tool="apply_patch"):
        return json.dumps(codex(tool, {}, self.rollout_path(originator)))

    def test_chat_with_no_file_does_not_run_cx(self):
        code, _out = self.run_cx("codex-pre-file-write", self.payload(_AIR_PLUGIN), **_CHAT_ENV)
        self.assertEqual(code, 0)
        self.assertFalse(self.called())

    def test_chat_off_does_not_run_cx_for_file_writes_or_mcp(self):
        self.write_jb(_OFF)
        for sub, tool in (("codex-pre-file-write", "apply_patch"), ("codex-pre-tool-use", "mcp__Checkmarx__scan")):
            code, _out = self.run_cx(sub, self.payload(_AIR_PLUGIN, tool), **_CHAT_ENV)
            self.assertEqual(code, 0, sub)
            self.assertFalse(self.called(), sub)

    def test_chat_on_runs_cx_and_hands_over_the_host(self):
        self.write_jb(_ON)
        code, _out = self.run_cx("codex-pre-file-write", self.payload(_AIR_PLUGIN), **_CHAT_ENV)
        self.assertEqual(code, 0)
        self.assertTrue(self.called())
        self.assertEqual(self.host_seen(), "jetbrains-chat")

    def test_terminal_with_no_file_does_not_run_cx(self):
        code, _out = self.run_cx("codex-pre-file-write", self.payload(_TERMINAL), **_TERMINAL_ENV)
        self.assertEqual(code, 0)
        self.assertFalse(self.called())

    def test_terminal_on_runs_cx_and_hands_over_the_host(self):
        self.write_jb(_ON)
        code, _out = self.run_cx("codex-pre-file-write", self.payload(_TERMINAL), **_TERMINAL_ENV)
        self.assertEqual(code, 0)
        self.assertTrue(self.called())
        self.assertEqual(self.host_seen(), "jetbrains-terminal")

    def test_terminal_off_does_not_run_cx(self):
        self.write_jb(_OFF)
        code, _out = self.run_cx("codex-pre-file-write", self.payload(_TERMINAL), **_TERMINAL_ENV)
        self.assertEqual(code, 0)
        self.assertFalse(self.called())

    def test_standalone_terminal_runs_cx_even_with_the_file_off(self):
        self.write_jb(_OFF)
        code, _out = self.run_cx("codex-pre-file-write", self.payload(_TERMINAL), WT_SESSION="7df4cbc3")
        self.assertEqual(code, 0)
        self.assertTrue(self.called())
        self.assertEqual(self.host_seen(), "other")

    def test_the_stop_hook_is_not_part_of_self_healing(self):
        self.write_jb(_OFF)
        self.run_cx("codex-stop", self.payload(_AIR_PLUGIN), **_CHAT_ENV)
        self.assertTrue(self.called())


if __name__ == "__main__":
    unittest.main()
