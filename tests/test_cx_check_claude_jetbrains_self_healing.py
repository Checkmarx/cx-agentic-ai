"""Self-Healing in the Claude Code plugin (cx-devassist) for JetBrains and VS Code hosts.

Self-Healing is OFF BY DEFAULT in every IDE (VS Code, JetBrains AI chat and JetBrains terminal): when the IDE
state file is missing, invalid or has no key the plugin's file-write scan stands down.
A valid file that sets cx_self_healing_enabled decides for every host: false/0/no/off/disabled is OFF, any
other value is ON. Only the file-write hooks are affected. The Checkmarx MCP gate, the Stop hook and the
standalone `claude` CLI are not.

Two kinds of test, labelled so it is clear what they prove:
  * Simulated host: the IDE's environment variables are set by the test (no IDE is started). The Python gate
    and the shell stages are run with those variables. Nothing here proves what Claude Code really sends to a
    hook from a given IDE — that needs a manual run in each IDE (see the README and the PR test plan).
  * Real code paths: the Python gate and the shell scripts in hooks/ are executed; only cx is a stub.

Dependency-free (stdlib unittest). Run from the tests folder:
    python -m unittest test_cx_check_claude_jetbrains_self_healing -v
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PLUGIN_DIR = os.path.join(_REPO_ROOT, "plugins", "cx-devassist")
_HOOKS_DIR = os.path.join(_PLUGIN_DIR, "hooks")

_log_spec = importlib.util.spec_from_file_location(
    "cx_log_claude_jetbrains", os.path.join(_HOOKS_DIR, "cx_log.py"))
cx_log = importlib.util.module_from_spec(_log_spec)
_log_spec.loader.exec_module(cx_log)
_prev_cx_log = sys.modules.get("cx_log")
sys.modules["cx_log"] = cx_log
_spec = importlib.util.spec_from_file_location(
    "cx_check_claude_jetbrains", os.path.join(_HOOKS_DIR, "cx_check.py"))
cx_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cx_check)
if _prev_cx_log is None:
    sys.modules.pop("cx_log", None)
else:
    sys.modules["cx_log"] = _prev_cx_log

IDE_HOST_SH = os.path.join(_HOOKS_DIR, "_cx_ide_host.sh").replace("\\", "/")
CX_RUN_SH = os.path.join(_HOOKS_DIR, "cx_run.sh").replace("\\", "/")
CX_CHECK_SH = os.path.join(_HOOKS_DIR, "cx_check.sh").replace("\\", "/")
_SH = shutil.which("sh")

VSCODE_FILE = "cx-onboarding-ide.properties"
JETBRAINS_FILE = "cx-onboarding-jetbrains.properties"
FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
MCP_TOOL = "mcp__Checkmarx__listFindings"

ON = "cx_schema_version=1\ncx_self_healing_enabled=true\n"
OFF = "cx_schema_version=1\ncx_self_healing_enabled=false\n"
INVALID_SCHEMA_OFF = "cx_schema_version=2\ncx_self_healing_enabled=false\n"
NO_KEY = "cx_schema_version=1\ncx_asca_scanner_enabled=false\n"

# Simulated host environments (see the module docstring).
CHAT = {"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "sdk-ts"}
TERMINAL = {"TERMINAL_EMULATOR": "JetBrains-JediTerm", "CLAUDE_CODE_ENTRYPOINT": "cli"}
VSCODE = {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}
STANDALONE_CLI = {"CLAUDE_CODE_ENTRYPOINT": "cli"}

HOST_KEYS = ("CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH", "IJ_MCP_LAUNCH_ORIGIN", "TERMINAL_EMULATOR",
             "TERM_PROGRAM", "CX_BINARY", "CLAUDE_PLUGIN_ROOT", "CX_LOG_DIR", "CX_LOG_DISABLE")


def _inside(*parts):
    return os.path.join(*parts)


def _read_text(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


def _payload(tool):
    return {"tool_name": tool, "tool_input": {"file_path": "app.py", "content": "x = 1\n"}}


class _Home(unittest.TestCase):
    """A temp HOME and a clean host environment for every test."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="cx-jb-")
        self.addCleanup(shutil.rmtree, self.home, True)
        base = {k: v for k, v in os.environ.items() if k not in HOST_KEYS}
        base.update(HOME=self.home, USERPROFILE=self.home)
        patcher = mock.patch.dict(os.environ, base, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.missing_cx = _inside(self.home, "no-such-cx")

    def write_file(self, name, text):
        folder = _inside(self.home, ".checkmarx")
        os.makedirs(folder, exist_ok=True)
        mode = "wb" if isinstance(text, bytes) else "w"
        with open(_inside(folder, name), mode, **({} if mode == "wb" else {"encoding": "utf-8"})) as fh:
            fh.write(text)

    def remove_ide_files(self):
        for name in (JETBRAINS_FILE, VSCODE_FILE):
            path = _inside(self.home, ".checkmarx", name)
            if os.path.exists(path):
                os.remove(path)

    def child_env(self, env):
        full = dict(os.environ)
        for key in HOST_KEYS:
            full.pop(key, None)
        full.update(env)
        return full


# --- Python gate ---------------------------------------------------------------------------------------------

class PythonGate(_Home):
    def run_gate(self, tool, env, cx_binary=None, extra=None):
        pins = {"CX_BINARY": cx_binary} if cx_binary else {}
        out = io.StringIO()
        with mock.patch.dict(os.environ, pins), \
                mock.patch.object(cx_check, "_read_hook_input", return_value=_payload(tool)), \
                mock.patch.object(cx_check, "_log"), \
                contextlib.redirect_stdout(out), \
                mock.patch.dict(os.environ, dict(env, **(extra or {}))):
            try:
                cx_check.cx_check()
                code = None
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue()

    def assert_reaches_gate(self, tool, env):
        """The gate ran and denied at its first fail-closed step (no cx at the pinned path)."""
        code, out = self.run_gate(tool, env, self.missing_cx)
        self.assertEqual(code, 2, out)
        self.assertIn("CX_BINARY", out)

    def assert_stands_down(self, tool, env):
        code, out = self.run_gate(tool, env, self.missing_cx)
        self.assertIsNone(code, out)
        self.assertEqual(out, "")


class JetBrainsChatDefaultsOff(PythonGate):
    def test_missing_file_stands_down(self):
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_stands_down(tool, CHAT)

    def test_off_stands_down(self):
        self.write_file(JETBRAINS_FILE, OFF)
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_stands_down(tool, CHAT)

    def test_on_reaches_gate(self):
        self.write_file(JETBRAINS_FILE, ON)
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_reaches_gate(tool, CHAT)

    def test_invalid_schema_and_missing_key_stand_down(self):
        for body in (INVALID_SCHEMA_OFF, NO_KEY):
            with self.subTest(body=body):
                self.write_file(JETBRAINS_FILE, body)
                self.assert_stands_down("Write", CHAT)

    def test_any_other_value_turns_it_on(self):
        for value in ("true", "1", "yes", "on", "banana"):
            with self.subTest(value=value):
                self.write_file(JETBRAINS_FILE, "cx_self_healing_enabled=%s\n" % value)
                self.assert_reaches_gate("Write", CHAT)


class JetBrainsTerminalDefaultsOff(PythonGate):
    """A `claude` in a JetBrains terminal is OFF by default, like the chat: no valid file turning it on."""

    def test_missing_file_stands_down(self):
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_stands_down(tool, TERMINAL)

    def test_invalid_schema_and_missing_key_stand_down(self):
        for body in (INVALID_SCHEMA_OFF, NO_KEY):
            with self.subTest(body=body):
                self.write_file(JETBRAINS_FILE, body)
                self.assert_stands_down("Write", TERMINAL)

    def test_on_reaches_gate(self):
        self.write_file(JETBRAINS_FILE, ON)
        self.assert_reaches_gate("Write", TERMINAL)

    def test_off_stands_down(self):
        self.write_file(JETBRAINS_FILE, OFF)
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_stands_down(tool, TERMINAL)


class VSCodeAndOtherHosts(PythonGate):
    def test_vscode_missing_file_stands_down(self):
        # Rahul's AST-197326 default: VS Code is OFF until the IDE file turns Self-Healing on.
        self.assert_stands_down("Write", VSCODE)

    def test_vscode_off_stands_down(self):
        self.write_file(VSCODE_FILE, OFF)
        self.assert_stands_down("Write", VSCODE)

    def test_vscode_on_reaches_gate(self):
        self.write_file(VSCODE_FILE, ON)
        self.assert_reaches_gate("Write", VSCODE)

    def test_jetbrains_file_does_not_switch_vscode(self):
        self.write_file(JETBRAINS_FILE, ON)
        self.assert_stands_down("Write", VSCODE)  # VS Code's default is OFF; the JetBrains file is not read

    def test_vscode_file_does_not_switch_jetbrains_on_or_off(self):
        self.write_file(VSCODE_FILE, ON)
        self.assert_stands_down("Write", TERMINAL)  # a VS Code ON file never switches the JetBrains terminal on
        self.assert_stands_down("Write", CHAT)  # ... nor the chat
        self.write_file(JETBRAINS_FILE, ON)
        self.write_file(VSCODE_FILE, OFF)
        self.assert_reaches_gate("Write", TERMINAL)  # a VS Code OFF file never switches JetBrains off
        self.assert_reaches_gate("Write", CHAT)

    def test_standalone_cli_is_always_gated(self):
        for files in ({}, {JETBRAINS_FILE: OFF}, {JETBRAINS_FILE: ON}, {VSCODE_FILE: OFF}):
            self.remove_ide_files()
            for name, text in files.items():
                self.write_file(name, text)
            for tool in FILE_TOOLS:
                with self.subTest(files=files, tool=tool):
                    self.assert_reaches_gate(tool, STANDALONE_CLI)

    def test_terminal_started_from_vscode_is_not_jetbrains(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.assert_reaches_gate("Write", dict(TERMINAL, TERM_PROGRAM="vscode"))


class McpAndStopAreNotSelfHealing(PythonGate):
    def test_mcp_tool_stands_down_when_self_healing_is_off(self):
        # Self-Healing off stands the MCP policy gate down too (AST-197326). Chat and VS Code default OFF.
        self.assert_stands_down(MCP_TOOL, CHAT)
        self.assert_stands_down(MCP_TOOL, VSCODE)
        self.write_file(JETBRAINS_FILE, OFF)
        self.assert_stands_down(MCP_TOOL, TERMINAL)
        self.write_file(JETBRAINS_FILE, OFF)

    def test_mcp_tool_gates_when_self_healing_is_on(self):
        self.write_file(JETBRAINS_FILE, ON)
        self.assert_reaches_gate(MCP_TOOL, CHAT)
        self.assert_reaches_gate(MCP_TOOL, TERMINAL)
        self.remove_ide_files()
        self.assert_stands_down(MCP_TOOL, TERMINAL)  # no file: OFF by default
        self.assert_reaches_gate(MCP_TOOL, STANDALONE_CLI)

    def test_stop_hook_is_not_a_file_write_tool(self):
        # The Stop hook is not stood down by Self-Healing; cx_run.sh's Stop route is covered in ShellStage.
        self.assertNotIn("claude-stop", cx_check._FILE_WRITE_TOOLS)
        self.assertNotIn("Stop", cx_check._FILE_WRITE_TOOLS)

# --- host detection --------------------------------------------------------------------------------------------

class HostDetection(unittest.TestCase):
    def host(self, env):
        return cx_check._ide_host(env)

    def test_chat_variants_are_trimmed_and_case_insensitive(self):
        for env in ({"IJ_MCP_LAUNCH_ORIGIN": "AIR-CHAT", "CLAUDE_CODE_ENTRYPOINT": "SDK-TS"},
                    {"IJ_MCP_LAUNCH_ORIGIN": "  air-chat  ", "CLAUDE_CODE_ENTRYPOINT": " sdk-ts "},
                    {"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "sdk"}):
            with self.subTest(env=env):
                self.assertEqual(self.host(env), cx_check._HOST_JETBRAINS_CHAT)

    def test_terminal_variants_are_trimmed_and_case_insensitive(self):
        for env in ({"TERMINAL_EMULATOR": "JETBRAINS-JEDITERM", "CLAUDE_CODE_ENTRYPOINT": "CLI"},
                    {"TERMINAL_EMULATOR": "  JetBrains-JediTerm ", "CLAUDE_CODE_ENTRYPOINT": " cli "}):
            with self.subTest(env=env):
                self.assertEqual(self.host(env), cx_check._HOST_JETBRAINS_TERMINAL)

    def test_incorrect_entrypoint_combinations_are_not_jetbrains(self):
        cases = (
            {"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "cli"},      # chat needs sdk*
            {"IJ_MCP_LAUNCH_ORIGIN": "air-chat"},                                         # no entrypoint
            {"CLAUDE_CODE_ENTRYPOINT": "sdk-ts"},                                         # sdk alone
            {"TERMINAL_EMULATOR": "JetBrains-JediTerm", "CLAUDE_CODE_ENTRYPOINT": "sdk-ts"},
            {"TERMINAL_EMULATOR": "JetBrains-JediTerm"},                                  # no entrypoint
            {"TERMINAL_EMULATOR": "JetBrains-JediTerm", "CLAUDE_CODE_ENTRYPOINT": "cl i"},  # inner space
            {"TERMINAL_EMULATOR": "JetBrains-JediTerm", "CLAUDE_CODE_ENTRYPOINT": "clie"},
        )
        for env in cases:
            with self.subTest(env=env):
                self.assertIsNone(self.host(env))

    def test_claude_vscode_entrypoint_is_vscode_even_with_the_chat_origin(self):
        self.assertEqual(self.host({"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}),
                         cx_check._HOST_VSCODE)

    def test_non_jetbrains_terminal_emulators_are_not_jetbrains(self):
        for emulator in ("xterm-256color", "vscode", "Apple_Terminal", "", "jet"):
            with self.subTest(emulator=emulator):
                self.assertIsNone(self.host({"TERMINAL_EMULATOR": emulator, "CLAUDE_CODE_ENTRYPOINT": "cli"}))

    def test_vscode_terminal_started_from_jetbrains_is_vetoed(self):
        for term in ("vscode", " VSCode ", "  vscode"):
            with self.subTest(term=term):
                self.assertIsNone(self.host(dict(TERMINAL, TERM_PROGRAM=term)))

    def test_missing_variables_mean_not_jetbrains(self):
        self.assertIsNone(self.host({}))
        self.assertIsNone(self.host({"TERMINAL_EMULATOR": "JetBrains-JediTerm"}))

    def test_vscode_entrypoint_wins_over_a_jetbrains_signal(self):
        env = dict(CHAT, **{"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"})
        self.assertEqual(self.host(env), cx_check._HOST_VSCODE)

    def test_never_raises_and_logs_the_error(self):
        class Broken:
            def get(self, *_args):
                raise RuntimeError("boom")

        with mock.patch.object(cx_check, "_log") as log:
            self.assertIsNone(cx_check._jetbrains_surface(Broken()))
            log.assert_called_once_with("host_detection_error", host="jetbrains", error="RuntimeError")


# --- shell parity ------------------------------------------------------------------------------------------------

@unittest.skipIf(_SH is None, "no POSIX sh on this host")
class ShellHostParity(_Home):
    def shell_host(self, env):
        script = (f'. "{IDE_HOST_SH}"; if cx_ide_host_file; then echo "$_cxide_name"; '
                  f'else echo nohost; fi')
        full = self.child_env(env)
        out = subprocess.run([_SH, "-c", script], env=full, capture_output=True, text=True, timeout=30)
        return out.stdout.strip()

    def test_shell_and_python_agree_on_the_host_of_every_case(self):
        cases = (CHAT, TERMINAL, VSCODE, STANDALONE_CLI,
                 {"IJ_MCP_LAUNCH_ORIGIN": "AIR-CHAT", "CLAUDE_CODE_ENTRYPOINT": " sdk-ts "},
                 {"TERMINAL_EMULATOR": "  JETBRAINS-JEDITERM ", "CLAUDE_CODE_ENTRYPOINT": " CLI "},
                 dict(TERMINAL, TERM_PROGRAM="  VSCode "),
                 {"TERMINAL_EMULATOR": "JetBrains-JediTerm", "CLAUDE_CODE_ENTRYPOINT": "cl i"},
                 {"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "cli"},
                 {"TERMINAL_EMULATOR": "xterm", "CLAUDE_CODE_ENTRYPOINT": "cli"},
                 {})
        expected_names = {
            cx_check._HOST_VSCODE: "cx-onboarding-ide.properties",
            cx_check._HOST_JETBRAINS_CHAT: "cx-onboarding-jetbrains.properties",
            cx_check._HOST_JETBRAINS_TERMINAL: "cx-onboarding-jetbrains.properties",
        }
        for env in cases:
            with self.subTest(env=env):
                host = cx_check._ide_host(env)
                want = expected_names.get(host, "nohost")
                self.assertEqual(self.shell_host(env), want)


@unittest.skipIf(_SH is None, "no POSIX sh on this host")
class HostParity(_Home):
    ENVS = {
        "chat": CHAT,
        "chat-mixed-case": {"IJ_MCP_LAUNCH_ORIGIN": "Air-Chat", "CLAUDE_CODE_ENTRYPOINT": "SDK-TS"},
        "terminal": TERMINAL,
        "terminal-from-vscode": dict(TERMINAL, TERM_PROGRAM="vscode"),
        "vscode": VSCODE,
        "standalone-cli": STANDALONE_CLI,
        "sdk-without-air-chat": {"CLAUDE_CODE_ENTRYPOINT": "sdk-ts"},
        "air-chat-with-cli": {"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "cli"},
        "no-host-variables": {},
    }
    FILE_STATES = {
        "no-files": {},
        "jetbrains-on": {JETBRAINS_FILE: ON},
        "jetbrains-off": {JETBRAINS_FILE: OFF},
        "jetbrains-invalid-schema": {JETBRAINS_FILE: INVALID_SCHEMA_OFF},
        "jetbrains-no-key": {JETBRAINS_FILE: NO_KEY},
        "jetbrains-undecodable-off": {JETBRAINS_FILE: b"\xff\xfe junk\ncx_self_healing_enabled=false\n"},
        "jetbrains-undecodable-on": {JETBRAINS_FILE: b"\xff\ncx_self_healing_enabled=true\n"},
        "vscode-on": {VSCODE_FILE: ON},
        "vscode-off": {VSCODE_FILE: OFF},
        "both-off": {JETBRAINS_FILE: OFF, VSCODE_FILE: OFF},
    }

    @staticmethod
    def python_state(env):
        host = cx_check._ide_host(env)
        if host is None:
            return "nohost"
        return "off" if cx_check._ide_self_healing_disabled(host) else "on"

    def shell_state(self, env):
        script = (f'. "{IDE_HOST_SH}"; if cx_ide_host_file; then '
                  f'if cx_ide_self_healing_off "$_cxide_name"; then echo off; else echo on; fi; '
                  f'else echo nohost; fi')
        out = subprocess.run([_SH, "-c", script], env=self.child_env(env), capture_output=True, timeout=30)
        return out.stdout.decode("utf-8", "replace").strip()

    def test_python_and_shell_agree_for_every_host_and_file_state(self):
        for file_name, file_state in self.FILE_STATES.items():
            for env_name, env in self.ENVS.items():
                with self.subTest(host=env_name, files=file_name):
                    self.remove_ide_files()
                    for name, text in file_state.items():
                        self.write_file(name, text)
                    with mock.patch.dict(os.environ, env):
                        expected = self.python_state(env)
                    self.assertEqual(self.shell_state(env), expected)


# --- shell stages (cx_run.sh, stage 2) ---------------------------------------------------------------------------

@unittest.skipIf(_SH is None, "no POSIX sh on this host")
class ShellStage(_Home):
    def setUp(self):
        super().setUp()
        self.stub = _inside(self.home, "cx-stub")
        self.stub_log = _inside(self.home, "cx-stub.log")
        with open(self.stub, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('#!/bin/sh\necho "$*" >> "$CX_STUB_LOG"\nexit 0\n')
        os.chmod(self.stub, os.stat(self.stub).st_mode | stat.S_IXUSR)

    def run_stage(self, env, sub="claude-pre-file-write", tool="Write"):
        if os.path.exists(self.stub_log):
            os.remove(self.stub_log)
        full = self.child_env(env)
        full.update(CX_BINARY=self.stub.replace("\\", "/"), CX_STUB_LOG=self.stub_log)
        out = subprocess.run([_SH, CX_RUN_SH, "hooks", sub], input=json.dumps(_payload(tool)), env=full,
                             capture_output=True, text=True, timeout=60)
        calls = []
        if os.path.exists(self.stub_log):
            with open(self.stub_log, encoding="utf-8") as fh:
                calls = [line.strip() for line in fh if line.strip()]
        return out.returncode, out.stdout, calls

    def test_chat_missing_file_runs_nothing(self):
        self.assertEqual(self.run_stage(CHAT), (0, "", []))

    def test_chat_off_runs_nothing_for_file_writes(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.assertEqual(self.run_stage(CHAT), (0, "", []))

    def test_chat_on_runs_the_file_write_gate(self):
        self.write_file(JETBRAINS_FILE, ON)
        _rc, _out, calls = self.run_stage(CHAT)
        self.assertIn("hooks claude-pre-file-write", calls)

    def test_terminal_missing_file_runs_nothing(self):
        self.assertEqual(self.run_stage(TERMINAL), (0, "", []))

    def test_terminal_off_runs_nothing(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.assertEqual(self.run_stage(TERMINAL), (0, "", []))

    def test_standalone_cli_runs_the_gate_whatever_the_files_say(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.write_file(VSCODE_FILE, OFF)
        _rc, _out, calls = self.run_stage(STANDALONE_CLI)
        self.assertIn("hooks claude-pre-file-write", calls)

    def test_mcp_stands_down_with_chat_self_healing_off(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.assertEqual(self.run_stage(CHAT, sub="claude-pre-tool-use", tool=MCP_TOOL), (0, "", []))

    def test_stop_hook_still_runs_with_chat_self_healing_off(self):
        self.write_file(JETBRAINS_FILE, OFF)
        _rc, _out, calls = self.run_stage(CHAT, sub="claude-stop", tool="")
        self.assertIn("hooks claude-stop", calls)


# --- Python-less cx_check.sh (stage 1) --------------------------------------------------------------------------

_PYTHON_NAMES = ("python3", "python", "py", "python3.13", "python3.12", "python3.11", "python3.10", "python3.9",
                 "python3.8")


@unittest.skipIf(_SH is None, "no POSIX sh on this host")
class NoPythonStage(_Home):
    """cx_check.sh with no Python 3: every candidate interpreter is shadowed by a script that exits 1."""

    def setUp(self):
        super().setUp()
        shadow = _inside(self.home, "no-python-bin")
        os.makedirs(shadow)
        for name in _PYTHON_NAMES:
            path = _inside(shadow, name)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("#!/bin/sh\nexit 1\n")
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        self.shadow = shadow

    def run_check(self, env, tool="Write"):
        full = self.child_env(env)
        full["PATH"] = self.shadow + os.pathsep + full.get("PATH", "")
        full["CX_BINARY"] = self.missing_cx.replace("\\", "/")
        payload = json.dumps(_payload(tool)) if tool else "{}"
        out = subprocess.run([_SH, CX_CHECK_SH], input=payload, env=full, capture_output=True, text=True,
                             timeout=60)
        return out.returncode, out.stdout

    def test_no_python_is_actually_simulated(self):
        out = subprocess.run([_SH, "-c", "python3 -c 'print(1)'; echo rc=$?"],
                             env=dict(os.environ, PATH=self.shadow + os.pathsep + os.environ.get("PATH", "")),
                             capture_output=True, text=True, timeout=30)
        self.assertIn("rc=1", out.stdout)

    def test_chat_off_file_write_stands_down_without_python(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.assertEqual(self.run_check(CHAT), (0, ""))

    def test_chat_missing_file_stands_down_without_python(self):
        self.assertEqual(self.run_check(CHAT), (0, ""))

    def test_terminal_missing_file_stands_down_without_python(self):
        self.assertEqual(self.run_check(TERMINAL), (0, ""))

    def test_terminal_on_still_fails_closed_without_python(self):
        self.write_file(JETBRAINS_FILE, ON)
        code, out = self.run_check(TERMINAL)
        self.assertEqual(code, 2)
        self.assertIn("BLOCKED", out)

    def test_chat_on_still_fails_closed_without_python(self):
        self.write_file(JETBRAINS_FILE, ON)
        code, out = self.run_check(CHAT)
        self.assertEqual(code, 2)
        self.assertIn("BLOCKED", out)

    def test_mcp_tool_stands_down_without_python_when_off(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.assertEqual(self.run_check(CHAT, tool=MCP_TOOL), (0, ""))

    def test_mcp_tool_fails_closed_without_python_when_on(self):
        self.write_file(JETBRAINS_FILE, ON)
        code, out = self.run_check(CHAT, tool=MCP_TOOL)
        self.assertEqual(code, 2)
        self.assertIn("BLOCKED", out)

    def test_unreadable_tool_name_fails_closed(self):
        self.write_file(JETBRAINS_FILE, OFF)
        code, _out = self.run_check(CHAT, tool=None)
        self.assertEqual(code, 2)

    def test_standalone_cli_fails_closed_without_python(self):
        code, out = self.run_check(STANDALONE_CLI)
        self.assertEqual(code, 2)
        self.assertIn("BLOCKED", out)


# --- non-UTF-8 and parsing rules, byte for byte ---------------------------------------------------------------------

class IdeFileParsing(_Home):
    def test_undecodable_junk_on_its_own_line_is_ignored(self):
        self.write_file(JETBRAINS_FILE, b"\xff\xfe junk\ncx_self_healing_enabled=false\n")
        self.assertTrue(cx_check._ide_self_healing_disabled(cx_check._HOST_JETBRAINS_CHAT))
        self.assertTrue(cx_check._ide_self_healing_disabled(cx_check._HOST_JETBRAINS_TERMINAL))

    def test_undecodable_junk_does_not_hide_an_on_value(self):
        self.write_file(JETBRAINS_FILE, b"\xff\ncx_self_healing_enabled=true\n")
        self.assertFalse(cx_check._ide_self_healing_disabled(cx_check._HOST_JETBRAINS_CHAT))

    def test_last_key_wins_across_crlf_and_bom(self):
        self.write_file(JETBRAINS_FILE, "﻿# h\r\ncx_self_healing_enabled=true\r\ncx_self_healing_enabled = off \r\n")
        self.assertTrue(cx_check._ide_self_healing_disabled(cx_check._HOST_JETBRAINS_CHAT))

    def test_unicode_line_separator_does_not_split_a_line(self):
        # Python splits on newline only, as the shell's line-based reader does, so U+2028 inside a value is data.
        self.write_file(JETBRAINS_FILE, "cx_self_healing_enabled=false cx_self_healing_enabled=true\n")
        self.assertFalse(cx_check._ide_self_healing_disabled(cx_check._HOST_JETBRAINS_CHAT))

class ShellFileParsing(_Home):
    def shell_state(self, host_env, file_body):
        self.write_file(JETBRAINS_FILE, file_body)
        script = (f'. "{IDE_HOST_SH}"; cx_ide_self_healing_off cx-onboarding-jetbrains.properties off '
                  f'&& echo off || echo on')
        out = subprocess.run([_SH, "-c", script], env=self.child_env(host_env), capture_output=True, timeout=30)
        return out.stdout.decode("utf-8", "replace").strip()

    @unittest.skipIf(_SH is None, "no POSIX sh on this host")
    def test_shell_reads_undecodable_bytes_like_python(self):
        cases = (
            (b"\xff\xfe junk\ncx_self_healing_enabled=false\n", "off"),
            (b"\xff\ncx_self_healing_enabled=true\n", "on"),
        )
        for body, want in cases:
            with self.subTest(body=body):
                self.assertEqual(self.shell_state(CHAT, body), want)


# --- logging ----------------------------------------------------------------------------------------------------------

class LogFields(_Home):
    def read_events(self, log_dir):
        path = _inside(log_dir, "cx-devassist.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def test_gate_decision_keeps_the_host(self):
        log_dir = _inside(self.home, "logs")
        self.write_file(JETBRAINS_FILE, OFF)
        with mock.patch.dict(os.environ, dict(CHAT, CX_LOG_DIR=log_dir)), \
                mock.patch.object(cx_check, "_read_hook_input", return_value=_payload("Write")), \
                contextlib.redirect_stdout(io.StringIO()):
            cx_check.cx_check()  # the OFF path returns normally (no exit)
        events = [e for e in self.read_events(log_dir) if e["event"] == "gate_decision"]
        self.assertTrue(events, "no gate_decision record was written")
        self.assertEqual(events[-1]["reason_code"], "self_healing_disabled")
        self.assertEqual(events[-1]["host"], "jetbrains-chat")

    def test_host_detection_error_is_recorded_with_the_error_type(self):
        log_dir = _inside(self.home, "logs")

        class Broken:
            def get(self, *_args):
                raise RuntimeError("boom")

        with mock.patch.dict(os.environ, {"CX_LOG_DIR": log_dir}):
            self.assertIsNone(cx_check._jetbrains_surface(Broken()))
        events = [e for e in self.read_events(log_dir) if e["event"] == "host_detection_error"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["host"], "jetbrains")
        self.assertEqual(events[0]["error"], "RuntimeError")

    def test_unknown_host_value_is_coerced_to_other(self):
        log_dir = _inside(self.home, "logs")
        with mock.patch.dict(os.environ, {"CX_LOG_DIR": log_dir}):
            cx_check._log("gate_decision", decision="allow", reason_code="self_healing_disabled",
                          host="/etc/passwd")
        events = [e for e in self.read_events(log_dir) if e["event"] == "gate_decision"]
        self.assertEqual(events[-1]["host"], "other")


# --- wiring and skills ----------------------------------------------------------------------------------------------

class HookWiring(unittest.TestCase):
    def setUp(self):
        self.pre_tool_use = json.loads(_read_text(_HOOKS_DIR, "hooks.json"))["hooks"]["PreToolUse"]

    def test_every_file_edit_tool_reaches_the_gate_command(self):
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                commands = [hook["command"]
                            for entry in self.pre_tool_use if re.fullmatch(entry["matcher"], tool)
                            for hook in entry["hooks"]]
                self.assertTrue(any(c.endswith('cx_run.sh" hooks claude-pre-file-write') for c in commands),
                                commands)


class SkillsCoverBothHosts(unittest.TestCase):
    FILE_SKILLS = ("cx-devassist-asca", "cx-devassist-kics", "cx-devassist-sca", "cx-devassist-secrets")

    def test_each_file_skill_reads_the_vscode_and_jetbrains_files(self):
        for skill in self.FILE_SKILLS:
            with self.subTest(skill=skill):
                text = _read_text(_PLUGIN_DIR, "skills", skill, "SKILL.md")
                self.assertIn("## Checkmarx Self-Healing (check first)", text)
                self.assertIn(VSCODE_FILE, text)
                self.assertIn(JETBRAINS_FILE, text)
                self.assertIn("air-chat", text)
                self.assertNotIn("VS Code Self-Healing (check first)", text)

    def test_cli_setup_keeps_its_vscode_self_healing_check(self):
        # AST-197326 (Rahul): in VS Code the cx-cli-setup skill stops when Self-Healing is off.
        text = _read_text(_PLUGIN_DIR, "skills", "cx-cli-setup", "SKILL.md")
        self.assertIn(VSCODE_FILE, text)

if __name__ == "__main__":
    unittest.main()
