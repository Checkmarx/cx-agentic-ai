"""Self-Healing in the Claude Code plugin (cx-devassist) for JetBrains and VS Code hosts.

Each IDE has its own state file under ~/.checkmarx, OFF by default. The tests prove the ON path reaches the
security gate (not only the configuration parser): with an invalid CX_BINARY pin the Python gate denies at its
fail-closed step, and the shell stage executes the cx binary with `hooks claude-pre-file-write`.

Dependency-free (stdlib unittest). Run from the repo root:
    python -m unittest discover -s tests -t tests -p test_cx_check_claude_jetbrains_self_healing.py -v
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
_SH = shutil.which("sh")

VSCODE_FILE = "cx-onboarding-ide.properties"
JETBRAINS_FILE = "cx-onboarding-jetbrains.properties"
FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
ON = "cx_schema_version=1\ncx_self_healing_enabled=true\n"
OFF = "cx_schema_version=1\ncx_self_healing_enabled=false\n"
INVALID_SCHEMA_ON = "cx_schema_version=2\ncx_self_healing_enabled=true\n"

CHAT = {"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "sdk-ts"}
TERMINAL = {"TERMINAL_EMULATOR": "JetBrains-JediTerm", "CLAUDE_CODE_ENTRYPOINT": "cli"}
VSCODE = {"CLAUDE_CODE_ENTRYPOINT": "claude-vscode"}
STANDALONE_CLI = {"CLAUDE_CODE_ENTRYPOINT": "cli"}

HOST_KEYS = ("CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH", "IJ_MCP_LAUNCH_ORIGIN", "TERMINAL_EMULATOR",
             "TERM_PROGRAM", "CX_BINARY", "CLAUDE_PLUGIN_ROOT")


def _payload(tool):
    return {"tool_name": tool, "tool_input": {"file_path": "app.py", "content": "x = 1\n"}}


def _inside(root, *parts):
    """Absolute, normalised path under `root`; anything that escapes `root` is rejected."""
    base = os.path.normpath(os.path.abspath(root))
    path = os.path.normpath(os.path.abspath(os.path.join(base, *parts)))
    if os.path.commonpath([base, path]) != base:
        raise ValueError("path escapes {0}".format(base))
    return path


def _read_text(root, *parts):
    with open(_inside(root, *parts), "r", encoding="utf-8") as fh:
        return fh.read()


class _Home(unittest.TestCase):
    """A temp home for both expanduser() (USERPROFILE on Windows) and the shell (HOME), host keys cleared."""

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
        with open(_inside(folder, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def remove_ide_files(self):
        for name in (JETBRAINS_FILE, VSCODE_FILE):
            path = _inside(self.home, ".checkmarx", name)
            if os.path.exists(path):
                os.remove(path)

    def child_env(self, env):
        full = dict(os.environ)
        full.update(env)
        return full


class PythonGate(_Home):
    def run_gate(self, tool, env, cx_binary=None):
        extra = {"CX_BINARY": cx_binary} if cx_binary else {}
        out = io.StringIO()
        with mock.patch.dict(os.environ, extra), \
                mock.patch.object(cx_check, "_read_hook_input", return_value=_payload(tool)), \
                mock.patch.object(cx_check, "_log"), \
                contextlib.redirect_stdout(out), \
                mock.patch.dict(os.environ, env):
            try:
                cx_check.cx_check()
                code = None
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue()

    def assert_reaches_gate(self, tool, env):
        code, out = self.run_gate(tool, env, self.missing_cx)
        self.assertEqual(code, 2, out)
        self.assertIn("CX_BINARY", out)

    def assert_stands_down(self, tool, env):
        code, out = self.run_gate(tool, env, self.missing_cx)
        self.assertIsNone(code, out)
        self.assertEqual(out, "")

    def test_jetbrains_chat_on_reaches_gate_for_every_file_tool(self):
        self.write_file(JETBRAINS_FILE, ON)
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_reaches_gate(tool, CHAT)

    def test_jetbrains_terminal_on_reaches_gate_for_every_file_tool(self):
        self.write_file(JETBRAINS_FILE, ON)
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_reaches_gate(tool, TERMINAL)

    def test_vscode_on_reaches_gate_for_every_file_tool(self):
        self.write_file(VSCODE_FILE, ON)
        for tool in FILE_TOOLS:
            with self.subTest(tool=tool):
                self.assert_reaches_gate(tool, VSCODE)

    def test_jetbrains_chat_and_terminal_off_stand_down_for_every_file_tool(self):
        self.write_file(JETBRAINS_FILE, OFF)
        for surface in (CHAT, TERMINAL):
            for tool in FILE_TOOLS:
                with self.subTest(surface=surface, tool=tool):
                    self.assert_stands_down(tool, surface)

    def test_missing_jetbrains_file_is_off(self):
        for surface in (CHAT, TERMINAL):
            with self.subTest(surface=surface):
                self.assert_stands_down("Write", surface)

    def test_invalid_jetbrains_file_is_off(self):
        self.write_file(JETBRAINS_FILE, INVALID_SCHEMA_ON)
        self.assert_stands_down("Write", CHAT)

    def test_vscode_file_does_not_switch_jetbrains_on(self):
        self.write_file(VSCODE_FILE, ON)
        self.assert_stands_down("Write", CHAT)
        self.assert_stands_down("Write", TERMINAL)

    def test_jetbrains_file_does_not_switch_vscode_on(self):
        self.write_file(JETBRAINS_FILE, ON)
        self.assert_stands_down("Write", VSCODE)

    def test_standalone_cli_is_gated_whatever_the_ide_files_say(self):
        for files in ({}, {JETBRAINS_FILE: OFF}, {JETBRAINS_FILE: ON}, {VSCODE_FILE: OFF}):
            self.remove_ide_files()
            for name, text in files.items():
                self.write_file(name, text)
            for tool in FILE_TOOLS:
                with self.subTest(files=files, tool=tool):
                    self.assert_reaches_gate(tool, STANDALONE_CLI)

    def test_jetbrains_terminal_started_from_vscode_is_not_jetbrains(self):
        self.write_file(JETBRAINS_FILE, OFF)
        env = dict(TERMINAL, TERM_PROGRAM="vscode")
        self.assert_reaches_gate("Write", env)

    def test_mcp_tool_stands_down_with_jetbrains_self_healing_off(self):
        self.write_file(JETBRAINS_FILE, OFF)
        for surface in (CHAT, TERMINAL):
            with self.subTest(surface=surface):
                self.assert_stands_down("mcp__Checkmarx__listFindings", surface)

    def test_mcp_tool_reaches_gate_with_jetbrains_self_healing_on(self):
        self.write_file(JETBRAINS_FILE, ON)
        self.assert_reaches_gate("mcp__Checkmarx__listFindings", CHAT)

    def test_mcp_tool_reaches_gate_for_standalone_cli(self):
        self.assert_reaches_gate("mcp__Checkmarx__listFindings", STANDALONE_CLI)


class ShellStage(_Home):
    def setUp(self):
        super().setUp()
        self.stub = _inside(self.home, "cx-stub")
        self.stub_log = _inside(self.home, "cx-stub.log")
        with open(self.stub, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('#!/bin/sh\necho "$*" >> "$CX_STUB_LOG"\nexit 0\n')
        os.chmod(self.stub, os.stat(self.stub).st_mode | stat.S_IXUSR)

    def run_stage(self, env):
        if os.path.exists(self.stub_log):
            os.remove(self.stub_log)
        full = self.child_env(env)
        full.update(CX_BINARY=self.stub.replace("\\", "/"), CX_STUB_LOG=self.stub_log)
        payload = json.dumps(_payload("Write"))
        out = subprocess.run([_SH, CX_RUN_SH, "hooks", "claude-pre-file-write"], input=payload, env=full,
                             capture_output=True, text=True, timeout=60)
        calls = []
        if os.path.exists(self.stub_log):
            calls = [line.strip() for line in _read_text(self.home, "cx-stub.log").splitlines() if line.strip()]
        return out.returncode, out.stdout, calls

    @unittest.skipIf(_SH is None, "no POSIX sh on this host")
    def test_jetbrains_chat_on_executes_the_security_gate(self):
        self.write_file(JETBRAINS_FILE, ON)
        rc, _out, calls = self.run_stage(CHAT)
        self.assertEqual(rc, 0)
        self.assertIn("hooks claude-pre-file-write", calls)

    @unittest.skipIf(_SH is None, "no POSIX sh on this host")
    def test_jetbrains_terminal_on_executes_the_security_gate(self):
        self.write_file(JETBRAINS_FILE, ON)
        _rc, _out, calls = self.run_stage(TERMINAL)
        self.assertIn("hooks claude-pre-file-write", calls)

    @unittest.skipIf(_SH is None, "no POSIX sh on this host")
    def test_vscode_on_executes_the_security_gate(self):
        self.write_file(VSCODE_FILE, ON)
        _rc, _out, calls = self.run_stage(VSCODE)
        self.assertIn("hooks claude-pre-file-write", calls)

    @unittest.skipIf(_SH is None, "no POSIX sh on this host")
    def test_jetbrains_surfaces_off_stand_down_without_running_cx(self):
        self.write_file(JETBRAINS_FILE, OFF)
        for surface in (CHAT, TERMINAL):
            with self.subTest(surface=surface):
                rc, out, calls = self.run_stage(surface)
                self.assertEqual((rc, out, calls), (0, "", []))

    @unittest.skipIf(_SH is None, "no POSIX sh on this host")
    def test_standalone_cli_executes_the_security_gate_with_ide_files_off(self):
        self.write_file(JETBRAINS_FILE, OFF)
        self.write_file(VSCODE_FILE, OFF)
        _rc, _out, calls = self.run_stage(STANDALONE_CLI)
        self.assertIn("hooks claude-pre-file-write", calls)


class HostParity(_Home):
    ENVS = {
        "chat": CHAT,
        "terminal": TERMINAL,
        "vscode": VSCODE,
        "standalone-cli": STANDALONE_CLI,
        "jetbrains-terminal-from-vscode": dict(TERMINAL, TERM_PROGRAM="vscode"),
        "sdk-without-air-chat": {"CLAUDE_CODE_ENTRYPOINT": "sdk-ts"},
        "air-chat-with-cli-entrypoint": {"IJ_MCP_LAUNCH_ORIGIN": "air-chat", "CLAUDE_CODE_ENTRYPOINT": "cli"},
    }
    FILE_STATES = {
        "no-files": {},
        "jetbrains-on": {JETBRAINS_FILE: ON},
        "jetbrains-off": {JETBRAINS_FILE: OFF},
        "jetbrains-invalid-schema": {JETBRAINS_FILE: INVALID_SCHEMA_ON},
        "vscode-on": {VSCODE_FILE: ON},
        "vscode-off": {VSCODE_FILE: OFF},
        "both-on": {JETBRAINS_FILE: ON, VSCODE_FILE: ON},
    }

    @staticmethod
    def python_state(env):
        host = cx_check._ide_host(env)
        if host is None:
            return "nohost"
        return "off" if cx_check._ide_self_healing_disabled(host) else "on"

    @unittest.skipIf(_SH is None, "no POSIX sh on this host")
    def test_python_and_shell_agree_for_every_host_and_file_state(self):
        script = (f'. "{IDE_HOST_SH}"; if cx_ide_host_file; then '
                  f'cx_ide_self_healing_off "$_cxide_name" && echo off || echo on; else echo nohost; fi')
        for file_name, file_state in self.FILE_STATES.items():
            for env_name, env in self.ENVS.items():
                with self.subTest(host=env_name, files=file_name):
                    self.remove_ide_files()
                    for name, text in file_state.items():
                        self.write_file(name, text)
                    with mock.patch.dict(os.environ, env):
                        expected = self.python_state(env)
                    full = self.child_env(env)
                    for key in HOST_KEYS:
                        if key not in env:
                            full.pop(key, None)
                    out = subprocess.run([_SH, "-c", script], env=full, capture_output=True, text=True, timeout=30)
                    self.assertEqual(out.stdout.strip(), expected, out.stderr)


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
    SKILLS = ("cx-cli-setup", "cx-devassist-asca", "cx-devassist-kics", "cx-devassist-sca")

    def test_each_skill_reads_the_vscode_and_jetbrains_files(self):
        for skill in self.SKILLS:
            with self.subTest(skill=skill):
                text = _read_text(_PLUGIN_DIR, "skills", skill, "SKILL.md")
                self.assertIn(VSCODE_FILE, text)
                self.assertIn(JETBRAINS_FILE, text)
                self.assertIn("air-chat", text)
                self.assertNotIn("VS Code Self-Healing (check first)", text)


if __name__ == "__main__":
    unittest.main()
