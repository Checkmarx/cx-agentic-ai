"""Unit tests for the Dev Assist analytics telemetry module (hooks/cx_telemetry.py) and its wiring into
each plugin's readiness gate.

Each plugin ships its own copy of cx_telemetry.py. The checks below run for every plugin that ships one
(a branch may carry only some of them); every copy must be identical.

Run: python3 tests/test_cx_telemetry.py    (stdlib only — no pytest needed)
"""

import importlib.util
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("CX_TELEMETRY_DISABLE", "1")

_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# plugin -> (hooks dir, manifest path parts)
_PLUGINS = {
    "claude": (("plugins", "cx-devassist", "hooks"), ("plugins", "cx-devassist", ".claude-plugin", "plugin.json")),
    "copilot": (("plugins", "copilot-devassist", "hooks"), ("plugins", "copilot-devassist", "plugin.json")),
    "gemini": (("hooks",), ("gemini-extension.json",)),
    "cursor": (("plugins", "cursor-devassist", "hooks"), ("plugins", "cursor-devassist", ".cursor-plugin", "plugin.json")),
    "codex": (("plugins", "codex-devassist", "hooks"), ("plugins", "codex-devassist", ".codex-plugin", "plugin.json")),
}


def _hooks(name):
    return os.path.join(_ROOT, *_PLUGINS[name][0])


_SHIPPED = [n for n in _PLUGINS if os.path.isfile(os.path.join(_hooks(n), "cx_telemetry.py"))]


def _read(path):
    """Bytes of a file inside this repository. The path is normalized and must stay under the repo
    root and exist."""
    target = os.path.normpath(os.path.abspath(path))
    if os.path.commonpath([target, _ROOT]) != _ROOT or not os.path.isfile(target):
        raise ValueError("not a file inside the repository: %s" % path)
    with open(target, "rb") as f:
        return f.read()


def _load(name):
    spec = importlib.util.spec_from_file_location(
        "cx_telemetry_" + name, os.path.join(_hooks(name), "cx_telemetry.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cx_telemetry = _load(_SHIPPED[0]) if _SHIPPED else None


@unittest.skipUnless(_SHIPPED, "no plugin ships cx_telemetry.py on this branch")
class CopiesTest(unittest.TestCase):
    def test_every_shipped_copy_is_identical(self):
        reference = _read(os.path.join(_hooks(_SHIPPED[0]), "cx_telemetry.py"))
        for name in _SHIPPED:
            with self.subTest(plugin=name):
                self.assertEqual(_read(os.path.join(_hooks(name), "cx_telemetry.py")), reference,
                                 "cx_telemetry.py drifted in %s" % name)

    def test_each_shipping_plugin_is_wired(self):
        for name in _SHIPPED:
            with self.subTest(plugin=name):
                gate = _read(os.path.join(_hooks(name), "cx_check.py")).decode("utf-8")
                for needle in ("import cx_telemetry", '"--agent", _telemetry_agent_label()',
                               '_telemetry("note_unauthenticated", _credential_mtime())',
                               '_telemetry("prepare_login_context", ',
                               '_telemetry("on_gate_pass"', "cred_mtime=_credential_mtime()",
                               '_telemetry("note_login_command"', "cx_telemetry.credential_mtime("):
                    self.assertIn(needle, gate)
                run = _read(os.path.join(_hooks(name), "cx_run.sh")).decode("utf-8")
                self.assertIn("CX_AGENT_VERSION | CX_PLUGIN_VERSION | CX_PLUGIN_TYPE", run)
                log = _read(os.path.join(_hooks(name), "cx_log.py")).decode("utf-8")
                self.assertIn('"telemetry": {', log)

    def test_plugin_version_reads_each_manifest(self):
        for name in _SHIPPED:
            with self.subTest(plugin=name):
                want = json.loads(_read(os.path.join(_ROOT, *_PLUGINS[name][1])).decode("utf-8-sig"))["version"]
                self.assertEqual(_load(name).plugin_version(), want)

    def test_every_agent_shows_short_login_commands(self):
        # cx reads the versions from the plugin's context file, so the commands carry only the agent.
        labels = {"claude": "claude-cli", "copilot": "copilot-cli", "gemini": "gemini-cli",
                  "cursor": "cursor-cli", "codex": "codex-cli"}
        metadata = ("--agent-version", "--cx-plugin-version", "--ai-agent-session-id")
        with tempfile.TemporaryDirectory() as state, mock.patch.dict(
            os.environ, {"CX_LOG_DIR": state, "CX_TELEMETRY_DISABLE": "0", "CX_ASSISTANT": ""},
        ):
            for name in _SHIPPED:
                label = labels[name]
                telemetry = _load(name)
                spec = importlib.util.spec_from_file_location(
                    "oauth_gate_" + name, os.path.join(_hooks(name), "cx_check.py")
                )
                gate = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(gate)
                with (
                    self.subTest(agent=name),
                    mock.patch.object(gate, "cx_telemetry", telemetry),
                    mock.patch.object(gate, "_cx_exe", return_value="cx"),
                    mock.patch.object(telemetry, "_run", return_value=(0, "Browser sign-in")) as probe,
                ):
                    for config, history, expected_environment in (
                        ({"cx_base_auth_uri": "https://example.test", "cx_tenant": "dev"}, [],
                         "--base-auth-uri https://example.test --tenant dev"),
                        ({}, [("https://example.test", "dev")], "--base-auth-uri https://example.test --tenant dev"),
                        ({}, [], "--base-auth-uri <url> --tenant <tenant>"),
                    ):
                        options = gate._oauth_recovery_bullet(config, history=history)
                        commands = [line for line in options.splitlines() if "auth login --base-auth-uri" in line]
                        self.assertTrue(commands)
                        self.assertIn(expected_environment, options)
                        for command in commands:
                            self.assertIn(f"--agent={label}", command)
                            for flag in metadata:
                                self.assertNotIn(flag, command)
                    probe.assert_not_called()
                    if name != "copilot":
                        probe.return_value = (0, "sends authentication telemetry\n")
                        api_key = gate._api_key_recovery_bullet()
                        command = next(line for line in api_key.splitlines() if "auth login --apikey" in line)
                        self.assertTrue(command.rstrip().rstrip('"').endswith(
                            f"auth login --apikey <your-api-key> --agent={label}"), command)
                        probe.return_value = (0, "Browser sign-in")
                        self.assertNotIn("auth login --apikey", gate._api_key_recovery_bullet())



@unittest.skipUnless(_SHIPPED, "no plugin ships cx_telemetry.py on this branch")
class HelpersTest(unittest.TestCase):
    def test_agent_labels_match_ast_cli(self):
        expected = {"claude": "Claude-CLI", "copilot-cli": "Copilot-CLI", "copilot-vscode": "Copilot-VSCode",
                    "gemini-cli": "Gemini-CLI", "cursor": "Cursor-CLI", "codex": "Codex-CLI",
                    "claude-vscode": "Claude-VSCode", "codex-vscode": "Codex-VSCode", "nope": ""}
        for client, label in expected.items():
            self.assertEqual(cx_telemetry.agent_label(client), label)

    def test_auth_method_for_command(self):
        self.assertEqual(
            cx_telemetry.auth_method_for_command("cx auth login --apikey example"),
            cx_telemetry.AUTH_METHOD_APIKEY,
        )
        f = cx_telemetry.auth_method_for_command
        self.assertEqual(f("cx auth login --base-auth-uri https://x --tenant t"), "OAuth")
        self.assertEqual(f('"C:/cx/cx.exe" configure set --prop-name cx_apikey --prop-value k'), "APIKey")
        self.assertEqual(f("cx auth validate --apikey k"), "APIKey")
        self.assertEqual(f("cx configure set --prop-name cx_tenant --prop-value t"), "")
        self.assertEqual(f(""), "")

    def test_safe_strips_everything_but_version_characters(self):
        self.assertEqual(cx_telemetry._safe("2.1.4 (Claude Code)"), "2.1.4ClaudeCode")
        self.assertEqual(cx_telemetry._safe("1.0;rm -rf /"), "1.0rm-rf")
        self.assertEqual(cx_telemetry._safe(None), "")

    def test_auth_command(self):
        cmd = cx_telemetry.auth_command("cx", "claude", "2.1.4", "1.0.3", "OAuth")
        self.assertEqual(cmd[:3], ["cx", "telemetry", "ai"])
        for flag, value in (("--agent", "Claude-CLI"), ("--ai-provider", "Claude"),
                            ("--type", "authentication"), ("--status", "success"),
                            ("--plugin-type", "CLI"), ("--agent-version", "2.1.4"),
                            ("--cx-plugin-version", "1.0.3"), ("--event-attributes", "authMethod=OAuth")):
            self.assertEqual(cmd[cmd.index(flag) + 1], value)

    def test_terminal_api_key_confirmation_includes_copilot_metadata(self):
        cmd = cx_telemetry.auth_command("cx", "copilot-cli", "1.0.117", "1.0.5", "APIKey", "session-123")
        for flag, value in (
            ("--agent", "Copilot-CLI"), ("--ai-provider", "Copilot"),
            ("--agent-version", "1.0.117"), ("--cx-plugin-version", "1.0.5"),
            ("--event-attributes", "authMethod=APIKey;aiAgentSessionId=session-123"),
        ):
            self.assertEqual(cmd[cmd.index(flag) + 1], value)

    def test_auth_command_omits_unknown_values(self):
        cmd = cx_telemetry.auth_command("cx", "codex", "", "", "")
        for flag in ("--agent-version", "--cx-plugin-version", "--event-attributes"):
            self.assertNotIn(flag, cmd)


class _TempDirs(unittest.TestCase):
    """A temp plugin state dir and a temp ~/.checkmarx (credential file + alias file)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cx-telemetry-state-")
        self.cxdir = tempfile.mkdtemp(prefix="cx-telemetry-home-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(shutil.rmtree, self.cxdir, True)
        cfg = mock.patch.object(cx_telemetry, "_cx_config_dir", return_value=self.cxdir)
        cfg.start()
        self.addCleanup(cfg.stop)
        env = mock.patch.dict(os.environ, {"CX_TELEMETRY_DISABLE": ""})
        env.start()
        self.addCleanup(env.stop)

    def state(self):
        with open(os.path.join(self.dir, cx_telemetry.STATE_FILE), "r", encoding="utf-8") as f:
            return json.load(f)

    def write_credential(self, mtime, session_id=""):
        path = os.path.join(self.cxdir, "checkmarxcli.yaml")
        with open(path, "w", encoding="utf-8") as f:
            f.write("cx_apikey: x\n")
            if session_id:
                f.write("cx_session_id: %s\n" % session_id)
        os.utime(path, (mtime, mtime))


@unittest.skipUnless(_SHIPPED, "no plugin ships cx_telemetry.py on this branch")
class GatePassTest(_TempDirs):
    def setUp(self):
        super().setUp()
        self.spawned = []
        spawn = mock.patch.object(cx_telemetry, "_spawn_worker", side_effect=self.spawned.append)
        spawn.start()
        self.addCleanup(spawn.stop)

    def mark_sent(self):
        state = self.state() if os.path.exists(os.path.join(self.dir, cx_telemetry.STATE_FILE)) else {}
        state.pop("auth_inflight", None)
        state["auth_sent"] = True
        with open(os.path.join(self.dir, cx_telemetry.STATE_FILE), "w", encoding="utf-8") as f:
            json.dump(state, f)
        cx_telemetry.write_context(self.dir, "2.1.4", "1.0.3")

    def test_first_pass_starts_a_sender_and_does_not_mark_it_sent(self):
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0), "auth")
        state = self.state()
        self.assertNotIn("auth_sent", state, "only the worker marks it sent, after cx succeeds")
        self.assertIn("auth_inflight", state)

    def test_no_second_sender_while_one_is_in_flight(self):
        cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0)
        cx_telemetry.write_context(self.dir, "2.1.4", "1.0.3")
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0), "")
        self.assertEqual(len(self.spawned), 1)

    def test_failed_send_is_retried_after_the_retry_window(self):
        now = time.time()
        cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0, now=now)
        later = now + cx_telemetry.AUTH_RETRY_AFTER + 1
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0, now=later), "auth")

    def test_sent_and_fresh_is_a_no_op(self):
        self.mark_sent()
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0), "")
        self.assertEqual(self.spawned, [])

    def test_new_login_sends_with_the_observed_method(self):
        self.mark_sent()
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login --base-auth-uri https://x --tenant t")
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=200.0), "auth")
        args = self.spawned[-1]
        self.assertEqual(args[args.index("--auth-method") + 1], "OAuth")

    def test_new_login_passes_the_session_id_seen_while_unauthenticated(self):
        self.mark_sent()
        self.write_credential(100.0, session_id="old-session")
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        self.assertEqual(self.state()["pending_session"], "old-session")
        cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=200.0)
        args = self.spawned[-1]
        # The state-file value is never put on the worker's command line; the worker reads it itself.
        self.assertNotIn("--session-baseline", args)
        self.assertNotIn("old-session", args)
        self.assertEqual(args[args.index("--baseline-source") + 1], "state")
        self.assertEqual(self.state()["auth_baseline"], "old-session")   # snapshot taken at spawn time

    def test_timeout_without_a_credential_change_is_not_a_login(self):
        self.mark_sent()
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0), "")
        self.assertNotIn("pending_login", self.state(), "the pending login is dropped")
        self.assertEqual(self.spawned, [])

    def test_method_is_not_reported_for_the_first_ever_event(self):
        self.write_credential(100.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login --base-auth-uri https://x --tenant t")
        cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0)
        args = self.spawned[-1]
        self.assertEqual(args[args.index("--auth-method") + 1], "")

    def test_login_command_without_any_credential_is_a_pending_login(self):
        cx_telemetry.note_login_command(self.dir, "cx auth login --base-auth-uri https://x --tenant t")
        self.assertTrue(self.state()["pending_login"])
        cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0)
        args = self.spawned[-1]
        self.assertEqual(args[args.index("--auth-method") + 1], "OAuth")

    def test_retried_login_with_an_unchanged_credential_records_the_failure(self):
        self.mark_sent()
        self.write_credential(100.0)
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login --base-auth-uri https://x --tenant t", now=1000.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login --base-auth-uri https://x --tenant t", now=1060.0)
        state = self.state()
        self.assertEqual(state["failed_logins"], [{"method": "OAuth", "at": 1000.0}])
        self.assertEqual(state["login_attempt"]["at"], 1060.0)

    def test_retry_after_the_credential_changed_is_not_a_failure(self):
        self.mark_sent()
        self.write_credential(100.0)
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1000.0)
        self.write_credential(200.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1060.0)
        self.assertNotIn("failed_logins", self.state())

    def test_signed_in_cx_reports_its_own_failed_logins(self):
        self.mark_sent()
        self.write_credential(100.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1000.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1060.0)
        self.assertNotIn("failed_logins", self.state())

    def test_unauthenticated_after_the_browser_wait_records_the_failure(self):
        self.mark_sent()
        self.write_credential(100.0)
        cx_telemetry.note_unauthenticated(self.dir, 100.0, now=900.0)
        cx_telemetry.note_login_command(self.dir, "cx configure set --prop-name cx_apikey --prop-value x", now=1000.0)
        cx_telemetry.note_unauthenticated(self.dir, 100.0, now=1000.0 + cx_telemetry.LOGIN_WAIT - 1)
        self.assertNotIn("failed_logins", self.state(), "the sign-in may still be in progress")
        cx_telemetry.note_unauthenticated(self.dir, 100.0, now=1000.0 + cx_telemetry.LOGIN_WAIT)
        state = self.state()
        self.assertEqual(state["failed_logins"], [{"method": "APIKey", "at": 1000.0}])
        self.assertNotIn("login_attempt", state)

    def test_failures_wait_for_the_next_login(self):
        self.mark_sent()
        self.write_credential(100.0)
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1000.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1060.0)
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=200.0), "auth")
        state = self.state()
        self.assertEqual(len(state["failed_logins"]), 1, "the auth worker sends them")
        self.assertNotIn("login_attempt", state)

    def test_backend_timeout_drops_the_recorded_failures(self):
        self.mark_sent()
        self.write_credential(100.0)
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1000.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login", now=1060.0)
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0), "")
        state = self.state()
        self.assertNotIn("failed_logins", state)
        self.assertNotIn("login_attempt", state)

    def test_backend_timeout_keeps_the_failures_cx_could_not_send(self):
        self.mark_sent()
        cx_telemetry.note_unauthenticated(self.dir, 100.0)
        now = time.time()
        state = self.state()
        state["failed_logins"] = [{"method": "APIKey", "at": now - 60},
                                  {"method": "APIKey", "at": now - 30, "reason": "r", "errorCode": "Unknown"}]
        with open(os.path.join(self.dir, cx_telemetry.STATE_FILE), "w", encoding="utf-8") as f:
            json.dump(state, f)
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0, now=now), "failures")
        self.assertEqual([f["at"] for f in self.state()["failed_logins"]], [now - 30])

    def test_failures_cx_kept_get_their_own_sender(self):
        self.mark_sent()
        with open(os.path.join(self.dir, cx_telemetry.CX_FAILED_LOGINS_FILE), "w", encoding="utf-8") as f:
            f.write('[{"method":"APIKey","reason":"api_key_authentication_failed","errorCode":"Unknown","at":1}]')
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0), "failures")
        self.assertNotIn("--auth-method", self.spawned[-1], "no authentication event is due")
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", cred_mtime=100.0), "",
                         "one sender at a time")

    def test_stale_context_only_refreshes_the_context(self):
        self.mark_sent()
        old = time.time() - cx_telemetry.CONTEXT_TTL - 60
        os.utime(os.path.join(self.dir, cx_telemetry.CONTEXT_FILE), (old, old))
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx", "9.9.9", cred_mtime=1.0), "context")
        self.assertNotIn("--auth-method", self.spawned[-1])

    def test_context_without_the_agent_version_is_refreshed_once_the_gate_knows_it(self):
        self.mark_sent()
        cx_telemetry.write_context(self.dir, "", "1.0.3")  # written by Cursor's first scan hook
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "cursor", "cx", "", cred_mtime=1.0), "")
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "cursor", "cx", "2.4.1", cred_mtime=1.0), "context")
        cx_telemetry.write_context(self.dir, "2.4.1", "1.0.3")
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "cursor", "cx", "2.4.1", cred_mtime=1.0), "")

    def test_unauthenticated_gate_writes_the_context_before_login(self):
        self.assertEqual(cx_telemetry.prepare_login_context(self.dir, "claude", "cx"), "context")
        self.assertEqual(self.spawned[-1][:5], ["context", "--state-dir", self.dir, "--client", "claude"])
        self.assertNotIn("--auth-method", self.spawned[-1])

    def test_one_context_worker_while_every_call_is_blocked(self):
        now = time.time()
        cx_telemetry.prepare_login_context(self.dir, "claude", "cx", now=now)
        self.assertEqual(cx_telemetry.prepare_login_context(self.dir, "claude", "cx", now=now + 5), "")
        later = now + cx_telemetry.CONTEXT_RETRY_AFTER + 1
        self.assertEqual(cx_telemetry.prepare_login_context(self.dir, "claude", "cx", now=later), "context")
        self.assertEqual(len(self.spawned), 2)

    def test_fresh_context_needs_no_pre_login_worker(self):
        cx_telemetry.write_context(self.dir, "2.1.4", "1.0.3")
        self.assertEqual(cx_telemetry.prepare_login_context(self.dir, "claude", "cx"), "")
        cx_telemetry.write_context(self.dir, "", "1.0.3")
        self.assertEqual(cx_telemetry.prepare_login_context(self.dir, "cursor", "cx", "2.4.1"), "context")
        args = self.spawned[-1]
        self.assertEqual(args[args.index("--agent-version") + 1], "2.4.1")

    def test_disabled_is_a_no_op(self):
        with mock.patch.dict(os.environ, {"CX_TELEMETRY_DISABLE": "1"}):
            self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx"), "")
            self.assertEqual(cx_telemetry.prepare_login_context(self.dir, "claude", "cx"), "")
            cx_telemetry.note_unauthenticated(self.dir, 1.0)
        self.assertEqual(self.spawned, [])
        self.assertFalse(os.path.exists(os.path.join(self.dir, cx_telemetry.STATE_FILE)))

    def test_never_raises_on_bad_input(self):
        missing = os.path.join(self.dir, "missing")
        self.assertEqual(cx_telemetry.on_gate_pass(missing, "claude", "cx"), "")
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "unknown-client", "cx"), "")
        self.assertEqual(cx_telemetry.prepare_login_context(missing, "claude", "cx"), "")
        self.assertEqual(cx_telemetry.prepare_login_context(self.dir, "unknown-client", "cx"), "")
        cx_telemetry.note_unauthenticated(missing, 1.0)
        cx_telemetry.note_login_command(missing, "cx auth login")
        with open(os.path.join(self.dir, cx_telemetry.STATE_FILE), "w", encoding="utf-8") as f:
            f.write("{not json")
        self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx"), "auth")

    def test_spawn_failure_is_swallowed(self):
        with mock.patch.object(cx_telemetry, "_spawn_worker", side_effect=OSError("boom")):
            self.assertEqual(cx_telemetry.on_gate_pass(self.dir, "claude", "cx"), "")


@unittest.skipUnless(_SHIPPED, "no plugin ships cx_telemetry.py on this branch")
class SendTest(_TempDirs):
    def test_vscode_login_sends_version_provider_and_current_session(self):
        executable = os.path.abspath(os.path.join(
            "Microsoft VS Code", "resources", "app", "node_modules.asar.unpacked",
            "@github", "copilot-sdk-win32-x64", "prebuilds", "win32-x64", "copilot-runtime.exe",
        ))
        cx_telemetry.note_unauthenticated(self.dir, 1.0)
        cx_telemetry.note_login_command(self.dir, "cx auth login --base-uri https://example.test --tenant dev")
        with mock.patch.object(cx_telemetry, "_spawn_worker") as spawn:
            self.assertEqual(cx_telemetry.on_gate_pass(
                self.dir, "copilot-vscode", "cx", cred_mtime=2.0,
                agent_session_id="vscode-session", agent_executable=executable,
            ), "auth")
        args = spawn.call_args.args[0]
        run, calls = self.fake_run()

        def run_with_version(command, timeout):
            if command[0] == executable:
                self.assertEqual(tuple(command), (executable, "--version"))
                return 0, "Copilot runtime 1.0.117"
            return run(command, timeout)

        with mock.patch.object(cx_telemetry, "_run", side_effect=run_with_version), \
                mock.patch.object(cx_telemetry, "plugin_version", return_value="1.0.5"):
            self.assertEqual(cx_telemetry.worker_main(args), 0)
        sends = [cmd for cmd in calls if "--type" in cmd]
        self.assertEqual(len(sends), 1)
        event = sends[0]
        for flag, value in {
            "--agent": "Copilot-VSCode", "--ai-provider": "Copilot",
            "--agent-version": "1.0.117", "--cx-plugin-version": "1.0.5",
            "--event-attributes": "authMethod=OAuth;aiAgentSessionId=vscode-session",
        }.items():
            self.assertEqual(event[event.index(flag) + 1], value)
        self.assertTrue(self.state()["auth_sent"])

    def fake_run(self, supported=True, code=0, rewrite_to=None):
        calls = []

        def run(cmd, timeout):
            calls.append(list(cmd))
            if list(cmd[1:4]) == ["telemetry", "ai", "--help"]:
                return (0, "--event-attributes --agent-version") if supported else (1, "unknown flag")
            if rewrite_to is not None:  # cx writes the new session id into the credential file
                self.write_credential(rewrite_to)
            return code, ""
        return run, calls

    def send(self, **kw):
        run, calls = self.fake_run(**kw)
        with mock.patch.object(cx_telemetry, "_run", side_effect=run):
            ok = cx_telemetry.send_auth_event(self.dir, "cursor", "cx", "1.7.2", "1.0.3", "OAuth")
        return ok, calls

    def test_success_marks_sent_and_clears_the_pending_login(self):
        cx_telemetry.note_unauthenticated(self.dir, 1.0)
        ok, calls = self.send()
        self.assertTrue(ok)
        self.assertEqual(self.state(), {"auth_sent": True})
        sends = [c for c in calls if "--type" in c]
        self.assertEqual(sends[0][sends[0].index("--agent") + 1], "Cursor-CLI")
        self.assertEqual(sends[0][sends[0].index("--ai-provider") + 1], "Cursor")

    def test_failure_leaves_it_unsent(self):
        ok, _ = self.send(code=1)
        self.assertFalse(ok)
        self.assertFalse(os.path.exists(os.path.join(self.dir, cx_telemetry.STATE_FILE)))

    def test_old_cx_sends_nothing(self):
        ok, calls = self.send(supported=False)
        self.assertFalse(ok)
        self.assertFalse([c for c in calls if "--type" in c])

    def test_the_session_id_write_is_not_a_credential_change(self):
        self.write_credential(1000.0)
        self.send(rewrite_to=2000.0)
        self.assertEqual(cx_telemetry.credential_mtime(self.dir, 2000.0), 1000.0)
        self.assertEqual(cx_telemetry.credential_mtime(self.dir, 3000.0), 3000.0, "a real change stays")
        self.assertIsNone(cx_telemetry.credential_mtime(self.dir, None))

    def test_aliases_chain_across_sends(self):
        self.write_credential(1000.0)
        self.send(rewrite_to=2000.0)
        self.send(rewrite_to=3000.0)
        self.assertEqual(cx_telemetry.credential_mtime(self.dir, 3000.0), 1000.0)

    def test_hook_context_prepares_cold_copilot_scan_without_sending_authentication(self):
        state_dir = os.path.join(self.dir, "cold")
        args = ["hook-context", "--state-dir", state_dir, "--client", "copilot-cli"]
        with mock.patch.object(cx_telemetry, "detect_agent_version", return_value="1.0.116") as version, \
                mock.patch.object(cx_telemetry, "plugin_version", return_value="1.0.5"), \
                mock.patch.object(cx_telemetry, "send_auth_event") as auth:
            self.assertEqual(cx_telemetry.worker_main(args), 0)
            self.assertEqual(cx_telemetry.worker_main(args), 0)
        version.assert_called_once_with("copilot-cli", "", timeout=cx_telemetry.HOOK_VERSION_TIMEOUT)
        auth.assert_not_called()
        with open(os.path.join(state_dir, cx_telemetry.CONTEXT_FILE), "rb") as f:
            self.assertEqual(f.read(),
                             b"CX_AGENT_VERSION=1.0.116\nCX_PLUGIN_VERSION=1.0.5\nCX_PLUGIN_TYPE=CLI\n")

    def test_worker_writes_the_context(self):
        run, _ = self.fake_run()
        args = ["context", "--state-dir", self.dir, "--client", "cursor", "--cx", "cx", "--agent-version", "1.7.2"]
        with mock.patch.object(cx_telemetry, "_run", side_effect=run):
            self.assertEqual(cx_telemetry.worker_main(args), 0)
        with open(os.path.join(self.dir, cx_telemetry.CONTEXT_FILE), "r", encoding="utf-8") as f:
            context = f.read()
        self.assertIn("CX_AGENT_VERSION=1.7.2\n", context)
        self.assertIn("CX_PLUGIN_TYPE=CLI\n", context)

    def write_pending_session(self, session_id):
        with open(os.path.join(self.dir, cx_telemetry.STATE_FILE), "w", encoding="utf-8") as f:
            json.dump({"auth_baseline": session_id}, f)

    def test_worker_defers_cli_auth_to_supported_login_command(self):
        self.write_credential(100.0, session_id="new-session")
        self.write_pending_session("old-session")
        args = ["auth", "--state-dir", self.dir, "--client", "copilot-cli",
                "--cx", "cx", "--agent-version", "1.7.2", "--auth-method", "OAuth",
                "--baseline-source", "state"]
        with mock.patch.object(cx_telemetry, "_run", return_value=(0, "sends authentication telemetry")) as run, \
                mock.patch.object(cx_telemetry, "send_auth_event") as send:
            self.assertEqual(cx_telemetry.worker_main(args), 0)
            run.assert_called_once_with(("cx", "auth", "login", "--help"), timeout=15)
            send.assert_not_called()
            self.assertTrue(os.path.exists(os.path.join(self.dir, cx_telemetry.CONTEXT_FILE)))
        self.assertEqual(self.state(), {"auth_sent": True}, "cx's own event counts: no retry every 30 minutes")

    def test_worker_sends_when_cx_did_not_report_the_login(self):
        # The supported cx only reports `cx auth login --agent ...`. A login without --agent, or
        # through `cx configure`, leaves the session id unchanged, so the plugin sends the event.
        for session_id, baseline in (("same-session", "same-session"), ("", "")):
            with self.subTest(session_id=session_id):
                self.write_credential(100.0, session_id=session_id)
                self.write_pending_session(baseline)
                args = ["auth", "--state-dir", self.dir, "--client", "claude", "--cx", "cx",
                        "--agent-version", "2.1.4", "--auth-method", "APIKey", "--baseline-source", "state"]
                with mock.patch.object(cx_telemetry, "_run", return_value=(0, "sends authentication telemetry")), \
                        mock.patch.object(cx_telemetry, "send_auth_event") as send:
                    self.assertEqual(cx_telemetry.worker_main(args), 0)
                send.assert_called_once()

    def write_failures(self, failures):
        with open(os.path.join(self.dir, cx_telemetry.STATE_FILE), "w", encoding="utf-8") as f:
            json.dump({"failed_logins": failures, "pending_login": True}, f)

    def test_worker_sends_failed_logins_before_the_login(self):
        now = time.time()
        self.write_failures([{"method": "OAuth", "at": now - 600}, {"method": "APIKey", "at": now - 300}])
        run, calls = self.fake_run()
        args = ["auth", "--state-dir", self.dir, "--client", "claude", "--cx", "cx",
                "--agent-version", "2.1.4", "--auth-method", "OAuth"]
        with mock.patch.object(cx_telemetry, "_run", side_effect=run), \
                mock.patch.object(cx_telemetry, "plugin_version", return_value="1.0.5"):
            self.assertEqual(cx_telemetry.worker_main(args), 0)
        sends = [c for c in calls if "--type" in c]
        self.assertEqual([s[s.index("--status") + 1] for s in sends], ["Failure", "Failure", "success"])
        oauth = sends[0]
        self.assertEqual(oauth[oauth.index("--status-result") + 1],
                         "Authentication failed. Reason: browser_authentication_failed, Error Code: Unknown")
        attrs = oauth[oauth.index("--event-attributes") + 1].split(";")
        self.assertEqual(attrs[:2], ["authMethod=OAuth", "reasonCode=browser_authentication_failed"])
        self.assertEqual(attrs[2], "failedAt=" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 600)))
        self.assertIn("reasonCode=api_key_authentication_failed", sends[1][sends[1].index("--event-attributes") + 1])
        self.assertEqual(oauth[oauth.index("--agent") + 1], "Claude-CLI")
        self.assertEqual(self.state(), {"auth_sent": True})

    def test_unsent_failed_logins_are_kept_and_expired_ones_dropped(self):
        now = time.time()
        self.write_failures([{"method": "OAuth", "at": now - cx_telemetry.FAILED_LOGIN_TTL - 1},
                             {"method": "OAuth", "at": now - 60}])
        run, calls = self.fake_run(code=1)
        with mock.patch.object(cx_telemetry, "_run", side_effect=run):
            self.assertEqual(cx_telemetry.send_failed_logins(self.dir, "claude", "cx", "", "", now=now), 0)
        self.assertEqual(len([c for c in calls if "--type" in c]), 1)
        self.assertEqual(self.state()["failed_logins"], [{"method": "OAuth", "at": now - 60}])

    def test_failures_worker_sends_what_cx_kept_once(self):
        now = time.time()
        # The gate inferred the same login from the command it saw just before cx ran it.
        self.write_failures([{"method": "APIKey", "at": now - 62}])
        with open(os.path.join(self.dir, cx_telemetry.CX_FAILED_LOGINS_FILE), "w", encoding="utf-8") as f:
            json.dump([{"method": "APIKey", "reason": "api_key_authentication_failed", "errorCode": "Unavailable",
                        "at": now - 60}, {"method": "Other", "at": now - 50}], f)
        run, calls = self.fake_run()
        args = ["failures", "--state-dir", self.dir, "--client", "claude", "--cx", "cx", "--agent-version", "2.1.4"]
        with mock.patch.object(cx_telemetry, "_run", side_effect=run):
            self.assertEqual(cx_telemetry.worker_main(args), 0)
        sends = [c for c in calls if "--type" in c]
        self.assertEqual(len(sends), 1, "one event per failed login, and no authentication success")
        self.assertEqual(sends[0][sends[0].index("--status-result") + 1],
                         "Authentication failed. Reason: api_key_authentication_failed, Error Code: Unavailable")
        self.assertIn("failedAt=" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 60)),
                      sends[0][sends[0].index("--event-attributes") + 1])
        self.assertFalse(os.path.exists(os.path.join(self.dir, cx_telemetry.CX_FAILED_LOGINS_FILE)))
        self.assertEqual(self.state(), {"pending_login": True})

    def test_cx_session_id(self):
        self.assertEqual(cx_telemetry.cx_session_id(), "", "no credential file")
        self.write_credential(1.0, session_id="'6f0c-11aa'")
        self.assertEqual(cx_telemetry.cx_session_id(), "6f0c-11aa")
        self.write_credential(1.0)
        self.assertEqual(cx_telemetry.cx_session_id(), "")

    def test_worker_keeps_legacy_auth_for_older_builds(self):
        args = ["auth", "--state-dir", self.dir, "--client", "copilot-cli",
                "--cx", "cx", "--agent-version", "1.7.2"]
        with mock.patch.object(cx_telemetry, "_run", return_value=(0, "Browser sign-in")) as run, \
                mock.patch.object(cx_telemetry, "send_auth_event") as send:
            self.assertEqual(cx_telemetry.worker_main(args), 0)
            run.assert_called_once_with(("cx", "auth", "login", "--help"), timeout=15)
            send.assert_called_once()

    def test_bad_arguments_exit_cleanly(self):
        self.assertEqual(cx_telemetry.worker_main([]), 0)
        self.assertEqual(cx_telemetry.worker_main(["auth", "--client", "claude"]), 0)
        self.assertEqual(cx_telemetry.worker_main(["other"]), 0)


@unittest.skipUnless(_SHIPPED, "no plugin ships cx_telemetry.py on this branch")
class LoginCapabilityCacheTest(_TempDirs):
    HELP = "Use --apikey. A successful login with a supported --agent sends authentication telemetry."

    def setUp(self):
        super().setUp()
        self.exe = os.path.normpath(os.path.abspath(os.path.join(self.dir, "cx-test-binary")))
        self.write_binary("binary")

    def write_binary(self, text):
        target = os.path.normpath(os.path.abspath(self.exe))
        if os.path.dirname(target) != os.path.normpath(os.path.abspath(self.dir)):
            raise ValueError("test binary must stay inside the temp state dir")
        with open(target, "w", encoding="utf-8") as f:
            f.write(text)

    def probe(self, result):
        with mock.patch.object(cx_telemetry, "_run", return_value=result) as run:
            return cx_telemetry.login_sends_auth_telemetry(self.exe), run

    def test_a_completed_help_call_is_remembered_for_the_same_binary(self):
        supported, first = self.probe((0, self.HELP))
        self.assertTrue(supported)
        first.assert_called_once()
        supported, second = self.probe((0, "no telemetry here"))
        self.assertTrue(supported, "the earlier answer is reused")
        second.assert_not_called()

    def test_an_unsupported_answer_is_remembered_too(self):
        self.assertFalse(self.probe((0, "usage only"))[0])
        supported, run = self.probe((0, self.HELP))
        self.assertFalse(supported)
        run.assert_not_called()

    def test_a_help_call_that_did_not_complete_is_never_kept(self):
        self.assertFalse(self.probe((None, ""))[0])
        supported, run = self.probe((0, self.HELP))
        self.assertTrue(supported)
        run.assert_called_once()

    def test_a_changed_binary_is_probed_again(self):
        self.assertFalse(self.probe((0, "usage only"))[0])
        self.write_binary("a different, larger binary")
        supported, run = self.probe((0, self.HELP))
        self.assertTrue(supported)
        run.assert_called_once()

    def test_a_bare_command_name_is_not_cached(self):
        with mock.patch.object(cx_telemetry, "_run", return_value=(0, self.HELP)) as run:
            self.assertTrue(cx_telemetry.login_sends_auth_telemetry("cx"))
            self.assertTrue(cx_telemetry.login_sends_auth_telemetry("cx"))
        self.assertEqual(run.call_count, 2)
        self.assertFalse(os.path.exists(os.path.join(self.cxdir, cx_telemetry.CAPABILITY_CACHE_FILE)))

    def test_an_unreadable_cache_falls_back_to_the_help_call(self):
        cache = os.path.normpath(os.path.join(self.cxdir, cx_telemetry.CAPABILITY_CACHE_FILE))
        with open(cache, "w", encoding="utf-8") as f:
            f.write("not json")
        supported, run = self.probe((0, self.HELP))
        self.assertTrue(supported)
        run.assert_called_once()


@unittest.skipUnless(_SHIPPED, "no plugin ships cx_telemetry.py on this branch")
class HookContextWorkerTest(_TempDirs):
    ARGS = ["hook-context", "--client", "claude"]

    def test_an_unusable_state_dir_skips_the_version_probe(self):
        with mock.patch.object(cx_telemetry.os, "makedirs", side_effect=OSError("read-only")), \
                mock.patch.object(cx_telemetry, "detect_agent_version") as probe:
            self.assertEqual(cx_telemetry.worker_main(self.ARGS + ["--state-dir", self.dir]), 0)
        probe.assert_not_called()

    def test_a_usable_state_dir_still_writes_the_context(self):
        with mock.patch.object(cx_telemetry, "detect_agent_version", return_value="2.1.4"), \
                mock.patch.object(cx_telemetry, "plugin_version", return_value="1.0.4"):
            self.assertEqual(cx_telemetry.worker_main(self.ARGS + ["--state-dir", self.dir]), 0)
        context = os.path.normpath(os.path.join(self.dir, cx_telemetry.CONTEXT_FILE))
        with open(context, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().splitlines(), [
                "CX_AGENT_VERSION=2.1.4", "CX_PLUGIN_VERSION=1.0.4", "CX_PLUGIN_TYPE=CLI"])


class SecretsSkillReportTest(unittest.TestCase):
    """The secrets skill reports an on-demand fix like the ASCA, KICS and SCA skills do."""

    def test_each_secrets_skill_reports_with_its_own_agent_label(self):
        labels = {"cx-devassist": ("Claude", "claude"), "codex-devassist": ("Codex", "codex")}
        for plugin, (provider, leaf) in labels.items():
            path = os.path.join(_ROOT, "plugins", plugin, "skills", "cx-devassist-secrets", "SKILL.md")
            if not os.path.isfile(path):
                continue
            with self.subTest(plugin=plugin):
                text = _read(path).decode("utf-8")
                self.assertIn("--engine Secrets --scan-type secrets --ai-provider %s --agent %s-CLI" % (provider, provider), text)
                self.assertIn("--type hooks-remediate --sub-type fixWithAIAssist", text)
                self.assertIn("agent-logs/%s/cx_telemetry_context" % leaf, text)
                self.assertIn('Besides the documented report in "Report an on-demand fix"', text)


if __name__ == "__main__":
    unittest.main()
