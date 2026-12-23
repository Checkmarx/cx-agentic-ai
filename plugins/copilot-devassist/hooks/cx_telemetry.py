"""cx_telemetry — Dev Assist analytics events sent from the readiness gate (cx_check.py).

The scan and remediation events are sent by `cx hooks` itself (ast-cli). This module covers what only
the plugin can see:

  * the AUTHENTICATION event — sent once on the first authenticated gate pass, and again each time the
    gate goes from unauthenticated back to authenticated (a new login). `cx telemetry ai --type
    authentication --status success` is also what creates the session id the later scan and
    remediation events carry, so this event must be sent for those to join up.
  * the plugin CONTEXT file — agent version, plugin version and plugin type, which hooks/cx_run.sh
    exports as CX_AGENT_VERSION / CX_PLUGIN_VERSION / CX_PLUGIN_TYPE so `cx hooks` can add them to its
    own events. `cx auth login --agent ...` reads the same file when it has no version flags, so the
    gate writes it as soon as it sees cx unauthenticated, before the developer signs in.

A new login is detected as: the gate saw cx unauthenticated, and on a later authenticated pass the
credential file (~/.checkmarx/checkmarxcli.yaml) has changed since then. API-key logins happen in the
developer's own terminal, out of the gate's sight, so this is the one signal both login kinds share.
Requiring the credential change means a backend timeout (which the gate cannot tell apart from
"unauthenticated") is not counted as a login.

A cx that sends its own event for `cx auth login --agent ...` writes a new cx_session_id into that file.
When the session id differs from the one recorded when cx looked unauthenticated, the worker marks
the event sent without sending a second one. Logins cx did not report (no --agent, `cx configure`)
leave the session id unchanged, and the worker sends the event itself.

A failed login is sent the same way, later. While cx is unauthenticated it has no token to post with,
so the gate remembers each observed login command and calls it failed when the credential is still
unchanged and either the next login command arrives or the gate still finds cx unauthenticated once
cx's browser wait (LOGIN_WAIT) is over. The failures are sent, oldest first and with their original
time in eventAttributes.failedAt, by the worker that sends the next authentication event. Failures
are recorded only while the gate knows cx is unauthenticated: a signed-in cx reports its own.

A `cx auth login --agent ...` that fails and cannot send its own event (a signed-out cx has no token)
writes the failure to cx_failed_logins.json in this state directory instead. That covers the API-key
login the developer runs in their own terminal, which the gate never sees. The next gate pass sends
those failures too, with cx's reason and error code; a failure the gate also inferred for the same
login is sent once.

Sending the authentication event makes cx write the new session id into that same file. The worker
records the file's mtime before and after its own send (cx_telemetry_cred.json, shared by every
plugin), and credential_mtime() maps the "after" value back to "before", so the gate's credential
checks (scanner cache key, fresh-login window, login history) never mistake that write for a login.

The capability check and authentication telemetry POST run in a detached worker. Copilot CLI can
also prepare the context synchronously before its first scan, using a bounded local version probe.
Errors go to a module logger with only a NullHandler, keeping hook output clear.

This file is IDENTICAL in every plugin (cx-devassist, copilot-devassist, cursor-devassist,
codex-devassist, and the Gemini extension's root hooks/); tests/test_cx_telemetry.py enforces that.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time

_LOG = logging.getLogger("cx_telemetry")
_LOG.addHandler(logging.NullHandler())
_LOG.propagate = False

STATE_FILE = "cx_telemetry_state.json"
CONTEXT_FILE = "cx_telemetry_context"
CX_FAILED_LOGINS_FILE = "cx_failed_logins.json"  # written by cx, see the module docstring
CONTEXT_TTL = 24 * 60 * 60  # refresh the agent/plugin versions once a day
HOOK_VERSION_TIMEOUT = 3  # bound the local version probe on a cold scan
CONTEXT_RETRY_AFTER = 60  # space out pre-login context writes while every tool call is blocked
_CLOCK_SKEW = 5 * 60
# An authentication send that has not reported success within this window is retried. It also spaces
# out retries when the installed cx cannot send (too old), instead of a worker on every gate pass.
AUTH_RETRY_AFTER = 30 * 60
CRED_ALIAS_FILE = "cx_telemetry_cred.json"
CAPABILITY_CACHE_FILE = "cx_login_capability.json"
_MAX_CRED_ALIASES = 5
PLUGIN_TYPE = "CLI"

# Auth-method labels from the analytics design (eventAttributes.authMethod). Labels, not credentials.
AUTH_METHOD_OAUTH = "OAuth"
AUTH_METHOD_APIKEY = os.environ.get("CX_TELEMETRY_AUTH_METHOD_APIKEY_LABEL", "APIKey")
AUTH_STATUS_RESULT = "Authentication successful."
AUTH_FAILURE_STATUS = "Failure"
# Reason codes cx's own `cx auth login --agent ...` failure events use. A failure the gate inferred has
# no error to name, so its error code is Unknown.
_LOGIN_FAILURE_REASONS = {
    AUTH_METHOD_OAUTH: "browser_authentication_failed",
    AUTH_METHOD_APIKEY: "api_key_authentication_failed",
}
LOGIN_WAIT = 5 * 60  # cx waits about this long for the developer to finish a browser sign-in
FAILED_LOGIN_TTL = 7 * 24 * 60 * 60
_MAX_FAILED_LOGINS = 3

# Client key -> (telemetry agent label, command printing the agent's version or None). The labels match
# what ast-cli's hostenv.TelemetryAgent sends for the scan/remediation events ("<Agent>-CLI", and
# "Copilot-VSCode" / "Claude-VSCode" / "Codex-VSCode" inside VS Code), so all of a developer's events
# share one agent value.
_CLIENTS = {
    "claude": ("Claude-CLI", ("claude", "--version")),
    "claude-vscode": ("Claude-VSCode", ("claude", "--version")),
    "copilot-cli": ("Copilot-CLI", ("copilot", "--version")),
    "copilot-vscode": ("Copilot-VSCode", None),
    "gemini-cli": ("Gemini-CLI", ("gemini", "--version")),
    "cursor": ("Cursor-CLI", None),  # the version comes from the hook payload's cursor_version
    "codex": ("Codex-CLI", ("codex", "--version")),
    "codex-vscode": ("Codex-VSCode", ("codex", "--version")),
}

# The plugin manifest, relative to this hooks/ directory. Each plugin ships exactly one of these.
_MANIFESTS = (
    ("..", "gemini-extension.json"),
    ("..", "plugin.json"),
    ("..", ".claude-plugin", "plugin.json"),
    ("..", ".cursor-plugin", "plugin.json"),
    ("..", ".codex-plugin", "plugin.json"),
)

_SAFE_VALUE_RE = re.compile(r"[^A-Za-z0-9._+\-]")
_VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?")
_AUTH_LOGIN_RE = re.compile(r"\bauth\s+login\b")
_APIKEY_RE = re.compile(r"\bconfigure\s+set\b.*\bcx_apikey\b|--apikey\b", re.IGNORECASE)
_MAX_STATE_BYTES = 4096

_WIN_CREATE_NO_WINDOW = 0x08000000
_WIN_DETACHED_PROCESS = 0x00000008
_WIN_NEW_PROCESS_GROUP = 0x00000200


# --- small helpers --------------------------------------------------------------------------------

def disabled():
    """CX_TELEMETRY_DISABLE=1 turns every gate hook below into a no-op (the test suites set it, so a
    test run never starts a worker that could send a real event)."""
    return os.environ.get("CX_TELEMETRY_DISABLE") == "1"


def agent_label(client):
    """The telemetry agent label for a client key, or "" for an unknown client."""
    entry = _CLIENTS.get(client)
    return entry[0] if entry else ""


def _safe(value, limit=64):
    """A value safe to write into the context file and to pass on a command line."""
    return _SAFE_VALUE_RE.sub("", str(value or ""))[:limit]


def _path(state_dir, name):
    """The state file `name` inside state_dir. state_dir is normalized and must be an existing
    directory; `name` is always one of this module's fixed file names."""
    base = os.path.normpath(os.path.abspath(state_dir or ""))
    if not state_dir or not os.path.isdir(base):
        raise ValueError("telemetry state directory is not an existing directory")
    if name not in (STATE_FILE, CONTEXT_FILE, CX_FAILED_LOGINS_FILE):
        raise ValueError("unexpected telemetry state file name")
    return os.path.join(base, name)


def _read_state(state_dir):
    try:
        with open(_path(state_dir, STATE_FILE), "r", encoding="utf-8") as f:
            raw = f.read(_MAX_STATE_BYTES + 1)
        if len(raw) > _MAX_STATE_BYTES:
            return {}
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_atomic(path, text):
    """Write text to path via a temporary sibling file. Both paths are normalized, the parent
    directory must exist, and the temporary file must stay inside that same directory."""
    target = os.path.normpath(os.path.abspath(path))
    parent = os.path.dirname(target)
    if not os.path.isdir(parent):
        raise ValueError("telemetry state directory does not exist")
    tmp = os.path.normpath(os.path.abspath("%s.%d.tmp" % (target, os.getpid())))
    if os.path.dirname(tmp) != parent:
        raise ValueError("temporary telemetry file escapes the state directory")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, target)


def _write_state(state_dir, state):
    _write_atomic(_path(state_dir, STATE_FILE), json.dumps(state, sort_keys=True))


def _context_is_fresh(state_dir, now=None):
    try:
        age = (now or time.time()) - os.path.getmtime(_path(state_dir, CONTEXT_FILE))
    except (OSError, ValueError):
        return False
    # A file written moments ago can carry an mtime slightly AHEAD of time.time() (filesystem
    # timestamp granularity, clock adjustments), so allow a small negative age.
    return -_CLOCK_SKEW < age < CONTEXT_TTL


def _context_lacks_version(state_dir, agent_version):
    """True when the gate knows the agent version but the context file has none: a scan hook wrote it
    first and Cursor's version is only in the gate's hook payload."""
    if not _safe(agent_version):
        return False
    try:
        with open(_path(state_dir, CONTEXT_FILE), "r", encoding="utf-8") as f:
            lines = f.read(_MAX_STATE_BYTES).splitlines()
    except (OSError, ValueError):
        return False
    return "CX_AGENT_VERSION=" in lines


def _cx_config_dir():
    return os.path.normpath(os.path.join(os.path.expanduser("~"), ".checkmarx"))


def _cred_alias_path():
    """~/.checkmarx/cx_telemetry_cred.json — next to the credential file, shared by every plugin."""
    base = _cx_config_dir()
    if not os.path.isdir(base):
        raise ValueError("cx config directory does not exist")
    return os.path.join(base, CRED_ALIAS_FILE)


def _credential_file_mtime():
    try:
        return os.path.getmtime(os.path.join(_cx_config_dir(), "checkmarxcli.yaml"))
    except OSError:
        return None


_SESSION_ID_RE = re.compile(r"""(?m)^cx_session_id:[ \t]*["']?([A-Za-z0-9-]{1,128})["']?[ \t]*$""")


def cx_session_id():
    """The cx_session_id cx keeps in ~/.checkmarx/checkmarxcli.yaml, or "" when there is none."""
    try:
        with open(os.path.join(_cx_config_dir(), "checkmarxcli.yaml"), "r", encoding="utf-8") as f:
            raw = f.read(64 * 1024)
    except OSError:
        return ""
    match = _SESSION_ID_RE.search(raw)
    return match.group(1) if match else ""


def _read_cred_aliases():
    try:
        with open(_cred_alias_path(), "r", encoding="utf-8") as f:
            raw = f.read(_MAX_STATE_BYTES + 1)
        pairs = json.loads(raw) if len(raw) <= _MAX_STATE_BYTES else []
    except (OSError, ValueError):
        return []
    if not isinstance(pairs, list):
        return []
    return [p for p in pairs if isinstance(p, list) and len(p) == 2
            and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in p)]


def _record_cred_alias(before, after):
    """Remember that our own `cx telemetry ai` call moved the credential mtime from before to after."""
    pairs = [p for p in _read_cred_aliases() if p[1] != after]
    pairs.append([before, after])
    _write_atomic(_cred_alias_path(), json.dumps(pairs[-_MAX_CRED_ALIASES:]))


def credential_mtime(state_dir, mtime):
    """The credential mtime the gate should see: `mtime`, with every change made by a telemetry send
    (ours or another plugin's) undone. state_dir is unused; it keeps the gate's call shape uniform."""
    if mtime is None:
        return None
    try:
        pairs = _read_cred_aliases()
        for _ in range(len(pairs)):
            earlier = [b for b, a in pairs if a == mtime]
            if not earlier:
                break
            mtime = earlier[-1]
    except Exception as e:
        _LOG.error("credential_mtime failed: %s", type(e).__name__)
    return mtime


def auth_method_for_command(command):
    """OAuth for `cx auth login`, the API-key label for setting cx_apikey / --apikey, else ""."""
    if not command:
        return ""
    if _APIKEY_RE.search(command):
        return AUTH_METHOD_APIKEY
    if _AUTH_LOGIN_RE.search(command):
        return AUTH_METHOD_OAUTH
    return ""


# --- called by the gate (must be cheap and never raise) -------------------------------------------

def _record_failed_login(state, attempt):
    failures = [f for f in state.get("failed_logins") or [] if isinstance(f, dict)]
    failures.append({"method": attempt.get("method", ""), "at": attempt.get("at")})
    state["failed_logins"] = failures[-_MAX_FAILED_LOGINS:]


def note_unauthenticated(state_dir, cred_mtime=None, now=None):
    """The gate found cx unauthenticated. If the credential has changed by the next authenticated pass,
    that pass is a new login. cred_mtime is the gate's (alias-resolved) credential mtime right now.
    A login command older than LOGIN_WAIT that left the credential unchanged has failed."""
    if disabled():
        return
    try:
        now = now or time.time()
        state = _read_state(state_dir)
        changed = False
        if not state.get("pending_login"):
            state["pending_login"] = True
            state["pending_cred"] = cred_mtime
            state["pending_session"] = cx_session_id()
            changed = True
        attempt = state.get("login_attempt")
        if isinstance(attempt, dict) and _is_number(attempt.get("at")) and now - attempt["at"] >= LOGIN_WAIT:
            if attempt.get("cred") == cred_mtime:
                _record_failed_login(state, attempt)
            state.pop("login_attempt", None)
            changed = True
        if changed:
            _write_state(state_dir, state)
    except Exception as e:
        _LOG.error("note_unauthenticated failed: %s", type(e).__name__)


def note_login_command(state_dir, command, now=None):
    """Remember how the developer is signing in, from a login command the gate observed. While cx is
    unauthenticated, an earlier login command that left the credential unchanged has failed."""
    if disabled():
        return
    try:
        method = auth_method_for_command(command)
        if not method:
            return
        now = now or time.time()
        state = _read_state(state_dir)
        cred = credential_mtime(state_dir, _credential_file_mtime())
        if cred is None and not state.get("pending_login"):
            # No credential file at all: cx is unauthenticated even though no gate call has said so.
            state["pending_login"] = True
            state["pending_cred"] = None
            state["pending_session"] = ""
        previous = state.get("login_attempt")
        if isinstance(previous, dict) and state.get("pending_login") and previous.get("cred") == cred:
            _record_failed_login(state, previous)
        state["auth_method"] = method
        state["login_attempt"] = {"method": method, "at": now, "cred": cred}
        _write_state(state_dir, state)
    except Exception as e:
        _LOG.error("note_login_command failed: %s", type(e).__name__)


def prepare_login_context(state_dir, client, cx_exe="", agent_version="", now=None):
    """The gate found cx unauthenticated. Writes the context file before the developer signs in:
    the API-key login runs in the developer's own terminal without version flags, and cx reads the
    versions from this file. Returns "context" when a worker was started, else ""."""
    if disabled():
        return ""
    try:
        if not state_dir or client not in _CLIENTS:
            return ""
        if _context_is_fresh(state_dir, now) and not _context_lacks_version(state_dir, agent_version):
            return ""
        now = now or time.time()
        state = _read_state(state_dir)
        started = state.get("context_inflight")
        # Every blocked tool call reaches here until the developer signs in; one worker is enough.
        if _is_number(started) and 0 <= now - started < CONTEXT_RETRY_AFTER:
            return ""
        state["context_inflight"] = now
        _write_state(state_dir, state)
        _spawn_worker(["context", "--state-dir", state_dir, "--client", client, "--cx", cx_exe or "cx",
                       "--agent-version", _safe(agent_version)])
        return "context"
    except Exception as e:
        _LOG.error("prepare_login_context failed: %s", type(e).__name__)
        return ""


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def on_gate_pass(state_dir, client, cx_exe, agent_version="", cred_mtime=None, now=None,
                 agent_session_id="", agent_executable=""):
    """The gate passed (authenticated, scanner ready). Starts the detached worker when the
    authentication event is due, failed logins wait to be sent, or the context file is stale;
    otherwise costs one read and two stats. cred_mtime is the gate's (alias-resolved) credential
    mtime. Returns the worker mode started ("auth", "failures", "context") or "" — for tests and
    logging."""
    if disabled():
        return ""
    try:
        if not state_dir or client not in _CLIENTS:
            return ""
        now = now or time.time()
        state = _read_state(state_dir)
        changed = False
        login = False
        if "login_attempt" in state:
            state.pop("login_attempt")  # authenticated: whatever that login command did is settled
            changed = True
        if state.get("pending_login"):
            if cred_mtime != state.get("pending_cred"):
                login = True  # the credential changed since cx looked unauthenticated: a new login
            else:
                # Same credential as when cx looked unauthenticated: the backend was slow or
                # unreachable, which the gate cannot tell apart from "unauthenticated". Not a login,
                # and cx was signed in all along, so it reported any failed login itself. The
                # failures cx could not send (they carry its reason) still go out.
                for key in ("pending_login", "pending_cred", "pending_session"):
                    state.pop(key, None)
                kept = [f for f in _failed_logins(state, now) if "reason" in f]
                if kept:
                    state["failed_logins"] = kept
                else:
                    state.pop("failed_logins", None)
                changed = True
        auth_due = login or not state.get("auth_sent")
        inflight = state.get("auth_inflight")
        auth_busy = _is_number(inflight) and 0 <= now - inflight < AUTH_RETRY_AFTER
        if auth_due and auth_busy:
            auth_due = False  # a worker is sending now, or one failed recently: retry later
        # The authentication worker sends failed logins first; without one, they get their own worker.
        failures_due = not auth_due and not auth_busy and _failures_pending(state_dir, state, now)
        if not auth_due and not failures_due and _context_is_fresh(state_dir, now) \
                and not _context_lacks_version(state_dir, agent_version):
            if changed:
                _write_state(state_dir, state)
            return ""
        args = ["--state-dir", state_dir, "--client", client, "--cx", cx_exe or "cx",
                "--agent-version", _safe(agent_version)]
        if client == "copilot-vscode" and agent_executable:
            args += ["--agent-executable", agent_executable]
        if auth_due:
            # Nothing read from the state file is put on the worker's command line: the method is
            # mapped to one of the two known labels, and the worker reads the session baseline from
            # the state file itself (--baseline-source state) instead of receiving it as an argument.
            recorded_method = state.get("auth_method") if login else ""
            method = AUTH_METHOD_OAUTH if recorded_method == AUTH_METHOD_OAUTH \
                else AUTH_METHOD_APIKEY if recorded_method == AUTH_METHOD_APIKEY else ""
            args += ["--auth-method", method]
            if login:
                args += ["--baseline-source", "state"]
            if client == "copilot-vscode" and agent_session_id and _safe(agent_session_id, 128) == agent_session_id:
                args += ["--agent-session-id", agent_session_id]
            # Recorded BEFORE spawning so concurrent gate passes do not each start a sender. The
            # worker marks the event sent only after cx reports success; otherwise it is retried
            # after AUTH_RETRY_AFTER.
            state["auth_inflight"] = now
            # Snapshot of the session id at spawn time; the worker reads it from the state file, so a
            # later change to pending_session cannot alter what this worker compares against.
            state["auth_baseline"] = state.get("pending_session") if login else ""
            changed = True
        elif failures_due:
            state["failures_inflight"] = now
            changed = True
        if changed:
            _write_state(state_dir, state)
        mode = "auth" if auth_due else "failures" if failures_due else "context"
        _spawn_worker([mode] + args)
        return mode
    except Exception as e:
        _LOG.error("on_gate_pass failed: %s", type(e).__name__)
        return ""


_WORKER_MODES = frozenset({"context", "auth", "failures"})
_MAX_WORKER_ARG_LEN = 1024


def _worker_args_ok(args):
    """The worker is launched with argv built partly from state files and cx output. Allow only a known
    mode first and plain strings after it (no control characters, bounded length) so a tampered state
    file cannot smuggle anything unexpected into the child's command line."""
    if not args or args[0] not in _WORKER_MODES:
        return False
    return all(isinstance(a, str) and len(a) <= _MAX_WORKER_ARG_LEN
               and not any(ord(c) < 32 or ord(c) == 127 for c in a) for a in args)


def _spawn_worker(args):
    args = list(args)
    if not _worker_args_ok(args):
        _LOG.error("refusing to spawn telemetry worker with unexpected arguments")
        return
    kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
              "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name == "nt":
        kwargs["creationflags"] = _WIN_DETACHED_PROCESS | _WIN_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen([sys.executable, os.path.abspath(__file__)] + list(args), **kwargs)


# --- the detached worker ---------------------------------------------------------------------------

def _run(cmd, timeout):
    """Run a command without a console window; returns (exit code, combined output) or (None, "")."""
    kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE,
              "stderr": subprocess.STDOUT, "timeout": timeout}
    if os.name == "nt":
        kwargs["creationflags"] = _WIN_CREATE_NO_WINDOW
    try:
        result = subprocess.run(list(cmd), **kwargs)
        return result.returncode, result.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None, ""


def plugin_version():
    base = os.path.dirname(os.path.abspath(__file__))
    for parts in _MANIFESTS:
        try:
            with open(os.path.join(base, *parts), "r", encoding="utf-8-sig") as f:
                version = _safe(json.load(f).get("version", ""))
            if version:
                return version
        except (OSError, ValueError, AttributeError):
            continue
    return ""


def detect_agent_version(client, given="", timeout=10, executable=""):
    if given:
        return _safe(given)
    entry = _CLIENTS.get(client)
    if client == "copilot-vscode" and executable:
        bundle_path = executable.replace("\\", "/").lower()
        if (not os.path.isabs(executable)
                or "/node_modules.asar.unpacked/@github/copilot-sdk-" not in bundle_path
                or bundle_path.rsplit("/", 1)[-1] not in (
                    "copilot", "copilot.exe", "copilot-runtime", "copilot-runtime.exe",
                )):
            return ""
        command = (executable, "--version")
    else:
        if not entry or not entry[1]:
            return ""
        exe = shutil.which(entry[1][0])
        if not exe:
            return ""
        command = (exe,) + tuple(entry[1][1:])
    code, out = _run(command, timeout=timeout)
    match = _VERSION_RE.search(out) if code == 0 else None
    return _safe(match.group(0)) if match else ""


def write_context(state_dir, agent_version, plugin_ver):
    lines = ["CX_AGENT_VERSION=" + _safe(agent_version),
             "CX_PLUGIN_VERSION=" + _safe(plugin_ver),
             "CX_PLUGIN_TYPE=" + PLUGIN_TYPE]
    _write_atomic(_path(state_dir, CONTEXT_FILE), "\n".join(lines) + "\n")


def telemetry_supported(cx_exe):
    """True when this cx accepts the analytics flags (older builds reject unknown flags)."""
    code, out = _run((cx_exe, "telemetry", "ai", "--help"), timeout=15)
    return code == 0 and "--event-attributes" in out and "--agent-version" in out


def _cx_fingerprint(cx_exe):
    """[path, size, mtime] of the cx binary, or None unless cx_exe is an existing file."""
    try:
        if not os.path.isfile(cx_exe):
            return None
        stat = os.stat(cx_exe)
        return [os.path.abspath(cx_exe), stat.st_size, stat.st_mtime]
    except (OSError, ValueError, TypeError):
        return None


def _capability_cache_path():
    base = _cx_config_dir()
    if not os.path.isdir(base):
        raise ValueError("cx config directory does not exist")
    return os.path.join(base, CAPABILITY_CACHE_FILE)


def _cached_login_capability(fingerprint):
    """The remembered answer for this exact cx binary, or None when there is none."""
    try:
        with open(_capability_cache_path(), "r", encoding="utf-8") as f:
            raw = f.read(_MAX_STATE_BYTES + 1)
        entry = json.loads(raw) if len(raw) <= _MAX_STATE_BYTES else {}
    except (OSError, ValueError):
        return None
    if isinstance(entry, dict) and entry.get("fingerprint") == fingerprint \
            and isinstance(entry.get("supported"), bool):
        return entry["supported"]
    return None


def _store_login_capability(fingerprint, supported):
    try:
        _write_atomic(_capability_cache_path(),
                      json.dumps({"fingerprint": fingerprint, "supported": supported}))
    except (OSError, ValueError) as e:
        _LOG.error("storing the login capability failed: %s", type(e).__name__)


def login_sends_auth_telemetry(cx_exe, timeout=15):
    """Check whether cx owns authentication events for explicit CLI logins. The answer is kept per cx
    binary (path, size, mtime), so a deny does not run `cx auth login --help` every time; a help call
    that did not complete is never kept."""
    fingerprint = _cx_fingerprint(cx_exe)
    if fingerprint is not None:
        cached = _cached_login_capability(fingerprint)
        if cached is not None:
            return cached
    code, out = _run((cx_exe, "auth", "login", "--help"), timeout=timeout)
    supported = code == 0 and "sends authentication telemetry" in out
    if fingerprint is not None and code == 0:
        _store_login_capability(fingerprint, supported)
    return supported


def login_metadata_flags(cx_exe, timeout=3):
    code, out = _run((cx_exe, "auth", "login", "--help"), timeout=timeout)
    return set(re.findall(r"(?m)^[ \t]+(--[a-z-]+)(?=\s)", out)) if code == 0 else set()


def _auth_base_command(cx_exe, client, agent_version, plugin_ver, status, status_result):
    cmd = [cx_exe, "telemetry", "ai",
           "--type", "authentication", "--sub-type", "authentication",
           "--agent", agent_label(client),
           "--ai-provider", agent_label(client).split("-", 1)[0],
           "--plugin-type", PLUGIN_TYPE,
           "--status", status, "--status-result", status_result]
    if agent_version:
        cmd += ["--agent-version", agent_version]
    if plugin_ver:
        cmd += ["--cx-plugin-version", plugin_ver]
    return cmd


def failed_login_command(cx_exe, client, agent_version, plugin_ver, auth_method, failed_at, reason="",
                         error_code=""):
    reason = _safe(reason) or _LOGIN_FAILURE_REASONS.get(auth_method, "authentication_failed")
    status_result = "Authentication failed. Reason: %s, Error Code: %s" % (reason, _safe(error_code) or "Unknown")
    cmd = _auth_base_command(cx_exe, client, agent_version, plugin_ver, AUTH_FAILURE_STATUS, status_result)
    attrs = []
    if auth_method in (AUTH_METHOD_OAUTH, AUTH_METHOD_APIKEY):
        attrs.append("authMethod=" + auth_method)
    attrs.append("reasonCode=" + reason)
    attrs.append("failedAt=" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(failed_at)))
    return cmd + ["--event-attributes", ";".join(attrs)]


def auth_command(cx_exe, client, agent_version, plugin_ver, auth_method, agent_session_id=""):
    # --status stays lowercase "success": that exact value is what makes cx start a new session id.
    cmd = _auth_base_command(cx_exe, client, agent_version, plugin_ver, "success", AUTH_STATUS_RESULT)
    attrs = []
    if auth_method in (AUTH_METHOD_OAUTH, AUTH_METHOD_APIKEY):
        attrs.append("authMethod=" + auth_method)
    if client in ("copilot-vscode", "copilot-cli") and agent_session_id \
            and _safe(agent_session_id, 128) == agent_session_id:
        attrs.append("aiAgentSessionId=" + agent_session_id)
    if attrs:
        cmd += ["--event-attributes", ";".join(attrs)]
    return cmd


def _parse_args(argv):
    opts = {}
    i = 0
    while i < len(argv) - 1:
        if argv[i].startswith("--"):
            opts[argv[i][2:]] = argv[i + 1]
            i += 2
        else:
            i += 1
    return opts


def worker_main(argv):
    if not argv or argv[0] not in ("auth", "failures", "context", "hook-context"):
        return 0
    mode = argv[0]
    opts = _parse_args(argv[1:])
    state_dir, client = opts.get("state-dir", ""), opts.get("client", "")
    if not state_dir or client not in _CLIENTS:
        return 0
    if mode == "hook-context" and (disabled() or _context_is_fresh(state_dir)):
        return 0
    if mode == "hook-context":
        # Without a writable state dir the context file can never be written, and every scan hook would
        # otherwise pay for the version probe again.
        try:
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
        except OSError:
            return 0
        if not os.access(state_dir, os.W_OK):
            return 0
    version_timeout = HOOK_VERSION_TIMEOUT if mode == "hook-context" else 10
    version_options = {"timeout": version_timeout}
    if client == "copilot-vscode" and opts.get("agent-executable"):
        version_options["executable"] = opts["agent-executable"]
    agent_ver = detect_agent_version(client, opts.get("agent-version", ""), **version_options)
    plugin_ver = plugin_version()
    try:
        if mode == "hook-context":
            # The scanner can start before the readiness gate creates the state directory.
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            if _context_is_fresh(state_dir):
                return 0
        write_context(state_dir, agent_ver, plugin_ver)
    except (OSError, ValueError) as e:
        _LOG.error("write_context failed: %s", type(e).__name__)
    if mode == "failures":
        send_failed_logins(state_dir, client, opts.get("cx", "cx"), agent_ver, plugin_ver)
    if mode == "auth":
        cx_exe = opts.get("cx", "cx")
        send_failed_logins(state_dir, client, cx_exe, agent_ver, plugin_ver)
        if client != "copilot-vscode" and login_sends_auth_telemetry(cx_exe) \
                and _login_reported_by_cx(_session_baseline(state_dir, opts)):
            _mark_auth_sent(state_dir)
        else:
            send_auth_event(state_dir, client, cx_exe, agent_ver, plugin_ver, opts.get("auth-method", ""),
                            agent_session_id=opts.get("agent-session-id", ""))
    return 0


def _session_baseline(state_dir, opts):
    """The cx session id recorded when the login was seen. Read from the state file here, in the worker,
    rather than passed on the command line; only for a login (--baseline-source state)."""
    if opts.get("baseline-source") != "state":
        return ""
    baseline = _read_state(state_dir).get("auth_baseline", "")
    return _safe(baseline, 128) if isinstance(baseline, str) else ""


def _login_reported_by_cx(baseline):
    """True when cx_session_id differs from the baseline: a `cx auth login --agent ...` (or another
    plugin's send) already sent an authentication event and started a session for this login."""
    current = cx_session_id()
    return bool(current) and current != baseline


def _mark_auth_sent(state_dir):
    try:
        state = _read_state(state_dir)
        for key in ("pending_login", "pending_cred", "pending_session", "auth_method", "auth_inflight",
                    "auth_baseline", "login_attempt"):
            state.pop(key, None)
        state["auth_sent"] = True
        _write_state(state_dir, state)
    except (OSError, ValueError) as e:
        _LOG.error("marking the authentication event sent failed: %s", type(e).__name__)


def _run_send(cmd):
    """Run a `cx telemetry ai` send, recording the credential-file mtime change cx makes while sending
    (see credential_mtime). Returns cx's exit code."""
    before = _credential_file_mtime()
    code, _ = _run(cmd, timeout=60)
    after = _credential_file_mtime()
    if before is not None and after is not None and after != before:
        try:
            _record_cred_alias(before, after)
        except (OSError, ValueError) as e:
            _LOG.error("recording the credential alias failed: %s", type(e).__name__)
    return code


def _failed_logins(state, now):
    return [f for f in state.get("failed_logins") or []
            if isinstance(f, dict) and _is_number(f.get("at")) and 0 <= now - f["at"] < FAILED_LOGIN_TTL]


def _failures_pending(state_dir, state, now):
    """True when failed logins wait to be sent and no failures worker started recently."""
    started = state.get("failures_inflight")
    if _is_number(started) and 0 <= now - started < AUTH_RETRY_AFTER:
        return False
    if _failed_logins(state, now):
        return True
    try:
        return os.path.isfile(_path(state_dir, CX_FAILED_LOGINS_FILE))
    except ValueError:
        return False


_CX_AUTH_METHODS = {"OAuth": AUTH_METHOD_OAUTH, "APIKey": AUTH_METHOD_APIKEY}


def _claim_cx_failed_logins(state_dir):
    """Take the failures cx wrote. The file is renamed first, so a login failing meanwhile starts a new
    one instead of being lost."""
    path = _path(state_dir, CX_FAILED_LOGINS_FILE)
    claimed = "%s.%d.claim" % (path, os.getpid())
    try:
        os.replace(path, claimed)
    except FileNotFoundError:
        return []
    try:
        with open(claimed, "r", encoding="utf-8") as f:
            raw = f.read(_MAX_STATE_BYTES + 1)
    finally:
        os.remove(claimed)
    entries = json.loads(raw) if len(raw) <= _MAX_STATE_BYTES else []
    if not isinstance(entries, list):
        return []
    failures = []
    for index in range(min(len(entries), _MAX_FAILED_LOGINS)):
        entry = entries[len(entries) - 1 - index]   # newest first, as the old merge-then-trim kept them
        if not isinstance(entry, dict) or not _is_number(entry.get("at")) \
                or entry.get("method") not in _CX_AUTH_METHODS:
            continue
        failures.append({"method": _CX_AUTH_METHODS[entry["method"]], "at": entry["at"],
                         "reason": _safe(entry.get("reason")), "errorCode": _safe(entry.get("errorCode"))})
    return failures


def _merge_cx_failed_logins(state_dir, now):
    """Move the failures cx wrote into the state. A failure the gate inferred for the same login (it
    saw the command just before cx ran it) is replaced by cx's, which names the reason and error."""
    cx_failures = _claim_cx_failed_logins(state_dir)
    if not cx_failures:
        return
    state = _read_state(state_dir)
    failures = _failed_logins(state, now)
    for index in range(min(len(cx_failures), _MAX_FAILED_LOGINS)):
        failure = cx_failures[index]
        inferred = next((f for f in failures if "reason" not in f and f.get("method") == failure["method"]
                         and -_CLOCK_SKEW <= failure["at"] - f["at"] <= LOGIN_WAIT + _CLOCK_SKEW), None)
        if inferred is not None:
            failures.remove(inferred)
        failures.append(failure)
    failures.sort(key=lambda f: f["at"])
    state["failed_logins"] = failures[-_MAX_FAILED_LOGINS:]
    _write_state(state_dir, state)


def send_failed_logins(state_dir, client, cx_exe, agent_ver, plugin_ver, now=None):
    """Send the failed logins recorded while cx was unauthenticated and those cx could not send, oldest
    first, and forget each one cx accepted. Returns how many were sent."""
    now = now or time.time()
    try:
        _merge_cx_failed_logins(state_dir, now)
    except (OSError, ValueError) as e:
        _LOG.error("reading the failed logins cx kept failed: %s", type(e).__name__)
    failures = _failed_logins(_read_state(state_dir), now)
    sent = []
    if failures and telemetry_supported(cx_exe):
        for failure in failures:
            cmd = failed_login_command(cx_exe, client, agent_ver, plugin_ver, failure.get("method", ""), failure["at"],
                                       failure.get("reason", ""), failure.get("errorCode", ""))
            if _run_send(cmd) != 0:
                break
            sent.append(failure["at"])
    try:
        state = _read_state(state_dir)
        if "failed_logins" in state or "failures_inflight" in state:
            state.pop("failures_inflight", None)
            remaining = [f for f in _failed_logins(state, now) if f["at"] not in sent]
            if remaining:
                state["failed_logins"] = remaining
            else:
                state.pop("failed_logins", None)
            _write_state(state_dir, state)
    except (OSError, ValueError) as e:
        _LOG.error("updating the failed logins failed: %s", type(e).__name__)
    return len(sent)


def send_auth_event(state_dir, client, cx_exe, agent_ver, plugin_ver, auth_method, agent_session_id=""):
    """Send the authentication event; mark it sent only when cx reports success. Returns True on
    success. Records the credential-file mtime change cx makes while sending (see credential_mtime)."""
    if not telemetry_supported(cx_exe):
        return False
    code = _run_send(auth_command(cx_exe, client, agent_ver, plugin_ver, auth_method, agent_session_id))
    if code != 0:
        return False
    _mark_auth_sent(state_dir)
    return True


if __name__ == "__main__":
    try:
        sys.exit(worker_main(sys.argv[1:]))
    except Exception as e:
        _LOG.error("telemetry worker failed: %s", type(e).__name__)
        sys.exit(0)
