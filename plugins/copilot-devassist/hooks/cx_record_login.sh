#!/bin/sh
# cx_record_login.sh remembers the OAuth environment and can add available telemetry metadata
# to a Copilot-managed login. It leaves the tool permission decision to Copilot.
#
# WHY A SHELL HOOK IS REQUIRED AT ALL
#   ast-cli's `cx auth login` behaves two ways (auth_login.go:57-86). WITH connection flags
#   (--base-uri / --base-auth-uri / --tenant) it skips the prompt and persists ONLY the refresh token
#   (auth_login.go:102, params.AstAPIKey alone) — cx_base_auth_uri / cx_tenant never reach
#   checkmarxcli.yaml. WITHOUT them it prompts via PromptAuthConnection (configuration.go:98-119) and
#   DOES persist all three. An agent cannot answer an interactive prompt, so an agent-issued login is
#   always the flag form — the one that persists nothing; a non-interactive stdin likewise sets
#   nothing. (An API-key setup is worse still: the values live only inside the JWT, whose `iss` yields
#   the IAM host rather than the app host a developer types.) Hence observing the command as issued.
#   A developer's own interactive login DOES leave the values on disk — see the note in cx_check.py's
#   cx_record_login docstring about reading them as an additional source.
#
# WHY THIS CANNOT REINTRODUCE "EVERY COMMAND IS BLOCKED"
#   The optional JSON contains modifiedArgs only. This script exits 0 even when Python or cx is
#   unavailable. The readiness gate lives only on create/edit.
#
# COST
#   The pure-shell prefilter below means an ordinary command (`git status`, `npm test`) costs one `sh`
#   spawn and nothing else — no Python, no cx. Python is spawned only for a command that actually
#   mentions `auth`/`configure`, which is rare. Deliberately NOT using cx_check.sh: its Python
#   interpreter-probe loop costs ~530ms per call, which would be paid on every command for a feature
#   that only concerns logins.
#
# Requires Git for Windows on Windows (same `sh` requirement as the other hooks; never bare `bash`,
# which Windows resolves to the System32 WSL stub). POSIX sh — no bashisms.

case "${1-}" in
    "") INPUT=$(cat) || exit 0 ;;
    prepare-api-key-auth | confirm-api-key-auth) ;;
    *) exit 2 ;;
esac

# PREFILTER (pure shell, NO subprocess) — deliberately the very first thing this script does, before
# even resolving its own directory: every `$(...)` costs a fork, and on Git-Bash forks are tens of ms
# that every shell command in the session would pay.
#
# Scoped to the COMMAND, not the whole payload. The payload also carries `cwd`, `sessionId` and a
# model-written `description`, so matching all of it fired on commands with nothing to do with cx: a
# developer whose checkout path contains "auth" (…/work/authz-service) paid a full Python spawn on
# EVERY shell call — measured 757ms instead of 125ms — as did anyone running `./configure`,
# `pytest tests/test_auth.py`, or `git commit -m "fix auth"`. `${INPUT#*'"command":'}` is a builtin
# expansion (no fork); when there is no `"command":` key it leaves INPUT unchanged, which degrades to
# the old payload-wide behaviour rather than skipping a real login.
if [ "$#" -eq 0 ]; then
_cxrl_cmd=${INPUT#*'"command":'}

# `cx` first because it is the most selective: _OBSERVABLE_LOGIN_RE requires an executable token ending
# in cx/cx.exe, so a real login ALWAYS contains that substring — this cannot under-match. Bracket
# classes make both tests case-insensitive to match that regex's re.IGNORECASE; the previous
# case-sensitive `*auth*` silently dropped `CX AUTH LOGIN`.
case "$_cxrl_cmd" in
    *[Cc][Xx]*) : ;;
    *) exit 0 ;;
esac
case "$_cxrl_cmd" in
    *[Aa][Uu][Tt][Hh]* | *[Cc][Oo][Nn][Ff][Ii][Gg][Uu][Rr][Ee]*) : ;;
    *) exit 0 ;;
esac

# Only shell-command payloads are worth handing to Python; a file create/edit can never be a login.
# Copilot CLI names: powershell / bash / shell (and the synthetic `command` used in tests). Also
# recognises Claude-style Bash/PowerShell and Copilot's toolName / toolCalls `name` spellings.
case "$INPUT" in
    *'"tool_name":"powershell"'* | *'"tool_name": "powershell"'* | \
    *'"toolName":"powershell"'*  | *'"toolName": "powershell"'*  | \
    *'"name":"powershell"'*      | *'"name": "powershell"'*      | \
    *'"tool_name":"bash"'*       | *'"tool_name": "bash"'*       | \
    *'"toolName":"bash"'*        | *'"toolName": "bash"'*        | \
    *'"name":"bash"'*            | *'"name": "bash"'*            | \
    *'"tool_name":"shell"'*      | *'"tool_name": "shell"'*      | \
    *'"toolName":"shell"'*       | *'"toolName": "shell"'*       | \
    *'"name":"shell"'*           | *'"name": "shell"'*           | \
    *'"tool_name":"command"'*    | *'"tool_name": "command"'*    | \
    *'"toolName":"command"'*     | *'"toolName": "command"'*     | \
    *'"name":"command"'*         | *'"name": "command"'*         | \
    *'"tool_name":"Bash"'*       | *'"tool_name": "Bash"'*       | \
    *'"tool_name":"PowerShell"'* | *'"tool_name": "PowerShell"'*) : ;;
    *) exit 0 ;;
esac
fi

# Past the prefilter: this really might be a login, so the remaining setup cost is justified.
# `${0%/*}` instead of `$(cd "$(dirname "$0")" && pwd)` — the latter is a subshell plus a `dirname`
# exec (~100ms on Git-Bash) to produce a path hooks-copilot-cli.json already passes absolutely.
case "$0" in
    */*)  SCRIPT_DIR=${0%/*} ;;
    *\\*) SCRIPT_DIR=${0%\\*} ;;
    *)    SCRIPT_DIR=. ;;
esac
PY_SCRIPT="$SCRIPT_DIR/cx_check.py"
# On Windows/Git Bash, convert the POSIX path to a native Windows path for python.exe.
if command -v cygpath >/dev/null 2>&1; then
    PY_SCRIPT=$(cygpath -w "$PY_SCRIPT" 2>/dev/null) || PY_SCRIPT="$SCRIPT_DIR/cx_check.py"
fi
export PYTHONUTF8=1

# No probe loop and no `timeout` wrapper: unlike the gate, a failure here costs a remembered
# environment rather than a security decision, so the cheap path is the right one. `break` only on a
# real success, so Windows' Microsoft-Store `python3` stub (on PATH, exits non-zero without running
# anything) falls through to `python`.
#
# `py -3` is included for the same reason cx_check.sh includes it: a python.org install without "Add
# to PATH" leaves the `py` launcher as the ONLY interpreter, and on those hosts a python3/python-only
# loop silently does nothing — killing the whole remembered-environments feature with no error
# anywhere. It is last because it is Windows-only. Quoted "$_py" would break the two-word form, so the
# loop deliberately relies on word splitting; `set -f` guards against a stray glob in the value.
set -f
if [ "$#" -gt 0 ]; then
    _cxrl_mode=$1
    _cxrl_client=${2-}
    _cxrl_session=${3-}
    for _py in python3 python "py -3"; do
        # shellcheck disable=SC2086
        _cxrl_output=$($_py "$PY_SCRIPT" "$_cxrl_mode" "$_cxrl_client" "$_cxrl_session" 2>/dev/null)
        _cxrl_status=$?
        if [ -n "$_cxrl_output" ]; then
            printf '%s\n' "$_cxrl_output"
            exit "$_cxrl_status"
        fi
    done
    printf '%s\n' 'API-key authentication helper unavailable.'
    exit 2
fi
for _py in python3 python "py -3"; do
    # shellcheck disable=SC2086  # intentional split: "py -3" must expand to two words
    set -- $_py
    command -v "$1" >/dev/null 2>&1 || continue
    if _cxrl_update=$(printf '%s' "$INPUT" | $_py "$PY_SCRIPT" record-login 2>/dev/null); then
        if [ -n "$_cxrl_update" ]; then
            printf '%s\n' "$_cxrl_update"
        fi
        break
    fi
done
set +f

# Unconditional: never let this observer's outcome reach Copilot CLI as a blocking signal.
exit 0
