# _cx_ide_host.sh — VS Code and JetBrains host detection and each IDE's "Checkmarx Self-Healing" switch, for
# the shell stages (cx_check.sh, cx_run.sh). POSIX sh; sourced, never executed.
#
# The SAME rules as cx_check.py (_in_vscode / _jetbrains_surface / _load_ide_config / _ide_self_healing_disabled),
# kept cheap enough to run on every hook: one case match, and the IDE file is only parsed when it exists.
#
# Host rule. The terminal `claude` CLI and the Claude Code VS Code extension run THIS plugin from the same
# ~/.claude/plugins folder, so CLAUDE_PLUGIN_ROOT cannot tell them apart; Claude Code's own environment can:
#   * VS Code: CLAUDE_CODE_ENTRYPOINT is "claude-vscode". A VS Code fork reporting the same value is treated
#     the same way. Never keyed off TERM_PROGRAM / VSCODE_* (the integrated terminal inherits those).
#   * JetBrains AI chat: IJ_MCP_LAUNCH_ORIGIN=air-chat with CLAUDE_CODE_ENTRYPOINT starting "sdk".
#   * JetBrains terminal: CLAUDE_CODE_ENTRYPOINT=cli with TERMINAL_EMULATOR containing "JetBrains", and not
#     TERM_PROGRAM=vscode (a VS Code terminal started from a JetBrains terminal inherits TERMINAL_EMULATOR).
# CLAUDE_CODE_EXECPATH is not used: a hook process never receives it. Values are trimmed of surrounding
# whitespace only, then compared case-insensitively — the same as cx_check.py.
#
# DEFAULTS when the IDE file is missing, invalid or has no key (see cx_ide_host_file):
#   * VS Code and JetBrains AI chat: OFF (Self-Healing is off until the IDE's file turns it on).
#   * JetBrains terminal: ON (the CLI keeps scanning until the JetBrains plugin's file says otherwise).

# Trimmed, lower-cased copy of $1 (surrounding spaces/tabs only). Prints the result.
_cxide_norm() {
    printf '%s' "$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]'
}

# 0 when this hook runs inside the Claude Code VS Code extension, else 1.
cx_in_vscode() {
    [ "$(_cxide_norm "${CLAUDE_CODE_ENTRYPOINT:-}")" = claude-vscode ]
}

# 0 when this hook runs in the JetBrains AI chat: IJ_MCP_LAUNCH_ORIGIN=air-chat with an sdk* entrypoint.
cx_in_jetbrains_chat() {
    [ "$(_cxide_norm "${IJ_MCP_LAUNCH_ORIGIN:-}")" = air-chat ] || return 1
    case "$(_cxide_norm "${CLAUDE_CODE_ENTRYPOINT:-}")" in
        sdk*) return 0 ;;
    esac
    return 1
}

# 0 when this hook runs in a JetBrains integrated terminal: the `cli` entrypoint, a JetBrains TERMINAL_EMULATOR,
# and not a VS Code terminal (TERM_PROGRAM=vscode).
cx_in_jetbrains_terminal() {
    [ "$(_cxide_norm "${CLAUDE_CODE_ENTRYPOINT:-}")" = cli ] || return 1
    case "$(_cxide_norm "${TERMINAL_EMULATOR:-}")" in
        *jetbrains*) ;;
        *) return 1 ;;
    esac
    [ "$(_cxide_norm "${TERM_PROGRAM:-}")" != vscode ]
}

# Sets _cxide_name (the IDE file NAME inside ~/.checkmarx) and _cxide_default (on|off: the state used when the
# file is missing, invalid or has no key) and returns 0. Returns 1 when the hook is in no supported IDE (the
# standalone CLI, other hosts): then no file applies and nothing stands down.
cx_ide_host_file() {
    if cx_in_vscode; then
        _cxide_name=cx-onboarding-ide.properties
        _cxide_default=off
        return 0
    fi
    if cx_in_jetbrains_chat; then
        _cxide_name=cx-onboarding-jetbrains.properties
        _cxide_default=off
        return 0
    fi
    if cx_in_jetbrains_terminal; then
        _cxide_name=cx-onboarding-jetbrains.properties
        _cxide_default=on
        return 0
    fi
    return 1
}

# 0 (Self-Healing OFF) or 1 (ON) for the IDE file named $1 inside ~/.checkmarx, given the default $2 (on|off).
# A VALID file (exists, readable, <= 8 KB, cx_schema_version absent or 1, cx_self_healing_enabled present)
# decides: one of false/0/no/off/disabled is OFF, any other value is ON. Otherwise the default $2 applies.
# Lines are `key=value`; `#` comment lines, a UTF-8 BOM and CRLF are tolerated; the last occurrence wins.
# Bytes that are not valid UTF-8 are read as-is, like cx_check.py, which reads the file with errors="replace".
# Home mirrors Python's os.path.expanduser("~"): USERPROFILE on Windows, HOME elsewhere.
cx_ide_self_healing_off() {
    if [ "${2:-off}" = on ]; then _cxide_unset=1; else _cxide_unset=0; fi
    case "$(uname -s 2>/dev/null)" in
        MINGW* | MSYS* | CYGWIN*) _cxide_home="${USERPROFILE:-${HOME:-}}" ;;
        *)                        _cxide_home="${HOME:-}" ;;
    esac
    [ -n "$_cxide_home" ] || return "$_cxide_unset"
    _cxide_file="$_cxide_home/.checkmarx/${1:-cx-onboarding-ide.properties}"
    [ -f "$_cxide_file" ] && [ -r "$_cxide_file" ] || return "$_cxide_unset"
    _cxide_size=$(wc -c < "$_cxide_file" 2>/dev/null | tr -d ' ') || return "$_cxide_unset"
    [ -n "$_cxide_size" ] && [ "$_cxide_size" -le 8192 ] 2>/dev/null || return "$_cxide_unset"
    _cxide_state=$(LC_ALL=C awk -v bom="$(printf '\357\273\277')" '
        NR == 1 && index($0, bom) == 1 { $0 = substr($0, length(bom) + 1) }
        {
            sub(/\r$/, "")
            line = $0
            gsub(/^[ \t]+|[ \t]+$/, "", line)
            if (line == "" || substr(line, 1, 1) == "#") next
            i = index(line, "=")
            if (i == 0) next
            k = substr(line, 1, i - 1); v = substr(line, i + 1)
            gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", v)
            if (k == "cx_schema_version") { schema = v; has_schema = 1 }
            if (k == "cx_self_healing_enabled") { heal = tolower(v); has_heal = 1 }
        }
        END {
            if (has_schema && schema != "1") print "unset"
            else if (!has_heal) print "unset"
            else if (heal ~ /^(false|0|no|off|disabled)$/) print "off"
            else print "on"
        }' "$_cxide_file" 2>/dev/null)
    case "$_cxide_state" in
        off) return 0 ;;
        on)  return 1 ;;
    esac
    return "$_cxide_unset"
}
