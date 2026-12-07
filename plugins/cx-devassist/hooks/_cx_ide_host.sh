# _cx_ide_host.sh — VS Code and JetBrains host detection and each IDE's "Checkmarx Self-Healing" switch, for
# the shell stage (cx_run.sh). POSIX sh; sourced, never executed.
#
# The SAME rules as cx_check.py (_in_vscode / _load_ide_config / _ide_self_healing_disabled),
# kept cheap enough to run on every hook: one case match, and the IDE file is only parsed when it exists.
#
# Host rule (same as cx_check.py's _in_vscode). The terminal `claude` CLI and the Claude Code VS Code
# extension run THIS plugin from the same ~/.claude/plugins folder, so CLAUDE_PLUGIN_ROOT cannot tell them
# apart; Claude Code's own environment can:
#   CLAUDE_CODE_ENTRYPOINT must be "claude-vscode" (the VS Code extension). "cli", unset, or anything
#   else (sdk-*, claude-desktop, mcp, ...) is not VS Code.
# Never keyed off TERM_PROGRAM / VSCODE_*: the integrated terminal inherits those, so a `claude` started
# there would look like VS Code.
#
# CLAUDE_CODE_EXECPATH is NOT used to tell VS Code forks (Cursor, Windsurf, ...) apart from real VS Code:
# a hook process never receives that variable at all — only the top-level `claude` process does — so
# requiring it made this always return 1 (not VS Code) from a hook. The fork side effect this accepts: a
# user who disables Self-Healing in real VS Code only stays off by default in a fork too, since a fork
# never writes ~/.checkmarx/cx-onboarding-ide.properties itself.

# 0 when this hook runs inside the Claude Code VS Code extension, else 1.
cx_in_vscode() {
    _cxide_entry=$(printf '%s' "${CLAUDE_CODE_ENTRYPOINT:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
    [ "$_cxide_entry" = claude-vscode ]
}

# 0 when this hook runs inside a JetBrains IDE (same rule as cx_check.py's _in_jetbrains), else 1:
#   * AI chat (Claude Agent over ACP): IJ_MCP_LAUNCH_ORIGIN=air-chat with an sdk-* CLAUDE_CODE_ENTRYPOINT.
#   * integrated terminal: a JetBrains TERMINAL_EMULATOR (JetBrains-JediTerm) with the `cli` entrypoint, and
#     not a VS Code terminal (TERM_PROGRAM=vscode vetoes it: VS Code started from a JetBrains terminal
#     inherits TERMINAL_EMULATOR).
# CLAUDE_CODE_ENTRYPOINT alone never decides. The standalone `claude` CLI is not JetBrains.
cx_in_jetbrains() {
    _cxide_entry=$(printf '%s' "${CLAUDE_CODE_ENTRYPOINT:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
    _cxide_origin=$(printf '%s' "${IJ_MCP_LAUNCH_ORIGIN:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
    case "$_cxide_origin" in
        air-chat)
            case "$_cxide_entry" in
                sdk*) return 0 ;;
            esac
            ;;
    esac
    [ "$_cxide_entry" = cli ] || return 1
    _cxide_emulator=$(printf '%s' "${TERMINAL_EMULATOR:-}" | tr '[:upper:]' '[:lower:]')
    case "$_cxide_emulator" in
        *jetbrains*) ;;
        *) return 1 ;;
    esac
    _cxide_term=$(printf '%s' "${TERM_PROGRAM:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
    [ "$_cxide_term" != vscode ]
}

# Sets _cxide_name to the IDE file NAME for this hook's host and returns 0, or returns 1 when the hook is in
# neither VS Code nor a JetBrains IDE (the standalone CLI, a VS Code fork, ...): then no file applies.
cx_ide_host_file() {
    if cx_in_vscode; then
        _cxide_name=cx-onboarding-ide.properties
        return 0
    fi
    if cx_in_jetbrains; then
        _cxide_name=cx-onboarding-jetbrains.properties
        return 0
    fi
    return 1
}

# 0 (Self-Healing OFF) unless ~/.checkmarx/cx-onboarding-ide.properties is VALID (exists, readable, <= 8 KB,
# cx_schema_version absent or 1) AND sets cx_self_healing_enabled to anything but false/0/no/off/disabled
# (trimmed, case-insensitive). Self-Healing is OFF BY DEFAULT in each IDE: a missing file, unknown schema or
# missing key is OFF; only a valid file that turns it on returns 1 (ON). `key=value` lines, `#` comment
# lines, UTF-8 BOM and CRLF tolerated, last one wins.
# Home mirrors Python's os.path.expanduser("~"): USERPROFILE on Windows, HOME elsewhere.
#
# $1 (optional) is the file NAME inside ~/.checkmarx: cx-onboarding-ide.properties (VS Code, the default) or
# cx-onboarding-jetbrains.properties (see cx_ide_host_file).
cx_ide_self_healing_off() {
    case "$(uname -s 2>/dev/null)" in
        MINGW* | MSYS* | CYGWIN*) _cxide_home="${USERPROFILE:-${HOME:-}}" ;;
        *)                        _cxide_home="${HOME:-}" ;;
    esac
    [ -n "$_cxide_home" ] || return 0
    _cxide_file="$_cxide_home/.checkmarx/${1:-cx-onboarding-ide.properties}"
    [ -f "$_cxide_file" ] && [ -r "$_cxide_file" ] || return 0
    _cxide_size=$(wc -c < "$_cxide_file" 2>/dev/null | tr -d ' ') || return 0
    [ -n "$_cxide_size" ] && [ "$_cxide_size" -le 8192 ] 2>/dev/null || return 0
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
            if (has_schema && schema != "1") print "off"
            else if (!has_heal) print "off"
            else if (heal ~ /^(false|0|no|off|disabled)$/) print "off"
            else print "on"
        }' "$_cxide_file" 2>/dev/null)
    [ "$_cxide_state" = off ]
}
