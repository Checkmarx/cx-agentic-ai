# _cx_ide_host.sh — VS Code host detection and the VS Code "Checkmarx Self-Healing" switch, for the
# shell stage (cx_run.sh). POSIX sh; sourced, never executed.
#
# The SAME rules as cx_check.py (_in_vscode / _load_ide_config / _ide_self_healing_disabled),
# kept cheap enough to run on every hook: one case match, and the IDE file is only parsed when it exists.
#
# Host rule (same as cx_check.py's _in_vscode). The terminal `claude` CLI and the Claude Code VS Code
# extension run THIS plugin from the same ~/.claude/plugins folder, so CLAUDE_PLUGIN_ROOT cannot tell them
# apart; Claude Code's own environment can:
#   1. CLAUDE_CODE_ENTRYPOINT must be "claude-vscode" (the VS Code extension). "cli", unset, or anything
#      else (sdk-*, claude-desktop, mcp, ...) is not VS Code.
#   2. CLAUDE_CODE_EXECPATH — the native binary the extension runs — must sit inside VS Code's OWN
#      extensions folder (~/.vscode/extensions or ~/.vscode-insiders/extensions). VS Code forks (Cursor,
#      Windsurf, ...) report the same entrypoint but keep their extensions elsewhere, so they are never
#      VS Code: a fork must not read the file the VS Code extension writes.
# Never keyed off TERM_PROGRAM / VSCODE_*: the integrated terminal inherits those, so a `claude` started
# there would look like VS Code.

# 0 when this hook runs inside the Claude Code VS Code extension, else 1.
cx_in_vscode() {
    _cxide_entry=$(printf '%s' "${CLAUDE_CODE_ENTRYPOINT:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
    [ "$_cxide_entry" = claude-vscode ] || return 1
    _cxide_exec=$(printf '%s' "${CLAUDE_CODE_EXECPATH:-}" | tr '\\' '/' | tr '[:upper:]' '[:lower:]')
    case "$_cxide_exec" in
        */.vscode/extensions/anthropic.claude-code-* | */.vscode-insiders/extensions/anthropic.claude-code-*) return 0 ;;
    esac
    return 1
}

# 0 (Self-Healing OFF) unless ~/.checkmarx/cx-onboarding-ide.properties is VALID (exists, readable, <= 8 KB,
# cx_schema_version absent or 1) AND sets cx_self_healing_enabled to anything but false/0/no/off/disabled
# (trimmed, case-insensitive). Self-Healing is OFF BY DEFAULT in VS Code: a missing file, unknown schema or
# missing key is OFF; only a valid file that turns it on returns 1 (ON). `key=value` lines, `#` comment
# lines, UTF-8 BOM and CRLF tolerated, last one wins.
# Home mirrors Python's os.path.expanduser("~"): USERPROFILE on Windows, HOME elsewhere.
cx_ide_self_healing_off() {
    case "$(uname -s 2>/dev/null)" in
        MINGW* | MSYS* | CYGWIN*) _cxide_home="${USERPROFILE:-${HOME:-}}" ;;
        *)                        _cxide_home="${HOME:-}" ;;
    esac
    [ -n "$_cxide_home" ] || return 0
    _cxide_file="$_cxide_home/.checkmarx/cx-onboarding-ide.properties"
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
