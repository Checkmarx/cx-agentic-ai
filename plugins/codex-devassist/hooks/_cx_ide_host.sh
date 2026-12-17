# _cx_ide_host.sh - Codex host detection and the VS Code "Checkmarx Self-Healing" switch, for the shell stage
# (cx_run.sh). POSIX sh; sourced, never executed.
#
# The SAME rules as cx_check.py (_codex_host / _load_ide_config / _ide_self_healing_disabled), kept cheap
# enough to run on every hook: one env test, and the rollout and the IDE file are only read when needed.
#
# Host rule. Every Codex host (VS Code extension, terminal CLI, IntelliJ, desktop app) runs this plugin from
# the SAME ~/.codex/plugins/cache folder, so PLUGIN_ROOT cannot tell them apart. Neither can the rollout's
# "source" field (terminal and IntelliJ report "vscode" too) nor TERM_PROGRAM / VSCODE_* (the integrated
# terminal sets them). What does differ is Codex's "originator":
#   1. CODEX_INTERNAL_ORIGINATOR_OVERRIDE, set by the VS Code extension on its app-server (hooks inherit it):
#      "codex_vscode" is VS Code, any other value is not.
#   2. else the "originator" on the first line of the rollout the hook payload's transcript_path points to:
#      "codex_vscode" (VS Code extension), "codex-tui" (terminal), "JetBrains.<product>" (IntelliJ ...).
# Both are undocumented Codex internals and may change in a release, so anything unrecognised or unreadable
# is NOT VS Code and keeps scanning exactly as before.

# Prints the host for the hook payload in $1: "vscode", "other" (a recognised non-VS Code host), or nothing
# (unknown). Never fails.
cx_codex_host() {
    _cxh_o=$(printf '%s' "${CODEX_INTERNAL_ORIGINATOR_OVERRIDE:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
    if [ -n "$_cxh_o" ]; then
        if [ "$_cxh_o" = codex_vscode ]; then printf 'vscode'; else printf 'other'; fi
        return 0
    fi
    # transcript_path from the JSON payload; every backslash (JSON-escaped Windows path) becomes a slash.
    _cxh_t=$(printf '%s' "${1:-}" | grep -o '"transcript_path"[[:space:]]*:[[:space:]]*"[^"]*"' 2>/dev/null | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//' | tr '\134' '/')
    [ -n "$_cxh_t" ] && [ -f "$_cxh_t" ] && [ -r "$_cxh_t" ] || return 0
    # The first line is large (it embeds the base instructions) but "originator" comes before them.
    _cxh_v=$(head -c 65536 "$_cxh_t" 2>/dev/null | head -n 1 | grep -o '"originator"[[:space:]]*:[[:space:]]*"[^"]*"' 2>/dev/null | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//' | tr '[:upper:]' '[:lower:]')
    [ -n "$_cxh_v" ] || return 0
    if [ "$_cxh_v" = codex_vscode ]; then printf 'vscode'; else printf 'other'; fi
    return 0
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
