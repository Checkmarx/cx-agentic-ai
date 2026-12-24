# Codex host detection and IDE Self-Healing configuration for cx_run.sh.
# POSIX sh; sourced, not executed.

# Detects Codex host using originator and JetBrains environment markers.
# Detection order: CODEX_INTERNAL_ORIGINATOR_OVERRIDE, then rollout originator.
# JetBrains chat uses Air/JetBrains markers; terminal uses codex-tui and a
# JetBrains terminal marker, excluding VS Code terminals.
# Unknown hosts retain existing scanning behaviour.

# Prints: vscode, jetbrains-chat, jetbrains-terminal, other, or empty (unknown).
# Uses the same host-detection rules as cx_check.py.

cx_codex_host() {
    _cxh_o=$(printf '%s' "${CODEX_INTERNAL_ORIGINATOR_OVERRIDE:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' 	')
    if [ -z "$_cxh_o" ]; then
        # Read the rollout path from the hook payload.
        _cxh_t=$(printf '%s' "${1:-}" | grep -o '"transcript_path"[[:space:]]*:[[:space:]]*"[^"]*"' 2>/dev/null | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//' | tr '\' '/')
        if [ -n "$_cxh_t" ] && [ -f "$_cxh_t" ] && [ -r "$_cxh_t" ]; then
            # Read the originator from the rollout's first line.
            _cxh_o=$(head -c 65536 "$_cxh_t" 2>/dev/null | head -n 1 | grep -o '"originator"[[:space:]]*:[[:space:]]*"[^"]*"' 2>/dev/null | head -n 1 | sed 's/^[^:]*:[[:space:]]*"//; s/"$//' | tr '[:upper:]' '[:lower:]')
        fi
    fi
    if [ "$_cxh_o" = codex_vscode ]; then printf 'vscode'; return 0; fi
    # Identify JetBrains AI chat.
    _cxh_origin=$(printf '%s' "${IJ_MCP_LAUNCH_ORIGIN:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' 	')
    if [ "$_cxh_origin" = air-chat ]; then printf 'jetbrains-chat'; return 0; fi
    case "$_cxh_o" in
        air-plugin* | jetbrains.* | intellij*) printf 'jetbrains-chat'; return 0 ;;
    esac
    # Identify JetBrains terminal sessions, excluding VS Code terminals.
    if [ "$_cxh_o" = codex-tui ]; then
        _cxh_em=$(printf '%s' "${TERMINAL_EMULATOR:-}" | tr '[:upper:]' '[:lower:]')
        _cxh_tp=$(printf '%s' "${TERM_PROGRAM:-}" | tr '[:upper:]' '[:lower:]' | tr -d ' 	')
        case "$_cxh_em" in
            *jetbrains*)
                if [ "$_cxh_tp" != vscode ]; then printf 'jetbrains-terminal'; return 0; fi
                ;;
        esac
    fi
    if [ -n "$_cxh_o" ]; then printf 'other'; fi
    return 0
}

# Sets _cxide_name for supported IDE hosts. Returns 1 for other hosts.
cx_codex_host_file() {
    case "${1:-}" in
        vscode)                            _cxide_name=cx-onboarding-ide.properties ;;
        jetbrains-chat | jetbrains-terminal) _cxide_name=cx-onboarding-jetbrains.properties ;;
        *) return 1 ;;
    esac
    return 0
}

# Returns 0 when Self-Healing is OFF, 1 when ON.
# Missing, unreadable, oversized or invalid files, unsupported schemas, and
# missing keys default to OFF. Supports schema v1, files up to 8 KB,
# comments, UTF-8 BOM, CRLF and last-key-wins parsing.
# false, 0, no, off and disabled mean OFF; other values mean ON.
# Uses USERPROFILE on Windows and HOME on other platforms.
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
            if (has_schema && schema != "1") print "unset"
            else if (!has_heal) print "unset"
            else if (heal ~ /^(false|0|no|off|disabled)$/) print "off"
            else print "on"
        }' "$_cxide_file" 2>/dev/null)
    case "$_cxide_state" in
        off) return 0 ;;
        on)  return 1 ;;
    esac
    return 0
}
