# Changelog

All notable changes to the Checkmarx Security MCP Server will be documented below.

---

### Changed in codex-devassist — Unreleased

#### Added — Checkmarx Self-Healing setting for Codex in JetBrains IDEs (AST-200415)

The Checkmarx Self-Healing setting of the Checkmarx plugin for JetBrains now applies to Codex hosted by a
JetBrains IDE, read from `~/.checkmarx/cx-onboarding-jetbrains.properties` (the file Claude Code already
uses there). When it is off the plugin does nothing on `apply_patch` or a Checkmarx MCP call (the hooks allow
at once, `cx_run.sh` skips the native scan). The login recorder and the Stop hook are unchanged.

- JetBrains AI chat: `IJ_MCP_LAUNCH_ORIGIN=air-chat`, or rollout originator `air-plugin:idea`, `IntelliJ Air`
  or `JetBrains.<product>`. Default when the file is missing, invalid or has no key: **off**.
- JetBrains terminal: originator `codex-tui`, `TERMINAL_EMULATOR` containing `jetbrains`, and not started
  from a VS Code terminal (`TERM_PROGRAM=vscode`). Default: **off**, the same as the chat.
- The standalone `codex` CLI matches neither rule and is unchanged.
- `gate_decision` log events carry `host` (`vscode`, `jetbrains-chat`, `jetbrains-terminal`).
- The shell stage hands the host to `cx` in `CX_CODEX_HOST` (now also `jetbrains-chat` and
  `jetbrains-terminal`). Needs ast-cli with Codex-in-JetBrains support to apply the file's scanner flags and
  severity threshold in the native scan and to label telemetry; without it the plugin's own stand-down still
  works.
- Tests: `tests/test_cx_check_jetbrains_self_healing_codex.py`.

**Version bumped to 1.0.4.**

#### Added — shell file writes go through `apply_patch`

- The `Bash`-matcher hook (`hooks/cx_record_login.sh`) denies a shell command that writes a project file with
  inline content, or that carries a well-known secret literal, and tells the agent to use `apply_patch`, where
  the cx readiness gate and the secret scan run. Heuristic; fails open; `CX_ALLOW_SHELL_FILE_WRITES=1` disables it.
- When cx is missing, the gate starts the bundled bootstrap in the background (90 s guard against overlap,
  log in `~/.checkmarx/agent-logs/codex/cx_autoinstall.log`) instead of relying on the agent's sandboxed shell,
  where Git Bash cannot start on Windows. The bootstrap reports a cx.exe that vanishes right after placement.
- Telemetry hardening (all plugin copies): nothing read from the state file reaches the worker's command line;
  failed-login loops are bounded by a constant.
- Tests: `tests/test_cx_check_shell_write_guard_codex.py`, `tests/test_cx_telemetry_hardening.py`.
- **VS Code and JetBrains Self-Healing:** the shell-write guard stands down while the hosting IDE's Self-Healing
  is off, like the `apply_patch` gate. A Stop sweep (`cx_check.py stop-sweep`, via `cx_run.sh hooks codex-stop`) scans new
  untracked scannable files a shell write left behind and blocks Stop on a finding.

#### Added — user-editable onboarding config and scanner switches (port of the Claude / Copilot plugins)

- **User copy:** the bundled `config/cx-onboarding.properties` is copied to
  `~/.checkmarx/cx-onboarding.properties` on the first gate run, record-login observer run, or
  `cx_run.sh` call (MCP bridge spawn). Never overwritten; a plugin update only appends newly introduced
  keys. New `cx_check.py seed-user-config` mode. Owner-only (0600) on POSIX.
- **URL / tenant precedence:** a valid `cx_base_auth_uri` / `cx_tenant` in the user copy wins over the
  bundled value, per key.
- **Scanner switches:** `cx_asca_scanner_enabled`, `cx_sca_scanner_enabled`, `cx_kics_scanner_enabled`,
  `cx_secret_scanner_enabled` (default on) and an active `cx_severity_threshold=high` ship in the bundle
  and are honoured by the skills. The Codex gate never reads them.
- **Secrets skill:** new `cx-devassist-secrets` skill (on-demand `cx scan secrets-realtime` + MCP
  remediation). The `apply_patch` gate is unchanged: it does not gate every file for secrets.
- `cx_log.py`: `admin_config` results `seeded_user_copy` / `merged_user_copy`.
- Tests: `tests/test_cx_check_scanner_switches_codex.py`.

### Changed in cx-devassist v1.0.6 — Unreleased

#### Added — Checkmarx Self-Healing setting for Claude Code in VS Code (AST-197326)

Claude Code in the VS Code extension loads this plugin and runs its hooks, from the same
`~/.claude/plugins` folder as the terminal `claude` CLI. The plugin now respects the Checkmarx VS Code
extension's **Checkmarx Self-Healing** setting, which the extension writes to
`~/.checkmarx/cx-onboarding-ide.properties` (the same file the Copilot plugin reads). The terminal
`claude` CLI never reads this file and is unchanged, including `claude` started in VS Code's integrated
terminal.

- VS Code detection: `CLAUDE_CODE_ENTRYPOINT=claude-vscode` alone. `CLAUDE_CODE_EXECPATH` is not used: a
  hook process (`PreToolUse`, `PostToolUse`, ...) is never given that variable — only the top-level
  `claude` process is — so requiring it made detection always report "not VS Code" from a hook. The
  accepted side effect is that a VS Code fork (Cursor, Windsurf, ...), which reports the same entrypoint,
  is now treated the same as real VS Code; it still never writes
  `~/.checkmarx/cx-onboarding-ide.properties` itself. `CLAUDE_PLUGIN_ROOT`, `TERM_PROGRAM` and `VSCODE_*`
  are not used.
- Self-Healing is OFF by default in VS Code: with no valid file, or no `cx_self_healing_enabled=true` in it
  (the extension's **Enable Self-Healing** setting), the file-write gate
  (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`) allows at once, before the bootstrap, cx, version, auth and
  licence checks, and logs `gate_decision` with `reason_code=self_healing_disabled`. `hooks/cx_run.sh`
  skips the native file-write scan, and each skill stops with a one-line notice. A missing, invalid or
  unknown-version file, or a missing key, means off. The Checkmarx MCP gate (`mcp__*`) also stands down in the same way (`cx_run.sh` `claude-pre-tool-use`).
  The Stop hook is not part of Self-Healing and runs as before.
- New shared shell helper: `hooks/_cx_ide_host.sh`.
- Needs ast-cli with Claude-in-VS-Code support to apply the IDE file's scanner flags and severity
  threshold in the native scan and to label telemetry `Claude-VSCode`; without it the plugin's own
  stand-down still works.

#### Added — Checkmarx Self-Healing setting for Claude Code in JetBrains IDEs (AST-197342)

The same setting applies to Claude Code hosted by a JetBrains IDE, read from
`~/.checkmarx/cx-onboarding-jetbrains.properties` (a separate file from the VS Code one). Two surfaces:

- JetBrains AI chat: `IJ_MCP_LAUNCH_ORIGIN=air-chat` with `CLAUDE_CODE_ENTRYPOINT=sdk-*`.
  **Default: off.** A missing, invalid or key-less file means Self-Healing is off until the user turns it on.
- JetBrains terminal: `CLAUDE_CODE_ENTRYPOINT=cli` with `TERMINAL_EMULATOR` containing `JetBrains`, and not
  started from a VS Code terminal (`TERM_PROGRAM=vscode`). **Default: on.** A missing, invalid or key-less
  file keeps the existing CLI scanning. Only a valid file that sets a false value turns it off.
- A valid file's `cx_self_healing_enabled` key decides the same way as in VS Code: a false value is off, any
  other value is on.
- The Checkmarx MCP gate (`mcp__*`) stands down with the file-write scan when Self-Healing is off (same as VS Code).
- The standalone `claude` CLI outside a JetBrains or VS Code host is unchanged.
- Needs ast-cli with Claude-in-JetBrains support to apply the IDE file's scanner flags and severity threshold in
  the native scan; without it the plugin's own stand-down still works.

---

### Changed in cx-devassist v1.0.5

#### Added — user-editable onboarding config (port of the Copilot plugin's cx-onboarding.properties)

- **User copy:** the bundled `config/cx-onboarding.properties` is copied to
  `~/.checkmarx/cx-onboarding.properties` on the first gate run, record-login observer run, or
  `cx_run.sh` call (the MCP bridge spawn at session start). It is never overwritten; a plugin update only
  appends keys it newly introduced, with their comment block. The copy is shared with the other
  cx-devassist plugins on the machine; keys this plugin does not know are ignored. New
  `cx_check.py seed-user-config` mode. The copy is created owner-only (0600) on POSIX.
- **URL / tenant precedence:** a valid `cx_base_auth_uri` / `cx_tenant` in the user copy now wins over
  the bundled value, per key. Both files use the same strict validation.
- **Scanner switches and severity threshold:** `cx_asca_scanner_enabled`, `cx_sca_scanner_enabled`,
  `cx_kics_scanner_enabled` (default on; only `false`/`0`/`no`/`off`/`disabled` turns one off) and
  `cx_severity_threshold` (`low`…`critical`, default `high`) are honoured by the `cx-devassist-asca`,
  `-sca` and `-kics` skills. Only the secrets switch (below) changes a gate decision.
- **Limitation:** the native `cx hooks claude-*` scan does not read the file yet (ast-cli applies it to
  Copilot CLI only), so a disabled scanner or a below-threshold finding can still block a write. The
  skills report those findings as ignored instead of remediating them.
- `cx_log.py`: `admin_config` results `seeded_user_copy` / `merged_user_copy`; declares the
  `unlicensed_override` event the gate already emitted.

#### Added — secret detection (port of the Copilot plugin's secrets support, AST-181538)

- **Gate:** the native `cx hooks claude-pre-file-write` scan runs the secret engine from cx 2.3.71, and
  that engine scans every file. So while `cx_secret_scanner_enabled` is on (the default) every
  `Write` / `Edit` / `MultiEdit` / `NotebookEdit` goes through the readiness chain, including `.md`,
  `.txt`, `.env`, `.sh` and the other types ASCA, KICS and SCA skip. With it off, only the ASCA / KICS /
  SCA files in `config/cx-scannable-files` are gated, as before. The switch only narrows the gate.
- **Config:** `cx_secret_scanner_enabled=true` added to `config/cx-onboarding.properties` (appended to an
  existing user copy by the merge); `config/cx-scannable-files` documents the secrets block (no entries).
- **New skill `cx-devassist-secrets`:** on-demand `cx scan secrets-realtime` and remediation via
  `mcp__Checkmarx__codeRemediation` (`type: secret`). Never prints a secret value; re-scans to verify
  (max 3 retries); suppression via `cx ignore-vulnerability --scan-type secrets --data @<temp-file>`.
  Honours the switch and `cx_severity_threshold`. The asca, kics and sca skills route secrets to it.
- **Minimum cx 2.3.67 → 2.3.71** at all four `CX_MIN_VERSION` sites.
- **Pinned cx download:** new `scripts/cx-release-tag` (2.3.71). `cx-bootstrap.sh` downloads and
  verifies checksums from `/releases/download/<tag>/` via `load_release_tag()` instead of resolving
  `latest`; `cx-asset-resolver.sh` takes the tag as an optional third argument
  (`ast-cli_<tag>_<os>_<arch>.<ext>`).
- **Limitation:** as for the other engines, the native scan does not read the switches or threshold yet,
  so with secrets off a secret finding can still block a write; the skill reports it as ignored.

---

### Changed in all Dev Assist CLI plugins (Claude, Copilot, Gemini, Cursor, Codex) — Unreleased

#### Added — Dev Assist analytics telemetry (AST-184026, AST-184125, AST-184127, AST-184129, AST-184131)

Each plugin now sends the Dev Assist analytics events the CLI plugins own, per the "Enhance Dev Assist
Analytics Dashboard" technical design. The installation event is out of scope. Scan and remediation
events are still sent by `cx hooks` itself (ast-cli, AST-195928); the plugin adds the context only it
knows.

- **Authentication event.** On the first gate pass with cx authenticated, and again after each new
  login (the gate saw cx unauthenticated and the credential file has changed since, so a backend
  timeout is not counted), the plugin runs
  `cx telemetry ai --type authentication --sub-type authentication --status success` with `--agent`
  (`Claude-CLI`, `Copilot-CLI` / `Copilot-VSCode`, `Gemini-CLI`, `Cursor-CLI`, `Codex-CLI`),
  `--ai-provider`, `--agent-version`, `--cx-plugin-version`, `--plugin-type CLI` and, when the gate
  saw the login command, `--event-attributes "authMethod=OAuth|APIKey"`. This call also creates the
  session id the later scan and remediation events carry. The event is marked sent only when cx
  reports success; a failed send (or a cx too old to send) is retried after 30 minutes.
- **Short sign-in commands.** The gate and the setup skills now show `cx auth login --apikey
  <your-api-key> --agent=<agent>-cli` (and the browser command) without `--agent-version`,
  `--cx-plugin-version` or `--ai-agent-session-id`. cx reads the versions from the plugin's
  `cx_telemetry_context` file, which the gate now writes as soon as it sees cx unauthenticated.
  Needs a cx build with that fallback (ast-cli `auth_login.go`); an older cx sends the login event
  without versions.
- **No duplicate or missing login event.** When cx sends the login event itself (`cx auth login
  --agent`), the plugin skips its own. It now decides by comparing `cx_session_id` in
  `checkmarxcli.yaml` with the value from before the login: a new id means cx reported it. A login
  without `--agent` still gets the plugin's event, and a skipped event no longer retries every 30
  minutes.
- **The session-id write is not a credential change.** cx rewrites `checkmarxcli.yaml` when it sends
  the event. The worker records that mtime change in `~/.checkmarx/cx_telemetry_cred.json` (shared by
  all plugins) and the gate's `_credential_mtime()` maps it back, so the scanner cache, the fresh-login
  window and the login history are unaffected.
- **Context for `cx hooks`.** `hooks/cx_run.sh` exports `CX_AGENT_VERSION`, `CX_PLUGIN_VERSION` and
  `CX_PLUGIN_TYPE` (read from `cx_telemetry_context` in the plugin's state dir, refreshed daily) so
  ast-cli can add them to its scan and remediation events. When the context file does not exist yet
  (the first scan of a session), `cx_run.sh` writes it before running cx, so the first events carry
  the versions too. In Cursor, a context written before the agent version was known is refreshed.
- **On-demand fixes are reported.** Each remediation skill (ASCA, KICS, SCA and, for Copilot, secrets)
  runs one `cx telemetry ai --type hooks-remediate --sub-type fixWithAIAssist` call with
  `remediationMode=DevAssist` after an on-demand fix is verified, with the fixed count, the highest
  severity and the finding ids. The skill reads the agent and plugin versions from the plugin's
  `cx_telemetry_context` file and passes them as `--agent-version` / `--cx-plugin-version`. Fixes made in response to a hook deny are already reported by
  `cx hooks` and are not reported again. The skills' `--optional-flags` agent labels use the `-CLI`
  form as well.
- **No ASTCLI login noise.** The gate's `cx auth validate` probe now passes `--agent <label>`. With the
  default agent, cx counted every cached probe as an AST-CLI authentication event.
- **Never in the way.** The version lookups, the cx capability check and the `cx telemetry ai` call
  run in a detached worker (`hooks/cx_telemetry.py`), so the gate never waits on them. Nothing is sent
  when the installed cx lacks the analytics flags. Any telemetry error is swallowed and logged as a
  `telemetry` event; it never changes a gate decision. `CX_TELEMETRY_DISABLE=1` turns it off; the test
  suites set it.
- Plugin versions: cx-devassist 1.0.4, copilot-devassist 1.0.5 (marketplace too), Gemini extension
  1.0.3, cursor-devassist 1.0.3, codex-devassist 1.0.3.

---

### Changed in cx-devassist for Copilot (copilot-devassist) — Unreleased

#### Added — Checkmarx Self-Healing setting for GitHub Copilot in VS Code (AST-180812)

GitHub Copilot in VS Code loads the Copilot plugin and runs its hooks. The plugin now respects the
Checkmarx VS Code extension's **Checkmarx Self-Healing** setting, which the extension writes to
`~/.checkmarx/cx-onboarding-ide.properties`. The terminal Copilot CLI never reads this file and is
unchanged, including a Copilot CLI started in VS Code's integrated terminal.

- VS Code detection: `PLUGIN_ROOT` under VS Code's `agentPlugins` folder (VS Code runs its own copy of
  the plugin there, whether installed by the Copilot CLI or from VS Code's marketplace; the terminal runs
  it from `~/.copilot/installed-plugins/`). Fallbacks when `PLUGIN_ROOT` is not set:
  `GITHUB_COPILOT_INTEGRATION_ID=vscode-chat` (VS Code's Copilot CLI chat sessions), then VS Code-shaped
  hook input (`tool_name` / `tool_input` / `hook_event_name` / `session_id`). `TERM_PROGRAM` /
  `VSCODE_*` are not used.
- Self-Healing off (valid file, `cx_self_healing_enabled=false`): in VS Code the file-write gate allows
  at once, before the bootstrap, cx, version, auth and licence checks, and logs `gate_decision` with
  `reason_code=self_healing_disabled`. `hooks/cx_run.sh` skips the native scan and the Stop hook, and
  each skill stops with a one-line notice. A missing or invalid file means on (today's behaviour).
- In VS Code, a valid IDE file's `cx_*_scanner_enabled` keys replace the terminal switches (the gate's
  secrets-only carve-out here; the native scan in a cx CLI build that reads the IDE file).
- `hooks/cx_run.sh` passes its VS Code decision to cx as `CX_COPILOT_HOST=vscode` (and unsets it
  otherwise) for the file-write scan and the Stop hook. VS Code's Copilot CLI chat sessions run the
  plugin from `~/.copilot/installed-plugins/`, which cx alone takes for the terminal, so the native scan
  used the terminal's `cx-onboarding.properties` scanner switches and threshold there. Needs a cx CLI
  build that reads `CX_COPILOT_HOST`. Both hooks now read stdin (replayed to cx) and run the host check
  on every call, which may spawn Python once to read the process tree.
- New shared shell helper: `hooks/_cx_ide_host.sh`.

---

### Changed in codex-devassist v1.0.1 (18-09-2026)

#### Added — on-demand KICS (IaC) scanning

- New `cx-devassist-kics` skill scans and remediates Infrastructure-as-Code files — Dockerfile,
  Terraform, Kubernetes YAML, `.auto.tfvars`, `.terraform.tfvars`, `.proto`, and similar templates —
  via `cx scan iac-realtime` and the Checkmarx MCP `codeRemediation` tool (`type: "iac"`).
- Routing guidance in the skill and README: source code → `cx-devassist-asca`; dependency
  manifests → `cx-devassist-sca`; IaC → `cx-devassist-kics`.
- Brings the Codex CLI plugin to parity with the KICS support already shipped for Claude Code,
  Copilot CLI, and Cursor in `cx-devassist v1.0.2`.

#### Added — structured audit for KICS fail-open skips

When KICS cannot run because a container engine is missing, not running, or an image pull fails,
ast-cli fail-opens the guardrail and surfaces a user message on stderr. The hook now records that
skip as a redacted `scan_decision` instead of silently allowing with no trace:

- New `hooks/_cx_scan_audit.sh` — parses the native scanner's stdout/stderr and maps KICS skip notes
  to allowlisted enums; never logs the raw message text.
- `scan_decision` events now accept `reason_code=iac_scan_skipped` plus optional `guardrail`,
  `container_engine` (`docker`, `podman`, `both`, `unknown`), and `skip_reason`
  (`engine_not_running`, `all_engines_not_running`, `engine_not_found`, `image_pull_failed`,
  `scan_error`, `unknown`).
- `hooks/cx_run.sh` sources the audit helper after stage-2 capture and passes the derived fields to
  `cx_log.py`.

---

### Changed in gemini-cli-devassist v1.0.1 (17-09-2026)

#### Added — on-demand KICS (IaC) scanning

- New `cx-devassist-kics` skill scans and remediates Infrastructure-as-Code files — Dockerfile,
  Terraform, Kubernetes YAML, `.auto.tfvars`, `.terraform.tfvars`, `.proto`, and similar templates —
  via `cx scan iac-realtime` and the Checkmarx MCP `codeRemediation` tool (`type: "iac"`).
- Routing in `GEMINI.md` and `docs/gemini-cli-devassist.md`: source code → `cx-devassist-asca`;
  dependency manifests → `cx-devassist-sca`; IaC → `cx-devassist-kics`.

#### Added — structured audit for KICS fail-open skips

When KICS cannot run because a container engine is missing, not running, or an image pull fails,
ast-cli fail-opens the guardrail and surfaces a user message on stderr. The hook now records that
skip as a redacted `scan_decision` instead of silently allowing with no trace:

- New `hooks/_cx_scan_audit.sh` — maps KICS skip notes to allowlisted enums; never logs raw message text.
- `scan_decision` events accept `reason_code=iac_scan_skipped` plus optional `guardrail`,
  `container_engine`, and `skip_reason`.
- `hooks/cx_run.sh` sources the audit helper after stage-2 capture and passes derived fields to
  `cx_log.py`.

---

### Changed in cx-devassist v1.0.2 (08-09-2026)

#### Added — on-demand KICS (IaC) scanning

- New `cx-devassist-kics` skill scans and remediates Infrastructure-as-Code files — Dockerfile,
  Terraform, Kubernetes YAML, `.auto.tfvars`, `.terraform.tfvars`, `.proto`, and similar templates —
  via `cx scan iac-realtime` and the Checkmarx MCP `codeRemediation` tool (`type: "iac"`).
- Routing guidance in the skill and README: source code → `cx-devassist-asca`; dependency
  manifests → `cx-devassist-sca`; IaC → `cx-devassist-kics`.
- Brings the Codex CLI plugin to parity with the KICS support already shipped for Claude Code,
  Copilot CLI, and Cursor in `cx-devassist v1.0.2`.

#### Added — structured audit for KICS fail-open skips

When KICS cannot run because a container engine is missing, not running, or an image pull fails,
ast-cli fail-opens the guardrail and surfaces a user message on stderr. The hook now records that
skip as a redacted `scan_decision` instead of silently allowing with no trace:

- New `hooks/_cx_scan_audit.sh` — parses the native scanner's stdout/stderr and maps KICS skip notes
  to allowlisted enums; never logs the raw message text.
- `scan_decision` events now accept `reason_code=iac_scan_skipped` plus optional `guardrail`,
  `container_engine` (`docker`, `podman`, `both`, `unknown`), and `skip_reason`
  (`engine_not_running`, `all_engines_not_running`, `engine_not_found`, `image_pull_failed`,
  `scan_error`, `unknown`).
- `hooks/cx_run.sh` sources the audit helper after stage-2 capture and passes the derived fields to
  `cx_log.py`.

---

### Added in gemini-cli-devassist v1.0.0 (03-09-2026)

#### Gemini CLI extension
- Initial release of `cx-devassist` for [Gemini CLI](https://github.com/google-gemini/gemini-cli), a fail-closed extension backed by [Checkmarx CxOne](https://checkmarx.com/)
- Distributed from the repository root (`gemini-extension.json`, `GEMINI.md`, `hooks/`, `scripts/`, `config/`, `skills/`) via `gemini extensions install`

#### Fail-closed BeforeTool gate
- Two-stage `BeforeTool` chain (`cx_check.sh --gemini-cli` → `cx_check.py`, then a native `cx hooks gemini-*` scanner) gating scannable file writes (`WriteFile` / `write_file` / `replace`) and Checkmarx MCP calls
- Shell commands (`run_shell_command`) are not gated; a non-blocking `cx_record_login` observer records OAuth URL + tenant for later re-auth
- Advisory `AfterAgent` hook (`cx hooks gemini-after-agent`) — Gemini's peer of Claude Code's `Stop` → `claude-stop`
- Deny shape is Gemini-specific: exit 0 with `decision: deny` and `systemMessage` (a non-zero exit is a hook *error*, not a block)

#### Skills
- `cx-cli-setup` — guided install and authentication (API key or browser OAuth) for the `cx` CLI; MCP reconnect uses `/mcp reload`
- `cx-devassist-asca` — on-demand SAST (ASCA) scan of a source file with inline remediation via the Checkmarx MCP server
- `cx-devassist-sca` — on-demand SCA scan of dependency manifests/lockfiles with inline remediation via the Checkmarx MCP server
- Hook-deny triage: present findings, ask **remediate** vs **suppress**, never auto-call MCP

#### Admin onboarding, scannable files, login history
- Optional `config/cx-onboarding.properties` lets an administrator pre-fill the Checkmarx One URL and tenant for OAuth sign-in
- `config/cx-scannable-files` gates only file types ASCA / KICS / SCA can scan
- Remembered login environments via `hooks/cx_record_login.sh` → `cx_login_history.json`

#### Remediation MCP
- Bundled in `gemini-extension.json` `mcpServers` (`cx mcp bridge`) — no manual MCP registration; re-spawn with `/mcp reload`

---

### Changed in cx-devassist v1.0.1 (21-08-2026)

#### The readiness gate now blocks only what Checkmarx can actually scan

Previously the gate denied **every** tool call — every shell command and every file write — whenever
`cx` was missing, outdated, unauthenticated or unlicensed. In practice that blocked ordinary
development (`git status`, `npm test`, `mvn verify`, `pytest`, `docker build`) while protecting
nothing: the native shell handler only checks an admin blacklist and dependency installs and **never
inspects file content**, so shell-written code (`cat > app.py`) was already unscanned on a healthy
`cx`. Field logs bore this out — every gate deny observed was "cx not ready", none was a security
finding, and every real finding came from `Write`/`Edit`.

- **Shell commands are no longer gated.** The `Bash|PowerShell` matcher no longer runs the readiness
  gate or the native scanner. Per-command hook cost drops from ~3400 ms to ~170 ms.
- **File writes are gated only for file types an engine can scan** — ASCA (source), KICS (IaC) and SCA
  (dependency manifests). The list is the new `config/cx-scannable-files`, mirroring the engines' own
  filters in `ast-cli`. Writes to `.md`, `.css`, `.sql`, `.html` and the like now proceed, because no
  engine would have scanned them. Note `.json` / `.yaml` **are** gated (KICS scans them), and a plain
  `.tfvars` is **not** (KICS lists only `.auto.tfvars` / `.terraform.tfvars`).
- **Unchanged for scannable files:** the full chain still runs — `CX_BINARY` validation, presence,
  version, capability, authentication, licensing, scanner-readiness, then ASCA/KICS/SCA plus
  blast-radius and file-size policy. Checkmarx MCP calls remain gated, and the install/upgrade
  bootstrap, `cx auth` / `cx configure` recovery and the `cx version` diagnostic all still work.
- **Rollback:** `CX_GATE_ALL_FILES=1` gates every file type again.
- **One** degraded state denies every file write regardless of type: no working Python 3, without which
  the gate cannot evaluate the file-type rule at all. cx present-but-unauthenticated and cx missing
  entirely both allow unscannable writes normally.

#### Added — remembered login environments

`cx auth login` takes two paths (`auth_login.go:57-86` in `ast-cli`). Given connection flags it skips
its prompt and persists **only** the refresh token (`auth_login.go:102`), leaving `cx_base_auth_uri` /
`cx_tenant` off disk; run bare and interactively it prompts via `PromptAuthConnection` and **does**
persist all three (`configuration.go:98-119`). An agent cannot answer a prompt, so an agent-issued
login is always the flag form — the one that persists nothing. Observing the command as it is issued
is therefore how those values are captured, and the `Bash|PowerShell` matcher keeps exactly one hook,
a **non-blocking observer**:

- `hooks/cx_record_login.sh` — records the URL + tenant of a `cx auth login` as *pending*
  (snapshotting the credential timestamp **before** the login runs, which is what later promotion
  requires), then exits 0 on every path. It emits no permission decision and cannot block a command.
  A pure-shell prefilter keeps ordinary commands from spawning Python at all.
- The gate promotes a pending pair to *confirmed* on the next successful authenticated call, and a
  later logged-out deny offers up to 3 confirmed pairs as choices the developer picks from.
  OAuth only — an API-key setup carries no URL/tenant to record.

#### Added
- `config/cx-scannable-files` — the scannable file types, with exactly one reader
  (`cx_check.py`'s `_is_scannable_file`).
- `tests/test_cx_check_scannable_files.py` and `tests/test_cx_check_login_history.py`, plus the shared
  `tests/_gatelib.py` harness. Run them with `tests/run-tests.sh`, which executes each suite in its
  OWN process: both plugin roots ship a module named `cx_check`, so a flat
  `python -m unittest discover -s tests` lets whichever suite imports first win `sys.modules` and
  silently swaps the module under test. Two copilot-side packaging checks fail on a clean tree — a
  marketplace name mismatch, and a `cx-mcp-guard.sh` floor of `2.3.57` against a `cx-min-version` of
  `2.3.58` — both pre-existing and outside this plugin.

#### Added — Apple and Ruby dependency manifests
`config/cx-scannable-files` now lists the SCA manifests for CocoaPods, Carthage, Swift PM, Ruby and
Dart: `Podfile`, `Cartfile`, `Cartfile.private`, `Gemfile`, `Package.swift`, `*.podspec` and
`*.podspec.json`.

Swift PM's multi-toolchain variants (`Package@swift-5.9.swift`) needed a new match kind,
`swiftprefix:` — a `.swift` file is a manifest only when its basename carries that prefix, exactly as
`requirements.txt` is one but `changelog.txt` is not. Gating on the `.swift` extension alone would
have pulled in every Swift source file in the repo; `App.swift` stays ungated, because no engine
scans it.

Both prefix rules are now keyed by extension in `_PREFIX_KINDS_BY_EXT`, from which `_SCANNABLE_KINDS`
is derived, so adding a kind is one entry in one place. That mattered: `swiftprefix:` first shipped in
the config while the parser still recognised four kinds, and an unrecognised kind is dropped
SILENTLY — the line read correctly and gated nothing. Drift guards now fail the build in both
directions: a kind the config declares but the code does not implement, and a kind the code
implements but the config never uses.

Measured across 68 filenames: 8 newly gated, **0 newly ungated**.

#### Notes
- The file-type rule is implemented **once**, in `cx_check.py`. A shell mirror was written so the
  cx-absent and no-Python deny branches could apply it too, then removed: keeping two implementations
  of one security decision in agreement produced three fail-open divergences. Neither branch needed a
  copy in the end — see the cx-absent fix below; the no-Python branch cannot run Python by definition
  and so denies every file write.
- `cx_check.py`'s Bash-only carve-outs (steps 1, 2, 5) and `CX_GATE_ALL_COMMANDS` are unreachable while
  shell is unrouted. They are annotated in place rather than deleted, so re-wiring shell onto the gate
  cannot silently open it.

#### Fixed
- **A trailing slash on `--base-auth-uri` silently discarded the remembered login.** `_ADMIN_URL_RE`
  permits no `/` in its host charset, so `https://host/` never validated even though `cx auth login`
  accepts that spelling and succeeds: `_parse_login_flags` returned `None` and the attempt was
  dropped with no entry and no log line. Observed on a test VM where three successful logins left no
  trace, while a failed one — typed without the slash — became the only remembered pair, and would
  have been promoted to `confirmed` off the credential write of a later, unrecorded, successful
  login. Base URIs are now canonicalized and validated by a single `_valid_base_uri` funnel shared by
  the three boundaries that accept one: command parsing, stored history entries, and the admin
  `config/cx-onboarding.properties`, which lost an admin's pre-fill the same way. A new
  `login_history action=skipped` audit event records any `auth login` that could not be remembered.
- **An invalid `CX_BINARY` sent agents into an unbreakable loop.** The `cx_binary_invalid` deny said
  "unset it to use cx from PATH" and nothing more, so an agent would suggest `/cx-cli-setup`, watch the
  bootstrap install `cx` successfully, and hit the identical deny again — forever — because a pin
  shadows the canonical store the bootstrap writes. Seen twice on a test VM whose `CX_BINARY` pointed
  at a leftover `C:\Cursor-plug\cx.exe`. It now carries the existing `_cx_binary_pin_note()` (already
  wired to `below_min` and `unrunnable`), which states that setup cannot fix it and gives the three
  real options, and the guidance now names the canonical store instead of only PATH.
- **Audit records vanished on Windows hosts reachable only via the `py` launcher.** `cx_run.sh` looked
  for `python3` then `python` at three separate inline sites — none tried `py -3`, which `cx_check.sh`
  had probed all along. On a normal python.org install exposing only `py`, every `scan_decision` and
  `mcp_connect` record was silently dropped, silently because logging is best-effort by contract. The
  three copies are now one `_cxrun_log()` helper that also tries `py -3`; verified by running with
  `python`/`python3` removed from PATH — the pushed version wrote nothing, this one writes the record.
- **A cx-less machine still blocked every file write.** `cx_run.sh`'s cx-unresolvable branch denied all
  `pre-file-write` calls, overriding stage 1 — which had already evaluated the same call correctly and
  logged `allow / unscannable_file`. Because verdicts merge most-restrictive-wins, stage 1 being right
  was not enough. Found by running the plugin on a VM with no cx: writing a one-line `list_files.sh`
  was refused with "the cx CLI could not be resolved … BLOCKED fail-closed", i.e. the original
  "it blocks everything" complaint relocated from shell to file writes. That branch now defers on a
  file write and keeps denying Checkmarx MCP calls. No file-type logic was added to shell to do it.
  Regression-tested in `tests/test_cx_check_scannable_files.py::CxAbsentStageTwo`, which drives the
  real scripts with all three cx resolution tiers defeated.
- `hooks/cx_check.sh` and `hooks/cx_run.sh` had CRLF line endings in the working tree despite
  `.gitattributes` pinning `*.sh` to LF (repo blobs were already LF). A stray `\r` breaks `sh` on
  Windows Git Bash, which the gate treats as a fail-open hole. `cx-scannable-files` is now pinned too.

---

### Added in cx-cursor-plugin v1.0 (23-07-2026)

#### Cursor Plugin
- Initial release of `cx-cursor-plugin`, a Checkmarx MCP integration for [Cursor IDE](https://cursor.com/)
- MCP server registration through Cursor's plugin marketplace mechanism
- Distributed via Cursor Marketplace under the `security` category

#### Features
- Cursor IDE integration with Checkmarx MCP server.
- Seamless configuration with Checkmarx One API credentials (API Key or OAuth2)
- Support for local development installation from repository

---

### Added in cx-devassist v1.0 (17-07-2026)

#### Claude Code Plugin
- Initial release of `cx-devassist`, a fail-closed Claude Code plugin backed by [Checkmarx CxOne](https://checkmarx.com/)
- Distributed via `.claude-plugin/marketplace.json` under the `security` category

#### Fail-closed PreToolUse Gate
- Two-stage PreToolUse hook chain (`cx_check.sh` → `cx_check.py`, then a native `cx hooks claude-*` scanner) gating `Write` / `Edit` / `MultiEdit` / `NotebookEdit`, `Bash` / `PowerShell`, and MCP tool calls
- Fails closed on any uncertainty — a missing, outdated, incapable, or unauthenticated `cx` binary denies the action with an actionable message instead of letting it through unscanned
- Cross-OS hardening: hooks invoke `sh` (never bare `bash`, which Windows resolves to a WSL stub) and shipped scripts are pinned to LF line endings via `.gitattributes`
- `cx-mcp-guard.sh` centralizes the version/capability decision shared by the MCP bridge spawn (`cx_run.sh`) and the bootstrap installer's verify step, replacing two independently drifting checks
- Structured, redacted JSONL audit logging (`cx_log.py`) of gate and scan decisions to `~/.checkmarx/agent-logs/<assistant>/cx-devassist.jsonl`, including a new `mcp_connect` event and self-explanatory `reason_code` values for scan decisions

#### Skills
- `cx-cli-setup` — guided install, PATH setup, and authentication (API key or browser OAuth) for the `cx` CLI
- `cx-devassist-asca` — on-demand SAST (ASCA) scan of a source file with inline remediation via the Checkmarx MCP server
- `cx-devassist-sca` — on-demand SCA scan of dependency manifests/lockfiles with inline remediation via the Checkmarx MCP server
- Remediation guidance refined to scope fixes to in-scope findings only, reporting pre-existing vulnerabilities as out-of-scope

#### Admin Onboarding
- Optional `config/cx-onboarding.properties` lets an administrator pre-fill the Checkmarx One URL and tenant for OAuth sign-in, with strict validation and no out-of-tree override

#### Remediation MCP
- Bundled `.mcp.json` auto-starts the Checkmarx MCP server (`cx mcp bridge`) for remediation tooling — no manual `claude mcp add` step required

#### Repository restructuring
- Reworked the root README to describe **Checkmarx Agentic AI** as a whole (MCP server + Claude Code plugins), moving MCP-specific documentation to `README-MCP.md`
- License clarified to Apache 2.0 across the plugin and root documentation

---

### Added in v1.0 (24-o6-2026)

#### Core MCP Server
- Initial release of the Checkmarx Security MCP Server
- Multi-protocol transport support: `stdio`, `sse`, and `http` (streamable HTTP)
- Modular architecture enabling independent team contributions per module

#### Authentication
- API Key authentication via `Authorization` header
- OAuth2 authentication with Dynamic Client Registration (DCR) support

#### Scanning Tools (7 tools)
- `planScan` — Recommend scan engines before triggering
- `triggerScan` — Start scans in CLI (local code) or API (repository URL) mode
- `getScanDetails` — Retrieve scan status, progress, and severity summary
- `getLatestScans` — Fetch recent scans for a project
- `listScans` — List scans with status, date range, and branch filters
- `listFindings` — List vulnerabilities with severity filtering
- `getFindingDetails` — Get detailed information for a specific finding

#### Project Management Tools (4 tools)
- `resolveProject` — Resolve a project by name (exact match, candidates, or not found)
- `createProject` — Create a new Checkmarx One project
- `listProjects` — Browse or search all projects
- `getProjectConfig` — Retrieve full project configuration

#### Application Management Tools (4 tools)
- `listApplications` — Browse or search applications
- `createApplication` — Create a new application
- `getApplicationDetails` — Get application details by ID
- `associateProject` — Link projects to an application

#### Analytics & Risk Tools (7 tools)
- `getTenantVulnerabilitiesSummary` — Returns org-wide severity counts by engine over a time window (trends).

#### Remediation Tools (3 tools)
- `codeRemediation` — Provides fixes for code-level issues: SAST, secrets, and IaC misconfigurations.
- `packageRemediation` — Analyzes and remediates a specific vulnerable or malicious package/dependency.
- `imageRemediation` — Provides remediation for container image CVEs and safer base-image alternatives

#### MCP Resources (5 resources)
- `cxone://engines` — Supported scan engine definitions (SAST, SCA, KICS, Secret Detection)
- `cxone://severity-levels` — Vulnerability severity level definitions
- `cxone://finding-states` — Finding lifecycle states
- `cxone://scan-statuses` — Scan execution status definitions
- `cxone://capabilities` — Server capabilities and tool routing rules

#### MCP Prompts (1 prompt)
- `security-scan` — Guided end-to-end scan workflow with engine selection, project resolution, and results

#### Scan Engines Support
- **SAST** — Static Application Security Testing (30+ languages)
- **SCA** — Software Composition Analysis (open-source dependencies)
- **KICS** — Infrastructure as Code security (Terraform, CloudFormation, Kubernetes, Dockerfile)
- **Secret Detection** — Hardcoded credentials, API keys, and tokens

#### Integrations
- Checkmarx One platform (SAST, SCA, KICS, Container Security)
- OpenTelemetry for distributed tracing and structured logging

#### IDE & Client Support
- All MCP client which supports API key and OAuth2 with DCR authentication
- Example: Windsurf, GitHub Copilot, Claude, Cursor, Gemini CLI etc.

