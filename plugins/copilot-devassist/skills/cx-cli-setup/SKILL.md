---
name: cx-cli-setup
description: "Installs, configures, and authenticates the Checkmarx cx CLI (API key or browser OAuth sign-in). Use for direct Checkmarx sign-in requests or when the cx CLI is missing, outdated, or not authenticated. Invoke as: cx-devassist:cx-cli-setup"
---

# CX CLI Setup

Guides the developer through installing, upgrading, and authenticating the Checkmarx One `cx` CLI so
the security plugin can operate. The OS is known from the GitHub Copilot CLI (copilot-agent) session — use the matching
path; no detection command is needed. Detailed steps live under `references/` (see Additional
Resources); this router is the spine.

## When to Use

- The `cx` CLI is not installed or not found in PATH
- A hook blocked an operation because `cx` is missing or below the minimum version
- The developer explicitly runs `/cx-cli-setup` to reconfigure or reauthenticate
- The plugin detected expired credentials and needs a re-auth step

## VS Code Self-Healing (check first)

Only when you are running in **VS Code** (GitHub Copilot Chat in VS Code: the environment variable `PLUGIN_ROOT` points into VS Code's `agentPlugins` folder — not the terminal Copilot CLI, including a Copilot CLI started in VS Code's integrated terminal): read `~/.checkmarx/cx-onboarding-ide.properties` (Windows: `%USERPROFILE%\.checkmarx\cx-onboarding-ide.properties`), which the Checkmarx VS Code extension writes. If it contains `cx_self_healing_enabled=false` (also `0`/`no`/`off`/`disabled`) and its `cx_schema_version` is absent or `1`, the user has turned Checkmarx Self-Healing off in VS Code settings: **do not install, upgrade or authenticate cx**; reply with one line saying Checkmarx Self-Healing is disabled in VS Code settings, then stop. Self-Healing is off by default: a missing file, a missing key or another `cx_schema_version` also means it is off — stop the same way. Only a file that sets `cx_self_healing_enabled` to `true` means enabled — continue. In the terminal Copilot CLI skip this step: it never reads that file.

## Phase 0 — Assess Current State

Run both checks to decide where to enter:

```bash
which cx 2>/dev/null || where cx 2>nul   # Check 1 — is the CLI present?
cx auth validate                          # Check 2 — only if present
```

| CLI present | Auth result | Action |
|---|---|---|
| No | — | Offer the custom-path option (`references/troubleshooting.md`), then go to Phase 1 |
| Yes | Success | Tell the developer all looks good; ask if they want to reconfigure/reauth anyway. If no, exit. |
| Yes | Credential failure (invalid/revoked/expired) | CLI is installed but auth failed — skip to Phase 2. |
| Yes | Network failure (DNS/refused/timeout) | CLI is installed but the server is unreachable — do not go to Phase 2; have them check network/proxy, then re-run `cx auth validate`. |

Distinguish the two failures from the `cx auth validate` error text: credential failures contain
"invalid"/"unauthorized"/"401"/"forbidden"; network failures contain "no such host"/"connection
refused"/"timeout"/"dial tcp".

## Phase 1 — Install the CLI

The plugin ships a self-contained installer, `scripts/cx-bootstrap.sh`, that downloads the right
release asset for this OS/arch, verifies its checksum (fail-closed by default), and installs `cx` to
the **canonical store** (`%LOCALAPPDATA%\Checkmarx\cx\cx.exe` on Windows, `~/.checkmarx/bin/cx` on
Unix). It needs only `bash` (Git Bash on Windows) — no Python.

> **In-session activation:** the gate resolves cx from the canonical store by **absolute path**, so it
> clears on your **next tool call with no restart** — even though a running GitHub Copilot CLI (copilot-agent) captured its
> PATH at startup and cannot see the newly-persisted PATH entry. You do **not** need to place cx into
> an on-PATH folder or "activate" it, and you must **never hand-place a second copy**. (The
> remediation MCP resolves cx by absolute path too, via `cx_run.sh`; it activates after one `/mcp reload`.)

When a hook blocked an operation, its deny message already contains the exact command by resolved
absolute path — e.g. `bash "/…/plugins/cx-devassist/scripts/cx-bootstrap.sh" install`. Use it
verbatim. **Do not** substitute `${PLUGIN_ROOT}` — it is injected only into hook execution
and is empty in the Bash shell, so a path built from it will not resolve.

Ask the developer once: **"Install/upgrade Checkmarx CLI now? (Y/n)"** On **Y**, run the bootstrap
command (`install`). On **n**, or if `bash`/Git Bash is unavailable, use the per-OS steps in
`references/manual-install.md`. Then go to Phase 1a.

## Phase 1a — Verify Installation

```bash
cx version
```

- **Returns a version** → "The `cx` CLI is installed. Version: `<version>`." Proceed to Phase 2.
- **Fails with `command not found` / 127** → on a **first-install session this is EXPECTED and does
  NOT mean the install failed.** The bootstrap writes cx to the **canonical store**
  (`%LOCALAPPDATA%\Checkmarx\cx\cx.exe` / `~/.checkmarx/bin/cx`), which the **gate** resolves by
  absolute path — but that store is **not on the agent shell's frozen PATH**, so a bare `cx` 127s here.
  Do **NOT** loop re-running the bootstrap because of it. The real installed/capable signal is the
  **gate's deny reason on your next gated action**:
  - **"not authenticated"** → cx is installed **and** capable — proceed to Phase 2 (auth).
  - **"not installed"** → the bootstrap genuinely did not land cx; re-run `install` once.
  - **"incapable" / below minimum version** → not a PATH problem, and re-installing won't help (see
    `references/troubleshooting.md`); do **not** hand-place a cx binary.

  To confirm the binary directly without relying on PATH, invoke it by its canonical absolute path:
  `"$HOME/.checkmarx/bin/cx" version` (Unix) or `"$LOCALAPPDATA/Checkmarx/cx/cx.exe" version` (Windows).

**Version gate:** the minimum is `scripts/cx-min-version` — the oldest ast-cli release this plugin
supports. A build **below** it is a hard block on every gated action — including
`cx auth login` — so upgrade via `references/upgrade.md`. A `cx version` reporting the literal `dev`
sentinel bypasses the numeric check (auth still applies); don't treat `dev` as a failure.

## Phase 2 — Authenticate the CLI

If the developer directly asks to sign in with an API key, go to Path A. If they ask to
sign in with a browser, go to [Path B](references/oauth.md). Both routes apply even if no
file action has triggered the auth gate. For browser sign-in, use any URL and tenant
already supplied and ask only for details still needed.

Two methods: **API key** (simplest — the key encodes server URL, auth URL, and tenant) and **browser
sign-in (OAuth)** (logs in via browser/MFA; saves a refresh token as `cx_apikey`).

> **Admin pre-fill (OAuth only):** if an administrator filled the plugin's
> `config/cx-onboarding.properties` with a URL + tenant, those values are embedded directly into the
> gate's `cx auth login` recovery command, and the OAuth flow **skips the URL/tenant question**. See
> `references/oauth.md`. An API key needs neither, so this pre-fill does not affect Path A.

**Capability check — does this build support browser sign-in?** Exit codes vary, so check the
subcommand list:

```bash
cx auth --help
```

- `login` listed (with `logout`/`register`/`validate`) → both paths available; ask the choice below.
- `login` NOT listed → this build predates browser sign-in; only **Path A (API key)** is available.

When both are available, ask **Question 1 — auth method** with the **`AskUserQuestion` tool** (not a
chat message), `multiSelect: false`, header `Auth method`, **API key first**:

- **API key** — *"Simplest. The key already carries your server URL and tenant."*
- **Browser sign-in (OAuth)** — *"Log in through your browser with MFA. I'll need your Checkmarx One URL and tenant."*

(Ignore any auto-appended "Other"; don't add a third option.) Route — **ask this only once**: **API
key → Path A** (below); **Browser sign-in → Path B** (`references/oauth.md`).

### Path A — API key

Before showing the login command, resolve `../../hooks/cx_record_login.sh` relative to this skill
to its absolute path. Run `sh "<absolute-hook-path>" prepare-api-key-auth` inside this Copilot
conversation. The shell hook supplies the current session context. This preparation uses no API key.

When the helper reports that the context was prepared, use the API-key command below
without telemetry flags. The confirmation step sends the event with the Copilot session
metadata after validating the saved credential.

If the recovery message provides an API-key sign-in command, use it. Otherwise run
`auth login --help` with the resolved `cx` executable before giving the developer a command.
When the login help documents API-key sign-in, give the developer this command to run in their
own terminal:

```bash
cx auth login --apikey <your-api-key>
```

If preparation is unavailable, terminal Copilot CLI can use CLI-owned telemetry. When `cx auth login --help` documents API-key sign-in, give the developer
`cx auth login --apikey <your-api-key> --agent=copilot-cli` with no other flags; cx reads the
agent and plugin versions from this plugin. Use Phase 3 to
validate this command's result. VS Code Copilot follows its existing authentication path.

Use this fallback only after confirming that the installed CLI lacks API-key sign-in. A global
`--apikey` flag alone does not indicate support:

```bash
cx configure set --prop-name cx_apikey --prop-value <your-api-key>
```

Give the instructions and the applicable command in one message. Tell the developer to go to
**Settings → Identity and Access Management → API Keys → Create Key** in Checkmarx One, copy the
key shown once, and replace `<your-api-key>` in their own terminal. Keep the key out of chat.
Wait for the developer to confirm that the terminal login succeeded. If the helper prepared
the context, run `sh "<absolute-hook-path>" confirm-api-key-auth` in the same Copilot
conversation and use its validation result for Phase 3. Otherwise run the regular Phase 3 validation. The key supplies the server URL, auth URL, and
tenant. If the CLI stores credentials in `~/.checkmarx/checkmarxcli.yaml` (Windows:
`%USERPROFILE%\.checkmarx\checkmarxcli.yaml`), restrict access to that file.
[Create an API key](https://docs.checkmarx.com/en/34965-188712-creating-api-keys.html)

## Phase 3 — Verify Connectivity

```bash
cx auth validate
```

- **Success** → "Authentication verified. The plugin is ready to scan."
- **Credential failure** → offer to re-enter (return to Phase 2). Do not proceed.
- **Server unreachable** → likely self-hosted base URIs or a network/proxy issue: `references/troubleshooting.md`.
- **Permission error** (authenticated, no project access) → advise contacting the Checkmarx admin.

## Phase 4 — Complete

**Acceptance is that the _hook path_ is live — not merely that `cx version` prints in the shell.**
The hooks resolve `cx` in a separate process with a different PATH snapshot, so confirm both:

1. **The gate clears** — the next gated tool call proceeds (no longer denied) and the `Stop` hook no
   longer errors with `cx: command not found`. After a bootstrap install this happens on the very next
   call with **no restart**, because the gate resolves the canonical store by absolute path.
2. **The MCP is loaded** — run `/mcp reload` (or `/restart` if that doesn't reconnect it), then `/mcp show Checkmarx` shows `Checkmarx` Connected
   (`references/mcp.md`).

Only once the gate clears: "Setup complete. The `cx` CLI is installed, configured, and
authenticated, and the security hooks are enforcing." If a scannable-file write is still denied after `cx
version` works in the shell, see `references/troubleshooting.md`.

## Error Handling (Any Phase)

- Surface the specific error — never a generic "something went wrong."
- Identify which phase failed; let the developer correct and retry **that step only** — no restart.
- If they cancel: "Setup is incomplete; the plugin stays blocked. Run `/cx-cli-setup` to resume."

## Re-Authentication Only (Expired Credentials)

If invoked only because credentials expired (CLI already installed and configured), skip Phases 0–1
and start at Phase 2: "Your Checkmarx One credentials have expired. Let's re-authenticate — no
reconfiguration needed." If the developer already chose a method, use that choice. Otherwise re-show Question 1
with the previous method suggested, then route: **API key →** generate a new key and follow Phase 2 Path A
(keys expire after 30–365 days per tenant policy); **Browser sign-in →**
`references/oauth.md` (re-auth section).

## Additional Resources

- `references/manual-install.md` — per-OS manual install (no bootstrap / no bash); `CX_REQUIRE_CHECKSUM`.
- `references/windows-path-activation.md` — Windows in-session placement + User-scope PATH persistence.
- `references/oauth.md` — Path B browser sign-in, token safety, re-auth.
- `references/upgrade.md` — upgrading a below-minimum CLI.
- `references/mcp.md` — the remediation MCP and `/mcp reload`.
- `references/troubleshooting.md` — cx-not-on-PATH, self-hosted URIs, gate-still-denied, `CX_BINARY`.

## Quick Reference

| Command | Purpose |
|---|---|
| `cx version` | Verify CLI is installed |
| `cx auth login --apikey <key>` | Path A: API-key sign-in on supported builds |
| `cx configure set --prop-name cx_apikey --prop-value <key>` | Path A: API-key setup on older builds |
| `cx auth login --base-auth-uri <URL> --tenant <tenant> --agent=copilot-cli` | Path B: browser sign-in on supported builds |
| `cx auth logout` | Revoke the current refresh token and clear stored credentials |
| `cx auth validate` | Verify authentication |
| `cx utils env` | Show current configuration |

Releases: https://github.com/Checkmarx/ast-cli/releases ·
Quick-start: https://docs.checkmarx.com/en/34965-68621-checkmarx-one-cli-quick-start-guide.html ·
Environment/region URLs + tenant lookup: https://docs.checkmarx.com/en/34965-68530-logging-in-to-checkmarx-one.html
