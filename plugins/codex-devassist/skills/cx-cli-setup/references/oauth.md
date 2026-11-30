# Path B — Browser sign-in (`cx auth login`)

The browser flow opens the Checkmarx One login page, the developer logs in (with MFA), and the
CLI saves the resulting OAuth refresh token as `cx_apikey` automatically. On a fresh setup there
is no stored config to derive from, so collect the **URL + tenant** first — as Question 2, in one
step.

> **Prerequisite:** Path B is offered only when `cx auth login` exists in this build (the
> capability check in Phase 2: `login` listed under `cx auth --help`). If it is not listed, use
> Path A (API key).

**Never guess or default the URL or tenant** (e.g. do not try an assumed tenant like `checkmarx` or
a guessed host like `https://iam.checkmarx.net`) — both are org-specific and a wrong guess just
burns a failed login round-trip.

**First check what the gate's deny message already provides — it decides which form of Question 2
(if any) to use.** Precedence: admin pre-fill > remembered history > free text:
- If the deny recovery command already shows a **real** `--base-auth-uri <URL> --tenant <tenant>`
  (concrete values, not the literal `<url>` / `<tenant>` placeholders) marked **PRECONFIGURED BY
  YOUR ADMINISTRATOR**, use those values as-is: go straight to running that login command and do
  **not** ask Question 2 at all.
- If the deny message lists environments marked **PREVIOUSLY LOGGED IN** (URL + tenant pairs this
  developer used before — the gate remembers each successful `cx auth login` in
  `~/.checkmarx/agent-logs/codex/cx_login_history.json`), ask Question 2 in its **history form**
  below. Never silently auto-pick a listed pair — the developer may want a different tenant this
  time.
- Only when the flags are still **bare placeholders** (`<url>` / `<tenant>`) do you ask Question 2
  in its **free-text form** below.

**Question 2 (history form) — ask with the `AskUserQuestion` tool**: the deny message's listed
pairs ARE preset options, so the tool fits here (unlike the free-text form). Use
`multiSelect: false`, header `Environment` (headers are capped at 12 characters), one option per
listed pair — label
`<tenant> @ <host>`, most recent first, in the deny message's order — and rely on the tool's
built-in "Other" for a different URL + tenant (don't add your own "new values" option).
- **Pick** → run that pair's ready-to-run login command from the deny message **verbatim**.
- **"Other"** → fall through to the free-text form below; that follow-up is the single permitted
  extra turn (it consumes the free-text form's one re-show).
A successful login with new values is remembered automatically by the gate — you never write any
history file yourself.

**Question 2 (free-text form) — ask in a plain chat message (NOT `AskUserQuestion`)**: the tenant is
org-specific free text with no preset options, and one `AskUserQuestion` cannot return two
independent free-text values. Collect both in a single reply:

> "Browser sign-in it is. Reply with **two things, comma-separated**, in one message — your URL,
> then your tenant:
> 1. **The URL you use to reach Checkmarx One** in your browser — pick your region or paste your own:
>    US `https://ast.checkmarx.net` · US2 `https://us.ast.checkmarx.net` · EU `https://eu.ast.checkmarx.net` · EU2 `https://eu-2.ast.checkmarx.net` · ANZ `https://anz.ast.checkmarx.net` · India `https://ind.ast.checkmarx.net` · or your on-prem URL
>    (full region list + how to find your tenant: https://docs.checkmarx.com/en/34965-68530-logging-in-to-checkmarx-one.html)
> 2. **Your tenant** — the Checkmarx One organization you sign in under.
>
> Example: `https://eu.ast.checkmarx.net, acme-corp`
> (Don't know them? The **URL** is what's in the browser address bar on Checkmarx One; the
> **tenant** is shown in Settings → your organization. Or pick **API key** instead — it needs neither.)"

Derive the two flags from the reply:
- **URL** → `--base-auth-uri`. Normalize to scheme+host only — strip any path, query, and trailing
  slash (`https://eu.ast.checkmarx.net/auth/` → `https://eu.ast.checkmarx.net`); prepend `https://`
  if the scheme is missing. The developer never needs the IAM/auth host: `cx` follows the app host's
  `/auth` redirect to IAM during OIDC discovery (cloud and on-prem).
- **Tenant** → `--tenant`, passed verbatim.

Keep it to **two questions total** — never split into a third turn. The history-form
`AskUserQuestion` IS Question 2; an "Other" pick followed by the free-text prompt still counts as
Question 2 (it consumes the one re-show below). If the reply has only one
value or no URL token, re-show the same combined prompt once. If `cx auth login` later fails with
*"realm not found — check --tenant and --base-auth-uri"* (a rare deployment that doesn't redirect
`/auth` to IAM), fall back to Path A.

**Run the login command with the URL, tenant, and agent label shown below.** The CLI does not
persist the URL or tenant and ignores the realm embedded in any stored token. Omitting `--base-auth-uri` fails with
a "missing URI" error and omitting `--tenant` fails with "please provide tenant". Run it with stdout
discarded (see the security note).

**Invoke cx exactly as the gate's deny message spells it out — do not type a doc-static `cx auth
login`.** On a first-install session `cx` is **not on PATH**, so a **bare** `cx auth login` exits 127
(`command not found`). The auth deny message **embeds the resolved recovery command with cx's absolute
path** (the canonical store — `~/.checkmarx/bin/cx` on Unix, `%LOCALAPPDATA%\Checkmarx\cx\cx.exe` on
Windows — while cx isn't yet on PATH).
When the auth gate supplied a recovery command, keep its resolved executable, agent label,
and metadata flags. For a custom environment, fill in the confirmed URL and tenant.

For a direct browser sign-in with no recovery command, use the resolved cx executable and the
confirmed URL and tenant. Build the login command with `--agent=codex-cli`. Run
`cx auth login --help` with that executable and include every supported flag with an available value:

- `--agent-version` from the running client (`codex --version` if needed).
- `--cx-plugin-version` from the installed plugin's manifest version.
- `--ai-agent-session-id` from the current agent session when exposed by the runtime.

Replace the metadata placeholders with actual values, and omit any flag with no available value
or no CLI support. Keep the stdout redirection at the end of the command.


```bash
# Use the resolved cx executable path:
"$HOME/.checkmarx/bin/cx" auth login --base-auth-uri <your Checkmarx One URL> --tenant <tenant> --agent=codex-cli --agent-version=<agent-version> --cx-plugin-version=<plugin-version> --ai-agent-session-id=<session-id> 1>/dev/null
```

**Run this YOURSELF with Codex CLI's shell tool — do NOT hand it to the developer to run manually.**
This is the OAuth path: the agent runs the resolved login command itself (unlike an API key, which the
*developer* sets because it is a plaintext secret). The security gate's auth-recovery carve-out admits
`cx auth …` / `cx configure …` commands — including the resolved absolute-path form the deny message
hands you — through even while it is blocking every other action (that is exactly why the carve-out
exists), so you never need to defer to the developer here. The browser opens automatically on the
developer's machine; they only complete the login there. If an earlier shell call was denied by the
gate, that does NOT mean the resolved `cx auth login` will be — the recovery commands are allowed;
run it.

- The default browser opens automatically. Tell the developer: *"Your browser is opening — complete
  the Checkmarx login and MFA there. You have about 5 minutes."*
- Progress text ("Opening browser to…", "Waiting for authentication…") goes to **stderr**, so it
  stays visible; only the secret-bearing stdout is dropped.
- The command **blocks until the developer finishes** (or times out after ~5 minutes). **Run it in
  the foreground — never background it** (the tool's own async/background option), and give it a
  timeout of at least 5–6 minutes so it isn't killed early. Backgrounding hides a hang from you: you
  need the real exit status to tell a genuine timeout from the Windows-sandbox stall below.

> **Windows sandbox note.** Codex CLI's default `[windows] sandbox = "unelevated"` can prevent this
> command from surfacing the browser or completing the localhost callback. Run this specific
> invocation with `sandbox_permissions: "require_escalated"` (justification: OAuth needs visible
> browser/desktop access for the login + MFA redirect) rather than asking the developer to change
> their global `sandbox` setting to `"elevated"` — keep that global setting as-is and escalate only
> this one command.
- Headless / SSH (no browser): add `--no-browser`; the CLI prints the authorize URL to stderr.
- On the redirect to `http://localhost:<port>/checkmarx1/callback` the token is saved as
  `cx_apikey`. Confirm success with `cx auth validate` (Phase 3) — do not read the login output.

> **Security — never capture the token.** In default mode `cx auth login` prints
> `CX_APIKEY=<token>` (a live refresh token) to **stdout** for scripting parity. Discard **stdout
> only**, using the shell's null device — bash/zsh/Git Bash `1>/dev/null`, PowerShell `1>$null`,
> cmd `1>NUL` — and leave stderr attached. The token is still written to the cx config on disk
> (`~/.checkmarx/checkmarxcli.yaml`, the `cx_apikey` field), which is where every `cx` command and
> the bundled remediation MCP read it from. Treat the login as fire-and-forget: never echo, capture,
> or store the token's value, and do not use `--session local`/`global` (they change where the token
> is emitted).

> **Token rotation.** Every `cx auth login` revokes the previous refresh token before issuing a new
> one, so re-authenticating with the same flags is always safe. The remediation MCP reads the
> credential live from cx config and picks up the rotated token automatically, with no re-register
> step. For long-lived or unattended use, prefer Path A (a long-lived API key needs no refresh).

**Protect the credential file.** After auth succeeds, note: the credential is stored in plaintext in
`~/.checkmarx/checkmarxcli.yaml` (Windows: `%USERPROFILE%\.checkmarx\checkmarxcli.yaml`). Protect it
like an SSH private key — restrict permissions (`chmod 600 ~/.checkmarx/checkmarxcli.yaml` on
macOS/Linux) and exclude it from backups and version control.

## Re-authentication (Path B)

When credentials expired and the developer originally used browser sign-in, re-run the **same**
`cx auth login --base-auth-uri <URL> --tenant <tenant> --agent=codex-cli` command (stdout
discarded; never capture the token). If the gate displays a recovery command, use its resolved cx path and preserve the supplied flags. The deny
message usually lists the developer's PREVIOUSLY LOGGED IN environment(s): offer them via the
history form of Question 2 above — do **not** assume even the most recent one without the developer
confirming. No MCP action is needed — the bundled remediation MCP re-reads the credential from cx
config on its next call.
