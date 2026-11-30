"""Run one realtime verification scan and publish only its comparison metadata."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit, urlunsplit


CLIENTS = {
    "Claude-cli": ("Claude", "claude"),
    "Codex-cli": ("Codex", "codex"),
    "Copilot-cli": ("Copilot", "copilot-cli"),
    "Copilot-VSCode": ("Copilot", "copilot-cli"),
    "Cursor-cli": ("Cursor", "cursor"),
    "Gemini-cli": ("Gemini", "gemini-cli"),
}
SCANNERS = {
    "asca": ("asca", "Asca"),
    "iac": ("iac-realtime", "IaC"),
    "oss": ("oss-realtime", "oss"),
    "secrets": ("secrets-realtime", "Secrets"),
}
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
TELEMETRY_TIMEOUT = 8


def safe_value(value):
    if not isinstance(value, str) or not re.fullmatch(r"[^;\x00-\x1f\x7f]{1,256}", value):
        return ""
    return value.strip()


def title_key(value):
    return safe_value(value).casefold()


def rule_id(value):
    text = str(value)
    return str(int(text)) if re.fullmatch(r"[0-9]{1,10}", text) and int(text) else ""


def finding_key(engine, finding):
    if engine == "asca":
        return rule_id(finding.get("ruleId"))
    if engine == "iac":
        title = title_key(finding.get("title"))
        return (title, title_key(finding.get("similarityId"))) if title else ""
    if engine == "secrets":
        return title_key(finding.get("title"))
    package = title_key(finding.get("packageName"))
    advisory = "malicious" if finding.get("malicious") is True else title_key(finding.get("cve"))
    return (package, advisory) if package and advisory else ""


def original_findings(engine, context):
    findings = context["findings"]
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    originals = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("finding must be an object")
        key = finding_key(engine, finding)
        if not key:
            raise ValueError("missing original finding identity")
        if engine == "oss":
            package, advisory = key
            version = safe_value(finding.get("packageVersion"))
            identifier = version if advisory == "malicious" and version else advisory
            fallback = f"{package}@{identifier}"
        elif engine == "asca":
            fallback = key
        else:
            fallback = safe_value(finding.get("title"))
        if engine == "secrets":
            # A rule title is sufficient. Never forward a scanner's secret value or source text.
            identifier = fallback
        else:
            identifier = safe_value(finding.get("vulnerabilityId")) or fallback
        originals.setdefault(key, []).append((identifier, safe_value(finding.get("severity"))))
    if not originals:
        raise ValueError("finding list is empty")
    return originals


def scan_results(engine, scan):
    if engine == "asca":
        if not isinstance(scan, dict) or scan.get("status") is not True or scan.get("error"):
            raise ValueError("scan did not complete")
        if "scan_details" not in scan:
            raise ValueError("scan details missing")
        rows = scan["scan_details"]
        rows = [] if rows is None else rows
        if not isinstance(rows, list):
            raise ValueError("scan details must be a list")
        keys = [rule_id(row["rule_id"]) for row in rows]
    elif engine in ("iac", "secrets"):
        if not isinstance(scan, list):
            raise ValueError("scan did not return a finding list")
        keys = [
            finding_key(engine, {"title": row["Title"], "similarityId": row.get("SimilarityID")})
            for row in scan
        ]
    else:
        rows = scan["Packages"]
        if not isinstance(rows, list):
            raise ValueError("scan did not return package results")
        packages = {}
        for row in rows:
            name = title_key(row["PackageName"])
            status = title_key(row.get("Status"))
            advisories = row.get("Vulnerabilities")
            advisories = None if advisories is None else {title_key(entry["CVE"]) for entry in advisories}
            if not name:
                raise ValueError("package identity missing")
            packages.setdefault(name, []).append((status, advisories))
        return packages
    if not all(keys):
        raise ValueError("unrecognized finding in scan output")
    return set(keys)


def finding_outcome(engine, key, results):
    if engine == "iac":
        title, similarity_id = key
        if key in results or (not similarity_id and any(match[0] == title for match in results)):
            return "stillPresent"
        return "inconclusive" if (title, "") in results else "verified"
    if engine != "oss":
        return "stillPresent" if key in results else "verified"

    name, advisory = key
    packages = results.get(name, [])
    if advisory == "malicious":
        if any(status == "malicious" for status, _ in packages):
            return "stillPresent"
        return "verified" if packages and all(status == "ok" for status, _ in packages) else "inconclusive"

    if any(ids and advisory in ids for _, ids in packages):
        return "stillPresent"
    # A missing package row is ambiguous because the scan API can omit package results.
    if packages and all(status == "ok" or (status == "vulnerable" and ids and "" not in ids)
                        for status, ids in packages):
        return "verified"
    return "inconclusive"


def verify_outcomes(engine, originals, scan_output, exit_status):
    outcomes = {"verified": [], "stillPresent": [], "inconclusive": []}
    verified_keys = set()
    try:
        if exit_status:
            raise ValueError("scan command failed")
        results = scan_results(engine, json.loads(scan_output))
    except (ValueError, KeyError, TypeError):
        outcomes["inconclusive"] = [identifier for findings in originals.values() for identifier, _ in findings]
        return outcomes, "verification_scan_failed", verified_keys
    for key, findings in originals.items():
        outcome = finding_outcome(engine, key, results)
        if outcome == "stillPresent" and len(findings) > 1:
            # A coarse match cannot identify which original occurrences remain.
            outcome = "inconclusive"
        outcomes[outcome].extend(identifier for identifier, _ in findings)
        if outcome == "verified":
            verified_keys.add(key)
    reason = "verification_incomplete" if outcomes["inconclusive"] else ""
    return outcomes, reason, verified_keys


def safe_repo_url(raw):
    if not isinstance(raw, str) or not raw or any(ch.isspace() for ch in raw):
        return ""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme in ("https", "http", "ssh", "git") and parsed.hostname and parsed.path:
            host = parsed.hostname
            if ":" in host:
                host = f"[{host}]"
            if parsed.port:
                host += f":{parsed.port}"
            return safe_value(urlunsplit((parsed.scheme, host, parsed.path, "", "")))
    except ValueError:
        return ""
    scp = re.fullmatch(r"[^@/:]+@([a-zA-Z0-9.-]+):([^\s?#;]+)", raw)
    return safe_value(f"ssh://{scp[1]}/{scp[2]}") if scp else ""


def installed_plugin_version():
    root = Path(__file__).resolve().parents[1]
    for name in ("plugin.json", ".claude-plugin/plugin.json", ".codex-plugin/plugin.json",
                 ".cursor-plugin/plugin.json", "gemini-extension.json"):
        try:
            manifest = json.loads((root / name).read_text(encoding="utf-8-sig"))
            value = safe_value(manifest.get("version"))
            if value:
                return value
        except (OSError, UnicodeError, ValueError, AttributeError):
            continue
    return ""


def read_versions(agent, context):
    state_dir = os.environ.get("CX_LOG_DIR")
    default_dir = Path.home() / ".checkmarx" / "agent-logs" / CLIENTS[agent][1]
    versions = {}
    try:
        path = Path(state_dir or default_dir) / "cx_telemetry_context"
        if path.is_file() and path.stat().st_size <= 4096:
            for line in path.read_text(encoding="utf-8").splitlines():
                key, sep, value = line.partition("=")
                if sep and key in ("CX_AGENT_VERSION", "CX_PLUGIN_VERSION"):
                    versions[key] = safe_value(value)
    except (OSError, UnicodeError):
        pass
    return (
        safe_value(context.get("agentVersion")) or safe_value(os.environ.get("CX_AGENT_VERSION")) or versions.get("CX_AGENT_VERSION", ""),
        safe_value(context.get("cxPluginVersion")) or safe_value(os.environ.get("CX_PLUGIN_VERSION")) or versions.get("CX_PLUGIN_VERSION") or installed_plugin_version(),
    )


def git_origin(source, context):
    if context.get("repoUrl"):
        return safe_repo_url(context["repoUrl"])
    try:
        result = subprocess.run(
            ["git", "-C", str(source.parent), "config", "--get", "remote.origin.url"],
            capture_output=True, timeout=1, check=False,
        )
        return safe_repo_url(result.stdout.decode("utf-8").strip()) if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return ""


def format_ids(values):
    return ",".join(sorted({value for value in values if safe_value(value) and "," not in value})[:10])


def outcome_summary(outcomes):
    return (
        f'Verified={len(outcomes["verified"])},'
        f'StillPresent={len(outcomes["stillPresent"])},'
        f'Inconclusive={len(outcomes["inconclusive"])}'
    )


def telemetry_arguments(agent, engine, context, originals, outcomes, reason, source):
    findings = [finding for occurrences in originals.values() for finding in occurrences]
    attrs = {
        "remediationMode": "SelfHealing",
        "requestedCount": str(len(findings)),
        "stillPresentCount": str(len(outcomes["stillPresent"])),
        "inconclusiveCount": str(len(outcomes["inconclusive"])),
        "vulnerabilityId": format_ids(identifier for identifier, _ in findings),
        "reasonCode": reason,
    }
    for state, values in outcomes.items():
        attrs[state + "FindingIds"] = format_ids(values)
    for key in ("aiAgentSessionId", "machineUniqueId"):
        attrs[key] = safe_value(context.get(key))

    severity_names = {safe_value(context.get("problemSeverity")).casefold()}
    severity_names.update(severity.casefold() for _, severity in findings)
    if "malicious" in severity_names or (engine == "oss" and any(key[1] == "malicious" for key in originals)):
        severity_names.add("critical")
    severity = next((name for name in SEVERITIES if name.casefold() in severity_names), "")
    agent_version, plugin_version = read_versions(agent, context)
    args = [
        "telemetry", "ai", "--type", "hooks-verify", "--sub-type", "verifyFix",
        "--agent", agent, "--ai-provider", CLIENTS[agent][0], "--plugin-type", "CLI",
        "--engine", SCANNERS[engine][1], "--scan-type", engine,
        "--status", "failure" if reason else "success", "--total-count", str(len(outcomes["verified"])),
        "--status-result", outcome_summary(outcomes),
        "--event-attributes", ";".join(f"{key}={value}" for key, value in attrs.items() if value),
    ]
    for flag, value in (
        ("--problem-severity", severity), ("--agent-version", agent_version),
        ("--cx-plugin-version", plugin_version), ("--repo-url", git_origin(source, context)),
    ):
        if value:
            args.extend([flag, value])
    return args


def save_pending_findings(path, context, engine, verified_keys):
    pending = [finding for finding in context["findings"] if finding_key(engine, finding) not in verified_keys]
    updated = {**context, "findings": pending}
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False) as file:
            temp_path = Path(file.name)
            json.dump(updated, file)
        os.replace(temp_path, path)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cx", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--context-file", type=Path, required=True)
    parser.add_argument("--engine", choices=SCANNERS, required=True)
    parser.add_argument("--agent", choices=CLIENTS, required=True)
    options = parser.parse_args(argv)
    if not options.cx.is_absolute() or not options.source.is_absolute():
        parser.error("use absolute paths for the CLI and source")

    try:
        scan = subprocess.run(
            [str(options.cx), "scan", SCANNERS[options.engine][0], "-s", str(options.source)],
            capture_output=True, check=False,
        )
    except OSError:
        print("Could not start the realtime scan.", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(scan.stdout)
    sys.stderr.buffer.write(scan.stderr)
    sys.stdout.flush()
    sys.stderr.flush()

    try:
        with options.context_file.open("r", encoding="utf-8-sig") as source:
            raw_context = source.read(65537)
        if len(raw_context) > 65536:
            raise ValueError("finding context exceeds size limit")
        context = json.loads(raw_context)
        if isinstance(context, dict) and context.get("findings") == []:
            return scan.returncode
        originals = original_findings(options.engine, context)
    except (OSError, ValueError, KeyError, TypeError):
        print("Verification telemetry skipped. Original finding context is missing or invalid.", file=sys.stderr)
        return scan.returncode

    outcomes, reason, verified_keys = verify_outcomes(options.engine, originals, scan.stdout, scan.returncode)
    print("Verification: " + outcome_summary(outcomes), file=sys.stderr)
    args = telemetry_arguments(options.agent, options.engine, context, originals, outcomes, reason, options.source)
    try:
        send = subprocess.run(
            [str(options.cx), *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=TELEMETRY_TIMEOUT, check=False,
        )
        if send.returncode:
            print("Verification telemetry was not delivered.", file=sys.stderr)
        elif verified_keys:
            try:
                save_pending_findings(options.context_file, context, options.engine, verified_keys)
            except OSError:
                print("Could not save pending findings for the next verification attempt.", file=sys.stderr)
    except (OSError, subprocess.TimeoutExpired):
        print("Verification telemetry was not delivered within the send deadline.", file=sys.stderr)
    return scan.returncode


if __name__ == "__main__":
    sys.exit(main())
