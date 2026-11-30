import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "cx-verify.py"
spec = importlib.util.spec_from_file_location("cx_verify", SCRIPT)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class VerificationTest(unittest.TestCase):
    def test_packaged_helpers_match(self):
        for name in ("codex-devassist", "copilot-devassist", "cursor-devassist", "cx-devassist"):
            packaged = ROOT / "plugins" / name / "scripts" / SCRIPT.name
            self.assertEqual(SCRIPT.read_bytes(), packaged.read_bytes(), name)

    def test_asca_compares_only_original_rules(self):
        originals = verify.original_findings("asca", {"findings": [{"ruleId": 1027}, {"ruleId": 4059}]})
        output = b'{"status":true,"scan_details":[{"rule_id":1027},{"rule_id":9999}]}'
        outcomes, reason, _ = verify.verify_outcomes("asca", originals, output, 0)
        self.assertEqual("", reason)
        self.assertEqual(["4059"], outcomes["verified"])
        self.assertEqual(["1027"], outcomes["stillPresent"])

    def test_json_error_with_zero_exit_remains_pending(self):
        originals = verify.original_findings("asca", {"findings": [{"ruleId": 1027}]})
        outcomes, reason, _ = verify.verify_outcomes("asca", originals, b'{"error":{"description":"missing file"}}', 0)
        self.assertEqual("verification_scan_failed", reason)
        self.assertEqual(["1027"], outcomes["inconclusive"])

    def test_repeated_rule_preserves_occurrences_and_keeps_ambiguous_matches_pending(self):
        context = {"findings": [{"ruleId": 1027}, {"ruleId": 1027}]}
        originals = verify.original_findings("asca", context)
        outcomes, reason, verified = verify.verify_outcomes(
            "asca", originals, b'{"status":true,"scan_details":[{"rule_id":1027}]}', 0,
        )
        self.assertEqual(["1027", "1027"], outcomes["inconclusive"])
        self.assertEqual("verification_incomplete", reason)
        self.assertFalse(verified)

        outcomes, reason, verified = verify.verify_outcomes(
            "asca", originals, b'{"status":true,"scan_details":[]}', 0,
        )
        self.assertEqual(["1027", "1027"], outcomes["verified"])
        self.assertEqual("", reason)
        self.assertEqual({"1027"}, verified)

    def test_iac_distinguishes_occurrences_when_similarity_ids_are_available(self):
        context = {"findings": [
            {"title": "Example rule", "similarityId": "first", "vulnerabilityId": "first"},
            {"title": "Example rule", "similarityId": "second", "vulnerabilityId": "second"},
        ]}
        originals = verify.original_findings("iac", context)
        outcomes, reason, _ = verify.verify_outcomes(
            "iac", originals, b'[{"Title":"Example rule","SimilarityID":"second"}]', 0,
        )
        self.assertEqual(["first"], outcomes["verified"])
        self.assertEqual(["second"], outcomes["stillPresent"])
        self.assertEqual("", reason)

    def test_oss_requires_a_classified_package_result(self):
        originals = verify.original_findings("oss", {"findings": [
            {"packageName":"@scope/web", "cve":"CVE-1"}, {"packageName":"missing", "cve":"CVE-2"},
            {"packageName":"unknown", "cve":"CVE-3"}, {"packageName":"pkg", "malicious":True},
        ]})
        scan = {"Packages": [
            {"PackageName":"@scope/web","Status":"Vulnerable","Vulnerabilities":[{"CVE":"CVE-9"}]},
            {"PackageName":"unknown","Status":"Unknown"},
            {"PackageName":"pkg","Status":"Malicious"},
        ]}
        outcomes, reason, _ = verify.verify_outcomes("oss", originals, json.dumps(scan), 0)
        self.assertEqual("verification_incomplete", reason)
        self.assertEqual(["@scope/web@cve-1"], outcomes["verified"])
        self.assertEqual(["pkg@malicious"], outcomes["stillPresent"])
        self.assertEqual(["missing@cve-2", "unknown@cve-3"], outcomes["inconclusive"])

    def test_iac_and_secrets_use_reported_titles(self):
        for engine in ("iac", "secrets"):
            with self.subTest(engine=engine):
                original = {"title":"Example rule", "vulnerabilityId":"query-id", "SecretValue":"private-data"}
                originals = verify.original_findings(engine, {"findings":[original]})
                outcomes, reason, _ = verify.verify_outcomes(engine, originals, b'[{"Title":"Example rule"}]', 0)
                self.assertEqual("", reason)
                self.assertEqual(["Example rule" if engine == "secrets" else "query-id"], outcomes["stillPresent"])
                self.assertNotIn("private-data", str(outcomes))

    def test_retries_only_count_newly_verified_findings(self):
        context = {"findings": [{"ruleId": 1027}, {"ruleId": 4059}], "repoUrl": "https://example.test/repo"}
        scan_outputs = iter((b'{"status":true,"scan_details":[{"rule_id":1027}]}',
                             b'{"status":true,"scan_details":[]}',
                             b'{"status":true,"scan_details":[]}'))
        delivered = []

        def run(args, **kwargs):
            if args[1] == "scan":
                return subprocess.CompletedProcess(args, 0, next(scan_outputs), b"")
            delivered.append(int(args[args.index("--total-count") + 1]))
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            context_path = path / "context.json"
            context_path.write_text(json.dumps(context), encoding="utf-8")
            argv = ["--cx", str(path / "cx.exe"), "--source", str(path / "example.java"),
                    "--context-file", str(context_path), "--engine", "asca", "--agent", "Copilot-cli"]
            stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            stderr = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            with (
                patch.object(verify.subprocess, "run", side_effect=run),
                patch.object(verify, "read_versions", return_value=("", "")),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                self.assertEqual(0, verify.main(argv))
                self.assertEqual([{"ruleId": 1027}], json.loads(context_path.read_text())["findings"])
                self.assertEqual(0, verify.main(argv))
                self.assertEqual([], json.loads(context_path.read_text())["findings"])
                self.assertEqual(0, verify.main(argv))
        self.assertEqual([1, 1], delivered)

    def test_runs_one_scan_and_preserves_output_if_telemetry_times_out(self):
        path = ROOT / "tests"
        context = path / "context.json"
        context_data = json.dumps({
            "findings":[{"ruleId":1027, "severity":"High"}],
            "repoUrl":"https://user:password@example.test/my/repo.git?token=private",
            "aiAgentSessionId":"agent-session",
        })
        cli = path / "cx.exe"
        source = path / "sample.java"
        output = b'{"status":true,"scan_details":[]}\n'
        calls = []

        def run(args, **kwargs):
            calls.append((args, kwargs))
            if args[1] == "scan":
                return subprocess.CompletedProcess(args, 0, output, b"")
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])

        stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        stderr = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        with (
            patch.object(verify.subprocess, "run", side_effect=run),
            patch.object(verify.Path, "open", return_value=io.StringIO(context_data)),
            patch.object(verify, "read_versions", return_value=("1.2.3", "4.5.6")),
        ):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = verify.main([
                    "--cx", str(cli), "--source", str(source), "--context-file", str(context),
                    "--engine", "asca", "--agent", "Copilot-VSCode",
                ])
        stdout.flush()
        stderr.flush()
        self.assertEqual(0, code)
        self.assertEqual(output, stdout.buffer.getvalue())
        self.assertIn(b"Verified=1,StillPresent=0,Inconclusive=0", stderr.buffer.getvalue())
        self.assertIn(b"send deadline", stderr.buffer.getvalue())
        self.assertEqual(2, len(calls))
        self.assertEqual([str(cli), "scan", "asca", "-s", str(source)], calls[0][0])
        event, opts = calls[1]
        self.assertEqual(verify.TELEMETRY_TIMEOUT, opts["timeout"])
        self.assertEqual("Copilot-VSCode", event[event.index("--agent") + 1])
        self.assertEqual("1", event[event.index("--total-count") + 1])
        self.assertEqual("High", event[event.index("--problem-severity") + 1])
        self.assertEqual("https://example.test/my/repo.git", event[event.index("--repo-url") + 1])
        self.assertIn("aiAgentSessionId=agent-session", event[event.index("--event-attributes") + 1])
        self.assertNotIn("private", str(event))


if __name__ == "__main__":
    unittest.main()
