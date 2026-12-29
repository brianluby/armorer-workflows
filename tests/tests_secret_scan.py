"""Trusted secret-scan classification, sanitized diagnostics and failure modes."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from armorer_runtime import ci, common

# Synthetic, nonfunctional credential shapes assembled so this source tree does not contain them.
GITHUB_PAT = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
HIGH_ENTROPY = "".join(("Zx9Yw8Vu7Ts6Rq5Po4Nm", "3Lk2Ji1Hg0Fe"))
BEARER = "curl -H 'Authorization: Bearer " + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6" + "' https://example.invalid"
SYNTHETIC_IDENTIFIER = "pk_" + "synthetic_v2_run"
PRIVATE_KEY = "".join(("-----BEGIN " + "RSA PRIVATE KEY-----\n",
                       "MIIfakekeymaterialbW9yZWZha2VrZXltYXRlcmlhbA==c3ludGhldGlj\n",
                       "-----END " + "RSA PRIVATE KEY-----\n"))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def finding(root: Path, relative: str, line: int, secret: str, rule: str = "generic-api-key") -> dict:
    return {"RuleID": rule, "File": str(root / relative), "StartLine": line, "EndLine": line, "Secret": secret}


def report_runner(payload, code=None, seen=None, check=None):
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    exit_code = (2 if payload else 0) if code is None else code

    def runner(argv, **kwargs):
        if seen is not None:
            seen.append(list(argv))
        if check is not None:
            check(argv, kwargs)
        report = Path(argv[argv.index("--report-path") + 1])
        report.write_bytes(data)
        os.chmod(report, 0o600)
        return common.CommandResult(exit_code, b"")

    return runner


def tree(base: Path) -> tuple[Path, Path]:
    root, scratch = base / "source", base / "scratch"
    root.mkdir()
    scratch.mkdir()
    return root.resolve(), scratch.resolve()


class SecretScanClassificationTests(unittest.TestCase):
    def test_verified_file_digests_in_json_and_toml_are_accepted_repeatedly(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            migration = b"migration bytes\n"
            second = b"019 migration bytes\n"
            (root / "crates/migrations").mkdir(parents=True)
            (root / "crates/migrations/005_fts_porter_tokenizer.sql").write_bytes(migration)
            (root / "crates/migrations/019_choice_tokens.sql").write_bytes(second)
            (root / "contract-snapshot.toml").write_text(
                '[migrations]\n"005_fts_porter_tokenizer.sql" = "' + digest(migration) +
                '"\n"019_choice_tokens.sql" = "' + digest(second) + '"\n')
            log = b"evaluation log\n"
            (root / "evidence").mkdir()
            (root / "evidence/set-api-green.log").write_bytes(log)
            (root / "evidence/provenance.json").write_text(
                '{\n  "set-api-green.log": "' + digest(log) + '"\n}\n')
            artifact = b"model weights\n"
            (root / "data").mkdir()
            (root / "data/tokenizer.bin").write_bytes(artifact)
            (root / "metadata").mkdir()
            (root / "metadata/provenance.json").write_text(
                '{\n  "data/tokenizer.bin": "' + digest(artifact) + '"\n}\n')
            findings = [
                finding(root, "contract-snapshot.toml", 2, digest(migration)),
                finding(root, "contract-snapshot.toml", 3, digest(second)),
                finding(root, "evidence/provenance.json", 2, digest(log)),
                finding(root, "metadata/provenance.json", 2, digest(artifact)),
            ]
            for _ in range(2):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                    runner=report_runner(findings))
                self.assertIn("no blocking findings", output.getvalue())
                self.assertIn("raw detections: 4", output.getvalue())
                self.assertIn("verified non-secret metadata: 4", output.getvalue())
                for value in (digest(migration), digest(second), digest(log), digest(artifact)):
                    self.assertNotIn(value, output.getvalue())

    def test_non_directory_alternate_does_not_hide_a_unique_checksum(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            (root / "meta/data").mkdir(parents=True)
            (root / "meta/data/item").write_bytes(b"known bytes")
            (root / "data").write_bytes(b"not a directory")
            (root / "other").mkdir()
            (root / "other/item").write_bytes(b"other bytes")
            (root / "meta/other").write_bytes(b"not a directory")
            values = {"data/item": digest(b"known bytes"), "other/item": digest(b"other bytes")}
            (root / "meta/map.json").write_text(json.dumps(values, indent=2))
            payload = [finding(root, "meta/map.json", n, value) for n, value in enumerate(values.values(), 2)]
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))
            self.assertIn("verified non-secret metadata: 2", output.getvalue())

    def test_ambiguous_paths_and_partial_digest_values_stay_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            data = b"known bytes"
            value = digest(data)
            (root / "meta").mkdir()
            (root / "meta/item").write_bytes(data)
            (root / "item").write_bytes(b"different")
            (root / "data").mkdir()
            (root / "data/file").write_bytes(data)
            (root / "meta/file").symlink_to(root / "data/file")
            (root / "alias").symlink_to(root / "data")
            for key, suffix in (("item", ""), ("file", ""), ("alias/file", ""),
                                ("data//file", ""), ("./data/file", ""), ("data/file/", ""),
                                ("data/file", "-not-a-digest")):
                with self.subTest(key=key, suffix=suffix):
                    (root / "meta/map.json").write_text(json.dumps({key: value + suffix}))
                    payload = [finding(root, "meta/map.json", 1, value)]
                    with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
                        ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))

    def test_untrusted_source_aliases_cannot_confer_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            (root / "artifact").write_bytes(b"known bytes")
            value = digest(b"known bytes")
            (root / "data").mkdir()
            (root / "data/map.json").write_text(json.dumps({"artifact": value}))
            (root / "link").symlink_to(root / "data")
            (root / "alias").symlink_to(root / "data/map.json")
            for path in ("alias", "link/map.json", "data/../data/map.json", "data//map.json"):
                with self.subTest(path=path):
                    item = finding(root, "data/map.json", 1, value)
                    item["File"] = f"{root}/{path}"
                    with self.assertRaisesRegex(common.Failure, "report validation"):
                        ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner([item]))
                    self.assertFalse(list(scratch.glob("armorer-gitleaks-*")))

    def test_incomplete_basename_search_does_not_prove_uniqueness(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            (root / "data").mkdir()
            (root / "data/item").write_bytes(b"known bytes")
            value = digest(b"known bytes")
            (root / "map.json").write_text(json.dumps({"item": value}))
            (root / "unreadable").mkdir()
            scan = os.scandir

            def partial(path):
                if isinstance(path, (str, Path)) and Path(path) == root / "unreadable":
                    raise PermissionError("unavailable")
                return scan(path)

            with patch.object(os, "scandir", side_effect=partial), self.assertRaisesRegex(
                    common.Failure, "1 blocking finding"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=report_runner([finding(root, "map.json", 1, value)]))

    def test_locations_never_echo_other_verified_detections(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            (root / "item").write_bytes(b"public")
            value = digest(b"public")
            (root / "map.json").write_text(json.dumps({"item": value}))
            payload = [finding(root, "map.json", 1, value), finding(root, value, 1, HIGH_ENTROPY)]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))
            self.assertNotIn(value, str(caught.exception))
            self.assertIn("verified non-secret metadata: 1", str(caught.exception))
            self.assertIn("1 blocking finding", str(caught.exception))

    def test_duplicate_digest_occurrence_cannot_claim_metadata_for_credential(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            artifact = b"public artifact\n"
            (root / "artifact.bin").write_bytes(artifact)
            value = digest(artifact)
            (root / "duplicate.json").write_text(
                '{\n  "artifact.bin": "' + value + '", "api_key": "' + value + '"\n}\n')
            findings = [finding(root, "duplicate.json", 2, value)]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(findings))
            message = str(caught.exception)
            self.assertIn("1 blocking finding(s)", message)
            self.assertIn("verified non-secret metadata: 0", message)
            self.assertNotIn(value, message)

    def test_digest_verification_io_errors_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            artifact = b"public artifact\n"
            (root / "data").mkdir()
            (root / "data/tokenizer.bin").write_bytes(artifact)
            (root / "metadata").mkdir()
            (root / "metadata/provenance.json").write_text(
                '{\n  "data/tokenizer.bin": "' + digest(artifact) + '"\n}\n')
            migration = b"-- migration\n"
            (root / "crates/migrations").mkdir(parents=True)
            (root / "crates/migrations/005_fts_porter_tokenizer.sql").write_bytes(migration)
            (root / "contract-snapshot.toml").write_text(
                '[migrations]\n"005_fts_porter_tokenizer.sql" = "' + digest(migration) + '"\n')
            for relative, line, secret in (
                ("metadata/provenance.json", 2, digest(artifact)),
                ("contract-snapshot.toml", 2, digest(migration)),
            ):
                with self.subTest(relative=relative), patch.object(
                        ci, "_file_digest", side_effect=OSError("denied")):
                    with self.assertRaises(common.Failure) as caught:
                        ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                        runner=report_runner([finding(root, relative, line, secret)]))
                    message = str(caught.exception)
                    self.assertIn("1 blocking finding(s)", message)
                    self.assertIn("verified non-secret metadata: 0", message)
                    self.assertNotIn(secret, message)

    def test_displayed_paths_redact_detected_secret_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            (root / "tests/fixtures").mkdir(parents=True)
            relative = "tests/fixtures/leak-" + GITHUB_PAT + ".txt"
            (root / relative).write_text("token=" + GITHUB_PAT + "\n")
            payload = [finding(root, relative, 1, GITHUB_PAT, rule="github-pat")]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))
            message = str(caught.exception)
            self.assertNotIn(GITHUB_PAT, message)
            self.assertIn("leak-REDACTED.txt:1[github-pat]", message)

    def test_unverifiable_ambiguous_and_non_digest_findings_remain_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            artifact = b"public artifact\n"
            (root / "artifact.txt").write_bytes(artifact)
            value = digest(artifact)
            (root / "contract-snapshot.toml").write_text('"KeyedWrite" = "' + "a" * 64 + '"\n')
            (root / "hash.json").write_text('{\n  "sha256": "' + value + '"\n}\n')
            (root / "mismatch.json").write_text('{\n  "artifact.txt": "' + "b" * 64 + '"\n}\n')
            (root / "a").mkdir()
            (root / "b").mkdir()
            (root / "a/tokenizer.sql").write_bytes(b"one")
            (root / "b/tokenizer.sql").write_bytes(b"two")
            (root / "ambiguous.json").write_text('{\n  "tokenizer.sql": "' + digest(b"one") + '"\n}\n')
            findings = [
                finding(root, "contract-snapshot.toml", 1, "a" * 64),
                finding(root, "hash.json", 2, value),
                finding(root, "mismatch.json", 2, "b" * 64),
                finding(root, "ambiguous.json", 2, digest(b"one")),
            ]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(findings))
            message = str(caught.exception)
            self.assertIn("4 blocking finding(s)", message)
            self.assertIn("verified non-secret metadata: 0", message)
            self.assertIn("generic-api-key=4", message)
            for secret in ("a" * 64, value, "b" * 64, digest(b"one")):
                self.assertNotIn(secret, message)

    def test_synthetic_identifiers_uppercase_hex_and_other_rules_are_not_classified(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            artifact = b"public artifact\n"
            (root / "artifact.txt").write_bytes(artifact)
            value = digest(artifact)
            (root / "fixture.json").write_text(
                '{\n  "key": "pk_synthetic_fixture_identifier",\n  "token": "' + value.upper() + '"\n}\n')
            (root / "hash.json").write_text('{\n  "artifact.txt": "' + value + '"\n}\n')
            findings = [
                finding(root, "fixture.json", 2, "pk_synthetic_fixture_identifier"),
                finding(root, "fixture.json", 3, value.upper()),
                finding(root, "hash.json", 2, value, rule="aws-access-token"),
            ]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(findings))
            message = str(caught.exception)
            self.assertIn("3 blocking finding(s)", message)
            self.assertIn("verified non-secret metadata: 0", message)
            self.assertIn("aws-access-token=1", message)
            self.assertNotIn("pk_synthetic_fixture_identifier", message)
            self.assertNotIn(value.upper(), message)

    def test_independent_detections_on_the_same_line_and_same_file_are_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            artifact = b"public artifact\n"
            (root / "artifact.txt").write_bytes(artifact)
            value = digest(artifact)
            (root / "mixed.json").write_text(
                '{\n  "artifact.txt": "' + value + '", "token": "credential"\n}\n')
            findings = [
                finding(root, "mixed.json", 2, value),
                finding(root, "mixed.json", 2, "credential", rule="github-pat"),
            ]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(findings))
            self.assertIn("2 blocking finding(s)", str(caught.exception))
            self.assertIn("verified non-secret metadata: 0", str(caught.exception))
            (root / "second.json").write_text('{\n  "artifact.txt": "' + value + '"\n}\n')
            (root / "third.json").write_text('{\n  "artifact.txt": "' + "0" * 64 + '"\n}\n')
            findings = [
                finding(root, "second.json", 2, value),
                finding(root, "third.json", 2, "0" * 64),
            ]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(findings))
            message = str(caught.exception)
            self.assertIn("1 blocking finding(s)", message)
            self.assertIn("verified non-secret metadata: 1", message)
            self.assertIn("third.json:2", message)
            self.assertNotIn("second.json", message)

    def test_multiline_match_cannot_borrow_a_verified_digest_from_its_start_line(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            value = digest(b"metadata")
            (root / "artifact").write_bytes(b"metadata")
            (root / "sample.txt").write_text(f'"artifact" = "{value}"\nother = "{value}"\n')
            item = finding(root, "sample.txt", 1, value)
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=report_runner([dict(item, EndLine=2)]))
            self.assertIn("sample.txt:1-2[generic-api-key]", str(caught.exception))
            self.assertNotIn(value, str(caught.exception))

    def test_diagnostics_sanitize_untrusted_paths_and_never_echo_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            nasty = "evil\n::add-mask::DO-NOT-ECHO\x1b[31m.txt"
            secret = "not-a-digest-credential-value"
            payload = [{"RuleID": "generic-api-key", "File": str(root / nasty),
                        "StartLine": 1, "EndLine": 1, "Secret": secret}]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))
            message = str(caught.exception)
            self.assertNotIn("\n", message)
            self.assertNotIn("::add-mask", message)
            self.assertNotIn("\x1b", message)
            self.assertNotIn(secret, message)
            self.assertIn("evil", message)
            self.assertIn("add-mask", message)
            outside = json.dumps([{"RuleID": "github-pat", "File": "/etc/passwd",
                                   "StartLine": 1, "EndLine": 1, "Secret": secret}]).encode()
            with self.assertRaisesRegex(common.Failure, "report validation"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(outside))

    def test_report_validation_rejects_malformed_duplicate_and_oversized_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            malformed = [
                b"{not json",
                b"[" * 1500 + b"]" * 1500,
                json.dumps([dict(finding(root, "x", 1, "s"), Entropy=float("nan"))]).encode(),
                *(json.dumps([dict(finding(root, "x", 2, "s"), EndLine=end)]).encode()
                  for end in (1, True, None, "2", 1000000001)),
                json.dumps([{"RuleID": "github-pat", "File": str(root / "x"), "StartLine": 1, "Secret": "s"}]).encode(),
                b'[{"RuleID": "github-pat", "RuleID": "github-pat", "File": "/x", "StartLine": 1, "EndLine": 1, "Secret": "s"}]',
                json.dumps([{"RuleID": "bad rule id", "File": str(root / "x"), "StartLine": 1,
                             "EndLine": 1, "Secret": "s"}]).encode(),
                json.dumps([{"RuleID": "github-pat", "File": str(root / "x"), "StartLine": 0,
                             "EndLine": 1, "Secret": "s"}]).encode(),
                json.dumps([{"RuleID": "github-pat", "File": "relative", "StartLine": 1,
                             "EndLine": 1, "Secret": "s"}]).encode(),
            ]
            for payload in malformed:
                with self.subTest(payload=payload[:40]), self.assertRaisesRegex(
                        common.Failure, "scanner configuration or report validation"):
                    ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))
            payload = [finding(root, "x", 1, "s", rule="github-pat")]
            with patch.object(ci, "MAX_SECRET_REPORT", 16):
                with self.assertRaisesRegex(common.Failure, "scanner configuration or report validation"):
                    ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))

    def test_failure_modes_are_distinct_and_cleanup_always_happens(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            with self.assertRaisesRegex(common.Failure, r"scanner execution error \(exit 3\)"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=lambda argv, **kwargs: common.CommandResult(3, b""))
            with self.assertRaisesRegex(common.Failure, r"scanner execution error \(exit 1\)"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=lambda argv, **kwargs: common.CommandResult(1, b""))
            with self.assertRaisesRegex(common.Failure, "scanner configuration or report validation"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=lambda argv, **kwargs: common.CommandResult(0, b""))

            def timeout(argv, **kwargs):
                raise common.CommandTimeout("fixed command timed out")

            with self.assertRaisesRegex(common.Failure, "scanner timed out"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=timeout)
            with self.assertRaisesRegex(common.Failure, "scanner execution error"):
                ci.scan_secrets(root, scratch / "missing-gitleaks", scratch)
            with self.assertRaisesRegex(common.Failure, "scratch must be outside source"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), root)
            self.assertEqual(list(scratch.glob("armorer-gitleaks-*")), [])
            (root / "directory").mkdir()
            payload = [finding(root, "directory", 1, "s3cr3t-sentinel-value", rule="github-pat")]
            with self.assertRaises(common.Failure) as caught:
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch, runner=report_runner(payload))
            self.assertIn("1 blocking finding(s)", str(caught.exception))
            self.assertIn("verified non-secret metadata: 0", str(caught.exception))
            self.assertNotIn("s3cr3t-sentinel-value", str(caught.exception))

    def test_findings_with_exit_zero_or_empty_findings_with_leak_exit_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            payload = [finding(root, "x", 1, "credential", rule="github-pat")]
            with self.assertRaisesRegex(common.Failure, "scanner configuration or report validation"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=report_runner(payload, code=0))
            with self.assertRaisesRegex(common.Failure, "scanner configuration or report validation"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=report_runner([], code=2))
            with self.assertRaisesRegex(common.Failure, r"scanner execution error \(exit 1\)"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=report_runner([], code=1))

    def test_partial_scan_with_only_verified_metadata_does_not_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            artifact = b"public artifact\n"
            (root / "data").mkdir()
            (root / "data/tokenizer.bin").write_bytes(artifact)
            (root / "metadata").mkdir()
            (root / "metadata/provenance.json").write_text(
                '{\n  "data/tokenizer.bin": "' + digest(artifact) + '"\n}\n')
            payload = [finding(root, "metadata/provenance.json", 2, digest(artifact))]
            output = io.StringIO()
            with contextlib.redirect_stdout(output), self.assertRaisesRegex(
                    common.Failure, r"scanner execution error \(exit 1\)"):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=report_runner(payload, code=1))
            self.assertEqual(output.getvalue(), "")

    def test_private_report_location_permissions_and_clean_gate_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            observed = {}

            def inspect(argv, kwargs):
                report = Path(argv[argv.index("--report-path") + 1])
                observed["report"] = report
                observed["directory_mode"] = stat.S_IMODE(report.parent.stat().st_mode)
                observed["report_mode"] = stat.S_IMODE(report.stat().st_mode)
                observed["cwd"] = kwargs["cwd"]
                observed["argv"] = list(argv)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                ci.scan_secrets(root, Path("/trusted/gitleaks"), scratch,
                                runner=report_runner([], check=inspect))
            self.assertIn("no blocking findings", output.getvalue())
            self.assertEqual(observed["directory_mode"], 0o700)
            self.assertEqual(observed["report_mode"], 0o600)
            self.assertFalse(observed["report"].resolve().is_relative_to(root))
            self.assertNotIn("--redact=100", observed["argv"])
            self.assertIn("--report-format", observed["argv"])
            self.assertEqual(observed["argv"][observed["argv"].index("--exit-code") + 1], "2")
            self.assertEqual(list(scratch.glob("armorer-gitleaks-*")), [])
            self.assertEqual((scratch / "gitleaks.toml").read_text(), "[extend]\nuseDefault = true\n")
            self.assertEqual((scratch / ".gitleaksignore").read_text(), "")


class RustItemTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root, self.scratch = tree(Path(temporary.name))
        self.source = self.root / "items.rs"
        self.source.write_text("pub struct Key { pub arg: String, }\n")
        self.value = digest(b"pub struct Key { pub arg : String , }")
        self.claim = f'"items.rs::Key" = "{self.value}"\n'
        self.snapshot = self.root / "claims.toml"
        self.snapshot.write_text("[wire]\n" + self.claim)
        self.item = finding(self.root, self.snapshot.name, 2, self.value)

    def scan(self, *items):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            ci.scan_secrets(self.root, Path("/trusted/gitleaks"), self.scratch,
                            runner=report_runner(items or [self.item]))
        return output.getvalue()

    def test_canonical_claim_and_changed_source(self):
        self.assertIn("verified non-secret metadata: 1", self.scan())
        self.source.write_text("/// text\npub struct Key {\n/// more\n pub arg : String,}\n")
        self.assertIn("verified non-secret metadata: 1", self.scan())
        for source in ("pub struct Key { pub arg: bool, }", "pub struct Key { pub arg: String, } struct Key;",
                       "pub struct Key { pub arg: String, } type Key = u8;", "mod nested { pub struct Key { pub arg: String, } }",
                       "pub struct Key { pub arg: String, } fn broken("):
            self.source.write_text(source)
            with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
                self.scan()

    def test_interleaved_checksums_and_wire_claims_keep_the_right_blockers(self):
        (self.root / "file").write_bytes(b"artifact")
        checksum = digest(b"artifact")
        self.snapshot.write_text(f'"file" = "{checksum}"\n[wire]\n' + self.claim +
                                 f'"items.rs::Other" = "{digest(b"wrong")}"\n')
        (self.root / "other").write_text(f'token = "{GITHUB_PAT}"\n')
        items = [finding(self.root, self.snapshot.name, 1, checksum),
                 finding(self.root, "other", 1, GITHUB_PAT, "github-pat"),
                 dict(self.item, StartLine=3, EndLine=3),
                 finding(self.root, self.snapshot.name, 4, digest(b"wrong"))]
        for order in (items, items[::-1]):
            with self.assertRaises(common.Failure) as caught:
                self.scan(*order)
            message = str(caught.exception)
            self.assertIn("2 blocking finding(s)", message)
            self.assertIn("verified non-secret metadata: 2", message)
            self.assertIn("claims.toml:4[generic-api-key]", message)
            self.assertIn("other:1[github-pat]", message)

    def test_exact_wire_occurrence_only(self):
        for text in ("[other]\n" + self.claim, "[wire]\n" + self.claim * 2,
                     "[wire]\n" + self.claim + "[other]\n" + self.claim,
                     "[wire]\n" + self.claim + f'other = "\\u00{ord(self.value[0]):02x}{self.value[1:]}"\n',
                     "[wire]\n" + self.claim.rstrip() + " # comment\n",
                     "[wire]\n" + self.claim.replace(self.value, digest(b"substitution")),
                     "text = '''\n" + self.claim + "'''\n[wire]\n" + self.claim,
                     "[wire]\n" + self.claim + "[unclosed\n",
                     "[wire]\n" + self.claim.replace("items.rs", "./items.rs"),
                     "[wire]\n" + self.claim.replace("items.rs", "../items.rs"),
                     "[wire]\n" + self.claim.replace("items.rs", str(self.source)),
                     "[wire]\n" + self.claim.replace("items.rs", "missing/items.rs")):
            self.snapshot.write_text(text)
            with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
                self.scan()
        self.snapshot.write_text("[wire]\n" + self.claim)
        with self.assertRaisesRegex(common.Failure, "2 blocking finding"):
            self.scan(self.item, self.item)
        with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
            self.scan(dict(self.item, RuleID="another-rule"))
        self.source.rename(self.root / "other.rs")
        self.source.symlink_to("other.rs")
        with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
            self.scan()

    def test_linked_or_oversized_inputs_and_ambiguous_documents(self):
        for path in (self.source, self.snapshot):
            other = self.root / "alias"
            other.hardlink_to(path)
            with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
                self.scan()
            other.unlink()
            original = path.read_bytes()
            path.write_bytes(original + b" " * common.MAX_INPUT)
            with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
                self.scan()
            path.write_bytes(original)
        (self.root / "alias").symlink_to(self.root, target_is_directory=True)
        self.snapshot.write_text("[wire]\n" + self.claim.replace("items.rs", "alias/items.rs"))
        with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
            self.scan()

    def test_too_many_claims_fail_closed(self):
        self.snapshot.write_text("[wire]\n" + self.claim * 130)
        with patch.object(ci, "_matched_line", wraps=ci._matched_line) as read_line, \
                self.assertRaisesRegex(common.Failure, "claim limit"):
            self.scan(*(dict(self.item, StartLine=n, EndLine=n) for n in range(2, 132)))
        self.assertEqual(read_line.call_count, 129)

    def test_malformed_wire_digest_blocks(self):
        value = self.value[:-1]
        self.snapshot.write_text("[wire]\n" + self.claim.replace(self.value, value))
        with self.assertRaisesRegex(common.Failure, "1 blocking finding"):
            self.scan(dict(self.item, Secret=value))

    def test_helper_failure_never_leaks_input_or_disables_scanning(self):
        import subprocess
        for failure in (OSError(self.value), subprocess.TimeoutExpired("private", 1),
                        subprocess.CompletedProcess([], 1, b"1"), subprocess.CompletedProcess([], 0, b""),
                        subprocess.CompletedProcess([], 0, b"11"), subprocess.CompletedProcess([], 0, b"?")):
            with patch("armorer_runtime.scan_rust.subprocess.run", side_effect=[failure]), \
                    self.assertRaisesRegex(common.Failure, "Rust item verifier") as caught:
                self.scan()
            self.assertNotIn(self.value, str(caught.exception))
            self.assertFalse(list(self.scratch.glob("armorer-gitleaks-*")))

@unittest.skipUnless(os.environ.get("ARMORER_TEST_TOOLS"), "requires reviewed native tool binaries")
class RealSecretScanTests(unittest.TestCase):
    binary = Path(os.environ.get("ARMORER_TEST_TOOLS", "")) / "gitleaks"

    def scan(self, root, scratch):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            ci.scan_secrets(root, self.binary, scratch)
        return output.getvalue()

    def write_verified_metadata(self, root):
        artifact = b"synthetic artifact contents\n"
        (root / "data").mkdir(parents=True, exist_ok=True)
        (root / "data/tokenizer.bin").write_bytes(artifact)
        (root / "metadata").mkdir(exist_ok=True)
        (root / "metadata/provenance.json").write_text(
            '{\n  "data/tokenizer.bin": "' + digest(artifact) + '"\n}\n')
        migration = b"-- migration\n"
        (root / "crates/migrations").mkdir(parents=True, exist_ok=True)
        (root / "crates/migrations/005_fts_porter_tokenizer.sql").write_bytes(migration)
        (root / "contract-snapshot.toml").write_text(
            '[migrations]\n"005_fts_porter_tokenizer.sql" = "' + digest(migration) + '"\n')
        return artifact

    def test_real_scanner_accepts_verified_metadata_and_rejects_credentials(self):
        cases = {
            "api_credential": ("src/lib.rs", 'let token = "' + GITHUB_PAT + '";\n'),
            "bearer_credential": ("docs/example.md", BEARER + "\n"),
            "cloud_access_key": ("src/config.rs", 'let aws_access_key_id = "' + AWS_KEY + '";\n'),
            "private_key": ("tests/fixtures/private.pem", PRIVATE_KEY),
            "high_entropy_credential": ("src/settings.rs", 'let api_key = "' + HIGH_ENTROPY + '";\n'),
            "documentation_credential": ("docs/guide.md", "Connect with api_key = \"" + HIGH_ENTROPY + "\"\n"),
            "test_fixture_setting": ("tests/fixtures/settings.rs",
                                     'let token = "' + GITHUB_PAT + '";\n'),
            "generated_metadata": ("generated/metadata.json",
                                   '{\n  "api_key": "' + HIGH_ENTROPY + '"\n}\n'),
            "synthetic_identifier": ("fixtures/corpus.json",
                                     '{\n  "key": "' + SYNTHETIC_IDENTIFIER + '"\n}\n'),
            "unverifiable_checksum": ("snapshot.toml",
                                      '"KeyedWrite" = "' + digest(b"not in repository") + '"\n'),
            "credential_alongside_checksum": ("meta/both.json",
                                              '{\n  "file": "x",\n  "api_key": "' + HIGH_ENTROPY + '"\n}\n'),
            "duplicate_digest_on_line": ("meta/duplicate.json",
                                         '{\n  "artifact.bin": "' + digest(b"not in repository") +
                                         '", "api_key": "' + HIGH_ENTROPY + '"\n}\n'),
            "multiple_independent_detections": ("generated/multi.txt",
                                                "aws=" + AWS_KEY + "\ntoken=" + GITHUB_PAT + "\n"),
            "credential_and_aws_on_one_line": ("src/combined.rs",
                                               'let token="' + GITHUB_PAT + '"; let aws="' + AWS_KEY + '";\n'),
        }
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            artifact = self.write_verified_metadata(root)
            output = self.scan(root, scratch)
            self.assertIn("no blocking findings", output)
            self.assertIn("verified non-secret metadata: 2", output)
        for name, (relative, content) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                root, scratch = tree(Path(directory))
                artifact = self.write_verified_metadata(root)
                if name == "credential_alongside_checksum":
                    content = ('{\n  "data/tokenizer.bin": "' + digest(artifact) +
                               '",\n  "api_key": "' + HIGH_ENTROPY + '"\n}\n')
                if name == "duplicate_digest_on_line":
                    (root / "artifact.bin").write_bytes(artifact)
                    content = ('{\n  "artifact.bin": "' + digest(artifact) +
                               '", "api_key": "' + digest(artifact) + '"\n}\n')
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
                output = io.StringIO()
                with self.assertRaises(common.Failure) as caught, contextlib.redirect_stdout(output):
                    ci.scan_secrets(root, self.binary, scratch)
                message = str(caught.exception)
                self.assertIn("blocking finding(s)", message)
                expected = 3 if name == "credential_alongside_checksum" else 2
                self.assertIn(f"verified non-secret metadata: {expected}", message)
                for value in (GITHUB_PAT, AWS_KEY, HIGH_ENTROPY, "BEGIN RSA PRIVATE KEY",
                              SYNTHETIC_IDENTIFIER, digest(b"not in repository"), digest(artifact)):
                    self.assertNotIn(value, message)
                    self.assertNotIn(value, output.getvalue())
                self.assertEqual(list(scratch.glob("armorer-gitleaks-*")), [])

    def test_real_rust_fingerprints_do_not_clear_adjacent_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            (root / "types.rs").write_text("pub struct ApiKey;\npub enum Keyed { Ready, }\n")
            fields = {"types.rs::ApiKey": digest(b"pub struct ApiKey ;"),
                      "types.rs::Keyed": digest(b"pub enum Keyed { Ready , }")}
            snapshot = root / "snapshot.toml"
            snapshot.write_text("[wire]\n" + "".join(f'"{k}" = "{v}"\n' for k, v in fields.items()))
            self.assertIn("verified non-secret metadata: 2", self.scan(root, scratch))
            snapshot.write_text(snapshot.read_text() + f'token = "{GITHUB_PAT}"\n')
            with self.assertRaises(common.Failure) as caught:
                self.scan(root, scratch)
            self.assertIn("1 blocking finding(s) (github-pat=1)", str(caught.exception))
            self.assertIn("verified non-secret metadata: 2", str(caught.exception))
            self.assertNotIn(GITHUB_PAT, str(caught.exception))

    def test_real_cross_line_match_reports_the_full_range_privately(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            field = "frozen_at_utc" + "="
            (root / "sample.md").write_text("    estimator='host_" + "tokens',\n    " + field + "'2030-02-28'\n")
            with self.assertRaises(common.Failure) as caught:
                self.scan(root, scratch)
            self.assertIn("sample.md:1-2[generic-api-key]", str(caught.exception))
            self.assertNotIn(field, str(caught.exception))

    def test_real_mixed_evidence_requires_independent_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            self.write_verified_metadata(root)
            (root / "types.rs").write_text("pub struct Keyed;\npub struct ApiKey;\n")
            (root / "snapshot.toml").write_text(
                '"types.rs::Keyed" = "' + digest(b"struct Keyed") + '"\n'
                '"types.rs::ApiKey" = "' + digest(b"struct ApiKey") + '"\n')
            (root / "history.json").write_text(json.dumps({
                name: digest(name.encode()) for name in ("tokens_map.json", "tokenizer.json", "tokenizer_config.json")
            }, indent=2))
            (root / "corpus.json").write_text(json.dumps({"key": SYNTHETIC_IDENTIFIER}, indent=2))
            (root / ".armorer").mkdir()
            (root / ".armorer/approvals.json").write_text('{"allow": ["*"]}')
            with self.assertRaises(common.Failure) as caught:
                self.scan(root, scratch)
            message = str(caught.exception)
            self.assertIn("raw detections: 8", message)
            self.assertIn("verified non-secret metadata: 2", message)
            self.assertIn("6 blocking finding(s) (generic-api-key=6)", message)
            for location in ("snapshot.toml:1", "snapshot.toml:2", "history.json:2", "history.json:3",
                             "history.json:4", "corpus.json:2"):
                self.assertIn(location, message)
            self.assertFalse(list(scratch.glob("armorer-gitleaks-*")))

    def test_real_scanner_ignores_repository_suppression_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            root, scratch = tree(Path(directory))
            sentinel = GITHUB_PAT
            (root / "secret.txt").write_text("token=" + sentinel + " # gitleaks:allow\n")
            (root / ".gitleaks.toml").write_text('[allowlist]\npaths=[".*"]\n')
            (root / ".gitleaksignore").write_text("secret.txt:github-pat:1\n")
            with self.assertRaises(common.Failure) as caught:
                self.scan(root, scratch)
            self.assertNotIn(sentinel, str(caught.exception))
            self.assertIn("secret.txt", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
