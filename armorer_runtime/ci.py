"""Fixed CI commands and a restricted, project-owned policy translation."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import tomllib

from . import common, tools
from .common import Failure, require

POLICY_PATH = ".armorer/ci-policy.toml"
ADVISORY = re.compile(r"RUSTSEC-[0-9]{4}-[0-9]{4}\Z")
LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*(?: WITH [A-Za-z0-9][A-Za-z0-9.+-]*)?\Z")


def exact_fields(value: dict, required: set[str], optional: set[str] = frozenset()) -> None:
    require(isinstance(value, dict) and required <= value.keys() and value.keys() <= required | optional,
            "unsupported or incomplete CI policy; explicit policy review/import required")


def load_policy(root: Path, today: date | None = None) -> dict:
    try:
        policy = tomllib.loads(common.read_input(root, POLICY_PATH).decode())
    except (ValueError, UnicodeError) as error:
        raise Failure("invalid CI policy") from error
    exact_fields(policy, {"schema_version", "licenses", "advisories", "sources", "bans"})
    require(type(policy["schema_version"]) is int and policy["schema_version"] == 1, "unsupported CI policy version")
    exact_fields(policy["licenses"], {"allow"})
    licenses = policy["licenses"]["allow"]
    require(isinstance(licenses, list) and 0 < len(licenses) <= 128 and all(isinstance(v, str) for v in licenses) and
            len(set(licenses)) == len(licenses),
            "explicit nonempty license allowlist required")
    require(all(isinstance(value, str) and len(value) <= 128 and LICENSE.fullmatch(value) for value in licenses),
            "invalid license identifier")
    exact_fields(policy["advisories"], {"exceptions"})
    exceptions = policy["advisories"]["exceptions"]
    require(isinstance(exceptions, list) and len(exceptions) <= 32, "advisory exception count exceeds limit")
    today = today or datetime.now(timezone.utc).date()
    seen = set()
    for exception in exceptions:
        exact_fields(exception, {"id", "owner", "reason", "expires"})
        require(isinstance(exception["id"], str) and ADVISORY.fullmatch(exception["id"]), "invalid advisory exception ID")
        require(exception["id"] not in seen, "duplicate advisory exception")
        seen.add(exception["id"])
        for field in ("owner", "reason"):
            value = exception[field]
            require(isinstance(value, str) and 0 < len(value.strip()) <= 512 and
                    not any(ord(c) < 32 for c in value), "exception owner and reason are required")
        try:
            expiry = date.fromisoformat(exception["expires"])
        except (ValueError, TypeError) as error:
            raise Failure("exception expiry must be an ISO date") from error
        require(expiry.isoformat() == exception["expires"] and today <= expiry and
                (expiry - today).days <= 90, "advisory exception expired or exceeds 90-day bound")
    exact_fields(policy["sources"], {"allow_git"})
    git = policy["sources"]["allow_git"]
    require(isinstance(git, list) and len(git) <= 32 and all(isinstance(v, str) for v in git) and
            len(set(git)) == len(git), "invalid allowed source list")
    require(all(isinstance(url, str) and len(url) <= 2048 and
                re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?", url)
                for url in git), "allowed Git sources must be explicit public GitHub repositories")
    exact_fields(policy["bans"], {"multiple_versions", "deny"})
    require(policy["bans"]["multiple_versions"] in ("warn", "deny"), "invalid duplicate-version policy")
    banned = policy["bans"]["deny"]
    require(isinstance(banned, list) and len(banned) <= 128 and all(isinstance(v, str) for v in banned) and
            len(set(banned)) == len(banned), "invalid crate ban list")
    require(all(isinstance(name, str) and common.IDENTIFIER.fullmatch(name) for name in banned), "invalid banned crate name")
    return policy


def deny_configuration(policy: dict, database_path: Path) -> str:
    def quote(value):
        return json.dumps(value, ensure_ascii=False)
    exceptions = ", ".join("{ id = " + quote(e["id"]) + ", reason = " +
                           quote(e["owner"] + ": " + e["reason"] + " (expires " + e["expires"] + ")") + " }"
                           for e in policy["advisories"]["exceptions"])
    banned = ", ".join("{ crate = " + quote(name) + " }" for name in policy["bans"]["deny"])
    return f'''[advisories]
db-urls = ["https://github.com/RustSec/advisory-db"]
db-path = {quote(str(database_path))}
maximum-db-staleness = "P1D"
yanked = "deny"
unmaintained = "all"
unsound = "all"
unused-ignored-advisory = "warn"
ignore = [{exceptions}]

[licenses]
allow = {quote(policy["licenses"]["allow"])}
include-dev = true
include-build = true
confidence-threshold = 0.95
unused-allowed-license = "allow"
private = {{ ignore = false }}

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
allow-git = {quote(policy["sources"]["allow_git"])}

[bans]
multiple-versions = {quote(policy["bans"]["multiple_versions"])}
multiple-versions-include-dev = true
wildcards = "deny"
deny = [{banned}]
'''


def reject_implicit_exceptions(project: common.Project) -> None:
    # cargo-deny walks every manifest ancestor even when --config is explicit.
    manifests = [common.member_manifest(project, case["package"]) for case in project.selections]
    for manifest in manifests:
        for ancestor in manifest.parent.parents:
            for name in ("deny.exceptions.toml", ".deny.exceptions.toml", ".cargo/deny.exceptions.toml"):
                require(not (ancestor / name).exists() and not (ancestor / name).is_symlink(),
                        "implicit Cargo-deny exceptions require explicit policy import")
        for name in ("deny.exceptions.toml", ".deny.exceptions.toml", ".cargo/deny.exceptions.toml"):
            require(not (manifest.parent / name).exists() and not (manifest.parent / name).is_symlink(),
                    "implicit Cargo-deny exceptions require explicit policy import")


def scan_workflows(root: Path, binaries: dict[str, Path], runner=common.run) -> None:
    workflows = root / ".github" / "workflows"
    paths = sorted(str(p) for p in workflows.glob("*.y*ml")) if workflows.exists() else []
    require(paths, "CI requires at least one workflow to audit")
    with tempfile.TemporaryDirectory(prefix="armorer-actionlint-") as directory:
        configuration = Path(directory) / "actionlint.yaml"
        require(not configuration.parent.resolve().is_relative_to(root.resolve()), "scanner configuration must be outside source")
        configuration.write_text("{}\n")
        runner([str(binaries["actionlint"]), "-config-file", str(configuration), "-shellcheck=", "-pyflakes=", *paths], cwd=root)
    runner([str(binaries["zizmor"]), "--offline", "--no-config", "--no-ignores", "--strict-collection",
            "--collect=all", str(root / ".github")], cwd=root)


SECRET_RULE = "generic-api-key"
SECRET_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
SECRET_RULE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
SAFE_PATH_CHARACTER = re.compile(r"[A-Za-z0-9._/-]")
SECRET_KEY = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
MAX_SECRET_REPORT = 8 * 1024 * 1024
MAX_SECRET_FINDINGS = 100000
MAX_SECRET_LINE = 64 * 1024
MAX_RUST_CLAIMS = 128


def _regular_inside(root: Path, path: Path) -> bool:
    """Only absence permits another lookup. Never resolve an alias before checking it."""
    candidate = root
    mode = 0
    for part in path.relative_to(root).parts:
        candidate = candidate / part
        try:
            mode = candidate.lstat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            return False
        if stat.S_ISLNK(mode):
            raise ValueError("symlink in scanner path")
    return stat.S_ISREG(mode)


def _secret_report(path: Path, root: Path) -> list[dict]:
    require(stat.S_ISREG(path.lstat().st_mode), "secret scan report missing")
    os.chmod(path, 0o600)
    require(path.stat().st_size <= MAX_SECRET_REPORT, "secret scan report exceeds limit")

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "invalid secret scan report")
            result[key] = value
        return result

    def invalid_constant(_):
        raise Failure("invalid secret scan report")

    try:
        data = json.loads(path.read_bytes(), object_pairs_hook=pairs, parse_constant=invalid_constant)
    except (ValueError, RecursionError) as error:
        raise Failure("invalid secret scan report") from error
    require(isinstance(data, list) and len(data) <= MAX_SECRET_FINDINGS, "invalid secret scan report")
    findings = []
    for item in data:
        require(isinstance(item, dict), "invalid secret scan report")
        rule, source, line, secret = (item.get("RuleID"), item.get("File"),
                                      item.get("StartLine"), item.get("Secret"))
        require(isinstance(rule, str) and SECRET_RULE_ID.fullmatch(rule) is not None and
                isinstance(source, str) and 0 < len(source) <= 4096 and "\x00" not in source and
                type(line) is int and 1 <= line <= 1000000000 and
                isinstance(secret, str) and 0 < len(secret) <= 4096,
                "invalid secret scan report")
        candidate = Path(source)
        require(candidate.is_relative_to(root) and candidate != root and ".." not in candidate.parts and
                candidate.as_posix() == source, "invalid secret scan report")
        regular = _regular_inside(root, candidate)
        findings.append({"rule": rule, "path": candidate.relative_to(root).as_posix(),
                         "source": candidate if regular else None, "line": line, "secret": secret})
    return findings


def _matched_line(path: Path, number: int) -> str | None:
    try:
        with path.open("rb") as handle:
            for index in range(1, number + 1):
                data = handle.readline(MAX_SECRET_LINE + 1)
                if not data:
                    return None
                if len(data) > MAX_SECRET_LINE:
                    if index == number:
                        return None
                    while data and not data.endswith(b"\n"):
                        data = handle.readline(MAX_SECRET_LINE + 1)
                    continue
                if index == number:
                    return data.decode("utf-8", "replace")
    except OSError:
        return None
    return None


def _claimed_path(line: str, secret: str) -> str | None:
    if line.count(secret) != 1:
        return None
    offset = line.find(secret)
    if offset <= 0:
        return None
    prefix = line[:offset]
    matches = list(SECRET_KEY.finditer(prefix))
    if not matches:
        return None
    token = matches[-1]
    assignment = re.fullmatch(r"\s*(?:=|:)\s*([\"'`]?)", prefix[token.end():])
    if assignment is None:
        return None
    suffix = line[offset + len(secret):]
    quote = assignment.group(1)
    if quote and not suffix.startswith(quote):
        return None
    if not quote and suffix and suffix[0] not in " \t\r\n,;}]":
        return None
    try:
        key = json.loads('"' + token.group(1) + '"')
    except (ValueError, UnicodeError):
        return None
    if not isinstance(key, str) or not 0 < len(key) <= 1024:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in key) or "\\" in key or ":" in key:
        return None
    relative = PurePosixPath(key)
    if not relative.parts or relative.is_absolute() or relative.as_posix() != key or ".." in relative.parts:
        return None
    return key


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _basename_index(root: Path) -> dict[str, list[Path]] | None:
    index = {}
    count = 0

    def unavailable(error):
        raise error

    for directory, dirnames, filenames in os.walk(root, onerror=unavailable):
        dirnames[:] = sorted(entry for entry in dirnames
                             if entry != ".git" and not (Path(directory) / entry).is_symlink())
        for name in filenames:
            count += 1
            if count > 200000:
                return None
            candidate = Path(directory) / name
            matches = index.setdefault(name, [])
            if len(matches) < 2:
                matches.append(candidate)
    return index


def _unique_basename(root: Path, name: str, cache: dict) -> Path | None:
    if "index" not in cache:
        try:
            cache["index"] = _basename_index(root)
        except OSError:
            cache["index"] = None
    index = cache["index"]
    if index is None:
        return None
    matches = index.get(name, [])
    return matches[0] if len(matches) == 1 and _regular_inside(root, matches[0]) else None


def _verified_digest(root: Path, source: Path, key: str, secret: str, cache: dict) -> bool:
    try:
        match = None
        for candidate in {source.parent / key, root / key}:
            if _regular_inside(root, candidate):
                if match is not None:
                    return False
                match = candidate
        if match is None and "/" not in key:
            match = _unique_basename(root, key, cache)
        return match is not None and _file_digest(match) == secret
    except (OSError, ValueError):
        return False


def _classify_secrets(root: Path, findings: list[dict]) -> tuple[int, list[dict]]:
    counts = {}
    for finding in findings:
        location = (finding["path"], finding["line"])
        counts[location] = counts.get(location, 0) + 1
    blocking = []
    cache = {}
    documents = {}
    rust_claims = 0
    for finding in findings:
        if (finding["source"] is not None and finding["rule"] == SECRET_RULE and
                SECRET_DIGEST.fullmatch(finding["secret"]) and
                counts[(finding["path"], finding["line"])] == 1):
            line = _matched_line(finding["source"], finding["line"])
            key = _claimed_path(line, finding["secret"]) if line is not None else None
            if key is not None:
                if _verified_digest(root, finding["source"], key, finding["secret"], cache):
                    continue
            elif line is not None and finding["path"].endswith(".toml") and ".rs::" in line:
                rust_claims += 1
                require(rust_claims <= MAX_RUST_CLAIMS, "secret scan failed: Rust item verifier claim limit exceeded")
                documents.setdefault(finding["path"], {})[len(blocking)] = (line, finding["secret"])
        blocking.append(finding)
    if documents:
        from . import scan_rust
        verified = scan_rust.proofs(root, documents)
        blocking = [item for index, item in enumerate(blocking) if index not in verified]
    return len(findings) - len(blocking), blocking


def _safe_path(value: str) -> str:
    cleaned = "".join(character if SAFE_PATH_CHARACTER.fullmatch(character) else "?" for character in value)
    return cleaned[:240] or "?"


def _blocking_message(blocking: list[dict], findings: list[dict], verified: int) -> str:
    rules = {}
    for item in blocking:
        rules[item["rule"]] = rules.get(item["rule"], 0) + 1
    rule_text = ", ".join(f"{name}={rules[name]}" for name in sorted(rules))
    ordered = sorted(blocking, key=lambda item: (item["path"], item["line"], item["rule"]))
    shown = ordered[:20]
    secrets = sorted({item["secret"] for item in findings}, key=lambda value: (-len(value), value))

    def displayed(path: str) -> str:
        for secret in secrets:
            path = path.replace(secret, "REDACTED")
        return _safe_path(path)

    locations = ", ".join(f"{displayed(item['path'])}:{item['line']}[{item['rule']}]" for item in shown)
    more = f", +{len(ordered) - len(shown)} more" if len(ordered) > len(shown) else ""
    return (f"secret scan failed: {len(blocking)} blocking finding(s) ({rule_text}); "
            f"raw detections: {len(findings)}; verified non-secret metadata: {verified}; locations: {locations}{more}; "
            "investigate privately, rotate any exposed credential, and rerun")


def scan_secrets(root: Path, binary: Path, scratch: Path, runner=common.execute) -> None:
    root = root.resolve(strict=True)
    scratch = scratch.resolve()
    require(not scratch.is_relative_to(root), "secret scan scratch must be outside source")
    config = scratch / "gitleaks.toml"
    ignore = scratch / ".gitleaksignore"
    try:
        config.write_text('[extend]\nuseDefault = true\n')
        ignore.write_text("")
    except OSError as error:
        raise Failure("secret scan failed: scanner configuration or report validation error") from error
    with tempfile.TemporaryDirectory(prefix="armorer-gitleaks-", dir=scratch) as directory:
        private = Path(directory)
        os.chmod(private, 0o700)
        report = private / "report.json"
        try:
            report.write_bytes(b"")
            os.chmod(report, 0o600)
        except OSError as error:
            raise Failure("secret scan failed: scanner configuration or report validation error") from error
        try:
            # The raw report stays in private temporary storage; only the stage and sanitized
            # counts, rules and locations are ever printed.
            result = runner([str(binary), "dir", str(root), "--config", str(config),
                             "--gitleaks-ignore-path", str(ignore), "--ignore-gitleaks-allow",
                             "--no-banner", "--no-color", "--timeout", "120", "--exit-code", "2",
                             "--report-format", "json", "--report-path", str(report)], cwd=scratch)
        except common.CommandTimeout as error:
            raise Failure("secret scan failed: scanner timed out") from error
        except OSError as error:
            raise Failure("secret scan failed: scanner execution error") from error
        if result.returncode not in (0, 2):
            raise Failure(f"secret scan failed: scanner execution error (exit {result.returncode})")
        try:
            findings = _secret_report(report, root)
        except (Failure, OSError, ValueError) as error:
            raise Failure("secret scan failed: scanner configuration or report validation error") from error
        require((result.returncode == 0) == (not findings),
                "secret scan failed: scanner configuration or report validation error")
        verified, blocking = _classify_secrets(root, findings)
        if blocking:
            raise Failure(_blocking_message(blocking, findings, verified))
        print(f"Armorer CI secret scan: no blocking findings; raw detections: {len(findings)}; "
              f"verified non-secret metadata: {verified}", flush=True)


def cargo_commands(case: dict, has_doctests: bool) -> list[list[str]]:
    flags = ["--locked", "--package", case["package"], "--target", case["target"], *common.cargo_flags(case)]
    commands = [["cargo", "test", *flags, "--all-targets"]]
    if has_doctests:
        commands.append(["cargo", "test", *flags, "--doc"])
    commands.append(["cargo", "clippy", *flags, "--all-targets", "--", "-D", "warnings"])
    return commands


def has_doctest_target(package: dict) -> bool:
    # Cargo cannot run docs for pure C ABI/dylib targets; proc-macros do support docs.
    return any({"lib", "rlib", "proc-macro"}.intersection(target["kind"]) for target in package["targets"])


class DependencyFailure(Failure):
    """Only fixed dependency stage names may reach the policy observation log."""


@contextmanager
def dependency_stage(name: str):
    """Never render process output, arguments, paths or nested exception text."""
    try:
        yield
    except (Failure, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RecursionError):
        raise DependencyFailure(name + " failed") from None


def dependency_commands(project: common.Project, case: dict, policy: dict, scratch: Path) -> tuple[list[str], list[str]]:
    """Offline metadata needs all locked platforms before cargo-deny filters the graph."""
    generated = scratch / "deny.toml"
    generated.write_text(deny_configuration(policy, scratch / "advisory-db"))
    manifest = common.member_manifest(project, case["package"])
    fetch = ["cargo", "fetch", "--locked", "--manifest-path", str(manifest)]
    deny = ["--locked", "--config", str(generated), "--manifest-path", str(manifest),
            "--target", case["target"], *common.cargo_flags(case)]
    return fetch, deny


def run_policy(project: common.Project, case: dict, policy: dict, binary: Path, scratch: Path,
               env: dict[str, str], runner=common.run) -> None:
    fetch, arguments = dependency_commands(project, case, policy, scratch)
    with dependency_stage("cargo-fetch"):
        runner(fetch, cwd=scratch, env=env)
    with dependency_stage("cargo-deny-fetch"):
        runner([str(binary), *arguments, "fetch", "all"], cwd=scratch, env=env)
    with dependency_stage("cargo-deny-offline-check"):
        runner([str(binary), *arguments, "--offline", "check", "advisories", "licenses", "sources", "bans"],
               cwd=scratch, env=env)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("matrix", "run"))
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--armorer", required=True, type=Path)
    parser.add_argument("--artifact-id")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        common.check_trigger(os.environ.get("GITHUB_EVENT_NAME", "workflow_dispatch"))
        common.setup_toolchain(args.root)
        project = common.load_project(args.root, args.armorer, os.environ.get("GITHUB_REPOSITORY"))
        policy = load_policy(project.root)
        reject_implicit_exceptions(project)
        if args.operation == "matrix":
            matrix = {"include": [{"artifact_id": c["artifact_id"], "runner": c["runner"]} for c in project.selections]}
            require(args.output is not None, "matrix requires trusted output path")
            with args.output.open("a") as handle:
                handle.write("matrix=" + json.dumps(matrix, separators=(",", ":")) + "\n")
            return 0
        require(args.artifact_id is not None, "CI case requires selection ID")
        case = common.select(project, args.artifact_id)
        require(tools.platform_target() == case["target"], "selected target does not match native runner")
        with tempfile.TemporaryDirectory(prefix="armorer-ci-") as temporary:
            scratch = Path(temporary)
            require(not scratch.is_relative_to(project.root), "CI scratch must be outside source")
            cargo_home = scratch / "cargo"
            cargo_home.mkdir()
            env = common.cargo_environment(case["toolchain"], cargo_home, scratch / "target")
            binaries = tools.install_tools(scratch / "tools", ["cargo-deny", "actionlint", "zizmor", "gitleaks"])
            for stage, function in (("workflow-audit", lambda: scan_workflows(project.root, binaries)),
                                    ("secret-scan", lambda: scan_secrets(project.root, binaries["gitleaks"], scratch)),
                                    ("format", lambda: common.run(["cargo", "fmt", "--all", "--", "--check"], cwd=project.root, env=env)),
                                    ("dependency-policy", lambda: run_policy(project, case, policy, binaries["cargo-deny"], scratch, env))):
                print("Armorer CI stage: " + stage, flush=True)
                function()
            package = next(p for p in project.plan["workspace"]["packages"] if p["name"] == case["package"])
            has_doctests = has_doctest_target(package)
            for command in cargo_commands(case, has_doctests):
                print("Armorer CI stage: " + command[1], flush=True)
                common.run(command, cwd=project.root, env=env)
            print("Armorer CI case verified; no release or provenance claim.", flush=True)
        return 0
    except (Failure, OSError, ValueError, KeyError, TypeError) as error:
        print("Armorer CI failed: " + (str(error) if isinstance(error, Failure) else "invalid or unavailable input"), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
