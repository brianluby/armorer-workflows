"""Protected Linux publication only. Artifacts supply bytes, never their authorization."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import time

from .build import parse_json
from .common import Failure, VERSION, read_input, require, run, sha256, strict_json
from .controller_context_v1 import ControllerGhApi, EnvironmentIntent, _environment, _id
from .controller_deployment_v1 import ENVIRONMENT, bind_deployment, create_deployment_body, _route
from .source_transport_v1 import SourceGhApi, SourceIntent, observe_source
from .tools import platform_target
from .transport_v1 import GH_PINS, MAX_JSON, _identity

HOST = "brianluby/armorer-workflows"
WORKFLOW = ".github/workflows/rust-release-controller-v1.yml"
ROOT = Path(__file__).resolve().parents[1]
STATE = Path("/var/lib/armorer-release/state")
OBSERVER = Path("/var/lib/armorer-release/observer")
VERIFY = Path("/usr/bin/ssh-keygen")
CONTEXT = "trusted-inputs/armorer-verification-context-v4.json"
POLICY = "publication-policy.json"
ROOTS = ("trusted-root.jsonl", "release-attestation-root.jsonl")
GATES = {"immutable-releases", "publish-environment-settings", "current-attempt-environment-enforcement",
         "runner-wide-serialization", "effective-stable-tag-protection", "stable-source-tag",
         "protected-default-branch", "source-ancestry", "exact-current-attempt", "actor-permission",
         "controller-workflow-pin"}


def validate_event(env, pins):
    """Run history alone cannot distinguish a stale rerun approval. Admit first attempts only."""
    ref, sha = env["GITHUB_REF"], env["GITHUB_SHA"]
    tag = ref.removeprefix("refs/tags/v")
    require(env["RUNNER_ENVIRONMENT"] == "github-hosted" and env["GITHUB_EVENT_NAME"] == "push" and
            env["GITHUB_REF_TYPE"] == "tag" and env["GITHUB_REF_PROTECTED"] == "true" and
            ref.startswith("refs/tags/v") and VERSION.fullmatch(tag) and len(tag) <= 62 and
            all(int(part) < 2**64 for part in tag.split(".")) and re.fullmatch("[0-9a-f]{40}", sha) and
            env["GITHUB_WORKFLOW_SHA"] == sha and env["GITHUB_RUN_ATTEMPT"] == "1" and
            re.fullmatch("[1-9][0-9]{0,18}", env["GITHUB_RUN_ID"]) and _id(int(env["GITHUB_RUN_ID"])) and
            env["GITHUB_REPOSITORY"] == pins["repository"] and
            env["GITHUB_REPOSITORY_ID"] == str(pins["repository_id"]) and
            env["GITHUB_REPOSITORY_OWNER_ID"] == str(pins["owner_id"]) and
            env["GITHUB_WORKFLOW_REF"] == f'{pins["repository"]}/{pins["caller_path"]}@{ref}' and
            env["GITHUB_TRIGGERING_ACTOR"] == env["GITHUB_ACTOR"] and
            any(_id(i) and str(i) == env["GITHUB_ACTOR_ID"] for i in pins["actor_ids"]),
            "unapproved publication event, actor or caller")


def _intent(env, pins, commit, caller_sha256):
    sha, ref = env["GITHUB_SHA"], env["GITHUB_REF"]
    actor = int(env["GITHUB_ACTOR_ID"])
    source = SourceIntent(pins["repository"], pins["repository_id"], pins["owner_id"], "main",
                          int(env["GITHUB_RUN_ID"]), 1, pins["caller_id"], pins["caller_path"], sha,
                          caller_sha256, sha, sha, ref[10:], "push", ref, actor, env["GITHUB_ACTOR"],
                          actor, env["GITHUB_TRIGGERING_ACTOR"],
                          tuple((f"{HOST}/{path}@{pin}", pin) for path, pin in pins["workflows"].items()) +
                          ((f"{HOST}/{WORKFLOW}@{commit}", commit),))
    source.validate()
    reviewers = tuple(int(key) for key in pins["reviewers"])
    environment = EnvironmentIntent(ENVIRONMENT, pins["environment_id"], pins["environment_node_id"],
                                    reviewers, "main", pins["wait_minutes"])
    environment.validate(source)
    require(all(str(i) in pins["reviewers"] for i in reviewers) and actor not in reviewers and
            not set(reviewers).intersection(pins["publisher_ids"]) and
            len(set(pins["reviewers"].values())) == len(reviewers) and
            all(re.fullmatch(r"[A-Za-z0-9+/]{68}", key) for key in pins["reviewers"].values()),
            "independent reviewer keys unavailable")
    create_deployment_body(source.run_id, 1, sha, pins["required_checks"])
    return source, environment


def _bytes(value):
    return (type(value) is dict and set(value) == {"sha256", "size"} and _id(value["size"]) and
            type(value["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", value["sha256"]) is not None)


def qualified_tool(path, expected):
    require(_bytes(expected) and expected["size"] <= 512 * 1024 * 1024 and
            path.resolve(strict=True) == path and path.stat().st_nlink == 1 and
            _identity(path, expected["size"]) == expected, "unapproved controller executable")
    return str(path)


def private_directory(path, workspace):
    info = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and
            info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700 and
            not path.is_relative_to(workspace.resolve()), "controller private directory unavailable")


def _sterile(scratch):
    return {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(scratch), "TMPDIR": str(scratch),
            "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1",
            "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1", "GH_PAGER": "cat"}


def _signed(directory, kind, pins, scratch):
    """Authenticate exact envelope bytes under the independently pinned individual reviewer key."""
    raw = read_input(directory, kind + ".json")
    signature = read_input(directory, kind + ".sig")
    envelope = strict_json(raw)
    reviewer = envelope["reviewer_id"]
    require(_id(reviewer) and str(reviewer) in pins["reviewers"] and
            re.fullmatch(r"[A-Za-z0-9+/]{68}", pins["reviewers"][str(reviewer)]), "unapproved reviewer")
    with tempfile.TemporaryDirectory(dir=scratch) as temp:
        path = Path(temp)
        (path / "allowed").write_text(f'{reviewer} ssh-ed25519 {pins["reviewers"][str(reviewer)]}\n')
        (path / "signature").write_bytes(signature)
        result = subprocess.run([qualified_tool(VERIFY, pins["ssh_keygen"]), "-Y", "verify", "-f", "allowed",
                                 "-I", str(reviewer), "-n", "armorer-controller-v1-" + kind, "-s", "signature"],
                                cwd=path, env=_sterile(path), input=raw, timeout=10,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        require(result.returncode == 0, "unauthenticated controller approval")
    require(type(envelope["approval"]) is str and
            strict_json(envelope["approval"].encode())["approver_id"] == reviewer,
            "approval reviewer differs from signer")
    return envelope


def approval_scope(value, plan, policy, actors, now, request=None):
    stage = request is None
    require(set(value) == {"schema_version", "kind", "plan", "approver_id", "approved_at", "expires_at",
                           "release_id", "served_bytes"} and type(value["schema_version"]) is int and
            value["schema_version"] == 1 and _bytes(value["plan"]) and value["plan"] == plan and
            _id(value["approver_id"]) and value["approver_id"] in policy["allowed_approver_ids"] and
            value["approver_id"] not in actors and _id(value["approved_at"]) and _id(value["expires_at"]) and
            value["approved_at"] <= now < value["expires_at"] <= value["approved_at"] + 86400,
            "invalid, expired or self-approved publication")
    if stage:
        require(value["kind"] == "stage-draft" and value["release_id"] is None and value["served_bytes"] is None,
                "stage approval scope mismatch")
    else:
        require(value["kind"] == "publish-draft" and value["approved_at"] > request["staged_at"] and
                _id(value["release_id"]) and value["release_id"] == request["release_id"] and
                _bytes(value["served_bytes"]) and value["served_bytes"] == request["served_bytes"],
                "publish approval does not bind the newly verified draft")


def publish_response(response, request):
    require(set(response) == {"reviewer_id", "request", "approval"} and
            json.dumps(response["request"], sort_keys=True) == json.dumps(request, sort_keys=True),
            "publication challenge changed")
    return response["approval"].encode()


def ready(report, policy, actors, now, before_create=False):
    gates = report["gates"]
    pending = {"current-attempt-environment-enforcement", "runner-wide-serialization"} if before_create else set()
    require(_id(report["repository_id"]) and report["repository_id"] == policy["repository_id"] and
            _id(report["actor_id"]) and _id(report["triggering_actor_id"]) and
            (report["actor_id"], report["triggering_actor_id"]) == actors and
            _id(report["observed_at"]) and 0 <= now - report["observed_at"] <= policy["max_observation_age"] <= 300
            and type(gates) is dict and set(gates) == GATES and all(
                value == ("unknown" if key in pending else "enforced") for key, value in gates.items()),
            "publication prerequisites unproven")


def package_layout(package):
    """Reject symlinks, alternate approvals and extra native libraries beside executables."""
    inputs = package / "trusted-inputs"
    require(inputs.is_dir() and not inputs.is_symlink(), "missing controller trust directory")
    for root, files in ((package, {"armorer", "cyclonedx", "gh", *ROOTS, POLICY, "stage.json", "stage.sig"}),
                        (inputs, {Path(CONTEXT).name, "catalog.json", "verification-policy.json",
                                  "armorer.toml", "armorer.lock", "Cargo.lock"})):
        require({item.name for item in root.iterdir() if item != inputs} == files and
                all(stat.S_ISREG((root / name).lstat().st_mode) for name in files),
                "unsupported controller package layout")


def _prepare(package, release, pins, source, env, commit, scratch, stage):
    """Run only the credential-free native plan before any write-capable process."""
    tools = {"armorer": pins["armorer"], "cyclonedx": pins["cyclonedx"]}
    size, digest = GH_PINS[platform_target()]
    tools["gh"] = {"size": size, "sha256": digest}
    for name, expected in tools.items():
        qualified_tool(package / name, expected)
        (package / name).chmod(0o500)
    require(set(stage) == {"reviewer_id", "approval", "files", "caller_sha256"} and
            set(stage["files"]) == {POLICY, CONTEXT, *ROOTS}, "invalid staging envelope")
    files = stage["files"]
    for name, expected in files.items():
        path = package / name
        require(_bytes(expected) and path.resolve(strict=True) == path and
                _identity(path, 16 * 1024 * 1024) == expected, "unapproved controller input")
    policy = strict_json(read_input(package, POLICY))
    require(policy["controller_workflow"] == {"repository": HOST, "path": WORKFLOW, "commit": commit} and
            policy["default_branch"] == source.default_branch and policy["repository_id"] == source.repository_id and
            policy["owner_id"] == source.owner_id and policy["publish_environment"] == ENVIRONMENT and
            policy["publish_environment_id"] == env.environment_id and policy["context"] == files[CONTEXT] and
            policy["release_attestation_root"] == files[ROOTS[1]] and files[ROOTS[0]] != files[ROOTS[1]] and
            sorted(policy["allowed_approver_ids"]) == sorted(env.reviewer_ids) and
            sorted(policy["allowed_actor_ids"]) == sorted(pins["actor_ids"]) and
            sorted(policy["allowed_publisher_ids"]) == sorted(pins["publisher_ids"]),
            "publication policy not bound to controller pins")
    context = parse_json((package / CONTEXT).read_bytes())["release"]
    require(context["trigger"] == "push" and context["caller_workflow"] == {
        "repository": source.repository, "path": source.caller_path, "commit": source.source_commit},
        "release context does not authorize this caller")
    args = [str(package / "armorer"), "publication", "--directory", str(release), "--trusted-inputs",
            str(package / "trusted-inputs"), "--context-kind", "native-v4", "--expect-context-sha256",
            files[CONTEXT]["sha256"], "--gh", str(package / "gh"), "--cyclonedx", str(package / "cyclonedx"),
            "--trusted-root", str(package / ROOTS[0]), "--release-attestation-root", str(package / ROOTS[1]),
            "--publication-policy", str(package / POLICY), "--expect-publication-policy-sha256", files[POLICY]["sha256"]]

    def native(operation, extra=(), token=None):
        for name, expected in tools.items():
            qualified_tool(package / name, expected)
        child = _sterile(scratch)
        if token is not None:
            require(operation in ("stage", "publish"), "unexpected controller credential")
            child["GH_TOKEN"] = token
        return strict_json(run([*args, operation, *extra], cwd=scratch, env=child, capture=True,
                               timeout=600, max_output=MAX_JSON))

    result = native("plan")
    plan = result["plan"]
    identity = result["plan_identity"]
    require(result["remote_mutations"] is False and result["publication_authorized"] is False and
            _bytes(identity) and plan["policy"] == files[POLICY] and plan["context"] == files[CONTEXT] and
            plan["inputs"] == context["inputs"] and plan["inputs"]["source"] == {"repository": source.repository,
                "commit": source.source_commit, "git_ref": source.ref} and plan["tag"] == source.head_branch and
            plan["inputs"]["run"]["id"] == source.run_id and plan["inputs"]["run"]["attempt"] == 1,
            "publication plan does not bind the active attempt")
    approval = stage["approval"].encode()
    approval_scope(strict_json(approval), identity, policy, (source.actor_id, source.triggering_actor_id), int(time.time()))
    return native, identity, policy, approval


def check_journal(journal, proof, plan, stage):
    require(journal["phase"] == "draft-verified" and _bytes(journal["plan"]) and journal["plan"] == plan and
            _id(journal["release_id"]) and _bytes(journal["served_bytes"]) and
            journal["approval"] == {"size": len(stage), "sha256": sha256(stage)} and
            _id(proof["release_id"]) and proof["release_id"] == journal["release_id"] and
            _bytes(proof["receipt"]) and proof["receipt"] == journal["served_bytes"] and
            type(proof["assets"]) is dict and proof["assets"] and proof["assets"] == journal["uploaded"],
            "stage result does not match owned journal")


def transition(native, plan, policy, stage, source, pins, scratch, token, deployment_id, recheck):
    actors = (source.actor_id, source.triggering_actor_id)
    mailbox = STATE / f"{source.run_id}-{source.run_attempt}"
    mailbox.mkdir(mode=0o700)

    def apply(operation, approval, request=None):
        approval_scope(strict_json(approval), plan, policy, actors, int(time.time()), request)
        path = scratch / (operation + ".json")
        with path.open("xb") as file:
            file.write(approval)
        return native(operation, ["--state-directory", str(STATE), "--observer-home", str(OBSERVER),
                                  "--deployment-id", str(deployment_id), "--approval", str(path),
                                  "--expect-approval-sha256", sha256(approval)], token)

    proof = apply("stage", stage)
    journal = f"{source.repository_id}.json"
    check_journal(strict_json(read_input(STATE, journal)), proof, plan, stage)
    request = {"challenge": secrets.token_hex(32), "staged_at": int(time.time()), "plan": plan,
               "repository_id": source.repository_id, "run_id": source.run_id, "attempt": source.run_attempt,
               "source_commit": source.source_commit, "release_id": proof["release_id"], "served_bytes": proof["receipt"]}
    with (mailbox / "request.json").open("x") as file:
        json.dump(request, file, sort_keys=True)
        file.flush()
        os.fsync(file.fileno())
    deadline = time.monotonic() + 900
    recheck()
    while not (mailbox / "publish.sig").exists():
        require(time.monotonic() < deadline, "independent publication approval not received")
        time.sleep(2)
    require(time.monotonic() < deadline, "publication review expired")
    response = _signed(mailbox, "publish", pins, scratch)
    approval = publish_response(response, request)
    recheck()
    check_journal(strict_json(read_input(STATE, journal)), proof, plan, stage)
    require(apply("publish", approval, request) == proof, "published receipt differs from staged receipt")


def _provider(gh, source, scratch, token):
    """Admit only the fixed approval/deployment routes. Never give the observer a write token."""
    root = f"repos/{source.repository}/"
    approvals = root + f"actions/runs/{source.run_id}/approvals"
    listing = root + "deployments?environment=release-publish&per_page=100&page=1"
    statuses = re.compile(re.escape(root) + r"deployments/[1-9][0-9]*/statuses\?per_page=100&page=1")
    size, digest = GH_PINS[platform_target()]

    def request(route, body=None):
        if body is None:
            require(route in (listing, approvals) or statuses.fullmatch(route), "unsupported deployment read")
        else:
            require(route.startswith(root) and _route(route), "unsupported deployment write")
        tool = qualified_tool(gh, {"size": size, "sha256": digest})
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            path = Path(temp)
            args = [tool, "api", "--hostname", "github.com", "--method", "GET" if body is None else "POST",
                    "-H", "Accept: application/vnd.github+json", "-H", "X-GitHub-Api-Version: 2026-03-10", route]
            if body is not None:
                (path / "body.json").write_text(json.dumps(body))
                args.extend(["--input", "body.json"])
            return parse_json(run(args, cwd=path, env={**_sterile(path), "GH_TOKEN": token},
                                  capture=True, timeout=60, max_output=MAX_JSON))

    def review(environment):
        rows = request(approvals)
        require(type(rows) is list and 0 < len(rows) <= 100, "missing or oversized environment history")
        matches = []
        for entry in rows:
            require(type(entry) is dict and type(entry.get("environments")) is list and entry["environments"],
                    "invalid protected environment history")
            for target in entry["environments"]:
                require(type(target) is dict and _id(target.get("id")) and type(target.get("name")) is str and
                        target["name"], "invalid review environment identity")
                if target["id"] == environment.environment_id or target["name"] == ENVIRONMENT:
                    matches.append(entry)
        require(len(matches) == 1, "ambiguous protected environment history")
        row = matches[0]
        require(row["state"] == "approved" and row["user"]["type"] == "User" and _id(row["user"]["id"]) and
                row["user"]["id"] in environment.reviewer_ids and
                row["user"]["id"] not in (source.actor_id, source.triggering_actor_id) and
                type(row["environments"]) is list and len(row["environments"]) == 1 and
                row["environments"][0]["name"] == ENVIRONMENT and _id(row["environments"][0]["id"]) and
                row["environments"][0]["id"] == environment.environment_id, "missing independent environment review")
        return row["user"]["id"]

    return request, review


def _observe(gh, token, source, environment):
    """Each observation owns a bounded transport lifetime, independent of human review time."""
    source_api = SourceGhApi(gh, token)
    controls = ControllerGhApi(gh, token)
    observed = observe_source(source_api, source)
    config = _environment(controls, source, environment)
    require(config["state"] == "configured" and config == _environment(controls, source, environment),
            "unproven or changed release environment controls")
    return observed["source_control"], config


def _execute(write):
    env = os.environ
    job = strict_json(env["JOB_CONTEXT"].encode())
    commit = job["workflow_sha"]
    require(platform_target() == "x86_64-unknown-linux-gnu" and re.fullmatch("[0-9a-f]{40}", commit) and
            job["workflow_repository"] == HOST and job["workflow_ref"] == f"{HOST}/{WORKFLOW}@{commit}",
            "unapproved controller workflow identity")
    pins = strict_json(read_input(ROOT, "pins/release-controller-v1.json"))
    validate_event(env, pins)
    workspace = Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    parent = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    require(not parent.is_relative_to(workspace), "unsafe publication workspace")
    package, release = parent / "controller-package", parent / "controller-release"
    require(package.resolve(strict=True) == package and release.resolve(strict=True) == release and
            package.is_dir() and release.is_dir(), "unsafe publication inputs")
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        scratch = Path(temporary)
        package_layout(package)
        signed = _signed(package, "stage", pins, scratch)
        # The caller itself contains this controller's SHA, so its digest must be approved later.
        source, environment = _intent(env, pins, commit, signed["caller_sha256"])
        native, plan, policy, stage = _prepare(package, release, pins, source, environment, commit, scratch, signed)
        binding = sha256((plan["sha256"] + json.dumps(signed, sort_keys=True)).encode())
        if write:
            require(binding == env["REVIEWED_BINDING"], "read-only and protected plans differ")
            for path in (STATE, OBSERVER):
                private_directory(path, workspace)
            mailbox = STATE / f"{source.run_id}-1"
            require(not mailbox.exists() and not mailbox.is_symlink(), "attempt already used")
        token = env["CONTROLLER_TOKEN"]
        gh = package / "gh"
        initial = _observe(gh, token, source, environment)
        if not write:
            with open(env["GITHUB_OUTPUT"], "a") as output:
                output.write("binding=" + binding + "\n")
            return
        request, review = _provider(gh, source, scratch, token)
        reviewer = review(environment)
        actors = (source.actor_id, source.triggering_actor_id)

        def inspect(before_create=False):
            require(_observe(gh, token, source, environment) == initial and review(environment) == reviewer,
                    "controller authorization changed")
            report = native("inspect", ["--state-directory", str(STATE), "--owner-home", str(OBSERVER)])
            ready(report, policy, actors, int(time.time()), before_create)

        inspect(before_create=True)
        approval_scope(strict_json(stage), plan, policy, actors, int(time.time()))
        with bind_deployment(request, request, source.repository, source.run_id, source.run_attempt,
                             source.source_commit, pins["required_checks"]) as (deployment_id, exclusive):
            def recheck():
                inspect()
                exclusive()

            recheck()
            transition(native, plan, policy, stage, source, pins, scratch, token, deployment_id, recheck)


def main(*, write):
    os.umask(0o077)
    try:
        _execute(write)
    except (Failure, OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        raise SystemExit("Release controller blocked: verify trusted package, independent approvals, state and provider gates") from None
