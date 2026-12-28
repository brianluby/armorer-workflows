"""Offline controller adversaries. No provider, credentials or signing operations."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import tempfile
import unittest

from armorer_runtime import release_controller_v1 as controller
from armorer_runtime.common import Failure, sha256


def identity(data):
    return {"size": len(data), "sha256": sha256(data)}


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.event = {"GITHUB_EVENT_NAME": "push", "GITHUB_REPOSITORY": "owner/repo",
                      "GITHUB_REPOSITORY_ID": "7", "GITHUB_REPOSITORY_OWNER_ID": "9",
                      "GITHUB_RUN_ID": "17", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_ACTOR_ID": "11",
                      "GITHUB_ACTOR": "actor", "GITHUB_TRIGGERING_ACTOR": "actor", "GITHUB_REF_TYPE": "tag",
                      "GITHUB_REF_PROTECTED": "true", "GITHUB_REF": "refs/tags/v1.2.3", "GITHUB_SHA": "a" * 40,
                      "GITHUB_WORKFLOW_SHA": "a" * 40, "RUNNER_ENVIRONMENT": "github-hosted",
                      "GITHUB_WORKFLOW_REF": "owner/repo/.github/workflows/release.yml@refs/tags/v1.2.3"}
        self.pins = {"repository": "owner/repo", "repository_id": 7, "owner_id": 9,
                     "caller_path": ".github/workflows/release.yml", "actor_ids": [11]}
        self.approval = {"schema_version": 1, "kind": "stage-draft", "plan": identity(b"plan"),
                         "approver_id": 15, "approved_at": 100, "expires_at": 200,
                         "release_id": None, "served_bytes": None}
        self.policy = {"repository_id": 7, "allowed_approver_ids": [11, 12, 15], "max_observation_age": 30}
        self.report = {"repository_id": 7, "observed_at": 100, "actor_id": 11, "triggering_actor_id": 12,
                       "gates": {name: "enforced" for name in controller.GATES}}

    def test_only_exact_protected_first_attempt_push(self):
        controller.validate_event(self.event, self.pins)
        for name, value in [("GITHUB_EVENT_NAME", "pull_request_target"), ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                            ("GITHUB_REF", "refs/heads/v1.2.3"), ("GITHUB_REF", "refs/tags/v1.2.3-rc.1"),
                            ("GITHUB_REF", "refs/tags/v01.2.3"), ("GITHUB_REF_PROTECTED", "false"),
                            ("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_ACTOR_ID", "13"),
                            ("GITHUB_TRIGGERING_ACTOR", "other"), ("GITHUB_REPOSITORY_ID", "8"),
                            ("GITHUB_WORKFLOW_SHA", "b" * 40), ("RUNNER_ENVIRONMENT", "self-hosted")]:
            with self.subTest(field=name), self.assertRaises(Failure):
                controller.validate_event({**self.event, name: value}, self.pins)

    def test_pinned_caller_rejects_mutable_secondary_workflows_and_self_reviewer(self):
        pins = {**self.pins, "workflows": {".github/workflows/producer.yml": "c" * 40},
                "caller_id": 21, "reviewers": {"15": "A" * 68},
                "environment_id": 23, "environment_node_id": "EN_test", "wait_minutes": 0,
                "required_checks": ["CI"], "publisher_ids": [27]}
        source, _ = controller._intent(self.event, pins, "b" * 40, "f" * 64)
        self.assertEqual(source.head_branch, "v1.2.3")
        self.assertEqual(source.caller_commit, self.event["GITHUB_SHA"])
        for change in ({"workflows": {".github/workflows/producer.yml": "main"}},
                       {"reviewers": {"11": "A" * 68}}, {"reviewers": {"27": "A" * 68}},
                       {"required_checks": []}):
            with self.subTest(change=change), self.assertRaises(Failure):
                controller._intent(self.event, {**pins, **change}, "b" * 40, "f" * 64)
        with self.assertRaises(Failure):
            controller._intent(self.event, pins, "b" * 40, "")

    def test_substituted_or_symlink_tool_never_becomes_executable(self):
        f = self.root / "armorer"
        f.write_bytes(b"#!/bin/sh\nexit 0\n")
        with self.assertRaises(Failure):
            controller.qualified_tool(f, identity(b"reviewed"))
        link = self.root / "link"
        link.symlink_to(f)
        with self.assertRaises(Failure):
            controller.qualified_tool(link, identity(f.read_bytes()))
        self.assertFalse(f.stat().st_mode & 0o111)

    def test_staging_package_rejects_unexpected_sibling_and_early_publish(self):
        package = self.root / "package"
        inputs = package / "trusted-inputs"
        inputs.mkdir(parents=True)
        for leaf in ("armorer", "cyclonedx", "gh", "trusted-root.jsonl", "release-attestation-root.jsonl",
                     "publication-policy.json", "stage.json", "stage.sig"):
            (package / leaf).write_bytes(b"data")
        for leaf in ("armorer-verification-context-v4.json", "catalog.json", "verification-policy.json",
                     "armorer.toml", "armorer.lock", "Cargo.lock"):
            (inputs / leaf).write_bytes(b"data")
        controller.package_layout(package)
        for leaf in ("libssl.so", "publish.json", "trusted-inputs/publish.sig"):
            (package / leaf).write_bytes(b"extra")
            with self.subTest(leaf=leaf), self.assertRaises(Failure):
                controller.package_layout(package)
            (package / leaf).unlink()
        (package / "stage.sig").unlink()
        with self.assertRaises(Failure):
            controller.package_layout(package)

    def test_bad_gh_bytes_block_before_any_package_program_executes(self):
        marker = self.root / "executed"
        armorer = b"#!/bin/sh\ntouch executed\nexit 1\n"
        (self.root / "armorer").write_bytes(armorer)
        (self.root / "cyclonedx").write_bytes(b"validator")
        (self.root / "gh").write_bytes(b"substitution")
        pins = {"armorer": identity(armorer), "cyclonedx": identity(b"validator")}
        with self.assertRaisesRegex(Failure, "unapproved controller executable"):
            controller._prepare(self.root, self.root, pins, None, None, "a" * 40, self.root, {})
        self.assertFalse(marker.exists())

    def test_unverified_reviewer_claim_is_not_an_approval(self):
        (self.root / "stage.json").write_text(json.dumps({"reviewer_id": 15, "approval": json.dumps(self.approval)}))
        (self.root / "stage.sig").write_bytes(b"not a signature")
        pins = {"reviewers": {"15": "A" * 68}, "ssh_keygen": identity(controller.VERIFY.read_bytes())}
        with self.assertRaisesRegex(Failure, "unauthenticated"):
            controller._signed(self.root, "stage", pins, self.root)

    def test_unknown_missing_stale_or_changed_actor_inspection_blocks(self):
        controller.ready(self.report, self.policy, (11, 12), 101)
        for mutation in ({"observed_at": 60}, {"observed_at": 102}, {"actor_id": 12},
                         {"triggering_actor_id": 11}, {"gates": {}}, {"repository_id": 8},
                         *({"gates": {**self.report["gates"], "immutable-releases": state}}
                           for state in ("unknown", "unsupported", "denied", "disabled", "error"))):
            with self.subTest(mutation=mutation), self.assertRaises(Failure):
                controller.ready({**self.report, **mutation}, self.policy, (11, 12), 101)

    def test_signing_review_does_not_replace_or_conflict_with_publish_review(self):
        source = SimpleNamespace(repository="owner/repo", run_id=17, actor_id=11, triggering_actor_id=12)
        environment = SimpleNamespace(environment_id=71, reviewer_ids=(15, 11, 12))
        _, review = controller._provider(self.root / "gh", source, self.root, "offline")
        publish = {"state": "approved", "user": {"type": "User", "id": 15},
                   "environments": [{"id": 71, "name": "release-publish"}]}
        signing = {**publish, "environments": [{"id": 70, "name": "release-signing"}]}
        with patch.object(controller, "qualified_tool", return_value="gh"), patch.object(controller, "run") as run:
            run.return_value = json.dumps([signing, publish]).encode()
            self.assertEqual(review(environment), 15)
            for rows in ([signing], [publish, publish], [publish, {**publish, "state": "rejected"}],
                         [publish, {**publish, "environments": [{"id": 71, "name": "other"}]}],
                         [publish, {**publish, "environments": [{"id": 72, "name": "release-publish"}]}],
                         [{**publish, "environments": signing["environments"] + publish["environments"]}],
                         *([{**publish, "user": {"type": "User", "id": i}}] for i in (11, 12, 16))):
                with self.subTest(rows=rows), self.assertRaises(Failure):
                    run.return_value = json.dumps(rows).encode()
                    review(environment)

    def test_new_observation_after_long_stage_and_review_still_has_transport_budget(self):
        clock = 0

        def source_read(api, source):
            if api._deadline <= clock:
                raise Failure("expired source read")
            return {"source_control": {"run_started_at": 5}}

        def environment_read(api, source, environment):
            if api._deadline <= clock:
                raise Failure("expired environment read")
            return {"state": "configured"}

        with patch.object(controller.time, "monotonic", lambda: clock), \
                patch.object(controller, "observe_source", source_read), \
                patch.object(controller, "_environment", environment_read):
            args = (self.root / "gh", "offline", object(), object())
            before = controller._observe(*args)
            clock += 6 * 60 + 15 * 60
            self.assertEqual(controller._observe(*args), before)

    def test_only_deployment_dependent_gates_can_be_unknown_before_creation(self):
        pending = {**self.report["gates"], "runner-wide-serialization": "unknown",
                   "current-attempt-environment-enforcement": "unknown"}
        report = {**self.report, "gates": pending}
        controller.ready(report, self.policy, (11, 12), 101, before_create=True)
        with self.assertRaises(Failure):
            controller.ready(report, self.policy, (11, 12), 101)
        for key in ("effective-stable-tag-protection", "publish-environment-settings", "controller-workflow-pin"):
            with self.subTest(key=key), self.assertRaises(Failure):
                controller.ready({**report, "gates": {**pending, key: "unknown"}}, self.policy, (11, 12), 101,
                                 before_create=True)

    def test_reviewer_cannot_stage_as_actor_or_change_scope(self):
        for mutation in ({"approver_id": 11}, {"approver_id": 12}, {"approver_id": True},
                         {"approver_id": 99}, {"expires_at": 101}, {"expires_at": 86501},
                         {"approved_at": 102}, {"plan": identity(b"other attempt")}, {"release_id": 28}):
            with self.subTest(mutation=mutation), self.assertRaises(Failure):
                controller.approval_scope({**self.approval, **mutation}, self.approval["plan"],
                                          self.policy, (11, 12), 101)

    def test_publish_requires_fresh_signature_scope_over_actual_receipt_and_nonce(self):
        request = {"plan": self.approval["plan"], "release_id": 28, "served_bytes": identity(b"served"),
                   "challenge": "c" * 64, "staged_at": 120}
        publish = {**self.approval, "kind": "publish-draft", "approved_at": 121,
                   "release_id": 28, "served_bytes": request["served_bytes"]}
        controller.approval_scope(publish, request["plan"], self.policy, (11, 12), 122, request)
        for mutation in ({"approver_id": 11}, {"approver_id": 12}, {"release_id": 29}, {"approved_at": 119},
                         {"kind": "stage-draft"}, {"served_bytes": identity(b"changed")},
                         {"plan": identity(b"other attempt")}):
            with self.subTest(mutation=mutation), self.assertRaises(Failure):
                controller.approval_scope({**publish, **mutation}, request["plan"], self.policy,
                                          (11, 12), 122, request)
        response = {"request": {**request, "challenge": "d" * 64}, "approval": json.dumps(publish)}
        with self.assertRaises(Failure):
            controller.publish_response(response, request)

    def test_stage_requires_post_stage_handoff_and_exact_verified_journal(self):
        plan = self.approval["plan"]
        source = SimpleNamespace(repository_id=7, run_id=17, run_attempt=1, source_commit="a" * 40,
                                 actor_id=11, triggering_actor_id=12)
        receipt = identity(b"served")
        proof = {"release_id": 28, "receipt": receipt, "assets": {"asset": {"id": 34, "bytes": identity(b"asset")}}}
        stage_bytes = json.dumps(self.approval).encode()
        journal = {"phase": "draft-verified", "plan": plan, "release_id": 28, "served_bytes": receipt,
                   "approval": identity(stage_bytes), "uploaded": proof["assets"]}
        calls = []

        def native(operation, args, token):
            calls.append(operation)
            self.assertEqual(args[args.index("--deployment-id") + 1], "90")
            self.assertEqual(args[args.index("--observer-home") + 1], str(controller.OBSERVER))
            path = Path(args[args.index("--approval") + 1])
            self.assertEqual(sha256(path.read_bytes()), args[args.index("--expect-approval-sha256") + 1])
            if operation == "stage":
                self.assertFalse((self.root / "17-1" / "request.json").exists())
                (self.root / "7.json").write_text(json.dumps(journal))
            return proof

        def reviewer(directory, kind, pins, scratch):
            request = json.loads((directory / "request.json").read_bytes())
            self.assertEqual(request["release_id"], 28)
            self.assertEqual(request["served_bytes"], receipt)
            self.assertEqual(calls, ["stage"])
            publish = {**self.approval, "kind": "publish-draft", "approved_at": 122,
                       "release_id": 28, "served_bytes": receipt}
            return {"reviewer_id": 15, "request": request, "approval": json.dumps(publish)}

        def checked():
            if calls == ["stage"]:
                (self.root / "17-1" / "publish.sig").write_bytes(b"response ready")

        clock = iter([111, 120, 123, 124, 125])
        with patch.object(controller, "STATE", self.root), patch.object(controller, "_signed", reviewer), \
                patch.object(controller.time, "time", lambda: next(clock)):
            controller.transition(native, plan, self.policy, stage_bytes, source, {}, self.root, "offline", 90, checked)
        self.assertEqual(calls, ["stage", "publish"])

    def test_ambiguous_or_swapped_receipt_cannot_start_review(self):
        proof = {"release_id": 28, "receipt": identity(b"served"), "assets": {"a": {"id": 34}}}
        journal = {"phase": "draft-verified", "plan": self.approval["plan"], "release_id": 28,
                   "served_bytes": identity(b"changed"), "approval": identity(b"approval"), "uploaded": proof["assets"]}
        with self.assertRaises(Failure):
            controller.check_journal(journal, proof, self.approval["plan"], b"approval")

    def test_workspace_state_and_exposed_private_state_rejected(self):
        state = self.root / "state"
        state.mkdir(mode=0o700)
        with self.assertRaises(Failure):
            controller.private_directory(state, self.root)
        state.chmod(0o755)
        with self.assertRaises(Failure):
            controller.private_directory(state, self.root / "workspace")
