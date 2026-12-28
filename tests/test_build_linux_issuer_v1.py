"""Offline issuer controls. No test here signs, uses credentials, or authenticates a release."""
from copy import deepcopy
from dataclasses import asdict
import json
import os
import select
import shutil
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from armorer_runtime import final_payload_v1 as final, linux_issuer_v1 as issuer
from armorer_runtime.common import Failure
from armorer_runtime.linux_release_v1 import prepare_linux_candidate
from test_build_linux_release_v1 import fixture, responses, observations
from test_build_final_payload_v1 import bundle, identity
from test_build_source_transport_v1 import fixture as source_fixture


class IssuerTests(unittest.TestCase):
    def test_only_a_personal_review_of_this_approval_on_the_first_attempt(self):
        mapping = {'source': {'actor_id': '5', 'triggering_actor_id': '6', 'run_attempt': '1'},
                   'environment': {'name': 'release-signing', 'environment_id': '9', 'node_id': 'env',
                                   'reviewer_ids': ['5', '6', '7']}}
        approved = [{'environments': [{'id': 9, 'name': 'release-signing', 'node_id': 'env'}],
                     'user': {'id': 7, 'type': 'User'}, 'state': 'approved',
                     'comment': 'armorer-linux-v1 sha256:' + 'a' * 64}]
        self.assertEqual(issuer._review(approved, mapping, 'a' * 64), '7')
        for change in ('missing', 'duplicate', 'pending', 'self', 'trigger', 'other', 'team', 'environment',
                       'digest', 'rerun'):
            with self.subTest(change=change), self.assertRaises(Failure):
                history, expected = deepcopy(approved), deepcopy(mapping)
                row = history[0]
                if change == 'missing': history.clear()
                if change == 'duplicate': history *= 2
                if change == 'pending': row['state'] = 'pending'
                if change in ('self', 'trigger', 'other'): row['user']['id'] = {'self': 5, 'trigger': 6, 'other': 8}[change]
                if change == 'team': row['user']['type'] = 'Team'
                if change == 'environment': row['environments'][0]['id'] = 42
                if change == 'digest': row['comment'] += '0'
                if change == 'rerun': expected['source']['run_attempt'] = '2'
                issuer._review(history, expected, 'a' * 64)

    def environment(self):
        source = 'a' * 40
        workflows = 'b' * 40
        env = dict(GITHUB_REPOSITORY='brianluby/armorer', GITHUB_REPOSITORY_ID='1398918200',
                   GITHUB_REF='refs/heads/main', GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_SHA=source,
                   GITHUB_RUN_ATTEMPT='1', GITHUB_RUN_ID='17', GITHUB_JOB='attest',
                   GITHUB_WORKFLOW_REF='brianluby/armorer/.github/workflows/armorer-linux-rehearsal.yml@refs/heads/main',
                   GITHUB_WORKFLOW_SHA=source, GITHUB_REF_PROTECTED='true', GITHUB_SERVER_URL='https://github.com',
                   GITHUB_ACTIONS='true', ARMORER_WORKFLOW_SHA=workflows)
        return env

    def test_no_unreviewed_trigger_repository_or_workflow_family(self):
        env = self.environment()
        source, workflows = env['GITHUB_SHA'], env['ARMORER_WORKFLOW_SHA']
        with patch.dict('os.environ', env, clear=True):
            run = issuer._run(99)
            self.assertEqual((run.build.source_commit, run.policy.runtime_commit), (source, workflows))
            for key, value in {'GITHUB_REPOSITORY': 'fork/armorer', 'GITHUB_REPOSITORY_ID': '42',
                               'GITHUB_EVENT_NAME': 'pull_request', 'GITHUB_REF': 'refs/tags/v1.0.0',
                               'GITHUB_RUN_ATTEMPT': '2', 'GITHUB_WORKFLOW_SHA': workflows,
                               'GITHUB_WORKFLOW_REF': 'another', 'ARMORER_WORKFLOW_SHA': 'main',
                               'GITHUB_REF_PROTECTED': 'false'}.items():
                with self.subTest(key=key), patch.dict('os.environ', {key: value}), self.assertRaises(Failure):
                    issuer._run(99)

    def test_approved_native_context_is_the_only_source_of_cli_intent(self):
        env = self.environment()
        workflow = {'repository': 'brianluby/armorer-workflows', 'commit': env['ARMORER_WORKFLOW_SHA'],
                    'path': '.github/workflows/rust-release-linux-v1.yml'}
        source, _ = source_fixture('workflow_dispatch')
        source = asdict(source)
        for key in ('owner_id', 'actor_id', 'triggering_actor_id', 'workflow_id', 'run_id', 'run_attempt'):
            source[key] = str(source[key])
        source.update(repository=env['GITHUB_REPOSITORY'], repository_id=env['GITHUB_REPOSITORY_ID'],
                      caller_path=issuer.CALLER, referenced_workflows=[
            [f"brianluby/armorer-workflows/.github/workflows/{name}.yml@{workflow['commit']}", workflow['commit']]
            for name in ('rust-build-v3', 'rust-policy-v1', 'rust-release-linux-v1')])
        inputs = {name: identity(name.encode()) for name in ('armorer.toml', 'armorer.lock', 'Cargo.lock')}
        inputs[issuer.CALLER] = {'sha256': source['caller_sha256'], 'size': 12}
        mapping = {'source': source, 'job_name': 'linux / attest', 'runner_label': 'ubuntu-24.04',
                   'workflow_name': 'Linux candidate', 'qualification_only': False,
                   'environment': {'name': 'release-signing', 'environment_id': '92', 'node_id': 'ENV_92',
                                   'reviewer_ids': ['88'], 'wait_minutes': 0, 'default_branch': 'main'}}
        intent = {'schema_version': 1, 'source_inputs': inputs, 'mapping': mapping, 'subject_mode': 'immutable',
                  'writers': {}, 'project_policy': {}}
        runtime = identity(b'synthetic distribution')
        release = {'inputs': {'source': {'repository': source['repository'], 'git_ref': source['ref'], 'commit': env['GITHUB_SHA']},
                   'runtime': runtime, 'runtime_version': '0.1.0', 'run': {'id': 17, 'attempt': 1, 'workflow': workflow},
                   'config_sha256': inputs['armorer.toml']['sha256'], 'lock_sha256': inputs['armorer.lock']['sha256'],
                   'cargo_lock_sha256': inputs['Cargo.lock']['sha256']}, 'catalog': identity(b'fixture catalog'),
                   'caller_workflow': {'repository': source['repository'], 'commit': env['GITHUB_SHA'], 'path': issuer.CALLER},
                   'trigger': 'workflow_dispatch', 'signers': {k: workflow for k in
                   ('final-artifact', 'cargo-sbom-file', 'sbom-predicate', 'evidence-file', 'inventory')}, 'selections': []}
        for index, target in enumerate(['x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu']):
            intent['writers'][f'armorer-cli--{target}--baseline'] = {'build_job_id': str(110+index),
                'policy_job_id': str(210+index), 'runner_image': 'test image'}
            tools = [{'name': name, 'bytes': identity(name.encode()), 'version': '1.0.0',
                      'authentication_record': identity(b'record'), 'kind': 'action' if name == 'attest' else 'tool'}
                     for name in ('attest', 'cargo-cyclonedx--'+target, 'cyclonedx--'+target)]
            release['selections'].append({'selection': {'deliverable_id': 'armorer-cli', 'package': 'armorer',
                'profile': 'cli', 'package_version': '0.1.0', 'toolchain': '1.95.0', 'target': target, 'binary': 'armorer',
                'default_features': True, 'feature_set': 'baseline', 'features': []}, 'root_component_name': 'armorer',
                'evidence_requirements': {'allowed_exceptions': [], 'required_coverage': [], 'tools': tools,
                    'steps': {'build': {**workflow, 'path': '.github/workflows/rust-build-v3.yml'}, 'package': workflow}}})
        with patch.dict(os.environ, env, clear=True):
            def resolve(review, document):
                return issuer._intent(review, type('Runtime', (), {'distribution': runtime}), document, identity(b'attest'))
            context = {'schema_version': 4, 'release': release}
            plan, _, _, _, _ = resolve(intent, context)
            self.assertEqual({s.selection['artifact_id'] for s in plan.selections}, set(intent['writers']))
            for change in ('old', 'action', 'caller', 'signer', 'pin', 'binary', 'command', 'authority', 'extra'):
                review, document = deepcopy(intent), deepcopy(context)
                claims = document['release']
                with self.subTest(change=change), self.assertRaises(Failure):
                    if change == 'old': document['schema_version'] = 3
                    if change == 'action': claims['selections'][0]['evidence_requirements']['tools'][0]['bytes'] = identity(b'fake')
                    if change == 'caller': claims['caller_workflow']['commit'] = 'e'*40
                    if change == 'signer': claims['signers']['inventory'] = {**workflow, 'commit': 'e'*40}
                    if change == 'pin': review['mapping']['source']['referenced_workflows'].pop()
                    if change == 'binary': claims['selections'][0]['selection']['binary'] = 'other'
                    if change == 'command': review['command'] = 'other'
                    if change == 'authority': review['signing_authorized'] = True
                    if change == 'extra': claims['selections'].append(claims['selections'][0])
                    resolve(review, document)

    @patch('time.time', return_value=1004)
    def test_join_requires_measured_tool_windows_for_every_writer(self, _clock):
        with tempfile.TemporaryDirectory() as temp:
            data = fixture(Path(temp))
            with prepare_linux_candidate(**data) as candidate:
                rows = observations(data, responses(candidate), candidate)
                intent, receipt = {'writers': {}}, {'artifacts': {}, 'semantics': {}}
                for index, key in enumerate(rows):
                    receipt['semantics'][key] = {}
                    intent['writers'][key] = {}
                    for kind, offset in (('build', 100), ('policy', 200)):
                        intent['writers'][key][kind+'_job_id'] = str(index+offset)
                        name = key + '-' + kind
                        receipt['semantics'][key][kind] = {'started_at': 1001, 'finished_at': 1003}
                        receipt['artifacts'][name] = {'kind': kind, 'selection': key, 'archive': identity(name.encode()),
                                                      'provider': {'id': index + offset + 500, 'name': name}}
                result = issuer._writer_join(receipt, data['plan'], intent, rows)
                self.assertEqual({row['job_id'] for row in result}, {'100', '101', '200', '201'})
                self.assertEqual(result[-1]['window'], {'started_at': 1001, 'finished_at': 1003})
                receipt['semantics'][key]['policy']['started_at'] = 1003
                with self.assertRaises(Failure): issuer._writer_join(receipt, data['plan'], intent, rows)

    @patch('time.time', return_value=1004)
    def test_changed_expected_archive_blocks_issuance(self, _clock):
        with tempfile.TemporaryDirectory() as temp:
            data = fixture(Path(temp))
            with prepare_linux_candidate(**data) as candidate:
                rows = observations(data, responses(candidate), candidate)
                key = next(iter(rows))
                rows[key]['coverage'][2]['tested_subject'] = identity(b'foreign archive')
                with self.assertRaises(Failure):
                    issuer._preflight(candidate, data['plan'], rows, data['policies'], data['approved_tools'],
                                      {key: [] for key in rows})

    @patch('time.time', return_value=1004)
    def test_root_feature_drift_on_either_target_blocks_issuance(self, _clock):
        with tempfile.TemporaryDirectory() as temp:
            data = fixture(Path(temp))
            with prepare_linux_candidate(**data) as candidate:
                rows = observations(data, responses(candidate), candidate)
                for key in rows:
                    features = {name: [] for name in rows}
                    features[key] = ['not-enabled']
                    with self.subTest(key=key), self.assertRaisesRegex(Failure, 'root features'):
                        issuer._preflight(candidate, data['plan'], rows, data['policies'], data['approved_tools'], features)

    def test_cancelled_worker_cannot_request_a_signature_through_a_stalled_pipe(self):
        # An untrusted child's silence must not extend cancellation to the 650-second proof deadline.
        with subprocess.Popen([sys.executable, '-IB', '-c', 'import signal, sys; signal.alarm(2); sys.stdin.read()'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as worker:
            try:
                self.assertFalse(issuer._ready(worker, [True]))
                self.assertIsNone(worker.poll(), 'worker exited before cancellation was handled')
            finally:
                worker.kill()

    @unittest.skipUnless(shutil.which('node'), 'requires Node for the runner bridge')
    def test_bridge_cancels_owned_descendants_even_if_supervisor_already_exited(self):
        # The child holds an open FIFO, making EOF a deterministic witness that group cleanup ran.
        for cancel in (True, False):
            with self.subTest(cancel=cancel), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                runtime = root/'runtime-source'/'armorer_runtime'
                runtime.mkdir(parents=True)
                fifo = root/'alive'
                os.mkfifo(fifo)
                (runtime/'linux_issuer_v1.py').write_text('''import os, signal, sys

def main():
    descriptor = os.open(os.environ['RUNNER_TEMP']+'/alive', os.O_WRONLY)
    ready, notify = os.pipe()
    signal.alarm(7)
    if os.fork() == 0:
        signal.alarm(7)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        os.write(descriptor, b'!')
        os.write(notify, b'!')
        signal.pause()
    os.read(ready, 1)
    if os.environ['GITHUB_RUN_NUMBER'] == '1': signal.pause()
    sys.exit(1)
''')
                env = {**self.environment(), 'GITHUB_WORKSPACE': temp, 'RUNNER_TEMP': temp,
                       'GITHUB_RUN_NUMBER': '1' if cancel else '2', 'PATH': '/usr/bin:/bin'}
                for name in ('GITHUB_EVENT_PATH','GITHUB_WORKFLOW','GITHUB_ACTION','GITHUB_ACTOR',
                             'ACTIONS_ID_TOKEN_REQUEST_URL','ACTIONS_ID_TOKEN_REQUEST_TOKEN','ACTIONS_RESULTS_URL',
                             'ACTIONS_RUNTIME_TOKEN','ARMORER_WORKFLOW_READ_TOKEN','ARMORER_TRUST_ARTIFACT_ID',
                             'ARMORER_LINUX_APPROVAL_SHA256'):
                    env[name] = 'synthetic'
                with os.fdopen(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK), 'rb', buffering=0) as stream:
                    with subprocess.Popen([shutil.which('node'), issuer.ROOT/'linux_issuer/index.mjs'],
                                          env=env, cwd=root, stdin=subprocess.DEVNULL) as bridge:
                        try:
                            self.assertTrue(select.select([stream], [], [], 4)[0])
                            self.assertEqual(stream.read(1), b'!')
                            if cancel: bridge.terminate()
                            self.assertNotEqual(bridge.wait(timeout=4), 0)
                            self.assertTrue(select.select([stream], [], [], 2)[0])
                            self.assertEqual(stream.read(1), b'')
                        finally:
                            if bridge.poll() is None: bridge.kill()

    @patch('time.time', return_value=1004)
    def test_valid_shape_has_no_authority_to_advance_to_evidence(self, _clock):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = fixture(root)
            with prepare_linux_candidate(**data) as candidate:
                slots = candidate.requests()
                for name, raw in responses(candidate).items(): (root / name).write_bytes(raw)
                class Reject:
                    @staticmethod
                    def verify_attestation(subject, path, predicate_type, predicate_asset):
                        raise Failure('signature rejected')
                with self.assertRaisesRegex(Failure, 'signature rejected'):
                    issuer._verify_round(Reject(), candidate, slots, root)
                self.assertEqual(candidate.requests(), slots)
                with self.assertRaises(Failure): candidate.subject_path(final.INVENTORY)

    @patch('time.time', return_value=1004)
    def test_failed_complete_reader_never_retains_a_candidate(self, _clock):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = fixture(root)
            rounds = []

            def inert_round(runtime, candidate, slots, *args):
                rounds.append([slot['subject'] for slot in slots])
                if len(slots) == 1:
                    return {final.INVENTORY_BUNDLE: bundle(slots[0])}
                return responses(candidate)

            class Reject:
                @staticmethod
                def verify_release(directory):
                    assets = json.loads((directory/final.INVENTORY).read_bytes())['assets']
                    for asset in assets:
                        if asset['bytes'] != identity((directory/asset['name']).read_bytes()):
                            raise AssertionError('incorrect frozen inventory')
                    raise Failure('unauthenticated release')

            with prepare_linux_candidate(**data) as candidate, patch.object(issuer, '_issue', inert_round):
                rows = observations(data, responses(candidate), candidate)
                for row in rows.values(): row.pop('bundles')
                with self.assertRaisesRegex(Failure, 'unauthenticated release'):
                    issuer._finish(Reject(), candidate, rows, {}, 'a'*64, root/'node', root/'scratch')
            self.assertFalse((root/'release').exists())
            self.assertEqual(list(map(len, rounds)), [8, 6, 1])
            self.assertEqual(rounds[-1], ['armorer-release-inventory.json'])
            self.assertTrue(all(n.endswith(('.tar.gz', '.cdx.json', '.cargo-graph.json')) for n in rounds[0]))
            self.assertTrue(all(n.endswith(('.build.json', '.package.json', '.diagnostic.json')) for n in rounds[1]))

    @patch('time.time', return_value=1004)
    def test_inventory_verification_cannot_swap_the_detached_bundle(self, _clock):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = fixture(root)
            with prepare_linux_candidate(**data) as candidate:
                first = responses(candidate)
                candidate.accept_payloads(first, observations(data, first, candidate))
                slot = candidate.freeze(responses(candidate))
                detached = bundle(slot)
                (root / final.INVENTORY_BUNDLE).write_bytes(detached)

                class Swap:
                    @staticmethod
                    def verify_attestation(subject, path, predicate_type, predicate_asset):
                        path.write_bytes(b'changed during verification')

                with self.assertRaisesRegex(Failure, 'bundle changed'):
                    issuer._verify_round(Swap(), candidate, [slot], root)
                inventory = json.loads(candidate.subject_path(final.INVENTORY).read_bytes())
                self.assertNotIn(final.INVENTORY_BUNDLE, {asset['name'] for asset in inventory['assets']})

    @patch('time.time', return_value=1004)
    def test_multi_subject_and_truncated_sbom_never_reach_the_verifier(self, _clock):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = fixture(root)
            with prepare_linux_candidate(**data) as candidate:
                slot = next(s for s in candidate.requests() if s['predicate_asset'])
                document = json.loads(candidate.subject_path(slot['predicate_asset']).read_bytes())
                subjects = [{'name': slot['subject'], 'digest': {'sha256': slot['bytes']['sha256']}}]
                for raw in [bundle(slot, document, subject=subjects * 2), bundle(slot, {'bomFormat': 'CycloneDX'})]:
                    (root / slot['bundle']).write_bytes(raw)
                    with self.assertRaises(Failure): issuer._verify_round(None, candidate, [slot], root)
