"""Offline two-architecture rehearsal. Deliberately invalid signatures must never grant trust."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import tests_policy_v1
from armorer_runtime import combined_handoff_v1 as combined, final_payload_v1 as final, policy_v1 as policy
from armorer_runtime.build import BuildError
from armorer_runtime.common import Failure
from armorer_runtime.linux_release_v1 import prepare_linux_candidate
from armorer_runtime.policy_transport_v1 import ExpectedPolicyRun
from armorer_runtime.transport_v1 import ExpectedRun
from test_build_final_payload_v1 import create, expected, identity, bundle, INPUTS


TARGETS = ['x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu']


def fixture(root):
    """Produce inert build and policy directories independently of the candidate assembler."""
    args = ('fixture/graph', 33, 'a'*40, 'a'*40, 'v0.1.0', 'push')
    ids = ('.github/workflows/release.yml', 44, 17, 2, 'b'*40)
    run = combined.CombinedRun(ExpectedRun(*args, *ids), ExpectedPolicyRun(*args, 'refs/tags/v0.1.0', *ids))
    builds, policies, items = {}, {}, []
    for target in TARGETS:
        directory, item, handoff = create(root, target=target)
        case = item.selection
        case['targets'] = TARGETS.copy()
        key = case['artifact_id']
        builds[key] = directory
        items.append(item)
        folder = root / ('policy-' + key)
        folder.mkdir()
        policies[key] = folder
        report, (_, _, sources, runtime, catalog, rules) = tests_policy_v1.ReportBoundaryTests().fixture(folder)
        for name, digest in INPUTS.items():
            sources[name]['sha256'] = digest
        (folder/'source-inputs.json').write_bytes(policy.canonical(sources))
        report['reports']['source-inputs.json'] = identity(policy.canonical(sources))
        report.update(**run.policy.context(), selection=case)
        report['tools'] = {name: {'version': tool['version'], 'target': target, **tool['platforms'][target]}
                           for name, tool in catalog['catalog']['tools'].items()}
        (folder/'policy-v1.json').write_bytes(policy.canonical(report))
        inv = json.loads((directory/'inventory.json').read_bytes())
        inv.update(selection=case, source_input_sha256={k: v['sha256'] for k, v in sources.items()})
        (directory/'inventory.json').write_bytes(policy.canonical(inv))
        handoff.update(selection=case, build_inventory=identity(policy.canonical(inv)))
        (directory/'handoff-v3.json').write_bytes(policy.canonical(handoff))
    approved = {}
    for item in items:
        target = item.selection['target']
        pins = {name+'--'+target: {'kind': 'tool', 'version': '1.0.0', 'bytes': {'sha256': digest, 'size': 12},
                                   'authentication_record': identity(b'inert test tool record')}
                for name, digest in item.tool_sha256.items()}
        for name, tool in catalog['catalog']['tools'].items():
            pin = tool['platforms'][target]
            pins[name+'--'+target] = {'kind': 'tool', 'version': tool['version'], 'bytes': pin['executable'],
                                      'authentication_record': identity(policy.canonical(pin['authentication_record']))}
        for name, kind in [('rustc', 'tool'), ('attest', 'action')]:
            pins[name] = {'kind': kind, 'version': '1.0.0', 'bytes': identity(name.encode()),
                          'authentication_record': identity(b'test proof')}
        approved[item.selection['artifact_id']] = pins
    return dict(plan=expected(items), run=run, builds=builds, policies=policies, approved_tools=approved,
                source_inputs=sources, runtime_inputs=runtime, policy_catalog=catalog, project_policy=rules)


def responses(candidate):
    """Only the fixture issuer fabricates signatures; the production module cannot sign."""
    return {s['bundle']: bundle(s, json.loads(candidate.subject_path(s['predicate_asset']).read_bytes())
                                if s['predicate_asset'] else None) for s in candidate.requests()}


def observations(data, bundles, candidate):
    """Test-only platform observations bind the exact initial bundles and measured tool bytes."""
    result = {}
    for item in data['plan'].selections:
        key = item.selection['artifact_id']
        tools = [{'name': name, **pin, 'observed_at': 1002, 'max_age_seconds': None}
                 for name, pin in data['approved_tools'][key].items()]
        tested = {'cargo-sbom': identity((data['builds'][key]/(key+'.cdx.json')).read_bytes()),
                  'dependency-policy': identity((data['policies'][key]/'policy-v1.json').read_bytes()),
                  'platform-attestations': identity(candidate.subject_path(key+'.tar.gz').read_bytes())}
        result[key] = {'runner_image': 'synthetic-' + item.selection['runner'], 'tools': tools,
                       'bundles': {name: identity(raw) for name, raw in bundles.items() if name.startswith(key + '.')},
                       'coverage': [{'capability': name, 'tested_subject': subject, 'outcome': 'passed',
                                     'scope': 'synthetic, not authenticated', 'omissions': ['test only'],
                                     'enforcement': 'enforced', 'exception_ids': []} for name, subject in tested.items()],
                       'run': data['plan'].inputs['run'], 'runner_label': item.selection['runner']}
    return result


@mock.patch('time.time', return_value=1004)
class LinuxReleaseTests(unittest.TestCase):
    """Exercise the actual producer with controlled clocks, never the credentialed publisher."""

    def test_complete_linux_set_is_sealed_last_but_never_authenticated(self, clock):
        with tempfile.TemporaryDirectory() as root:
            data = fixture(Path(root))
            with prepare_linux_candidate(**data) as candidate:
                first = responses(candidate)
                self.assertEqual(len(first), 8)
                candidate.accept_payloads(first, observations(data, first, candidate))
                second = responses(candidate)
                self.assertEqual(len(second), 6)
                detached = candidate.freeze(second)
                self.assertEqual(detached['subject'], final.INVENTORY)
                directory, result = candidate.finish(bundle(detached))
                self.assertFalse(any(result[k] for k in ('cryptographic_release_authenticated', 'signing_authorized', 'publication_authorized')))
                inventory = json.loads((directory/final.INVENTORY).read_bytes())
                self.assertEqual(len(inventory['assets']), 26)
                self.assertEqual({a['name'] for a in inventory['assets']} | {final.INVENTORY, final.INVENTORY_BUNDLE},
                                 {p.name for p in directory.iterdir()})
                for asset in inventory['assets']:
                    self.assertEqual(asset['bytes'], identity((directory/asset['name']).read_bytes()))
                for key in data['builds']:
                    record = json.loads((directory/(key+'.build.json')).read_bytes())
                    self.assertEqual(record, json.loads((directory/(key+'.package.json')).read_bytes()))
                    self.assertEqual([s['kind'] for s in record['steps']], ['build','package'])
                    self.assertEqual(record['steps'][0]['output'], identity((data['builds'][key]/(key+'.bin')).read_bytes()))
                    self.assertEqual(record['steps'][1]['output'], identity((directory/(key+'.tar.gz')).read_bytes()))
                    self.assertEqual(record['steps'][1]['platform_evidence'], [identity((directory/(key+'.diagnostic.json')).read_bytes())])
                    self.assertEqual({c['capability'] for c in record['coverage']}, {'dependency-policy','cargo-sbom','platform-attestations'})
                    self.assertEqual(record['coverage'][2]['tested_subject'], record['steps'][1]['output'])
                    self.assertIsNone(record['apple_assertions'])
                self.assertEqual(result['inventory_bundle'], identity((directory/final.INVENTORY_BUNDLE).read_bytes()))
            self.assertFalse(directory.exists())

    def test_reject_incomplete_or_mismatched_input_before_requests(self, clock):
        for change in ('missing', 'source', 'policy', 'ref', 'clock', 'exception', 'wrong-target',
                       'declared-apple', 'foreign-policy-tool', 'oversize', 'cross-run'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root:
                data = fixture(Path(root)); key = next(iter(data['builds']))
                if change == 'missing': data['policies'].pop(key)
                if change == 'declared-apple':
                    for item in data['plan'].selections:
                        item.selection['targets'].append('aarch64-apple-darwin')
                if change == 'foreign-policy-tool':
                    data['approved_tools'][key]['zizmor--'+TARGETS[0]]['bytes'] = identity(b'other')
                if change == 'oversize': data['plan'].inputs['runtime']['size'] = 2**30+1
                if change == 'cross-run':
                    path = data['policies'][key]/'policy-v1.json'
                    path.write_bytes(policy.canonical({**json.loads(path.read_bytes()), 'run_attempt': '1'}))
                if change == 'source': data['source_inputs']['Cargo.lock']['sha256'] = '0'*64
                if change == 'policy': (data['policies'][key]/'gitleaks.json').write_bytes(b'[{}]')
                if change == 'ref': data['plan'].inputs['source']['git_ref'] = 'refs/heads/main'
                if change == 'exception': data['project_policy']['advisories']['exceptions'].append({'expires':'2099-01-01'})
                if change == 'wrong-target': data['plan'].selections[1].selection['target'] = 'aarch64-apple-darwin'
                if change == 'clock': clock.return_value = 5000
                with self.assertRaises((Failure, BuildError)):
                    with prepare_linux_candidate(**data): self.fail('exposed unverified selection')
                clock.return_value = 1004

    def test_reject_wrong_stage_cross_target_and_replayed_observations(self, clock):
        for change in ('early','missing','extra','swap','predicate','tool','attempt','platform','image','duplicate',
                       'modified','expired','false-pass','wrong-subject','bundle-subject','partial-coverage','stale','wrong-tool'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root:
                data = fixture(Path(root))
                with prepare_linux_candidate(**data) as candidate:
                    first = responses(candidate); records = observations(data, first, candidate)
                    row = next(iter(records.values())); a, b = list(first)[:2]
                    if change == 'missing': first.pop(a)
                    if change == 'extra': first['other'] = first[a]
                    if change == 'swap': first[a] = first[b]
                    if change == 'predicate':
                        slot = next(s for s in candidate.requests() if s['predicate_asset'])
                        first[slot['bundle']] = bundle(slot, {'wrong': True}); records = observations(data, first, candidate)
                    if change == 'tool': row['tools'][0]['bytes']['sha256'] = 'a'*64
                    if change == 'attempt': row['run'] = {**row['run'], 'attempt': 3}
                    if change == 'platform': row['bundles'].pop(next(iter(row['bundles'])))
                    if change == 'image': row['runner_label'] = 'self-hosted'
                    if change == 'false-pass': row['coverage'][0]['outcome'] = 'unknown'
                    if change == 'wrong-subject': row['coverage'][2]['tested_subject'] = identity(b'wrong')
                    if change == 'bundle-subject':
                        row['coverage'][2]['tested_subject'] = identity(first[next(iter(records))+'.tar.gz.provenance.sigstore.json'])
                    if change == 'partial-coverage': row['coverage'].pop()
                    if change == 'stale': row['tools'][0]['max_age_seconds'] = 1
                    if change == 'wrong-tool': row['tools'].pop()
                    if change == 'duplicate': row['tools'].append(row['tools'][0])
                    if change == 'modified':
                        p = candidate.subject_path(candidate.requests()[0]['subject']); p.chmod(0o600); p.write_bytes(b'changed')
                    if change == 'expired': clock.return_value = 5000
                    with self.assertRaises((Failure, BuildError)):
                        if change == 'early': candidate.freeze(first)
                        else: candidate.accept_payloads(first, records)
                    clock.return_value = 1004

    def test_changed_source_map_in_packaged_snapshot_is_rejected(self, clock):
        with tempfile.TemporaryDirectory() as root:
            data = fixture(Path(root))
            original = final._copy_regular

            def swap(source, destination, limit):
                if source.name == 'inventory.json':
                    inventory = json.loads(source.read_bytes())
                    inventory['source_input_sha256']['Cargo.toml'] = '0'*64
                    source.write_bytes(policy.canonical(inventory))
                    path = source.parent/'handoff-v3.json'
                    handoff = json.loads(path.read_bytes())
                    handoff['build_inventory'] = identity(source.read_bytes())
                    path.write_bytes(policy.canonical(handoff))
                return original(source, destination, limit)

            with mock.patch.object(final, '_copy_regular', side_effect=swap), self.assertRaisesRegex(Failure, 'source tree'):
                with prepare_linux_candidate(**data): self.fail('packaged a different source tree')

    def test_bad_second_target_blocks_partial_metadata_and_retry(self, clock):
        with tempfile.TemporaryDirectory() as root:
            data = fixture(Path(root))
            with prepare_linux_candidate(**data) as candidate:
                first = responses(candidate)
                records = observations(data, first, candidate)
                key, other = records
                retry = observations(data, first, candidate)
                records[other]['tools'][0]['authentication_record'] = identity(b'wrong')
                with self.assertRaises(Failure): candidate.accept_payloads(first, records)
                with self.assertRaises(Failure): candidate.requests()
                with self.assertRaises(Failure): candidate.subject_path(key+'.build.json')
                with self.assertRaises(Failure): candidate.accept_payloads(first, retry)

    def test_inventory_and_detached_bundle_are_not_interchangeable(self, clock):
        with tempfile.TemporaryDirectory() as root:
            data = fixture(Path(root))
            with prepare_linux_candidate(**data) as candidate:
                first = responses(candidate); candidate.accept_payloads(first, observations(data, first, candidate))
                second = responses(candidate)
                with self.assertRaises(Failure): candidate.freeze({})
                detached = candidate.freeze(second)
                path = candidate.subject_path(final.INVENTORY)
                with self.assertRaises(Failure): candidate.finish(next(iter(second.values())))
                self.assertEqual(detached['bytes'], identity(path.read_bytes()))
            self.assertFalse(path.exists())
