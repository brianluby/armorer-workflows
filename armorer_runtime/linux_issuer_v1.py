"""Fixed Armorer Linux rehearsal. No caller checkout, subject input or release mutation."""
from __future__ import annotations

import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import tempfile
import time

from . import combined_handoff_v1 as combined, final_payload_v1 as final, linux_release_v1 as linux
from . import policy_tools_v1 as pins, policy_v1 as policy, producer_launcher_v1 as launcher
from . import producer_job_worker_v1, transport_v1 as transport
from .build import parse_json
from .common import require, selections, sha256
from .policy_transport_v1 import ExpectedPolicyRun

REPOSITORY = 'brianluby/armorer'
CALLER = '.github/workflows/armorer-linux-rehearsal.yml'
WORKFLOWS = 'brianluby/armorer-workflows'
ISSUER = '.github/workflows/rust-release-linux-v1.yml'
ACTION = 'f7c74d28b9d84cb8768d0b8ca14a4bac6ef463e6'
TARGETS = ['x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu']
ROOT = Path(__file__).resolve().parent


def _run(workflow_id):
    env = os.environ
    require(env['GITHUB_REPOSITORY'] == REPOSITORY and env['GITHUB_REPOSITORY_ID'] == '1398918200' and
            env['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and env['GITHUB_REF'] == 'refs/heads/main' and
            env['GITHUB_WORKFLOW_REF'] == f'{REPOSITORY}/{CALLER}@refs/heads/main' and
            env['GITHUB_WORKFLOW_SHA'] == env['GITHUB_SHA'] and env['GITHUB_REF_PROTECTED'] == 'true' and
            env['GITHUB_SERVER_URL'] == 'https://github.com' and env['GITHUB_ACTIONS'] == 'true' and
            env['GITHUB_JOB'] == 'attest' and env['GITHUB_RUN_ATTEMPT'] == '1' and
            re.fullmatch('[1-9][0-9]{0,18}', env['GITHUB_RUN_ID']), 'unsupported Linux workflow context')
    args = (REPOSITORY, 1398918200, env['GITHUB_SHA'], env['GITHUB_SHA'], 'main', 'workflow_dispatch')
    ids = (CALLER, workflow_id, int(env['GITHUB_RUN_ID']), 1, env['ARMORER_WORKFLOW_SHA'])
    run = combined.CombinedRun(transport.ExpectedRun(*args, *ids), ExpectedPolicyRun(*args, 'refs/heads/main', *ids))
    run.validate()
    return run


def _review(history, mapping, digest):
    # GitHub's review history has no attempt ID. A rerun can never reuse the original approval.
    source, env = mapping['source'], mapping['environment']
    require(source['run_attempt'] == '1' and type(history) is list and len(history) == 1,
            'missing or ambiguous Linux approval')
    entry = history[0]
    user, environments = entry['user'], entry['environments']
    require(entry['state'] == 'approved' and entry['comment'] == 'armorer-linux-v1 sha256:' + digest and
            type(environments) is list and len(environments) == 1 and environments[0]['name'] == 'release-signing' and
            type(environments[0]['id']) is int and str(environments[0]['id']) == env['environment_id'] and
            environments[0]['node_id'] == env['node_id'] and user['type'] == 'User' and type(user['id']) is int and
            str(user['id']) in env['reviewer_ids'] and str(user['id']) not in (source['actor_id'], source['triggering_actor_id']),
            'independent Linux approval mismatch')
    return str(user['id'])


def _approved(runtime, mapping, digest, scratch):
    runtime.revalidate()
    route = f"repos/{REPOSITORY}/actions/runs/{mapping['source']['run_id']}/approvals"
    env = {'GH_TOKEN': os.environ['ARMORER_WORKFLOW_READ_TOKEN'], 'GH_HOST': 'github.com',
           'GH_PROMPT_DISABLED': '1', 'HOME': str(scratch), 'PATH': '/usr/bin:/bin'}
    stdout, _ = policy.capture([str(runtime.gh), 'api', '--hostname', 'github.com', '--method', 'GET',
                                '--header', 'X-GitHub-Api-Version: ' + transport.API_VERSION, route], scratch, env, timeout=20)
    return _review(parse_json(stdout), mapping, digest)


def _intent(intent, runtime, context, dist):
    final._fields(intent, {'schema_version', 'mapping', 'subject_mode', 'source_inputs', 'project_policy', 'writers'})
    require(type(intent['schema_version']) is int and intent['schema_version'] == 1 and
            intent['subject_mode'] in ('immutable', 'legacy') and context['schema_version'] == 4,
            'unsupported Linux intent or verifier edition')
    mapping = intent['mapping']
    job, environment = producer_job_worker_v1._intent(mapping)
    source = job.source
    run = _run(source.workflow_id)
    current = run.build
    require(not job.qualification_only and environment and environment.name == 'release-signing' and
            job.job_name == 'linux / attest' and job.runner_label == 'ubuntu-24.04' and
            source.repository == REPOSITORY and source.repository_id == current.repository_id and
            source.run_id == current.run_id and source.run_attempt == 1 and source.event == current.event and
            source.ref == run.policy.ref and source.source_commit == current.source_commit and
            source.caller_path == CALLER and source.caller_sha256 == intent['source_inputs'][CALLER]['sha256'],
            'independent Linux job mismatch')
    commit = current.runtime_commit
    for path in (ISSUER, current.builder_path, '.github/workflows/rust-policy-v1.yml'):
        require((f'{WORKFLOWS}/{path}@{commit}', commit) in source.referenced_workflows,
                'missing reviewed Linux workflow pin')
    signer = {'repository': WORKFLOWS, 'path': ISSUER, 'commit': commit}
    builder = {**signer, 'path': current.builder_path}
    release = context['release']
    inputs = release['inputs']
    files = intent['source_inputs']
    hashes = {name: files[name]['sha256'] for name in ('armorer.toml', 'armorer.lock', 'Cargo.lock')}
    require(inputs['source'] == {'repository': REPOSITORY, 'commit': source.source_commit, 'git_ref': source.ref} and
            inputs['runtime'] == runtime.distribution and inputs['run'] == {'id': current.run_id, 'attempt': 1, 'workflow': signer} and
            release['caller_workflow'] == {'repository': REPOSITORY, 'path': CALLER, 'commit': source.source_commit} and
            release['trigger'] == current.event and set(release['signers']) ==
            {'final-artifact', 'cargo-sbom-file', 'sbom-predicate', 'evidence-file', 'inventory'} and
            all(workflow == signer for workflow in release['signers'].values()), 'native-v4 Linux context mismatch')
    cases = selections({'toolchain': '1.95.0', 'deliverables': [{'id': 'armorer-cli', 'profile': 'cli',
        'package': 'armorer', 'binary': 'armorer', 'targets': TARGETS, 'feature_set': 'baseline'}],
        'feature_sets': {'baseline': {'default_features': True, 'features': []}}})
    approved, items, rows = {}, [], {}
    require(len(release['selections']) == 2, 'unexpected Linux selection count')
    final._fields(intent['writers'], {case['artifact_id'] for case in cases})
    for case in cases:
        key, target = case['artifact_id'], case['target']
        selected, = (s for s in release['selections'] if s['selection']['target'] == target)
        want = {k: v for k, v in case.items() if k not in ('runner', 'targets', 'id', 'artifact_id')}
        want.update(deliverable_id=case['id'], package_version=inputs['runtime_version'])
        req = selected['evidence_requirements']
        require(final._json(selected['selection']) == final._json(want) and selected['root_component_name'] == 'armorer' and
                req['steps'] == {'build': builder, 'package': signer} and not req['allowed_exceptions'],
                'unsupported Armorer CLI baseline')
        tools = {tool['name']: {k: tool[k] for k in ('kind', 'version', 'bytes', 'authentication_record')}
                 for tool in req['tools']}
        require('attest' in tools and tools['attest']['kind'] == 'action' and tools['attest']['bytes'] == dist,
                'unreviewed Linux issuer distribution')
        approved[key] = tools
        build_tools = {name: tools[name+'--'+target]['bytes']['sha256'] for name in ('cargo-cyclonedx', 'cyclonedx')}
        build_context = {k: v for k, v in run.policy.context().items() if k not in ('event', 'ref')}
        items.append(final.PayloadExpectation(case, build_context, hashes, 'armorer', want['package_version'], build_tools))
        writer = intent['writers'][key]
        final._fields(writer, {'build_job_id', 'policy_job_id', 'runner_image'})
        require(type(writer['runner_image']) is str and writer['runner_image'].isprintable() and
                0 < len(writer['runner_image'].strip()) <= 4096,
                'missing independently measured runner image')
        rows[key] = {'runner_label': case['runner'], 'runner_image': writer['runner_image'], 'tools': req['tools'],
                     'coverage': req['required_coverage'], 'run': inputs['run']}
    plan = final._validate_expected(final.ReleaseExpectation(inputs, release['catalog'], builder, signer,
        tuple(items), tuple(files[name] for name in hashes)))
    oidc = {'repository': REPOSITORY, 'repository_id': str(current.repository_id), 'repository_owner_id': str(source.owner_id),
            'repository_visibility': 'public', 'source_sha': source.source_commit, 'ref': source.ref, 'event': current.event,
            'default_branch': 'main', 'actor': source.actor_login, 'actor_id': str(source.actor_id), 'caller_path': CALLER,
            'caller_sha': source.caller_commit, 'signer_repository': WORKFLOWS, 'signer_path': ISSUER, 'signer_sha': commit,
            'run_id': str(current.run_id), 'run_attempt': '1', 'environment': environment.name,
            'environment_node_id': environment.node_id, 'subject_mode': intent['subject_mode'], 'protected_ref': True}
    return plan, run, approved, rows, {'mapping': mapping, 'oidc': oidc}


def _preflight(candidate, plan, rows, policies, approved, root_features):
    # Never discover that one approved archive differs after signing the other target.
    subjects = {s['subject']: s['bytes'] for s in candidate.requests()}
    for item in plan.selections:
        key = item.selection['artifact_id']
        graph = parse_json(policy.regular(candidate.subject_path(key+'.cargo-graph.json')))
        root, = (node for node in graph['nodes'] if node['id'] == graph['root'])
        require(sorted(root['features']) == root_features[key], 'unapproved Linux root features')
        tested = {'platform-attestations': subjects[key+'.tar.gz'], 'cargo-sbom': subjects[key+'.cdx.json'],
                  'dependency-policy': transport._identity(policies[key]/'policy-v1.json', policy.MAX_REPORT)}
        linux._validate_requirements(rows[key], tested, approved[key], int(time.time()))


def _verify_round(runtime, candidate, slots, directory):
    bundles = {}
    for slot in slots:
        name = slot['bundle']
        path = directory / name
        raw = policy.regular(path, final.MAX_BUNDLE)
        subject = candidate.subject_path(slot['subject'])
        predicate = candidate.subject_path(slot['predicate_asset']) if slot['predicate_asset'] else None
        document = parse_json(policy.regular(predicate)) if predicate else None
        final._slot(raw, subject.name, slot['bytes'], slot['predicate'], document)
        runtime.verify_attestation(subject, path, slot['predicate'], predicate)
        require(transport._identity(path, final.MAX_BUNDLE) == pins.identity(raw), 'verified Linux bundle changed')
        bundles[name] = raw
    return bundles


def _writer_join(receipt, plan, intent, rows):
    result = []
    for item in plan.selections:
        key, runner = item.selection['artifact_id'], item.selection['runner']
        writer = intent['writers'][key]
        observed = {tool['name']: tool['observed_at'] for tool in rows[key]['tools']}
        for kind, job in (('build', 'build / build'), ('policy', 'policy / verify')):
            record, = (row for row in receipt['artifacts'].values() if row['kind'] == kind and row['selection'] == key)
            window = receipt['semantics'][key][kind]
            names = item.tool_sha256 if kind == 'build' else pins.NAMES
            require(all(window['started_at'] <= observed[name+'--'+item.selection['target']] <= window['finished_at']
                        for name in names), 'Linux tool observation outside producer window')
            archive = record['archive']
            result.append({'name': record['provider']['name'], 'writer_job_name': f'{job} ({key}, {runner})',
                           'writer_runner': runner, 'id': str(record['provider']['id']), 'size': str(archive['size']),
                           'digest': 'sha256:' + archive['sha256'], 'job_id': writer[kind+'_job_id'], 'window': window})
    return result


def _ready(worker, cancelled):
    deadline = time.monotonic() + 650
    while not cancelled[0] and time.monotonic() < deadline:
        if select.select([worker.stdout], [], [], 0.1)[0]:
            return not cancelled[0] and worker.stdout.read(1) == b'?'
        if worker.poll() is not None:
            break
    return False


def _issue(runtime, candidate, slots, guard, approval, node, scratch):
    with tempfile.TemporaryDirectory(dir=scratch) as work:
        directory = Path(work)
        payload = {**guard, 'slots': slots, 'expires_at': runtime.expires_at,
                   'subjects': str(candidate.subject_path(slots[0]['subject']).parent)}
        (directory/'round.json').write_bytes(final._json(payload))
        env = {**launcher._credentials('mapped', directory), **launcher._credentials('writer', directory)}
        for name in ('ACTIONS_RESULTS_URL', 'GITHUB_ACTIONS', 'GITHUB_SERVER_URL', 'GITHUB_EVENT_PATH',
                     'GITHUB_WORKFLOW', 'GITHUB_ACTION', 'GITHUB_ACTOR', 'GITHUB_RUN_NUMBER', 'GITHUB_JOB'):
            env[name] = os.environ[name]
        # The detached bridge owns this entire group, including grandchildren of an exited worker.
        require(os.getpgrp() == os.getpid(), 'Linux issuer requires bridge process supervision')
        with launcher._cancellation_state() as cancelled:
            worker = subprocess.Popen([str(node), str(ROOT/'linux_issuer_v1.mjs')], cwd=directory,
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            try:
                for slot in slots:
                    require(_ready(worker, cancelled), 'Linux issuer prerequisite failed')
                    require(_approved(runtime, guard['producer']['mapping'], approval, directory) == guard['reviewer'],
                            'Linux approval changed')
                    candidate.subject_path(slot['subject'])
                    runtime.revalidate()
                    require(not cancelled[0], 'Linux issuance cancelled')
                    worker.stdin.write(b'!')
                    worker.stdin.flush()
                worker.stdin.close()
                deadline = time.monotonic() + 150
                while worker.poll() is None:
                    require(not cancelled[0] and time.monotonic() < deadline, 'Linux issuance cancelled or expired')
                    time.sleep(0.1)
                require(worker.returncode == 0 and not cancelled[0], 'Linux issuance failed')
            finally:
                if worker.poll() is None:
                    launcher._signal_owned_group(os.getpgrp(), signal.SIGTERM)
                    try:
                        worker.wait(timeout=90)
                    except subprocess.TimeoutExpired:
                        worker.kill()
                        worker.wait()
                worker.stdin.close()
                worker.stdout.close()
        return _verify_round(runtime, candidate, slots, directory)


def _action(scratch):
    source = ROOT.parent.parent / 'issuer-source'
    require(policy.git(source, ['rev-parse', 'HEAD'], {'PATH': '/usr/bin:/bin'}).decode().strip() == ACTION,
            'unexpected attestation action commit')
    manifest = {}
    dist = scratch / 'dist'
    dist.mkdir(mode=0o700)
    for name in ('index.js', '50.index.js', '606.index.js', 'package.json'):
        manifest[name] = final._copy_regular(source/'dist'/name, dist/name, policy.MAX_FILE)
    return pins.identity(policy.canonical(manifest))


def _produce(runtime, trust, approval, scratch):
    intent = parse_json(policy.regular(trust/'intent.json'))
    raw = policy.regular(trust/'trusted'/'armorer-verification-context-v4.json', 4 * 1024 * 1024)
    require(sha256(raw) == runtime.context_sha256, 'Linux context changed')
    context = parse_json(raw)
    plan, run, approved, rows, producer = _intent(intent, runtime, context, _action(scratch))
    node = launcher._private_node(trust/'node', scratch)
    helpers = policy.runtime_inputs(run.build.runtime_commit, {'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1'})
    catalog, identity = pins.load_catalog()
    sources, rules = intent['source_inputs'], intent['project_policy']
    catalog = {'catalog': catalog, 'identity': identity}
    api = transport.QualifiedGhApi(runtime.gh, os.environ['ARMORER_WORKFLOW_READ_TOKEN'])
    with combined.collect_producer_handoffs(api, run, plan.selections, sources, helpers, catalog, rules) as handoffs:
        builds, policies, receipt = handoffs
        with linux.prepare_linux_candidate(plan, run, builds, policies, sources, helpers, catalog, rules, approved) as candidate:
            _preflight(candidate, plan, rows, policies, approved, context['root_features'])
            guard = {'producer': producer, 'writers': _writer_join(receipt, plan, intent, rows),
                     'reviewer': _approved(runtime, producer['mapping'], approval, scratch)}
            _finish(runtime, candidate, rows, guard, approval, node, scratch)


def _finish(runtime, candidate, rows, guard, approval, node, scratch):
    """Expose no partial directory, even if the complete release reader rejects the final inventory."""
    first = _issue(runtime, candidate, candidate.requests(), guard, approval, node, scratch)
    for key, row in rows.items():
        row['bundles'] = {name: pins.identity(raw) for name, raw in first.items() if name.startswith(key+'.')}
    candidate.accept_payloads(first, rows)
    inventory = candidate.freeze(_issue(runtime, candidate, candidate.requests(), guard, approval, node, scratch))
    detached = _issue(runtime, candidate, [inventory], guard, approval, node, scratch)
    directory, _ = candidate.finish(detached[final.INVENTORY_BUNDLE])
    runtime.verify_release(directory)
    directory.rename(scratch.parent/'release')


def main():
    """Only the pinned runner bridge calls this entry. No arguments, command selection or credentials in output."""
    from .linux_runtime_v2 import fetch_linux_trust, provision_linux
    require(sys.flags.isolated and len(sys.argv) == 1, 'Linux producer requires isolated startup')
    root = Path(os.environ['RUNNER_TEMP'])/'armorer-linux'
    trust = root/'trust'
    approval = os.environ['ARMORER_LINUX_APPROVAL_SHA256']
    require(re.fullmatch('[0-9a-f]{64}', approval) and not (root/'release').exists(), 'Linux approval unavailable')
    fetch_linux_trust(trust, approval)
    with provision_linux(trust, approval) as runtime, tempfile.TemporaryDirectory(dir=root) as scratch:
        _produce(runtime, trust, approval, Path(scratch))
