"""Credential-free Linux candidate assembly. No signing, download or publication authority."""
from __future__ import annotations

from contextlib import contextmanager
import time

from . import combined_handoff_v1 as combined, final_payload_v1 as final, policy_v1 as policy
from .build import parse_json
from .common import IDENTIFIER, require
from .policy_tools_v1 import MAX_EXECUTABLE, byte_identity, identity
from .transport_v1 import _identity

TARGETS = {'x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu'}
KINDS = {'tool', 'action', 'helper', 'database', 'query-pack', 'schema', 'policy', 'native-input'}


def _check_pins(item, approved, catalog):
    """Use lock-qualified names for native members, never raw cross-platform tool aliases."""
    target = item.selection['target']
    require(type(approved) is dict and 1 <= len(approved) <= 128, 'invalid approved Linux tool set')
    for name, pin in approved.items():
        final._fields(pin, {'kind', 'version', 'bytes', 'authentication_record'})
        require(IDENTIFIER.fullmatch(name) and type(pin['kind']) is str and pin['kind'] in KINDS and
                type(pin['version']) is str and pin['version'].strip() == pin['version'] and
                0 < len(pin['version'].encode()) <= 100 and
                byte_identity(pin['bytes'], final.MAX_ARTIFACT) and
                byte_identity(pin['authentication_record'], final.MAX_ARTIFACT), 'invalid approved Linux tool')
    for name, digest in item.tool_sha256.items():
        pin = approved.get(name+'--'+target)
        require(pin and pin['kind'] == 'tool' and pin['bytes']['sha256'] == digest and
                pin['bytes']['size'] <= MAX_EXECUTABLE, 'Linux build tool substitution')
    for name, tool in catalog['tools'].items():
        member = tool['platforms'][target]
        require(approved.get(name+'--'+target) == {
            'kind': 'tool', 'version': tool['version'], 'bytes': member['executable'],
            'authentication_record': identity(policy.canonical(member['authentication_record']))},
            'Linux policy tool substitution')
    require(any(pin['kind'] == 'action' for pin in approved.values()), 'missing Linux attestation action')


def _observations(item, row, run, bundles, subjects, approved, now):
    """Match separate controller observations to this attempt, handoff tools and initial subjects."""
    final._fields(row, {'runner_image', 'runner_label', 'tools', 'coverage', 'bundles', 'run'})
    require(row['runner_label'] == item.selection['runner'] and final._json(row['run']) == final._json(run)
            and final._json(row['bundles']) == final._json(bundles), 'Linux observation identity mismatch')
    _validate_requirements(row, subjects, approved, now)


def _validate_requirements(row, subjects, approved, now):
    """Check independent tool observations and exact coverage subjects before any issuance."""
    tools = row['tools']
    require(type(tools) is list and 1 <= len(tools) <= 128, 'invalid Linux tool set')
    names = set()
    for tool in tools:
        final._fields(tool, {'name', 'kind', 'version', 'bytes', 'authentication_record', 'observed_at', 'max_age_seconds'})
        name, age, observed = tool['name'], tool['max_age_seconds'], tool['observed_at']
        require(type(name) is str and name in approved and name not in names and
                all(final._json(tool[k]) == final._json(v) for k, v in approved[name].items()) and
                type(observed) is int and 0 < observed <= now and
                ((age is None and tool['kind'] != 'database') or
                 (type(age) is int and 0 < age < 2**64 and now - observed <= age)), 'invalid Linux tool observation')
        names.add(name)
    require(names == set(approved), 'incomplete Linux tool observations')
    coverage = row['coverage']
    require(type(coverage) is list and len(coverage) == len(subjects), 'incomplete Linux coverage')
    seen = set()
    for observation in coverage:
        final._fields(observation, {'capability', 'scope', 'omissions', 'tested_subject', 'outcome',
                                    'enforcement', 'exception_ids'})
        capability = observation['capability']
        require(type(capability) is str and capability in subjects and capability not in seen and
                type(observation['scope']) is str and observation['scope'].strip() and
                type(observation['omissions']) is list and all(type(v) is str for v in observation['omissions']) and
                final._json(observation['tested_subject']) == final._json(subjects[capability]) and
                observation['outcome'] == 'passed' and observation['enforcement'] == 'enforced' and
                observation['exception_ids'] == [], 'unsupported Linux coverage or subject')
        seen.add(capability)


def _record(plan, item, package, build, row, diagnostic, now):
    """Record the two measured transformations; never infer an attestation pass from a bundle."""
    case = item.selection
    selection = {name: case[name] for name in ('profile', 'package', 'binary', 'target', 'feature_set',
                                               'default_features', 'features', 'toolchain')}
    selection.update(deliverable_id=case['id'], package_version=item.package_version)
    steps = []
    for kind, workflow, timing, inputs, output in (
            ('build', plan.build_workflow, build, list(plan.build_inputs), package['input']),
            ('package', plan.package_workflow, package, [package['input']], package['output'])):
        steps.append({'kind': kind, 'inputs': inputs, 'output': output,
                      'run': {**plan.inputs['run'], 'workflow': workflow}, 'outcome': 'passed',
                      'started_at': timing['started_at'], 'finished_at': timing['finished_at'],
                      'platform_evidence': [identity(diagnostic)]})
    return final._json({'schema_version': 1, 'inputs': plan.inputs, 'selection': selection, 'catalog': plan.catalog,
                        'runner_label': case['runner'], 'runner_image': row['runner_image'], 'recorded_at': now,
                        'tools': row['tools'], 'coverage': row['coverage'], 'exceptions': [], 'steps': steps,
                        'apple_assertions': None})


class _Candidate:
    """Keep each bundle round complete; only a finished directory may reach the independent reader."""

    def __init__(self, assembly, plan, semantics, reports, approved_tools, max_age):
        self._approved_tools = approved_tools
        self._assembly = assembly
        self._plan = plan
        self._semantics = semantics
        self._reports = reports
        self._expiry = min(row[k]['started_at'] for row in semantics.values() for k in ('build', 'policy')) + max_age
        self._observed = int(time.time())
        self._phase = 'payload'

    def _now(self):
        now = int(time.time())
        require(self._observed <= now <= self._expiry, 'Linux candidate expired or clock reversed')
        self._observed = now
        return now

    def requests(self):
        """Return only missing consumer-derived bundle slots, not caller-selected subjects."""
        require(self._phase in ('payload', 'evidence'), 'Linux bundle round not available')
        self._now()
        return self._assembly.attestation_slots()

    def subject_path(self, name):
        """Expose a remeasured local subject for offline inspection while the context is live."""
        require(self._phase in ('payload', 'evidence', 'inventory'), 'Linux subject not available')
        self._now()
        return self._assembly.subject_path(name)

    def _attach(self, phase, bundles):
        require(self._phase == phase and type(bundles) is dict, 'incorrect Linux bundle phase')
        slots = self.requests()
        require(set(bundles) == {s['bundle'] for s in slots}, 'incorrect Linux bundle set')
        self._phase = 'invalid'
        for slot in slots:
            name = slot['bundle']
            self._assembly.add_bundle(name, bundles[name])
        return slots

    def accept_payloads(self, bundles, observations):
        """Require the complete initial round before deriving metadata for the second round."""
        slots = self._attach('payload', bundles)
        final._fields(observations, set(self._semantics))
        now = self._now()
        for item in self._plan.selections:
            key = item.selection['artifact_id']
            row = parse_json(final._json(observations[key]))
            bound = {s['bundle']: identity(bundles[s['bundle']]) for s in slots if s['subject'].startswith(key + '.')}
            subjects = {'cargo-sbom': _identity(self._assembly.subject_path(key + '.cdx.json'), final.MAX_METADATA),
                        'dependency-policy': self._reports[key],
                        'platform-attestations': self._assembly.packaging(key)['output']}
            _observations(item, row, self._plan.inputs['run'], bound, subjects, self._approved_tools[key], now)
            for tool in row['tools']:
                if tool['max_age_seconds'] is not None:
                    self._expiry = min(self._expiry, tool['observed_at'] + tool['max_age_seconds'])
            measured = self._semantics[key]
            diagnostic = final._json({'schema_version': 1, 'selection': key, 'inputs': self._plan.inputs,
                                      'measurements': measured, 'policy_report': self._reports[key],
                                      'platform': row})
            record = _record(self._plan, item, self._assembly.packaging(key), measured['build'], row, diagnostic, now)
            self._assembly.add_evidence(key, record, diagnostic)
        self._now()
        self._phase = 'evidence'

    def freeze(self, bundles):
        """Seal every content and evidence bundle before exposing the detached inventory slot."""
        self._attach('evidence', bundles)
        slot = self._assembly.freeze_inventory()
        self._now()
        self._phase = 'inventory'
        return slot

    def finish(self, detached):
        """Return the exact private layout and a non-authoritative receipt, not a verification result."""
        require(self._phase == 'inventory', 'Linux inventory not frozen')
        result = self._assembly.finish(detached)
        directory = self._assembly.directory()
        self._now()
        self._phase = 'complete'
        return directory, result


@contextmanager
def prepare_linux_candidate(plan, run, builds, policies, source_inputs, runtime_inputs, policy_catalog,
                            project_policy, approved_tools):
    """Join independent controller intent with inert outputs of the combined collector, without credentials."""
    require(type(run) is combined.CombinedRun, 'invalid combined Linux intent')
    run.validate()
    plan = final._validate_expected(plan)
    require(not run.qualification_only and run.build.event in ('push', 'workflow_dispatch') and
            run.policy.ref == plan.inputs['source']['git_ref'] and
            ((run.build.event == 'push' and run.policy.ref.startswith('refs/tags/')) or
             (run.build.event == 'workflow_dispatch' and run.policy.ref == 'refs/heads/main')),
            'unsupported Linux candidate trigger')
    require(len(plan.selections) == 2 and {i.selection['target'] for i in plan.selections} == TARGETS and
            all(i.selection['profile'] in ('cli', 'service') and set(i.selection['targets']) == TARGETS
                for i in plan.selections), 'expected both Linux executables')
    require(all(v['size'] <= final.MAX_ARTIFACT for v in (plan.catalog, plan.inputs['runtime'], *plan.build_inputs)),
            'Linux input exceeds consumer identity limit')
    left, right = plan.selections
    require(all(left.selection[k] == right.selection[k] for k in left.selection if k not in ('runner','target','artifact_id','targets'))
            and left.package_version == right.package_version and left.root_component_name == right.root_component_name,
            'Linux executables differ across targets')
    keys = {i.selection['artifact_id'] for i in plan.selections}
    require(set(builds) == set(policies) == keys, 'incomplete Linux handoff pair')
    items, *inputs = combined._copy_inputs(plan.selections, source_inputs, runtime_inputs, policy_catalog, project_policy, run)
    require(inputs[-1]['advisories']['exceptions'] == [], 'Linux candidate does not support policy exceptions')
    final._fields(approved_tools, keys)
    pins = parse_json(final._json(approved_tools))
    now = int(time.time())
    with final._prepare_snapshots(dict(builds), plan) as (assembly, snapshots):
        semantics, reports = {}, {}
        for item in items:
            key = item.selection['artifact_id']
            snapshot, build = snapshots[key]
            envelope = combined._paired_policy(snapshot, policies[key], item, run, inputs, now)
            _check_pins(item, pins[key], inputs[2]['catalog'])
            reports[key] = identity(policy.canonical(envelope))
            require(_identity(policies[key] / 'policy-v1.json', policy.MAX_REPORT) == reports[key],
                    'Linux policy report changed or not canonical')
            semantics[key] = {'build': build, 'policy': envelope['observed'], 'checks': envelope['checks']}
        candidate = _Candidate(assembly, plan, semantics, reports, pins, run.build.max_age_seconds)
        require(candidate._now() >= now, 'Linux assembly clock reversed')
        yield candidate
