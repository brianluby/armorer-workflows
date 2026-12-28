"""Offline structural regressions, not provider qualification."""
import json
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

from armorer_runtime import linux_qualification_v2 as q
from armorer_runtime.common import Failure
from armorer_runtime.policy_tools_v1 import identity


class LinuxQualification(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.intent = q.Intent(42, 55, 'a'*40, 'b'*64, identity(b'lock'))

    def candidate(self, target, *, machine=None, extra=False, link=False, **changes):
        binary = bytearray(128)
        binary[:7] = b'\x7fELF\x02\x01\x01'
        binary[16], binary[18], binary[20] = 3, machine or (62 if target.startswith('x86') else 183), 1
        observation = {'schema_version': 1, 'kind': 'unprivileged-runtime-build-observation',
                       'source': {'repository': q.REPO, 'commit': 'a'*40, 'git_ref': 'refs/heads/main'},
                       'compiler': '1.95.0', 'compiler_observation': 'rustc 1.95.0 (123456789 2026-04-01)',
                       'cargo_lock': identity(b'lock'), 'target': target, 'run_id': 42, 'run_attempt': 1,
                       'event': 'workflow_dispatch', 'executable': identity(binary), 'version': '0.1.0',
                       'authenticated_provenance': False, 'signing_authorized': False, 'release_acceptance': False}
        observation.update(changes)
        path = self.root/(target+'.zip')
        with zipfile.ZipFile(path, 'w') as archive:
            entry = zipfile.ZipInfo('armorer')
            if link:
                entry.external_attr = stat.S_IFLNK << 16
            archive.writestr(entry, binary)
            archive.writestr('runtime-build.json', json.dumps(observation, sort_keys=True, separators=(',', ':'))+'\n')
            if extra:
                archive.writestr('../unexpected', b'foreign')
        return path

    def test_rejects_substitution_before_packaging(self):
        target = q.TARGETS[1]
        for change in ({'machine': 62}, {'link': True}, {'extra': True}, {'run_attempt': True},
                       {'run_id': 43}, {'unknown': 1}, {'compiler_observation': 'rustc 1.95.1'},
                       {'signing_authorized': 0}, {'cargo_lock': identity(b'other')}, {'executable': identity(b'wrong')}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as scratch:
                with self.assertRaises(Failure):
                    q._candidate(self.candidate(target, **change), target, self.intent, Path(scratch)/target)

    def test_inert_archive_binds_both_members_and_record(self):
        evidence = {}
        for target in q.TARGETS:
            evidence[target] = q._candidate(self.candidate(target), target, self.intent, self.root/target)
        output = self.root/'output'
        q._package(self.root, output, self.intent, {'observations': evidence})
        spec = json.loads((output/'runtime-distribution-v2.json').read_bytes())
        record = (output/'authentication-record.json').read_bytes()
        self.assertFalse(json.loads(record)['approved'])
        self.assertEqual(spec['authentication_record'], identity(record))
        self.assertEqual(spec['distribution'], identity((output/'runtime.tar').read_bytes()))
        for target in q.TARGETS:
            self.assertEqual(spec['members'][target]['bytes'], identity((self.root/target).read_bytes()))

    def test_rejects_failed_foreign_or_duplicate_native_jobs(self):
        jobs = [{'id': index, 'run_id': 42, 'run_attempt': 1, 'name': f'runtime ({target})',
                 'head_sha': 'a'*40, 'head_branch': 'main', 'labels': [label], 'status': 'completed',
                 'conclusion': 'success', 'started_at': '2026-01-01T00:00:00Z', 'completed_at': '2026-01-01T00:01:00Z'}
                for index, (target, label) in enumerate(zip(q.TARGETS, ('ubuntu-24.04', 'ubuntu-24.04-arm')), 1)]
        for change in ({'run_attempt': 2}, {'id': 1}, {'conclusion': 'skipped'}, {'labels': ['ubuntu-24.04']},
                       {'name': jobs[0]['name']}, {'head_sha': 'b'*40}):
            with self.subTest(change=change), self.assertRaises(Failure):
                q._jobs({'total_count': 2, 'jobs': [jobs[0], dict(jobs[1], **change)]}, self.intent, 1, 1800000000)
    def test_rejects_rerun_fork_and_unsuccessful_run(self):
        repo = {'id': 1398918200, 'full_name': q.REPO, 'fork': False}
        run = {'id': 42, 'run_attempt': 1, 'workflow_id': 55, 'path': q.WORKFLOW,
               'head_sha': 'a'*40, 'head_branch': 'main', 'event': 'workflow_dispatch',
               'repository': repo, 'head_repository': repo, 'status': 'completed', 'conclusion': 'success',
               'run_started_at': '2026-01-01T00:00:00Z', 'updated_at': '2026-01-01T00:01:00Z'}
        for change in ({'run_attempt': 2}, {'head_repository': dict(repo, fork=True)}, {'conclusion': 'cancelled'},
                       {'workflow_id': 56}, {'event': 'push'}, {'head_branch': 'other'}):
            with self.subTest(change=change), self.assertRaises(Failure):
                q._run(dict(run, **change), self.intent, 1800000000)
