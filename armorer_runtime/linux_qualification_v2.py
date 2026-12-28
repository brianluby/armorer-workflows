"""Collect unapproved two-host runtime evidence from an independently reviewed dispatch."""
import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import tarfile
import tempfile
import time
import zipfile

from .build import parse_json
from .common import RUNNERS, require
from .controller_context_v1 import ControllerGhApi
from .linux_runtime_v2 import LIMITS, MIB, REPO, TARGETS, _extract
from .policy_tools_v1 import byte_identity, identity, native_header
from .policy_v1 import capture
from .source_transport_v1 import SourceGhApi, _caller, _commit
from .transport_v1 import API_VERSION, QualifiedGhApi, _artifact, _identity, _listing, _timestamp

ROOT = 'repos/'+REPO
WORKFLOW = '.github/workflows/runtime-linux.yml'
MAX_ARCHIVE = 130*MIB


@dataclass(frozen=True)
class Intent:
    run_id: int
    workflow_id: int
    caller_commit: str
    caller_sha256: str
    cargo_lock: dict
    repository_id = 1398918200
    caller_path = WORKFLOW
    head_branch = 'main'

    @property
    def head_commit(self):
        return self.caller_commit

    @property
    def source(self):
        return {'repository': REPO, 'git_ref': 'refs/heads/main', 'commit': self.caller_commit}

    def validate(self):
        require(all(type(n) is int and 0 < n < 2**63 for n in (self.run_id, self.workflow_id)) and
                re.fullmatch('[0-9a-f]{40}', self.caller_commit) and re.fullmatch('[0-9a-f]{64}', self.caller_sha256)
                and byte_identity(self.cargo_lock, MIB), 'invalid independent runtime intent')


def _json(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'))+'\n').encode()


def _match(row, **fields):
    require(type(row) is dict and all(type(row.get(k)) is type(v) and row[k] == v for k, v in fields.items()),
            'runtime provider identity mismatch')


def _run(row, expected, now):
    _match(row, id=expected.run_id, run_attempt=1, workflow_id=expected.workflow_id, path=WORKFLOW,
           head_sha=expected.head_commit, head_branch='main', event='workflow_dispatch',
           status='completed', conclusion='success')
    for key in ('repository', 'head_repository'):
        _match(row.get(key), id=expected.repository_id, full_name=REPO, fork=False)
    start, end = _timestamp(row.get('run_started_at')), _timestamp(row.get('updated_at'))
    require(0 < start <= end <= now and row.get('referenced_workflows', []) == [], 'invalid runtime dispatch')
    return start, end


def _branch(api):
    # The v1 source adapter intentionally does not allow the branch protection endpoint.
    api._check_native()
    with tempfile.TemporaryDirectory() as work:
        env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(Path.home()), 'TMPDIR': work,
               'GH_HOST': 'github.com', 'GH_PROMPT_DISABLED': '1', 'GH_PAGER': 'cat', 'XDG_CACHE_HOME': work}
        data, _ = capture([str(api.executable), 'api', '--hostname', 'github.com', '--method', 'GET',
                           '--header', 'Accept: application/vnd.github+json', '--header',
                           'X-GitHub-Api-Version: '+API_VERSION, ROOT+'/branches/main'], Path(work), env, timeout=60)
    branch = parse_json(data)
    _match(branch, name='main', protected=True)
    tip = branch['commit']['sha']
    require(re.fullmatch('[0-9a-f]{40}', tip), 'invalid protected main tip')
    return tip


def _lock(api, expected):
    tree = _commit(api, ROOT, expected.head_commit)['tree']
    listing = api.json(ROOT+'/git/trees/'+tree)
    _match(listing, sha=tree, truncated=False)
    rows = [row for row in listing['tree'] if row['path'] == 'Cargo.lock']
    require(len(rows) == 1, 'missing or duplicate runtime lock')
    _match(rows[0], type='blob', mode='100644', size=expected.cargo_lock['size'])
    sha = rows[0]['sha']
    require(re.fullmatch('[0-9a-f]{40}', sha), 'invalid runtime lock blob')
    blob = api.json(ROOT+'/git/blobs/'+sha)
    _match(blob, sha=sha, encoding='base64', size=expected.cargo_lock['size'])
    data = base64.b64decode(blob['content'].replace('\n', ''), validate=True)
    require(identity(data) == expected.cargo_lock and
            hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest() == sha, 'runtime lock mismatch')
    return sha


def _jobs(page, expected, start, end):
    _match(page, total_count=2)
    rows = page.get('jobs')
    require(type(rows) is list and len(rows) == 2, 'incomplete runtime jobs')
    jobs = {}
    for target in TARGETS:
        matches = [row for row in rows if row.get('name') == f'runtime ({target})']
        require(len(matches) == 1, 'missing or duplicate native job')
        job = matches[0]
        _match(job, run_id=expected.run_id, run_attempt=1, head_sha=expected.head_commit, head_branch='main',
               status='completed', conclusion='success', labels=[RUNNERS[target]])
        require(type(job.get('id')) is int and 0 < job['id'] < 2**63 and
                start <= _timestamp(job['started_at']) <= _timestamp(job['completed_at']) <= end,
                'invalid runtime job identity or window')
        jobs[target] = {k: job[k] for k in ('id', 'name', 'labels', 'started_at', 'completed_at', 'conclusion')}
    require(len({job['id'] for job in jobs.values()}) == 2, 'duplicate native job ID')
    return jobs


def _snapshot(api, source, controller, expected):
    _match(source.json(ROOT), id=expected.repository_id, full_name=REPO, fork=False, default_branch='main',
           archived=False, disabled=False)
    tip = _branch(source)
    sha = expected.head_commit
    comparison = source.json(ROOT+f'/compare/{sha}...{tip}?per_page=1')
    _match(comparison, status='identical' if sha == tip else 'ahead', behind_by=0)
    for key in ('base_commit', 'merge_base_commit'):
        _match(comparison.get(key), sha=sha)
    route = ROOT+f'/actions/runs/{expected.run_id}'
    attempt = route+'/attempts/1'
    now = int(time.time())
    start, end = _run(api.json(attempt), expected, now)
    jobs = _jobs(controller.json(attempt+'/jobs?per_page=100&page=1'), expected, start, end)
    names = {f'runtime-linux-{target}-run-{expected.run_id}-attempt-1': target for target in TARGETS}
    listed = _listing(api.json(route+'/artifacts?per_page=100'), expected, set(names), start, now)
    artifacts = {}
    for name, target in names.items():
        row = listed[name]
        detail = api.json(ROOT+f"/actions/artifacts/{row['id']}")
        require(_artifact(detail, expected, name, start, now) == row and row['size_in_bytes'] <= MAX_ARCHIVE and
                _timestamp(jobs[target]['started_at']) <= _timestamp(row['created_at']) <=
                _timestamp(jobs[target]['completed_at']) and _timestamp(row['updated_at']) <= end,
                'runtime artifact metadata or upload window mismatch')
        artifacts[target] = row
    require(_run(api.json(route), expected, int(time.time())) == (start, end), 'runtime attempt changed')
    return {'protected_main_tip': tip, 'run_started_at': start, 'run_updated_at': end,
            'jobs': jobs, 'artifacts': artifacts}


def _candidate(path, target, expected, output):
    size = path.stat().st_size
    require(22 <= size <= MAX_ARCHIVE, 'runtime ZIP size')
    with path.open('rb') as stream:
        stream.seek(-22, 2)
        magic, disk, other, n, count, length, offset, note = struct.unpack('<4s4H2LH', stream.read(22))
    require(magic == b'PK\x05\x06' and disk == other == note == 0 and n == count == 2 and
            0 < length <= 65536 and offset+length == size-22, 'ambiguous runtime ZIP')
    limits = {'armorer': 128*MIB, 'runtime-build.json': 65536}
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        require(len(entries) == 2 and {entry.filename for entry in entries} == limits.keys(), 'runtime ZIP leaves')
        for entry in entries:
            require(entry.orig_filename == entry.filename and not entry.flag_bits & 1 and
                    not entry.external_attr & 0x10 and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
                    and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and 0 < entry.file_size <= limits[entry.filename], 'unsafe runtime ZIP leaf')
        raw = archive.read('runtime-build.json')
        with archive.open('armorer') as src, output.open('xb') as dst:
            header = src.read(64)
            native_header(header, target)
            require(header[20:24] == b'\x01\0\0\0', 'invalid runtime ELF version')
            dst.write(header)
            while block := src.read(65536):
                dst.write(block)
            require(dst.tell() == archive.getinfo('armorer').file_size, 'short runtime executable')
    output.chmod(0o400)
    observed = parse_json(raw)
    compiler = observed.get('compiler_observation') if type(observed) is dict else None
    require(type(compiler) is str and re.fullmatch(r'rustc 1\.95\.0 \([0-9a-f]{9} [0-9]{4}-[0-9]{2}-[0-9]{2}\)', compiler),
            'runtime compiler observation mismatch')
    wanted = {'schema_version': 1, 'kind': 'unprivileged-runtime-build-observation', 'source': expected.source,
              'compiler': '1.95.0', 'compiler_observation': compiler, 'cargo_lock': expected.cargo_lock,
              'target': target, 'run_id': expected.run_id, 'run_attempt': 1, 'event': 'workflow_dispatch',
              'executable': _identity(output, 128*MIB), 'version': '0.1.0', 'authenticated_provenance': False,
              'signing_authorized': False, 'release_acceptance': False}
    require(raw == _json(wanted), 'runtime build observation mismatch')
    return wanted


def _package(work, output, expected, evidence):
    observations = evidence['observations']
    require(len({row['compiler_observation'] for row in observations.values()}) == 1, 'mixed runtime compilers')
    staged = work/'package'
    staged.mkdir(mode=0o700)
    path = staged/'runtime.tar'
    members = {}
    with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as archive:
        for target in TARGETS:
            entry = tarfile.TarInfo('armorer--'+target)
            executable = observations[target]['executable']
            entry.size, entry.mode = executable['size'], 0o500
            with (work/target).open('rb') as source:
                archive.addfile(entry, source)
            members[target] = {'name': entry.name, 'bytes': executable}
    distribution = _identity(path, LIMITS['runtime.tar'])
    workflow = {'repository': REPO, 'path': WORKFLOW, 'commit': expected.head_commit}
    record = _json({**evidence, 'schema_version': 1, 'kind': 'unapproved-linux-runtime-evidence',
                    'approved': False, 'signing_authorized': False, 'publication_authorized': False,
                    'repository_id': expected.repository_id, 'source': expected.source, 'build_workflow': workflow,
                    'workflow_id': expected.workflow_id, 'run_id': expected.run_id, 'run_attempt': 1,
                    'event': 'workflow_dispatch', 'distribution': distribution})
    spec = {'schema_version': 2, 'version': '0.1.0', 'source': expected.source, 'compiler': '1.95.0',
            'cargo_lock': expected.cargo_lock, 'build_workflow': workflow, 'authentication_record': identity(record),
            'distribution': distribution, 'members': members}
    # The consumer validates both ELF headers, every member hash and the entire canonical envelope.
    _extract(path, spec, TARGETS[0], work/'checked')
    (staged/'authentication-record.json').write_bytes(record)
    (staged/'runtime-distribution-v2.json').write_bytes(_json(spec))
    for leaf in staged.iterdir():
        leaf.chmod(0o400)
    require(not output.exists() and not output.is_symlink(), 'runtime evidence destination occupied')
    staged.rename(output)


def qualify(gh, expected, output):
    expected.validate()
    api = QualifiedGhApi.operator_qualification(gh)
    source = SourceGhApi.operator_qualification(gh)
    controller = ControllerGhApi.operator_qualification(gh)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        work = Path(scratch)
        caller = _caller(source, ROOT, expected)
        lock = _lock(source, expected)
        before = _snapshot(api, source, controller, expected)
        observations = {}
        for target, row in before['artifacts'].items():
            path = work/(target+'.zip')
            api._read(ROOT+f"/actions/artifacts/{row['id']}/zip", path, row['size_in_bytes'])
            actual = _identity(path, MAX_ARCHIVE)
            require(actual['size'] == row['size_in_bytes'] and 'sha256:'+actual['sha256'] == row['digest'],
                    'runtime provider archive mismatch')
            observations[target] = _candidate(path, target, expected, work/target)
        require(before == _snapshot(api, source, controller, expected), 'runtime provider state changed')
        _package(work, output, expected, {**before, 'caller': caller, 'cargo_lock_blob': lock,
                                         'observations': observations, 'observed_at': int(time.time())})


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--gh', required=True, type=Path)
    parser.add_argument('--run-id', required=True, type=int)
    parser.add_argument('--workflow-id', required=True, type=int)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--caller-sha256', required=True)
    parser.add_argument('--cargo-lock-sha256', required=True)
    parser.add_argument('--cargo-lock-size', required=True, type=int)
    parser.add_argument('--output-directory', required=True, type=Path)
    args = parser.parse_args()
    expected = Intent(args.run_id, args.workflow_id, args.source_sha, args.caller_sha256,
                      {'sha256': args.cargo_lock_sha256, 'size': args.cargo_lock_size})
    qualify(args.gh, expected, args.output_directory)


if __name__ == '__main__':
    main()
