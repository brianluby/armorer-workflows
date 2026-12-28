"""Independently pinned rehearsal inputs. Never execute a subject or a build handoff."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import tarfile
import tempfile
import time
import zipfile

from .build import parse_json
from .common import require, run, sha256
from .final_payload_v1 import PROVENANCE, SBOM
from .policy_tools_v1 import byte_identity, native_header
from .policy_v1 import regular
from .producer_launcher_v1 import NODE_PINS
from .tools import platform_target
from .transport_v1 import GH_PINS, QualifiedGhApi, _identity

TARGETS = ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu')
REPO = 'brianluby/armorer'
CONTEXT = 'trusted/armorer-verification-context-v4.json'
MIB = 1024 * 1024
VALIDATORS = {
    TARGETS[0]: {'size':80337458, 'sha256':'bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746'},
    TARGETS[1]: {'size':87752084, 'sha256':'b2e9fdf9665ef49868a2ec012171c6e785dcd69745bc5869e53e4f4bfb096a5f'},
}
LIMITS = {'runtime.tar': 256*MIB + 20480, 'node': 128*MIB, 'cyclonedx': 128*MIB,
          'intent.json': 16*MIB, 'trusted_root.json': 4*MIB, 'authentication-record.json': MIB, CONTEXT: 4*MIB,
          **{'trusted/'+name: MIB for name in ('armorer.toml', 'armorer.lock', 'Cargo.lock',
                                               'verification-policy.json', 'catalog.json')}}


def _approval(data, digest):
    require(sha256(data) == digest, 'unapproved Linux trust package')
    value = parse_json(data)
    require(type(value) is dict and set(value) == {'schema_version','run_id','attempt','commit','expires_at','files'}
            and type(value['schema_version']) is int and value['schema_version'] == 1
            and type(value['attempt']) is int and value['attempt'] == 1 and os.environ['GITHUB_RUN_ATTEMPT'] == '1'
            and type(value['run_id']) is int and str(value['run_id']) == os.environ['GITHUB_RUN_ID']
            and value['commit'] == os.environ['GITHUB_SHA'] and re.fullmatch('[0-9a-f]{40}', value['commit'])
            and type(value['expires_at']) is int and time.time() < value['expires_at']
            and type(value['files']) is dict and value['files'].keys() == LIMITS.keys()
            and all(byte_identity(value['files'][name], cap) for name, cap in LIMITS.items()),
            'expired or mismatched Linux approval')
    return value


def _unpack(path, root, digest):
    # Bound the central directory before ZipFile allocates one object per record.
    size = path.stat().st_size
    require(22 <= size <= sum(LIMITS.values()) + 2*MIB, 'Linux trust transport size')
    with path.open('rb') as source:
        source.seek(-22, os.SEEK_END)
        magic, disk, other, n, count, length, offset, note = struct.unpack('<4s4H2LH', source.read(22))
    require(magic == b'PK\x05\x06' and disk == other == note == 0 and n == count == len(LIMITS)+1
            and 0 < length <= 65536 and offset+length == size-22, 'ambiguous trust transport')
    with zipfile.ZipFile(path) as archive, tempfile.TemporaryDirectory(dir=root.parent) as scratch:
        tmp = Path(scratch)/'trust'
        tmp.mkdir(mode=0o700)
        (tmp/'trusted').mkdir(mode=0o700)
        limits = {**LIMITS, 'approval.json':65536}
        entries = archive.infolist()
        require(len(entries) == count and {entry.filename for entry in entries} == limits.keys(),
                'unexpected Linux trust package contents')
        for entry in entries:
            require(entry.orig_filename == entry.filename and not entry.is_dir() and not entry.flag_bits & 1
                    and not entry.external_attr & 0x10 and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
                    and entry.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED)
                    and 0 < entry.file_size <= limits[entry.filename], 'unsafe Linux trust leaf')
        raw = archive.read('approval.json')
        files = _approval(raw, digest)['files']
        (tmp/'approval.json').write_bytes(raw)
        for name, expected in files.items():
            require(archive.getinfo(name).file_size == expected['size'], 'Linux trust size mismatch')
            h = hashlib.sha256()
            with archive.open(name) as src, (tmp/name).open('xb') as dst:
                while block := src.read(65536):
                    dst.write(block)
                    h.update(block)
                require(dst.tell() == expected['size'] and h.hexdigest() == expected['sha256'],
                        'Linux trust bytes mismatch')
            (tmp/name).chmod(0o400)
        require(not root.exists() and not root.is_symlink(), 'Linux trust directory occupied')
        tmp.rename(root)


def fetch_linux_trust(root: Path, approval_sha256: str):
    """Read an exact separate approval artifact, never one of the current build job's outputs."""
    artifact = os.environ['ARMORER_TRUST_ARTIFACT_ID']
    require(re.fullmatch('[1-9][0-9]{0,18}', artifact) and re.fullmatch('[0-9a-f]{64}', approval_sha256),
            'invalid Linux trust reference')
    api = QualifiedGhApi(root.parent/'native/gh', os.environ['ARMORER_WORKFLOW_READ_TOKEN'])
    route = f'repos/{REPO}/actions/artifacts/{artifact}'
    info = api.json(route)
    source = info['workflow_run']
    require(info['id'] == int(artifact) and info['expired'] is False and
            info['name'] == 'linux-trust-run-'+os.environ['GITHUB_RUN_ID']+'-attempt-1' and
            source['repository_id'] == source['head_repository_id'] == 1398918200 and
            source['id'] != int(os.environ['GITHUB_RUN_ID']) and source['head_branch'] == 'main' and
            source['head_sha'] == os.environ['GITHUB_SHA'], 'foreign Linux trust record')
    with tempfile.TemporaryDirectory(dir=root.parent) as work:
        path = Path(work)/'trust.zip'
        api.archive(REPO,int(artifact),path)
        actual = _identity(path, sum(LIMITS.values())+2*MIB)
        require(actual['size'] == info['size_in_bytes'] and 'sha256:'+actual['sha256'] == info['digest']
                and api.json(route) == info, 'Linux trust transport changed')
        _unpack(path, root, approval_sha256)


def _extract(path, spec, host, output):
    """Read the single canonical USTAR representation. Publish no partial executable."""
    require(host in TARGETS and type(spec['members']) is dict and set(spec['members']) == set(TARGETS)
            and _identity(path, LIMITS['runtime.tar']) == spec['distribution'], 'invalid Linux distribution')
    with path.open('rb') as source, tempfile.TemporaryDirectory(dir=output.parent) as work:
        staged = Path(work)/'member'
        with staged.open('xb') as destination:
            for target in TARGETS:
                member = spec['members'][target]
                name = 'armorer--'+target
                expected = member['bytes']
                require(set(member) == {'name','bytes'} and member['name'] == name and
                        byte_identity(expected,128*MIB) and expected['size'] >= 64, 'invalid Linux member')
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode = expected['size'], 0o500
                require(source.read(512) == entry.tobuf(format=tarfile.USTAR_FORMAT), 'noncanonical Linux header')
                remaining = entry.size
                h = hashlib.sha256()
                while remaining:
                    block = source.read(min(remaining,65536))
                    require(block, 'short Linux member')
                    if remaining == entry.size:
                        native_header(block, target)
                        require(block[20:24] == b'\x01\0\0\0', 'invalid Linux ELF version')
                    if host == target:
                        destination.write(block)
                    h.update(block)
                    remaining -= len(block)
                padding = -entry.size % 512
                require(h.hexdigest() == expected['sha256'] and source.read(padding) == bytes(padding),
                        'Linux member digest or padding mismatch')
            tail = 1024 + (-(source.tell()+1024) % 10240)
            require(source.read(tail+1) == bytes(tail), 'noncanonical Linux archive end')
        staged.chmod(0o500)
        os.link(staged, output)


class _Runtime:
    def __init__(self, root, scratch, approval, spec, host):
        self._root, self._work = root, scratch
        self._approval = approval
        self.expires_at = approval['expires_at']
        self._member = spec['members'][host]['bytes']
        self.distribution = spec['distribution']
        self.context_sha256 = approval['files'][CONTEXT]['sha256']
        self.executable = scratch/'armorer'
        self.gh = root.parent/'native/gh'
        self.cyclonedx, self.trusted_root = root/'cyclonedx', root/'trusted_root.json'
        self._clock = time.time()
        self._host = host

    def _check(self):
        now = time.time()
        require(self._clock <= now < self._approval['expires_at'] and
                _identity(self.executable,128*MIB) == self._member, 'Linux verifier expired or changed')
        self._clock = now
        size, digest = GH_PINS[self._host]
        require(_identity(self.gh,size) == {'size':size,'sha256':digest}, 'Linux gh changed')
        for name in ('cyclonedx','trusted_root.json','intent.json',CONTEXT):
            require(_identity(self._root/name,LIMITS[name]) == self._approval['files'][name], 'Linux trust input changed')

    def _run(self, operation, *args):
        self._check()
        data = run([str(self.executable), operation, '--trusted-inputs', str(self._root/'trusted'),
                    '--expect-context-sha256', self.context_sha256, *map(str,args)], cwd=self._work,
                   env={'HOME':str(self._work),'TMPDIR':str(self._work),'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                   capture=True, timeout=1200, max_output=4*MIB)
        self._check()
        result = parse_json(data)
        require(result['context'] == self._approval['files'][CONTEXT] and result['publication_authorized'] is False,
                'unexpected Linux verifier result')
        return result

    def revalidate(self):
        result = self._run('verify-linux-input','--archive',self._root/'runtime.tar')
        require(result['runtime'] == self.distribution and result['cryptographic_release_authenticated'] is False,
                'Linux archive authority mismatch')

    def verify_attestation(self, subject, bundle, predicate_type, predicate_asset):
        require(predicate_type == (SBOM if predicate_asset else PROVENANCE), 'unexpected Linux predicate')
        extra = ['--predicate-asset',predicate_asset] if predicate_asset else []
        result = self._run('verify-linux-input', '--subject',subject,'--bundle',bundle,
                           '--gh',self.gh,'--trusted-root',self.trusted_root,*extra)
        require(result['subject'] == _identity(subject,1024*MIB) and result['bundle'] == _identity(bundle,16*MIB)
                and result['cryptographic_release_authenticated'] is False, 'Linux slot identity changed')

    def verify_release(self, directory):
        result = self._run('verify-release','--directory',directory,'--context-kind','native-v4',
                           '--gh',self.gh,'--trusted-root',self.trusted_root,'--cyclonedx',self.cyclonedx)
        require(result['status'] == 'authenticated-release-files' and result['cryptographic_release_authenticated'] is True
                and result['inputs']['runtime'] == self.distribution and result['attestation_bundles_verified'] == 15
                and result['sboms_verified'] == 2 and len(result['assets']) == 26, 'incomplete Linux release')


@contextmanager
def provision_linux(root: Path, approval_sha256: str):
    host = platform_target()
    require(host in TARGETS and root.is_absolute() and root.resolve(strict=True) == root and
            (root/'trusted').resolve(strict=True) == root/'trusted', 'unsupported Linux trust directory')
    approval = _approval(regular(root/'approval.json',65536),approval_sha256)
    files = approval['files']
    for name, cap in LIMITS.items():
        require(_identity(root/name,cap) == files[name], 'changed Linux trust input')
    context = parse_json(regular(root/CONTEXT,LIMITS[CONTEXT]))
    catalog = parse_json(regular(root/'trusted/catalog.json',MIB))
    policy = parse_json(regular(root/'trusted/verification-policy.json',MIB))
    release, spec = context['release'], catalog['runtime']
    node = NODE_PINS[host]
    record = parse_json(regular(root/'authentication-record.json', MIB))
    require(spec['authentication_record'] == files['authentication-record.json'] and
            record['kind'] == 'unapproved-linux-runtime-evidence' and record['approved'] is False and
            record['repository_id'] == 1398918200 and record['source'] == spec['source'] and
            record['build_workflow'] == spec['build_workflow'] and record['distribution'] == spec['distribution']
            and type(record['run_attempt']) is int and record['run_attempt'] == 1 and
            type(record['run_id']) is int and record['run_id'] > 0 and record['event'] == 'workflow_dispatch' and
            set(record['observations']) == set(TARGETS), 'mismatched runtime qualification evidence')
    for target, observed in record['observations'].items():
        require(observed['target'] == target and observed['source'] == spec['source'] and
                observed['cargo_lock'] == spec['cargo_lock'] and observed['compiler'] == spec['compiler'] and
                observed['run_id'] == record['run_id'] and observed['run_attempt'] == 1 and
                observed['executable'] == spec['members'][target]['bytes'], 'mismatched runtime member evidence')
    require(context['schema_version'] == 4 and catalog['schema_version'] == 3 and spec['schema_version'] == 2
            and spec['compiler'] == '1.95.0' and spec['source'] == context['runtime_source']
            and spec['source']['repository'] == REPO and spec['source']['git_ref'] == 'refs/heads/main'
            and spec['build_workflow'] == {'path':'.github/workflows/runtime-linux.yml','repository':REPO,
                                            'commit':spec['source']['commit']}
            and spec['distribution'] == files['runtime.tar'] == release['inputs']['runtime']
            and policy['mode'] == 'rehearsal' and release['trigger'] == 'workflow_dispatch'
            and release['catalog'] == files['trusted/catalog.json']
            and release['verification_policy'] == files['trusted/verification-policy.json']
            and policy['roots']['trusted_root'] == files['trusted_root.json']
            and release['native_sbom_validator'] == files['cyclonedx'] == VALIDATORS[host]
            and files['node'] == {'size':node[3],'sha256':node[4]}, 'unapproved Linux runtime or tools')
    with tempfile.TemporaryDirectory(dir=root.parent) as work:
        native = _Runtime(root,Path(work),approval,spec,host)
        _extract(root/'runtime.tar',spec,host,native.executable)
        native.cyclonedx.chmod(0o500)
        native.revalidate()
        yield native
