"""Inert trust fixtures: no external commands, credential access or native execution."""
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from armorer_runtime import linux_runtime_v2 as runtime
from armorer_runtime.common import Failure
from armorer_runtime.policy_tools_v1 import identity


def archive(root, targets=runtime.TARGETS):
    path = root/'runtime.tar'
    members = {}
    with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as container:
        for target in targets:
            name = 'armorer--'+target
            data = bytearray(128)
            data[:7] = b'\x7fELF\x02\x01\x01'
            data[16], data[18], data[20] = 3, 62 if target.startswith('x86') else 183, 1
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = 0o500, len(data)
            container.addfile(entry, io.BytesIO(data))
            members[target] = {'name': name, 'bytes': identity(data)}
    return path, {'members': members, 'distribution': identity(path.read_bytes())}


class LinuxRuntime(unittest.TestCase):
    def test_exact_order_and_host_selection(self):
        for host in runtime.TARGETS:
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                path, spec = archive(root)
                exe = root/'native'
                runtime._extract(path, spec, host, exe)
                self.assertEqual(identity(exe.read_bytes()), spec['members'][host]['bytes'])
                self.assertEqual({p.name for p in root.iterdir()}, {'native', 'runtime.tar'})

    def test_reject_reapproved_noncanonical_runtime_before_execution(self):
        for cause in ('wrong-host', 'reordered', 'nonhost', 'header', 'padding', 'extra', 'missing', 'size', 'duplicate'):
            with self.subTest(cause=cause), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                a, b = runtime.TARGETS
                targets = {'reordered': [b,a], 'missing':[a], 'duplicate':[a,a]}.get(cause, [a,b])
                path, spec = archive(root, targets)
                data = bytearray(path.read_bytes())
                if cause == 'nonhost':
                    data[1536+18] = 62
                    spec['members'][b]['bytes'] = identity(data[1536:1664])
                if cause == 'header': data[156] = 50
                if cause == 'padding': data[645] = 1
                if cause == 'extra': data.extend(bytes(512))
                if cause == 'size': spec['members'][a]['bytes']['size'] = 2**27+1
                path.write_bytes(data)
                spec['distribution'] = identity(data)
                with self.assertRaises(Failure):
                    runtime._extract(path, spec, 'aarch64-apple-darwin' if cause == 'wrong-host' else a, root/'native')
                self.assertFalse((root/'native').exists())

    def test_envelope_digest_precedes_parsing_and_controls_exact_file_set(self):
        for cause in ('valid', 'digest', 'substitute', 'unsafe', 'expired', 'run', 'extra', 'unapproved'):
            with self.subTest(cause=cause), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                values = {name: name.encode() for name in runtime.LIMITS}
                approval = {'schema_version':1,'run_id':17,'attempt':1,'commit':'a'*40,'expires_at':1010,
                            'files':{k:identity(v) for k,v in values.items()}}
                if cause == 'expired': approval['expires_at'] = 1000
                if cause == 'run': approval['run_id'] += 1
                if cause == 'unsafe': values['../evil'] = b'unsafe'
                if cause == 'extra': values['shell'] = b'command'
                if cause == 'substitute': values['node'] = b'substituted'
                if cause == 'unapproved': del approval['files']['runtime.tar']
                raw = json.dumps(approval).encode()
                file = root/'trust.zip'
                with zipfile.ZipFile(file,'w') as output:
                    output.writestr('approval.json', raw if cause != 'digest' else b'malformed')
                    for name, payload in values.items(): output.writestr(name,payload)
                with patch.dict('os.environ', {'GITHUB_RUN_ID':'17','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':'a'*40}), patch('time.time', return_value=1000):
                    if cause=='valid':
                        runtime._unpack(file, root/'trust', identity(raw)['sha256'])
                        self.assertEqual((root/'trust'/'intent.json').read_bytes(), b'intent.json')
                    else:
                        with self.assertRaises(Failure): runtime._unpack(file, root/'trust', identity(raw)['sha256'])
                        self.assertFalse((root/'trust').exists())
