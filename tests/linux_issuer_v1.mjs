/** Exercise the request actually supplied to the pinned action, without a token or a signing invocation. */
import assert from 'node:assert/strict';
import test from 'node:test';
import { actionInputs, checkJoin, requireSigningWindow } from '../armorer_runtime/linux_issuer_v1.mjs';

test('approval must still cover the complete signing request after provider rechecks', () => {
  requireSigningWindow(1000, 879999);
  for (const expiry of [1000, 999, 877, undefined, '1500', Infinity]) {
    assert.throws(() => requireSigningWindow(expiry, 880000));
  }
});

const key = 'armorer-cli--x86_64-unknown-linux-gnu--baseline';
const slot = { subject: key + '.tar.gz', bundle: key + '.tar.gz.sbom.sigstore.json', bytes: { sha256: 'a'.repeat(64) },
  predicate: 'https://cyclonedx.org/bom', predicate_asset: key + '.cdx.json' };

test('SBOM request uses a single named archive digest and its complete retained CycloneDX document', () => {
  const inputs = actionInputs(slot, '/private');
  assert.equal(inputs['INPUT_SUBJECT-NAME'], key + '.tar.gz');
  assert.equal(inputs['INPUT_SUBJECT-DIGEST'], 'sha256:' + 'a'.repeat(64));
  assert.equal(inputs['INPUT_SBOM-PATH'], '/private/' + key + '.cdx.json');
  for (const name of ['PREDICATE', 'PREDICATE-PATH', 'PREDICATE-TYPE', 'SUBJECT-CHECKSUMS', 'SUBJECT-PATH']) {
    assert.equal(inputs['INPUT_' + name], undefined);
  }
  for (const change of [{ predicate: 'https://attacker.invalid' }, { predicate_asset: '../other' },
    { predicate_asset: slot.predicate_asset.replace('x86_64', 'aarch64') }, { subject: '*.tar.gz' },
    { bytes: { sha256: 'b'.repeat(64) + '\n' } }, { bundle: '../other' }]) {
    assert.throws(() => actionInputs({ ...slot, ...change }, '/private'));
  }
});

test('inventory uses detached default provenance only', () => {
  const inventory = { ...slot, subject: 'armorer-release-inventory.json', predicate_asset: null,
    predicate: 'https://slsa.dev/provenance/v1', bundle: 'armorer-release-inventory.provenance.sigstore.json' };
  assert.deepEqual(Object.keys(actionInputs(inventory, '/private')).filter(k => /SBOM|PREDICATE/.test(k)), []);
  assert.throws(() => actionInputs({ ...inventory, predicate_asset: key + '.cdx.json' }, '/private'));
});

test('wrong reader, unknown protection, replayed writer and swapped provider archive all fail independently', () => {
  const producer = { environment_configuration: { state: 'configured' }, native_job: { job_id: '9', check_run_id: '15' } };
  const writers = Array.from({ length: 4 }, (_, i) => ({ id: String(i + 1), job_id: String(i + 100),
    name: `handoff-${i}`, size: '37', digest: 'sha256:' + String(i).repeat(64),
    window: { started_at: 100, finished_at: 110 } }));
  const snapshot = { reader: { id: '9', check_id: '15' }, artifacts: writers.map(({ job_id, ...artifact }) =>
    ({ artifact, writer: { id: job_id, started_at: new Date(100000).toISOString(),
      completed_at: new Date(110000).toISOString() } })) };
  checkJoin(producer, snapshot, writers);
  for (const field of ['id', 'check_id']) {
    assert.throws(() => checkJoin(producer, { ...snapshot, reader: { ...snapshot.reader, [field]: '2' } }, writers));
  }
  for (const field of ['digest', 'size', 'job_id', 'id']) {
    const changed = structuredClone(writers);
    changed[0][field] = '47';
    assert.throws(() => checkJoin(producer, snapshot, changed));
  }
  for (const change of [{ started_at: 99 }, { finished_at: 111 }, { started_at: 110, finished_at: 104 }]) {
    const changed = structuredClone(writers);
    Object.assign(changed[3].window, change);
    assert.throws(() => checkJoin(producer, snapshot, changed));
  }
  producer.environment_configuration.state = 'unknown';
  assert.throws(() => checkJoin(producer, snapshot, writers));
});
