/** Internal pinned Node worker. Only the isolated Linux producer constructs this private round. */
import { spawnSync } from 'node:child_process';
import { readFileSync, readSync, renameSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { authenticateMappedProducerContext, mappedProducerContextRecord } from './mapped_producer_worker_v1.mjs';
import { observeArtifactWriters, artifactWriterRecord } from './artifact_writer_worker_v1.mjs';

function requireCondition(value) {
  if (!value) throw new Error('Linux issuer denied');
}

/** The fixed worker cannot turn another path, digest list or predicate into a signing request. */
export function actionInputs(slot, subjects) {
  const { subject, bundle, predicate, predicate_asset: sbom, bytes } = slot;
  const match = /^(armorer-cli--(?:x86_64|aarch64)-unknown-linux-gnu--baseline)\.(tar\.gz|cdx\.json|cargo-graph\.json|diagnostic\.json|build\.json|package\.json)$/.exec(subject);
  const inventory = subject === 'armorer-release-inventory.json';
  requireCondition(typeof subject === 'string' && (inventory || match?.[0] === subject) && typeof bytes.sha256 === 'string' &&
    bytes.sha256.length === 64 && /^[a-f0-9]+$/.test(bytes.sha256));
  const inputs = { 'INPUT_SUBJECT-NAME': subject, 'INPUT_SUBJECT-DIGEST': 'sha256:' + bytes.sha256,
    'INPUT_PUSH-TO-REGISTRY': 'false', 'INPUT_CREATE-STORAGE-RECORD': 'false', 'INPUT_SHOW-SUMMARY': 'false' };
  if (sbom !== null) {
    requireCondition(match?.[2] === 'tar.gz' && sbom === match[1] + '.cdx.json' &&
      predicate === 'https://cyclonedx.org/bom' && bundle === subject + '.sbom.sigstore.json');
    inputs['INPUT_SBOM-PATH'] = join(subjects, sbom);
  } else {
    requireCondition(predicate === 'https://slsa.dev/provenance/v1' &&
      bundle === (inventory ? 'armorer-release-inventory' : subject) + '.provenance.sigstore.json');
  }
  return inputs;
}

/** Join live service uploader IDs, pinned archive bytes and mapped producer job in this process only. */
export function checkJoin(producer, snapshot, writers) {
  requireCondition(producer.environment_configuration?.state === 'configured' &&
    producer.native_job.job_id === snapshot.reader.id && producer.native_job.check_run_id === snapshot.reader.check_id &&
    writers.length === 4 && snapshot.artifacts.length === writers.length &&
    new Set(writers.map(w => w.job_id)).size === 4 && new Set(writers.map(w => w.name)).size === 4);
  for (const expected of writers) {
    const record = snapshot.artifacts.find(row => row.artifact.name === expected.name);
    const { started_at, finished_at } = expected.window;
    requireCondition(record && record.writer.id === expected.job_id && record.artifact.id === expected.id &&
      Number.isSafeInteger(started_at) && Number.isSafeInteger(finished_at) && started_at <= finished_at &&
      Date.parse(record.writer.started_at) <= started_at * 1000 && finished_at * 1000 <= Date.parse(record.writer.completed_at) &&
      record.artifact.digest === expected.digest && record.artifact.size === expected.size);
  }
}

// Do not start an irreversible operation that could outlive this approval.
const SIGNING_TIMEOUT = 120000;
export function requireSigningWindow(expiresAt, now) {
  requireCondition(Number.isSafeInteger(expiresAt) && Number.isSafeInteger(expiresAt * 1000) &&
    expiresAt * 1000 > now + SIGNING_TIMEOUT);
}

async function issue() {
  const { producer, writers, slots, subjects, expires_at } = JSON.parse(readFileSync('round.json', 'utf8'));
  const { mapping, oidc } = producer;
  const reader = { repository: oidc.repository, repository_id: oidc.repository_id, run_id: oidc.run_id,
    run_attempt: oidc.run_attempt, head_sha: oidc.source_sha, head_branch: 'main', event: oidc.event,
    workflow_id: mapping.source.workflow_id, workflow_path: oidc.caller_path, workflow_name: mapping.workflow_name,
    reader_job_name: mapping.job_name, reader_runner: mapping.runner_label,
    artifacts: writers.map(({ name, writer_job_name, writer_runner }) => ({ name, writer_job_name, writer_runner })) };
  const env = process.env;
  requireCondition(env.GITHUB_ACTOR === oidc.actor && env.GITHUB_WORKFLOW === mapping.workflow_name &&
    env.GITHUB_JOB === 'attest' && /^[1-9][0-9]*$/.test(env.GITHUB_RUN_NUMBER));
  const token = env.ARMORER_WORKFLOW_READ_TOKEN;
  const runtimeToken = env.ACTIONS_RUNTIME_TOKEN;
  const inputs = slots.map(slot => actionInputs(slot, subjects));
  let mapped, writerProof, previous;
  for (const [index, slot] of slots.entries()) {
    if (!previous || Date.now() - previous.observed_at * 1000 > 20000) {
      env.ARMORER_WORKFLOW_READ_TOKEN = token;
      mapped = await authenticateMappedProducerContext(producer);
      env.ACTIONS_RUNTIME_TOKEN = runtimeToken;
      writerProof = await observeArtifactWriters(reader);
      const fresh = mappedProducerContextRecord(mapped);
      requireCondition(!previous || previous.source_snapshot_sha256 === fresh.source_snapshot_sha256);
      previous = fresh;
    }
    // Independent verifier expiry, review and local byte checks run immediately before each request.
    const reply = Buffer.alloc(1);
    writeSync(1, '?');
    requireCondition(readSync(0, reply, 0, 1, null) === 1 && reply[0] === 33);
    checkJoin(mappedProducerContextRecord(mapped), artifactWriterRecord(writerProof).snapshot, writers);
    requireSigningWindow(expires_at, Date.now());
    const result = spawnSync(process.execPath, ['../dist/index.js'], { timeout: SIGNING_TIMEOUT, killSignal: 'SIGKILL',
      stdio: 'ignore', env: { ...inputs[index], 'INPUT_GITHUB-TOKEN': token,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,
        ACTIONS_ID_TOKEN_REQUEST_URL: env.ACTIONS_ID_TOKEN_REQUEST_URL, GITHUB_SERVER_URL: 'https://github.com',
        GITHUB_REPOSITORY: oidc.repository, GITHUB_EVENT_PATH: env.GITHUB_EVENT_PATH, GITHUB_ACTIONS: 'true',
        GITHUB_API_URL: 'https://api.github.com', GITHUB_GRAPHQL_URL: 'https://api.github.com/graphql',
        GITHUB_WORKSPACE: subjects, GITHUB_RUN_ID: oidc.run_id, GITHUB_RUN_ATTEMPT: oidc.run_attempt,
        GITHUB_REF: oidc.ref, GITHUB_SHA: oidc.source_sha, GITHUB_EVENT_NAME: oidc.event, GITHUB_ACTOR: oidc.actor,
        GITHUB_WORKFLOW: mapping.workflow_name, GITHUB_JOB: env.GITHUB_JOB, GITHUB_ACTION: env.GITHUB_ACTION,
        GITHUB_RUN_NUMBER: env.GITHUB_RUN_NUMBER,
        RUNNER_TEMP: process.cwd(), HOME: process.cwd(), TMPDIR: process.cwd(), PATH: '/usr/bin:/bin' } });
    requireCondition(result.status === 0);
    const paths = readFileSync('created_attestation_paths.txt', 'utf8').trimEnd().split('\n');
    requireCondition(paths.length === index + 1 && paths[index].startsWith(process.cwd() + '/') &&
      /^[a-zA-Z0-9]{6}\/attestation\.json$/.test(paths[index].slice(process.cwd().length + 1)));
    renameSync(paths[index], slot.bundle);
  }
}

if (import.meta.main) {
  try { await issue(); } catch { process.exitCode = 1; }
}
