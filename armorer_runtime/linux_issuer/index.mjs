/** Runner artifact scope is available to JavaScript actions, not ordinary script steps. */
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

const env = { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' };
for (const key of ['GITHUB_ACTIONS', 'GITHUB_JOB', 'GITHUB_EVENT_NAME', 'GITHUB_EVENT_PATH', 'GITHUB_SERVER_URL',
  'GITHUB_REPOSITORY', 'GITHUB_REPOSITORY_ID', 'GITHUB_REF', 'GITHUB_REF_PROTECTED', 'GITHUB_SHA',
  'GITHUB_WORKFLOW_REF', 'GITHUB_WORKFLOW_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'RUNNER_TEMP',
  'ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_RESULTS_URL', 'ACTIONS_RUNTIME_TOKEN',
  'ARMORER_WORKFLOW_READ_TOKEN', 'ARMORER_WORKFLOW_SHA', 'ARMORER_TRUST_ARTIFACT_ID', 'ARMORER_LINUX_APPROVAL_SHA256']) {
  const value = process.env[key];
  if (!value || value.length > 16384 || /[\x00-\x1f\x7f]/.test(value)) throw new Error('Linux issuer input unavailable');
  env[key] = value;
}
if (env.GITHUB_REPOSITORY !== 'brianluby/armorer' || env.GITHUB_REPOSITORY_ID !== '1398918200' ||
    env.GITHUB_EVENT_NAME !== 'workflow_dispatch' || env.GITHUB_REF_PROTECTED !== 'true' ||
    env.GITHUB_REF !== 'refs/heads/main' || env.GITHUB_RUN_ATTEMPT !== '1' || env.GITHUB_JOB !== 'attest' ||
    env.GITHUB_WORKFLOW_REF !== 'brianluby/armorer/.github/workflows/armorer-linux-rehearsal.yml@refs/heads/main' ||
    env.GITHUB_WORKFLOW_SHA !== env.GITHUB_SHA || !/^[a-f0-9]{40}$/.test(env.ARMORER_WORKFLOW_SHA)) {
  throw new Error('Unsupported Linux issuer context');
}
env.TMPDIR = env.RUNNER_TEMP + '/armorer-linux';
const root = join(process.env.GITHUB_WORKSPACE, 'runtime-source');
const code = 'import sys; sys.path.insert(0,sys.argv.pop()); from armorer_runtime.linux_issuer_v1 import main; main()';
const result = spawnSync('/usr/bin/python3', ['-IB', '-c', code, root], {
  env, cwd: root, stdio: 'ignore', timeout: 2700000, killSignal: 'SIGKILL'
});
if (result.status !== 0) throw new Error('Protected Linux issuer rejected the attempt');
