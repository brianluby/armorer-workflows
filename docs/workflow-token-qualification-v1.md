# Native workflow-token qualification v1

Status: implemented for review. This development qualification exercises the
fixed GitHub GET adapter using the actual ephemeral Actions-read token on Linux
x86, Linux ARM and macOS ARM. It requests no signing, attestation, environment,
publication, repository administration or other write permission.

The new `transport-evidence` jobs wait for all three native policy qualification
jobs to finish. They independently obtain this repository, head, branch, event,
run and attempt from their GitHub job context. The independently read development
workflow ID is fixed in the reviewed helper. PR source qualification requires
both latest and explicit attempt views. The downstream archive check selects a
complete three-artifact set, reads individual records and compares downloaded
whole archive sizes/hashes. It rechecks current and producing attempts, listing
and freshness after downloading. Archives remain private and inert and disappear
when the check exits.
They are not decoded or executed here, and their metadata cannot authenticate the
job that wrote them.

## Source readiness diagnostics

Hosted qualification observed `queued` while fast Linux readers were already
running. Source and controller qualification each start their own source
preflight. Every poll checks the latest run and the explicit attempt against
independent job context. A matching pending view on either side can delay
qualification, never authorize it. Both views must be active or successful with
the same fresh start. Source preflight expires after 120 seconds or at the
native stage deadline, whichever comes first. The separate downstream artifact
preflight waits up to 180 seconds for the explicit attempt. No archive download
occurs while pending. Subsequent strict rereads still apply.

Read `source-provider-preflight` JSON lines in the relevant job **and step**.
The first pair, status changes and final outcome are logged, not a heartbeat.

| Field | Meaning |
| --- | --- |
| `state` | `source-provider-preflight` |
| `run_id`, `run_attempt` | Expected numeric identities, not values copied from a reply |
| `observed_at` | Reader's UTC Unix time in whole seconds at logging |
| `elapsed_ms` | Monotonic milliseconds since this preflight began |
| `latest_status`, `attempt_status` | `queued`, `pending`, `requested`, `waiting`, `in_progress`, `completed`, `unsupported` for an unknown status, or `unavailable` for a missing read |
| `outcome` | `waiting`, `ready`, `rejected` or `expired` |

A rejection or expiry mid-poll can have only one side. Expiry between polls
retains the last pair; the expiry timestamp is not a new provider read. A
`completed` status alone says nothing about success. Use the last outcome: an
expiry or rejection during log delivery overrides a ready pair. Diagnostics
never include provider bodies, arbitrary strings or credentials.

For post-run comparison, select the same repository, `run_id` and `run_attempt`
in the existing Actions job records. Match the emitting `transport-evidence`
job and its matrix platform (`ubuntu-24.04`, `ubuntu-24.04-arm` or `macos-15`)
to its step log. Compare `observed_at` in UTC with each sibling's `started_at`
and `completed_at`, keeping job ID and platform separate. Use `elapsed_ms` only
within that preflight. Count actual assignments only where the job record shows
a runner ID, runner name and start; a requested label, queue time or cancellation
is not proof of assignment. Mark missing evidence unknown, not a zero wait.
Use the [attempt-specific jobs list](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt),
not the latest attempt's jobs. Compare the first ready pair with the last
sibling start. The last logged waiting transition can precede many identical
polls; it is not necessarily the last pending read. A late or absent assignment
can explain timing correlations but does not establish provider semantics. The two
GETs are sequential, not atomic. This diagnostic needs no additional source
routes, permissions or credentials.

## Native transport isolation

The installer selects only the existing independently qualified GitHub CLI
2.102.0 native distributions. Archive sizes/hashes are checked before bounded
tar/ZIP decoding; paths, member types/counts and expansion are checked before
writing one exact native executable. Its size/hash is checked before it receives
executable permissions and again before every API read. URLs, archive pins and
native pins cannot come from a caller's configuration. The installer excludes
ambient HTTP proxy and authentication configuration. Pin receipts identify the
previously qualified upstream source and checksum manifest; they do not claim
upstream signature authentication or production catalog acceptance.

The existing adapter starts the CLI in a fresh private working directory with a
fresh home/configuration/cache, fixed host/API version/GET routes, bounded streams
and timeouts, closed stdin and discarded diagnostic text. The token is supplied
only in that child process's environment. Native qualification deliberately sets
unrelated ambient debug/token/proxy values; the sterile child environment excludes
them. Existing real-process boundary tests verify this exclusion. Each native job
also exercises an invalid token and altered CLI bytes: both must reject, and the
altered executable must never run.

Credential-free receipts appear in the job log and step summary. No new artifacts
are uploaded by these jobs: otherwise one qualification job could change the
complete artifact set while another is rereading it. Operator-mode local archive
or API checks remain distinct from these actual workflow-token jobs. Fork PRs do
not qualify this same-repository token contract; the qualification jobs are
explicitly skipped for them.

For this development archive check only, a partial rerun can reuse the newest
complete three-runner set from an earlier attempt of the same run. Its producing
attempt must be `in_progress` with no conclusion or `completed` with `success`,
and must have started no more than 3,600 seconds ago. These checks apply before
and after download. The upload window starts at the producing attempt, not the
rerun. A failed, cancelled or stale producer disqualifies the set even if the
archives have not expired. The check never mixes attempts or falls back to an
older complete set. A fresh current attempt cannot make an earlier set eligible.

Run the full workflow to produce new evidence after a failed attempt. Reuse
here does not replace the current source preflight, qualify current-attempt
uploader mappings or change the [provider transport contract](provider-transport-v1.md).

This checkpoint qualifies native delivery and token-mode GET transport only.
`producer_job_authenticated`, `policy_snapshot_authenticated`,
`cryptographic_release_authenticated`, `production_catalog_accepted` and
`signing_authorized` remain false. Independent source ancestry, authenticated
producer evidence, accepted catalog/root, exact release trigger/ref/actor and
approval checks, protected finalization and all publication/pilot acceptance
gates remain required.

GitHub documents token permission minimization and the Actions-read artifact API
in its [workflow token guide](https://docs.github.com/en/actions/tutorials/authenticate-with-github_token)
and [artifact REST API](https://docs.github.com/en/rest/actions/artifacts?apiVersion=2022-11-28).
