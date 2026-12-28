# Release controller v1

**Blocked for hosting.** `.github/workflows/rust-release-controller-v1.yml`
is a reusable `workflow_call` with **no inputs or secrets**. It is not a
release caller, a rehearsal adapter, an approval, or evidence of live
qualification. No production pins or reviewer keys ship here. A consumer must
pin the exact reviewed controller commit. Its own caller and the controller
repository need protected independent review and enforced checks.

## Intake before privileges

A GitHub-hosted Ubuntu 24.04 x64 read-only job rejects anything except an
unforced, protected, non-fork stable `vMAJOR.MINOR.PATCH` tag creation push.
Only attempt 1 is supported: run-level review history cannot qualify reruns.
The job checks the executing reusable workflow repository, file and full
SHA ref before checking out only that revision. It does not build or check
out caller code. The platform interpreter and fixed startup boundary remain
host assumptions; see [producer startup](producer-startup-v1.md).

The approved controller tree must provide `pins/release-controller-v1.json`.
This is **not** a file to supply via an artifact, variable, or workflow input.
The required fields are:

- `repository`, integer `repository_id`, `owner_id`, `caller_id` (workflow
  ID) and `caller_path`. The caller's digest is signed later because the
  caller itself must contain the full controller commit.
- `workflows`: object mapping every other reusable `.github/workflows/*.yml`
  path on `brianluby/armorer-workflows` to its exact 40-character commit. The
  controller adds its own executing commit. No mutable reference is accepted.
- `actor_ids`, `publisher_ids`: nonempty arrays of approved numeric IDs;
  `reviewers`: object mapping 1–6 canonical decimal user IDs to distinct
  base64 OpenSSH Ed25519 public keys (key blob only). Reviewers must be
  independent of both run actors and publishers. No group keys or bots.
- `environment_id`, `environment_node_id`, `wait_minutes` for the pre-existing
  `release-publish` environment; `required_checks`: nonempty unique exact
  required GitHub deployment status contexts. Enforce app identity separately
  in repository rules. Never use the controller's own pending check.
- `armorer`, `cyclonedx`, `ssh_keygen`: independently reviewed native Linux
  executable byte identities. Every byte identity here means an object with
  positive integer `size` and lowercase `sha256`. `gh` uses the existing
  native 2.102.0 x64 executable pin in `transport_v1`; delivery pins do not
  replace approval of the release catalog and upstream authentication.

This controller is not a producer. The only Linux issuer in this revision
accepts main dispatches, never production tag pushes. A separate qualified
tag producer and staging-package authority must exist in that same push run
before the controller is usable; do not reuse rehearsal artifacts or enable a
production caller to work around that restriction.

Two same-run artifacts are fetched by fixed names into separate runner-temp
directories. Downloads are untrusted transport, never authority:

1. `linux-release-run-{run_id}-attempt-1`: the complete flat authenticated
   Linux [final payload](final-payload-v1.md), including detached inventory
   and all required bundles. A main-dispatch rehearsal cannot be promoted.
2. `controller-package-run-{run_id}-attempt-1`: regular leaves `armorer`,
   `gh`, `cyclonedx`, `trusted-root.jsonl`, `release-attestation-root.jsonl`,
   `publication-policy.json`, `stage.json`, `stage.sig` and `trusted-inputs/`
   containing `armorer-verification-context-v4.json`, `catalog.json`,
   `verification-policy.json`, `armorer.toml`, `armorer.lock`, `Cargo.lock`.
   No additional files, libraries, credentials, state or publish approval.

The independent reviewer signs the **exact bytes** of `stage.json` with
OpenSSH namespace `armorer-controller-v1-stage`; `stage.sig` is the detached
signature. The JSON object contains exactly:

- `reviewer_id`: approved numeric individual ID;
- `caller_sha256`: independently reviewed lowercase SHA-256 of the exact
  caller workflow bytes at the source commit;
- `files`: four relative names mapped to approved byte identities: both
  roots, the publication policy and `trusted-inputs/armorer-verification-context-v4.json`;
- `approval`: a UTF-8 JSON **string** containing the exact native
  `PublicationApproval` bytes. Use schema 1, kind `stage-draft`, the independently
  reviewed native `publication plan` byte identity, `approver_id` matching
  the signer, integer Unix `approved_at` and `expires_at` at most 24 hours
  apart, `release_id: null`, `served_bytes: null`.

The fixed `/usr/bin/ssh-keygen` is byte-qualified before verification.
The package tools are checked before execution and rechecked before use.
Credential-free native `publication plan` with `native-v4` authenticates the
release files, context and policy. The plan must match the exact active run,
attempt, source, tag and approval. The context must select the reviewed
caller and push; the expiring policy must independently pin the executing
controller, repository, owner, identities, environment and a **different**
release-attestation root. The source observer checks caller blob, actor
permissions, workflow pins, tag resolution and ancestry under `main`.
The exact environment must disallow self-review and admin bypass, and match
reviewers, timer, `branch:main` and `tag:v*` restrictions. Missing data blocks.

## Protected job and deployment

Only the second job has `contents: write`, `deployments: write`, `actions: read`.
It independently repeats intake and compares the read-only plan/stage digest
binding. No OIDC, Apple, administration or inherited secret grant. The
repository-wide concurrency group is `armorer-release-controller`, with
`cancel-in-progress: false`; it is not a durable queue. The environment uses
[`deployment: false`](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/control-deployments)
to keep built-in required reviewers without creating a competing automatic
deployment. Qualify this on the actual plan with the actual branch/tag rules,
review history and concurrency behavior before adoption. Exactly one independent
approval for the pinned `release-publish` name and ID is required. Separate
signing reviews do not count. Conflicting names or IDs, duplicate decisions,
combined-environment reviews and self-review block publication.

Native `publication inspect` uses only the fixed observer home. A zero exit
status alone does not qualify. Before deployment the nine independent gates
must be `enforced`; only the two deployment-dependent gates must be `unknown`.
The controller deliberately blocks creation with 99 retained deployment rows:
it must prove complete history including its own new row within the native
reader's current single-page bound. Do not delete evidence to regain capacity.
Require a separately qualified pagination and provider quota plan before that
limit, and stop earlier if freshness or observation budgets are exhausted.
A bounded complete listing must show no active or unobservable deployment
and no previous binding for this run. The controller posts the exact commit,
`auto_merge: false`, reviewed nonempty `required_contexts` and payload
`armorer_run_id`, `armorer_run_attempt`, `armorer_source_commit`. It validates
the returned bot, identity and status, and checks that the exact deployment
is the sole active one. Status updates use `auto_inactive: false`. Rechecks
require all eleven gates enforced, fresh within policy (at most 300 seconds),
unchanged source, actors, controls, reviewer and exclusive deployment.
Stage and publish both receive `--deployment-id` for the acquired lease and
`--observer-home` for native preflight reads. The native adapter still
rechecks before its writes. Only validated owned
IDs are marked inactive on exit. There is no atomic provider compare-and-swap:
a crash, conflicting deployment, lost response or failed cleanup requires
independent reconciliation, never an automatic second POST or rerun.

## Independent post-stage review

Two protected facilities are mandatory **outside** any checkout or artifact.
They must be pre-provisioned on an independently qualified GitHub-hosted
runner, real directories owned by the controller account, mode 0700 with
stable protected ancestry. The workflow neither creates them nor falls back
to ephemeral storage, self-hosted runners or caller-selected paths:

- `/var/lib/armorer-release/observer`: isolated existing read-only native
  GitHub client home for `inspect`. Do not install an owner write credential
  here. Missing authenticated observation, hidden ruleset bypass data or
  denied immutable-release access blocks deployment. Qualify this same
  observer for the repeated native checks during stage and publish, including
  sufficient read request capacity. Keep it separate from the writer. Do not
  grant administration write, pass observer credentials through the job or
  replace fresh reads with a saved snapshot.
- `/var/lib/armorer-release/state`: durable native lock and journal plus a
  protected review exchange. An independent broker must make **only** the
  new review request available to the reviewer and deliver a signed response;
  the reviewer must not have journal or executable write access.

Only after native stage succeeds and the `draft-verified` journal agrees on
plan, stage approval, release ID, served receipt and uploaded assets, the
controller writes `{run_id}-1/request.json` under state. This contains a new
random `challenge`, `staged_at`, `repository_id`, `run_id`, `attempt`,
`source_commit`, `plan`, actual `release_id` and `served_bytes`. Independently
review the exact draft, then supply `publish.json` and finally `publish.sig`
(atomically, within 15 minutes) in the same exchange. The signed envelope
contains only `reviewer_id`, `request` (the exact request object) and
`approval` (exact native JSON string as above, now `publish-draft`, with the
same plan, actual release ID and receipt and approval strictly after staging).
Each source and environment recheck starts a fresh bounded transport; neither
staging nor human review consumes the next observation's time allowance. The
15-minute review deadline and 60-minute job deadline do not reset.
Use namespace `armorer-controller-v1-publish`. A prior signature, wrong
challenge, stale receipt, actor approval, changed journal, expired review or
failed observation blocks publication. The controller never signs a response.
An interrupted or ambiguous operation retains private state for manual
reconciliation and native read-only recovery. No automatic publish retry.

## Remaining hosting prerequisites

No immutable controller revision, pin set, producer/caller pair, reviewer key
or approval is established by this implementation. The trusted package
producer, independent release-mode consumer and broker, durable storage,
least-privilege observer integration and access qualification, protected
source/tag rules, exact required checks, immutable releases, environment
configuration and independent reviewer must all be available before use.
No production settings or live deployment have been exercised. Offline
`tests/tests_controller_deployment_v1.py` and `tests/tests_release_controller_v1.py`
use synthetic observations and give no provider or release assurance.
