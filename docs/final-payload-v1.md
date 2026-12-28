# Final payload assembly v1

This internal, credential-free stage prepares the byte layout consumed by the
strict release verifier. It snapshots and verifies the entire independently
expected v3 handoff set, retains `.crate` source archives without extracting them,
and packages Linux CLI/service binaries as a gzip USTAR archive containing one
declared regular executable. It checks the ELF64 machine header without executing
the binary. Normalized archive headers do not establish reproducible builds.

All expectations come from controller-owned validated source, reviewed catalog
and policy inputs. `ReleaseExpectation` is a structural input type, not a private
authorization proof. There is no public workflow, command, source override,
custom-provenance input, attestation token, Apple credential or release mutation
in the assembly module. The separate [protected Linux rehearsal](#protected-linux-rehearsal)
adds a fixed issuer and a strict consumer, not general release authority.

The build and package workflows must share the reviewed workflow family SHA, and
the package workflow must exactly match the independently expected run workflow.
Mixed pins or a different package/run identity fail before staging, matching the
strict consumer's unchanged workflow-lock semantics.

The bounded private workspace stages at most 64 selections and 4 GiB total,
including retained unsigned snapshots and later metadata/bundles. The assembler
admits complete sets, regular leaves and fixed names only. Source archives remain
opaque. Linux archives set the declared binary name, mode 0755, uid/gid 0, empty
owner names and zero timestamps. Files remain mode 0400 in a mode 0700 directory.
Insufficient space or a required missing, extra, changed or unsupported member
fails the entire assembly. The context manager deletes its workspace on success
or error. Stable filesystem ancestry and no hostile process sharing the OS account
remain required, as with the other snapshot readers.

An unsigned Apple executable blocks the entire set before staging. Libraries
associated with the macOS target remain source archives. The protected Apple
backend must produce and authenticate the required sign/notarize/package chain;
Linux success cannot substitute for that gate.
The separate [unsigned Apple intake](apple-payload-intake-v1.md) first freezes the
whole v3 set and inspects its native ARM64 executable structure. Its success
retains input identities without changing this final-output gate.

## Assembly order

1. Prepare final artifact, exact Cargo SBOM and selected Cargo graph bytes.
2. Attest those subjects and compare the signed SBOM predicate with the retained
   JSON through the qualified signer and strict consumer integration.
3. Retain actual platform reports in the fixed `.diagnostic.json` leaf. Produce
   complete `.build.json` and `.package.json` records from actual observations,
   measured input/output bytes and timestamps. Both evidence records reference
   the diagnostic's actual retained byte identity. This module checks consistency;
   it does not manufacture passing policy or attestation observations.
4. Attest the retained diagnostic and both evidence records.
5. Freeze the complete fixed inventory, including every bundle's exact bytes.
6. Attest the inventory itself last and retain its detached bundle outside the
   inventory asset list, avoiding a self-referential authentication hash.
7. Run the independent complete-release consumer before any later release gate.

The reviewable policy must independently permit the diagnostic supplemental
asset (`"diagnostic": false`, an authenticated reporting asset). The assembler
does not alter policy or add this decision implicitly. Required supplemental
semantic adapters retain the consumer's existing unsupported-capability errors.

`add_bundle` validates one exact subject/digest, the expected predicate type and
the exact SBOM document. Its checks are structural. A matching DSSE payload with
an invalid signature can reach `layout-complete-unverified`; it cannot authenticate
a release. `finish` always reports `cryptographic_release_authenticated`,
`signing_authorized` and `publication_authorized` as false. JSON, this workspace
object and a complete layout cannot reconstruct the private producer proof.

The protected path below still needs accepted independent authorities and a
real hosted positive. Apple finalization and immutable publication remain
separate requirements.

## Offline Linux candidate

`armorer_runtime.linux_release_v1.prepare_linux_candidate` is the internal
credential-free path for one executable on **both** GNU Linux targets. Supply
an independent `ReleaseExpectation`, `CombinedRun`, exact keyed build and
policy directories, source and runtime inputs, policy catalog and project
policy as for `collect_producer_handoffs`. Pass `approved_tools` separately:
per selection, map every reviewed native catalog pin name to `kind`, `version`,
`bytes` and `authentication_record`. Native build and policy tool names use
`name--target`; policy authentication identities cover canonical provider
record JSON including its newline. These inputs must come from the controller,
not the offered records. Exceptions and PR qualification are unsupported.
A tag push or main dispatch is a context check only, not event authentication.

1. Inside the context, `requests()` describes eight initial slots. Use
   `subject_path(name)` for each subject and the indicated SBOM predicate
   asset. Supply one offline bundle per slot, never a multi-subject bundle.
2. Call `accept_payloads(bundles, observations)` with raw bytes keyed by bundle
   name and independent observations keyed by selection. Each observation
   binds `run`, `runner_label`, `runner_image`, all four initial `bundles`
   by byte identity, observed `tools` (including timestamps and age limits)
   and `coverage`. Explicit passed/enforced observations must cover the Cargo
   SBOM, canonical policy envelope and final archive bytes respectively
   for `cargo-sbom`, `dependency-policy` and `platform-attestations`. Do not
   infer a pass from a bundle's shape. Supply only public metadata, never logs,
   tokens or raw scanner output. The independent consumer checks catalog pins,
   required coverage, signer and freshness against its own approved context.
3. Collect the six metadata responses from the next `requests()` round. Pass
   them to `freeze(bundles)` and use its single inventory slot last. `finish`
   takes that detached bundle and returns the private directory and unverified
   receipt. Consume within the context; on rejection discard the whole attempt.

The 26 inventory assets plus two detached files carry no authority by themselves.
The [offline tests](../tests/test_build_linux_release_v1.py) demonstrate the
sequence with deliberately invalid signatures. These tests cannot authorize a
credentialed run.

## Protected Linux rehearsal

[`rust-release-linux-v1.yml`](../.github/workflows/rust-release-linux-v1.yml)
is a no-input reusable workflow, not a dispatch endpoint. It admits only the
first attempt of `workflow_dispatch` on protected `refs/heads/main` from
`brianluby/armorer` (ID `1398918200`), caller
`.github/workflows/armorer-linux-rehearsal.yml`. It never checks out caller
code. The reviewed caller must run `build` (`rust-build-v3.yml`) and `policy`
(`rust-policy-v1.yml`) without write or OIDC permissions, then `linux` calling
this workflow at the **same reviewed full commit**. Only `linux` needs
`actions: read`, `checks: read`, `contents: read`, `id-token: write` and
`attestations: write`. Do not inherit secrets. The `release-signing` environment
is used for review, not Apple credentials. No release, tag, registry, package
or repository-content write is granted. A successful invocation does create
GitHub attestations and public Sigstore transparency records. A later failure
cannot retract an already issued attestation; a partial set is never a release.

The only selections are `armorer-cli--x86_64-unknown-linux-gnu--baseline`
and `armorer-cli--aarch64-unknown-linux-gnu--baseline`: CLI package and binary
`armorer`, Rust 1.95.0, default features, no extra features. No source archive,
Apple build, arbitrary predicate, extra artifact or PR qualification is allowed.
Only the four build/policy artifacts may exist in the run during collection.

### Independent approval before the job starts

A reviewer must independently validate the exact caller and reusable commits,
source tree, approved native-v4 verifier, roots, catalog, policy, tool observations
and run-specific evidence. The protected environment supplies
`ARMORER_TRUST_ARTIFACT_ID` for the separate trust archive and
`ARMORER_LINUX_APPROVAL_SHA256` for its exact `approval.json`. These are not
workflow inputs. Prepare this independent archive **after** measuring both builds
and policy results and **before** admitting the protected job. It must not be an
extra build artifact in this run. The runtime provisioner authenticates the
entire input set including `node`, `intent.json` and
`authentication-record.json`, `runtime.tar`, `cyclonedx`, `trusted_root.json` and
`trusted/armorer-verification-context-v4.json` before use. A serialized proof,
CI success, an unreviewed digest or an independently unverified root is not an
approval. A reviewer must never approve by copying values offered by a builder.

Prepare the two native candidates in an independent protected main dispatch
of Armorer's `runtime-linux.yml`. From an already reviewed workflow checkout,
run `python3 -m armorer_runtime.linux_qualification_v2 --help` for the operator
arguments: the exact qualified `gh` path, original run and workflow IDs,
reviewed source commit, workflow SHA-256, Cargo.lock SHA-256 and byte count,
and a new evidence directory. The tool checks both successful jobs, the
provider ZIPs, both ELF files and the original attempt. Review the resulting
`runtime-distribution-v2.json`, its authentication record and common USTAR
archive independently. The tool does not approve any of these bytes.

The separate GitHub artifact must be named `linux-trust-run-<id>-attempt-1`
for the rehearsal run, stored by a different run on the same main commit.
It contains only regular files: the six top-level inputs above, plus
`trusted/{armorer.toml,armorer.lock,Cargo.lock,catalog.json,verification-policy.json,armorer-verification-context-v4.json}`
and `approval.json`. The latter has exactly `schema_version: 1`, integer
`run_id`, `attempt: 1`, source `commit`, Unix `expires_at`, and `files` mapping
every other relative path to its exact `{sha256,size}` identity. No secret
or credential files belong in this artifact. The independent reviewer must
check both the package and the exact digest in the environment approval.

`intent.json` is bounded to 16 MiB and has exactly these fields:

- `schema_version`: `1`; `subject_mode`: the approved GitHub OIDC `immutable`
  or `legacy` subject format. This does not select a verifier edition.
- `mapping`: the [mapped producer](mapped-producer-context-v1.md) mapping only,
  including exact independent source, workflow ID and name, complete referenced
  workflow list (including nested CI), original and triggering actors, caller
  digest, `job_name: "linux / attest"`, `runner_label: "ubuntu-24.04"`,
  `qualification_only: false` and the exact `release-signing` environment.
  Provider IDs are decimal strings. No check-run ID or OIDC claim is an input.
- `source_inputs`: complete reviewed path-to-`{sha256,size}` map used by the
  [combined collector](combined-handoff-v1.md); `project_policy`: the reviewed
  effective `ci-policy.toml` record, without advisory exceptions.
- `writers`: each of the two selection keys maps to `build_job_id` and
  `policy_job_id` (decimal strings) and the independently observed build
  `runner_image`. Match images to these writer IDs; a runner label alone is not
  an image observation.

The native-v4 context independently fixes the workflow family, every signer,
source and runtime bytes, catalog, selection and exact tool/evidence requirements.
Tool `observed_at` values must be real observations, not approval timestamps.
The two build tools and four policy tools use `name--target` pins and times
inside the corresponding producer window. The entire window must fall within
the live, authenticated uploader job's start and completion. Both retained
Cargo graphs must have exactly their own approved `root_features` before the
first issuance. The `attest` action pin covers the
byte identity of the canonical JSON map from `index.js`, `50.index.js`,
`606.index.js` and `package.json` to each file's `{sha256,size}` in the reviewed
[action distribution](https://github.com/actions/attest/tree/f7c74d28b9d84cb8768d0b8ca14a4bac6ef463e6/dist).
Use sorted keys, no spaces and one trailing newline. Recompute all identities
independently. In particular `platform-attestations` tests the independently
packaged **archive**, not a predicted signature. All four actual initial
bundle identities per selection are bound separately in the diagnostic.

The [environment checks](controller-context-v1.md) must see the exact reviewer
set, self-review prevention, `main` and `v*` policies and explicit admin bypass
disabled. A missing bypass field is **unknown**, not an authorization. The
[review history](https://docs.github.com/en/rest/actions/workflow-runs#get-the-review-history-for-a-workflow-run)
must contain exactly one approval for that environment from a reviewed User
other than either actor, with comment `armorer-linux-v1 sha256:` immediately
followed by the approved lowercase digest. Run history is not attempt-specific;
reruns are rejected. The reviewer must independently confirm effective protected
ref and environment enforcement, immutable runner startup, trust and authority
before approval. If any required account, protection, native API read, pinned
bridge, artifact or authority is unavailable, **do not enable this workflow**.
No such live approval or successful signed rehearsal is asserted here.

### Issuance and handoff

The pinned runner bridge forwards only required platform variables to isolated
Python. The [issuer](../armorer_runtime/linux_issuer_v1.py) joins both combined
handoffs to private uploader proofs and the [mapped OIDC proof](mapped-producer-context-v1.md)
inside a byte-qualified Node process. It rechecks the approval, native verifier,
subject and proof freshness before each signature. It invokes the pinned
`actions/attest` entry directly so the proofs never need to cross workflow
steps. Only a single local subject name and measured digest are passed; default
provenance comes from the action, and the two SBOM requests use the matching
complete `.cdx.json` document. There is no custom provenance input.

The bridge supervises one owned process group for Python, the issuer worker and
its signing children. It forwards cancellation and kills surviving group members
on supervisor exit. Allow for repeated live reads: each round requires at least
one fresh mapped-producer and writer join, and slower rounds can require more.
At roughly 180 REST reads per join, six joins alone can exceed the standard
[GitHub Actions token budget](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#primary-rate-limit-for-github_token-in-github-actions)
of 1,000 requests per repository per hour. The actual budget and latency need
hosted qualification. Exhaustion or stale proofs stop the run, never authorize
reusing expired observations or switching credentials.

The independent native verifier must accept all eight initial bundles before
the six evidence subjects are exposed, then all six evidence bundles before
the inventory is frozen. The detached inventory provenance is last. Only after
full `verify-release` succeeds does the job retain the flat 28-file candidate as
`linux-release-run-<run-id>-attempt-1` for seven days. Downstream readers must
verify it again against their own approved context; artifact storage and this
workflow grant no publication authority.

## Validation

Failure-oriented tests exercise complete sets, cross-run/source/input changes,
ELF machine/script substitutions, unexecuted library archives, retained reports,
actual measured byte chains, exact SBOM predicate matching, bundle substitutions,
missing/extra assets, inventory ordering, conflicting retries, mutation, cleanup
and resource bounds. Their platform records and signatures are deliberately
synthetic; they are not cryptographic qualification.

The native qualification composes the unchanged real v3 Cargo fixtures with this
stage and independently compares final archive members with actual compiler
outputs. Linux qualifies CLI feature cases, service and library bytes. macOS
qualifies the actual library archive and records each executable as blocked by
the required Apple backend. All source/run/catalog contexts in these fixtures
remain explicitly synthetic. No live OIDC, Apple or publication operation occurs.

Schema fixtures are exact copies from the merged Armorer trust-contract commit;
their source hashes and Git blob identities are in the fixture receipt. The
original schemas, handoff versions, producer proof adapters and historical
receipts remain unchanged.
