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
in this module. Its production integration is still in progress.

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

The producer must still connect qualified run-bound transport and policy reports,
effective source/protection gates, the mapped private OIDC proof, a pinned
attestation action, accepted native runtime/root/catalog inputs and the strict
consumer. Those integrations, genuine own signed positives, protected Apple
finalization and immutable publication remain required outcomes.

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
   SBOM, canonical policy envelope and archive provenance bundle respectively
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
sequence with deliberately invalid signatures. No credentialed workflow uses it.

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
