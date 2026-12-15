# Batch 3 implementation and qualification

Status: implementation and automated development qualification complete,
16 December 2026 (Asia/Singapore); **owner's Batch 3 manual acceptance pending**.
The owner accepted Batch 2 functionally. Batch 4 is not started. This is not a
professional-release qualification or detection-accuracy claim.

## Resumed work

Local and remote `chore/rename-phishkeen` matched
`646e53afe7f50fd9e0df4f0ccc7418c800b5303f` at resume, with a clean tree. The
[historical handoff](BATCH3_SESSION_CHECKPOINT.md) and its failed regression record
remain intact. The runtime failure was reproduced before changing code.

The old complete fixture omitted From. The resumed socket test now distinguishes
a valid-From complete message, a missing-header partial message, malformed MIME
and a suspicious HTML-link message. Every case asserts the exact five-analyzer
coverage plan, scoped evidence, byte verification and durable report outcome.
No assertion was weakened to accept arbitrary terminal states.

Checkpoint `0216800700ef937cde5d254400ce006c0e502fd1`,
`feat(analysis): integrate evidence-linked static assessments and inert views`,
passed [307 regression tests](reports/batch3/integration-regression.json), the
staged audit and both Python versions in
[CI run 49634521375](https://github.com/imammalik1234-ops/phishkeen/actions/runs/49634521375).
Its push and remote SHA were verified.

Checkpoint `5e787b8b565ff1d11aad766a0a3212e24d826acb`,
`test(analysis): qualify engines in containers and native Chrome`, preserves the
313-test aggregate and the container/browser/security/fault evidence below. Its
push and remote SHA matched; both Python versions passed
[CI run 49637370091](https://github.com/imammalik1234-ops/phishkeen/actions/runs/49637370091).
The subsequent closing checkpoint adds reliability/deployment evidence and manual
acceptance instructions without changing the qualified image's application code.

## Implemented behavior

See [static-analysis.md](docs/implementation/static-analysis.md) for engine scope,
limits, transformations, trust and qualitative concern semantics. New runs use
`static-threat-v1`. Known rules connect URL deception, sender-field inconsistency,
QR links and selected attachment indicators to independently hashed materialized
bytes. The application assigns IDs, validates every result and commits the
immutable report. Correlated observations are not added into a score.

The browser escapes decoded text, exposes invisible display controls, limits
previews, keeps binary/raster bytes metadata-only and links findings to evidence
and parents. Historical MIME descriptors and snapshots remain viewable.
Overall detection effectiveness and real-world false-positive rates remain
unqualified; no synthetic fixture establishes accuracy, sender authenticity or
email safety.

## Existing data and deployment

Before deployment, a private offline copy of the stopped installation's state was
created in a new retained volume, verified file-by-file (39 files, 532,314 bytes),
and checked with SQLite integrity OK and zero foreign-key errors. The source
volume was read-only. The first copy attempt lacked permission to read app-owned
files under capability-free root; the subsequent copy used app UID 10001 after
initializing a fresh private destination. The earlier attempt and original state
were retained. Backup paths/metadata remain ignored under `.runtime/`; no private
content or keys entered Git, and the copy was not activated.

The first Batch 3 image is
`sha256:b3bb171570e901c3a8714c261a41194b0c9b767c17fdc92e5084ab6d33d5fc75`.
It runs on the existing installation and state volume. The accepted Batch 2 image
is retained. No Docker API was exposed inside any container; architecture and
existing security boundaries remain unchanged.

## Qualification evidence

| Record | Observed result |
|---|---|
| [Container analysis](reports/batch3/container-analysis-initial.json) | All eight cases passed: benign, suspicious links/identity, rotated QR, executable stub, ZIP indicators, oversized body, malformed transfer and invalid image; three further fresh workers completed |
| [Native Windows Chrome](reports/batch3/windows-analysis-initial.json) | All four UI workflows passed, headed with browser sandbox; findings/parent links, inert text/binary views, saved reports, 375px layout, zero external page requests and unchanged historical snapshot |
| [Effective runtime controls](reports/batch3/runtime-controls-initial.json) | Actual application and disposable worker network/filesystem/capability/cgroup probes, complete/partial workflows, save, cleanup, SQLite integrity and historical snapshot identity passed |
| [Controller and preservation security](reports/batch3/security-initial.json) | Eight checks passed: invalid key, replay, arbitrary image field, unregistered worker, subsequent valid workflow, frozen preservation, preserved-source reanalysis and disabled unset preservation |
| [Crash and deadline faults](reports/batch3/faults-initial.json) | Eleven real container/process/HTTP scenarios passed, including cancellation, worker SIGKILL, analysis deadline, application SIGKILL recovery, orphan reconciliation, old-session rejection and saved-snapshot preservation |
| [Qualification regression](reports/batch3/qualification-regression.json) | All 313 tests passed; zero syntax errors and dependency-lock mismatches |
| [Final regression](reports/batch3/final-regression.json) | All 313 tests passed on the closing sources, including the reliability/demo helpers; zero syntax errors and dependency-lock mismatches |
| [Restart/reanalysis and size limits](reports/batch3/reliability-initial.json) | Three actual restart/reanalysis cycles passed; original immutable snapshot and byte identity preserved; exact 4 MiB input returned explicit partial coverage; oversize headers rejected with 413 before body; workers removed and original settings restored |
| [Deployed source/dependencies](reports/batch3/deployment-verified.json) | All 52 deployed source files and locked dependencies match; both containers run the expected image, logs disabled, app UID 10001, state mode 0700, operator socket 0600, obsolete code file absent, SQLite integrity OK and zero foreign-key errors |

The eight analysis-case end-to-end times were 10.439–20.279 seconds. Three fresh
benign dispatches took 14.863, 13.168 and 14.297 seconds. These include admission,
provisioning and polling and are distinct from the fixed 15-second analysis
budget. They are observations on this host, not throughput, percentiles or a
performance guarantee. Three cycles including app stop/start, session renewal and
preserved-source reanalysis took 29.827, 30.370 and 29.354 seconds. None failed.
This small development sample does not establish behavior under arbitrary host
contention or a release latency/throughput service-level objective.

The expanded component suite includes actual limited-child QR decoding,
non-UTF-8 QR payloads, animated PNG rejection, cumulative object limits and
oversized URL refusal. All 313 aggregate tests passed on these sources.

## Manual acceptance

The qualified image runs on the existing installation at
`http://127.0.0.1:18766/pair`. Restarting preserves state and requires a new browser
session. Open or reload that page, then run in PowerShell:

```powershell
wsl.exe -d Ubuntu --cd /mnt/c/Users/imamm/Documents/GitHub/PhishKeen -- .venv/app/bin/python -B tools/phishkeen.py pair-code
```

Paste only the returned code and select Connect browser. The code is issued at
retrieval, is one-use and expires after ten minutes. Never paste it into Git,
reports or logs. If the page or code expired, reload and retrieve another code.

These saved synthetic examples are available after login:

| Example | Expected result | Saved report |
|---|---|---|
| Benign meeting notes | Completed selected scope, `none_detected`; explicitly no safety claim | [Open benign report](http://127.0.0.1:18766/runs/run_b9dcd200-df30-41a0-acae-11f38a3b6f66/report) |
| Deceptive visible link and sender display address | `elevated`, with exact rules and supporting-evidence links | [Open suspicious report](http://127.0.0.1:18766/runs/run_5b9d3bcd-39d4-41ac-a96c-00af7db5b7f1/report) |
| Rotated PNG QR containing a userinfo/IP URL | `elevated`; trace URL → QR payload → raster → decoded bytes | [Open QR report](http://127.0.0.1:18766/runs/run_9d1f9d65-005c-4971-b485-ead7c9b81554/report) |

To submit them yourself through New investigation, select files from
`C:\Users\imamm\Documents\GitHub\PhishKeen\.runtime\demo-inputs`:
`benign.eml`, `suspicious.eml`, `qr.eml`. They are harmless generated fixtures,
remain ignored by Git and contain no private research emails. Regenerate with
`.venv/app/bin/python -B tools/create_demo_inputs.py` in WSL; existing different
files are never overwritten. Check evidence links, inert previews, explicit
coverage and limitations, save/history and the expected qualitative concerns.

Native Chrome screenshots were inspected and remain local under
`.runtime/batch3-{benign,suspicious,qr,executable}.png`. Screenshots contain synthetic
analysis results, not pairing credentials. They are not committed.

## Final state and changes

The documented runtime failure is resolved. No aggregate, container, controller,
browser or fault check listed above remains failed on the qualified image.
Historical failed evidence from the unfinished checkpoint is preserved. No schema
migration, original snapshot rewrite, model loading, URL visitation, external
enrichment or security-boundary relaxation was introduced.

The source changes are concentrated in `phishkeen_analysis/`, worker/session
admission, report construction and inert UI previews; build allowlists and exact
dependencies include the new package. Tests cover actual Unix transport/SQLite,
limited native QR decoding and adversarial inputs. Qualification helpers under
`tools/qualify_*.py` and redacted evidence under `reports/batch3/` identify each
tested image. The final checkpoint and CI state are reported with the commit SHA.

## Outstanding release gates

The [release qualification ledger](docs/implementation/release-qualification.md)
remains authoritative. Separate-device LAN refusal, physical power-loss/storage
durability, restored-installation activation/upgrade/rollback, independent security
and detection evaluation, supply-chain review and full accessibility/browser
support are not inferred from these checks. Disk-I/O throttling remains unavailable.
No new dataset acquisition, training or ML artifact loading occurred.
