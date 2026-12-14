# Batch 2 implementation and project review

Status recorded 15 December 2026, Asia/Singapore. PhishKeen now has an integrated
local application, disposable-worker execution and durable report workflow.
It remains a MIME inspection foundation with an explicitly unqualified release
profile. It does not yet establish phishing detection accuracy or v1.0 readiness.

## Implemented functionality

The approved topology is implemented: browser-facing ingress, FastAPI application,
fresh rootless analysis worker per run, and a dedicated trusted host controller.
Only the controller can access Docker. HTTP and analysis traffic use separate
Linux Unix-socket volumes; the private controller plane has its own socket and
credential boundary. Application requests cannot choose Docker images, commands,
mounts, environment or resource arguments.

The application supports pairing, session revocation, bounded `.eml` upload,
queueing, cancellation, MIME inventory, evidence relationships, qualitative
coverage, immutable report export, saved history, settings and diagnostics.
Reanalysis uses a retained original and creates a new run. Email-derived content
is escaped text; remote resources and active email HTML are never loaded.
Unsupported analyzers do not return fabricated successful findings.

The original-byte SHA-256, byte length, parser version, image identity and effective
limits are frozen into the run. A selected inventory can complete while the
assessment remains `undetermined`. No numeric risk score, confidence percentage,
sender-authenticity claim or safety verdict is inferred from MIME completion.

The application owns identifiers, evidence admission, persistence and assessments.
Actual worker IPC implements HMAC authentication, trusted generation registration,
leases, strict sequence/scope validation, finite frames and deadlines, input hash
verification, bounded object transfer, received/accepted/committed acknowledgments,
cancellation and shutdown. It uses JSON and explicit binary framing.

## Demonstrated workflows and evidence

All investigations used harmless synthetic fixtures. No private research mailbox,
raw user email or ML artifact was loaded for application qualification. Each JSON
report identifies its tested image; earlier results are evidence for that image,
not an assertion that every later image was rerun through every test.

| Evidence | Demonstrated result |
|---|---|
| [Container workflow](reports/batch2/container-workflow.json) | Complete and malformed/partial upload-to-report workflows; exact input identity; save; worker removal; temporary original cleanup; SQLite integrity |
| [Windows browser](reports/batch2/windows-browser-workflow.json) | Native Windows Chrome 158.0.8127.109 with sandbox enabled; pairing, upload, report, save/history, inert script text, zero external page requests; saved pre-restart snapshot unchanged |
| [Backup/restore](reports/batch2/container-backup-restore.json) | Encrypted archive, seven retained objects verified, three snapshots, SQLite integrity OK, zero foreign-key errors; new restore volume verified without activation; old installation retained |
| [Fault qualification](reports/batch2/fault-qualification-final.json) | Eleven actual container/process/HTTP scenarios passed |
| [Authentication/preservation](reports/batch2/authentication-retention-final.json) | Eight checks passed: wrong controller key, nonce replay, arbitrary image field and unregistered worker rejected; normal workflow, frozen preservation, preserved-source reanalysis and disabled unset preservation verified |
| [Completion regression](reports/batch2/completion-regression-checks.json) | 252 tests passed on the final source; no source syntax errors or locked dependency mismatches; the earlier [regression record](reports/batch2/final-regression-checks.json) is preserved |

The eleven fault scenarios cover bounded concurrency, queued cancellation,
analysis cancellation, upload cancellation, incomplete HTTP rejection, worker
SIGKILL producing an interrupted report, absolute analysis deadline, application
SIGKILL/restart recovery, controller restart/orphan removal, old-session rejection
and preservation of the previously saved snapshot SHA.

Initial unsuccessful checks remain in
[fault-qualification-initial.json](reports/batch2/fault-qualification-initial.json)
and [authentication-retention-initial.json](reports/batch2/authentication-retention-initial.json).
Pausing the entire worker originally tested the shorter IPC idle deadline; the
correct analysis-limit test pauses only its parser child while the broker keeps
heartbeating. The first preservation check reached the unchanged 15-second
analysis budget on a multipart fixture and correctly returned partial coverage.
The subsequent policy-specific check uses a smaller message; the ordinary
multipart workflow remains a separate check. These initial results are not passes.
The intermediate [authentication/preservation attempt](reports/batch2/authentication-retention-qualification.json)
passed preservation but failed reanalysis before worker dispatch. Its precise
cause was not recovered from the then-generic diagnostic. Stable contract/timeout
diagnostic categories are now retained without exception strings or credentials.
The subsequent full run passed reanalysis on image `ea3172d3c64a`; that pass does
not establish that intermittent startup failures have been eliminated.

## Regression results by suite

Measured with WSL Ubuntu Python 3.14.4 and the exact application lock. Each suite
runs in a separate interpreter through `tools/test_all.py`; the runner also parses
source and checks installed versions. No Docker daemon is required for these
component tests. Actual-container results above are separate evidence.

| Suite | Tests | Result | Wall seconds |
|---|---:|---|---:|
| Historical Day 1 architecture unit tests | 13 | PASS | 1.684 |
| Research/metadata tooling | 12 | PASS | 1.342 |
| Application, storage, backup and CLI | 21 | PASS | 51.885 |
| API/IPC/lifecycle/evidence contracts | 73 | PASS | 12.451 |
| Input foundation | 44 | PASS | 3.819 |
| Parser, descriptors, supervisor and integration | 74 | PASS | 18.952 |
| Runtime framing, controller policy and full socket session | 15 | PASS | 11.968 |
| Total | 252 | PASS | 102.101 |

Tests include actual SQLite/filesystem transactions, subprocess SIGKILL before and
after report commit, authenticated Unix transport, replay/tamper/scope rejection,
exact terminal replay, wrong backup password, corrupted archive, missing/corrupt
objects and recoverable deletion. Synthetic component tests do not measure
real-world detection performance.

The pinned GitHub Actions workflow runs component regression and source audit on
Linux Python 3.13 and 3.14 with read-only repository permissions. Both jobs passed
for checkpoint `b6670a7` in
[run 49304676997](https://github.com/imammalik1234-ops/phishkeen/actions/runs/49304676997).
The final checkpoint triggers a separate CI run; check its status independently.

## Effective runtime controls

Actual app and worker probes observed UID 10001/10002, zero effective capabilities,
no-new-privileges, active seccomp and read-only root writes rejected with EROFS.
IPv4 TCP/UDP and IPv6 TCP/UDP socket creation each failed with EPERM; AF_UNIX
worked. `network=none` is combined with the AF_UNIX-only seccomp profile.

Cgroups reported 512 MiB memory, zero swap, 32 PIDs and 0.5 CPU. Worker mounts did
not expose state, HTTP or controller directories. Docker sockets were absent.
Only ingress published a port, bound explicitly to host `127.0.0.1:18766`.
Scratch is a bounded 16 MiB tmpfs. Disk-I/O throttling remains unavailable.

Worker image identity and fixed controls are inspected before private stdin
provisioning. Each generation receives fresh credentials; parser children inherit
neither keys nor the broker channel. The controller authenticates a fixed-shape
request with a fresh nonce, installation identity, HMAC and exact local peer UID.
It bounds lifetime, verifies removal and reconciles only its own labelled workers.

The controller, host account, rootless daemon, kernel, image/dependency supply
chain and private configuration are trusted. Controller compromise grants control
over the rootless daemon and assets accessible to that account. Rootless operation
does not eliminate host compromise or supply-chain risk.

Loopback HTTP is an explicit development policy. Cookies are HttpOnly, host-only
and SameSite Strict, without Secure on HTTP and without a misleading `__Host-`
prefix. Pairing, Host/Origin checks, Fetch Metadata, CSRF, no CORS, strict framing,
security headers and CSP guard the browser boundary. Privileged local interception
is outside this trust boundary. Remote service requires a separately reviewed
HTTPS/authentication design.

## Persistence, retention and interruption recovery

Private Linux storage uses a lifetime exclusive ownership lock, mode 0600 objects,
descriptor-relative no-follow access, exclusive staging/finalization, file/directory
fsync and app-assigned UUID paths. SQLite uses foreign keys, DELETE journals,
synchronous EXTRA, secure deletion and serialized writers. Schema 1.0.0 initializes
transactionally; unknown format versions fail closed. An idempotent internal
upgrade backfills frozen preservation deadlines for existing retained objects.

Objects finalize before the transaction that commits graph, findings, coverage,
snapshot and terminal outcome. Committed ACK follows that durable transaction.
Startup reconciles incomplete runs and staging/unreferenced files, retries deletion
tasks and updates missing/corrupt live objects without rewriting old snapshots.
Periodic cleanup excludes active finalization. Failure coverage refers to durable
diagnostic rows. Container worker loss becomes interrupted; limit expiry becomes
partial with an explicit limit reason.

Originals are temporary by default. Preservation requires both an explicit request
and a configured finite duration, frozen at investigation creation. Later settings
changes apply to future investigations. Reanalysis cannot extend expired original
retention. Unsaved reports expire after one day; saved reports default to thirty
configurable days. Saving a report does not silently preserve original email.

Backup uses exclusive stopped ownership, SQLite's Backup API, verified retained
objects and AES-256-GCM with Scrypt-derived keys, fresh salt/nonce and exclusive
fsynced publication. Credentials, sessions and temporary objects are excluded.
Restore checks authentication, hashes, database integrity/foreign keys and object
catalog in a new volume, then applies current deletion tombstones and expiry.
It never overwrites or automatically activates the existing installation.
The archive cap is 256 MiB with at most 1024 retained objects.

## Performance observations

Container API measurements use monotonic wall time from investigation creation
through upload, worker provisioning, polling and report retrieval: 11.765 seconds
for the complete fixture and 7.406 seconds for the malformed partial fixture.
Native Windows Chrome measured 16.874 seconds from clicking Start through the
report page. The final authentication check's ordinary multipart workflow took
25.937 seconds including provisioning. These are individual development observations with different fixtures
and boundaries, not throughput, percentiles or a service-level guarantee.

One later multipart preservation fixture hit the 15-second analysis/transfer
budget under the fixed 0.5 CPU quota. The application returned a truthful partial
result. Repeated latency distribution, maximum-size inputs, host contention and
resource-pressure profiling remain required before release. Limits were not raised
to turn a failed qualification into a pass.

The build tool now copies an explicit source allowlist into private Linux `/tmp`
instead of sending the whole NTFS checkout. This excludes datasets/state and avoids
the previously observed approximately 55-second context scan; a cached incremental
build observed approximately seven seconds. This is not a cold-build benchmark.

## Exact operator commands

Run in WSL Ubuntu from `/mnt/c/Users/imamm/Documents/GitHub/PhishKeen` with the
existing rootless Docker daemon available. Initial prerequisites and the pinned
base-image command are in [operations.md](docs/implementation/operations.md).

```sh
python3 -m venv .venv/app
.venv/app/bin/python -m pip install -r requirements-app.lock
.venv/app/bin/python -B tools/test_all.py
.venv/app/bin/python -B tools/phishkeen.py build
.venv/app/bin/python -B tools/phishkeen.py start
.venv/app/bin/python -B tools/phishkeen.py pair-code
# Open http://127.0.0.1:18766/pair and enter the code privately.
.venv/app/bin/python -B tools/phishkeen.py status
.venv/app/bin/python -B tools/diagnose_runtime.py
.venv/app/bin/python -B tools/phishkeen.py stop
```

Stop preserves named state volumes. After an unexpected shutdown, inspect Git
history/worktree, then stop/start this installation to reconcile state and obtain
a new pairing code. Never use global Docker prune or delete a state volume as a
restart operation. Backup/restore commands and fresh report paths for qualification
are documented in operations.md. Restore activation remains a separate operator
recovery step. Schema initialization runs during normal startup.

## Changed files and engineering decisions

| Paths | Responsibility |
|---|---|
| `phishkeen_app/` | HTTP/API guards, sessions, orchestration, reports, private storage, encrypted backup, escaped views and local assets |
| `phishkeen_runtime/` | Private controller protocol, fixed container policy, broker IPC, worker, ingress and finite initialization/maintenance |
| `phishkeen_contracts/ipc.py`, `phishkeen_input/`, `phishkeen_parser/` | Preserved foundation with bounded input/parser integration and explicit contract fixes |
| `tools/phishkeen.py`, `tools/diagnose_runtime.py`, `tools/runtime_environment.py` | Operator lifecycle, isolated builds and diagnostics |
| `tools/qualify_*.py`, `tests/application/`, `tests/runtime/`, `tools/test_all.py` | Synthetic container/browser/fault/security checks and regression |
| `Dockerfile`, `.dockerignore`, `requirements-app.lock`, `requirements-browser.lock`, `.github/workflows/tests.yml` | Reproducible deployment/dependencies and component CI |
| `docs/architecture/decisions/ADR-004-contract-boundary.md`, `docs/implementation/`, `README.md` | Approved controller decision, trust boundaries, storage and operations |
| `.gitignore`, `AGENTS.md`, `tools/audit_git_checkpoint.py`, `reports/batch2/` | Reviewed checkpoints, artifact exclusion and historical verification evidence |

Git history preserves the original implementation. Existing model binaries remain
local and in old history but are removed from current tracking. Private datasets,
granular research derivatives, runtime state, databases, keys and raw email stay
outside new checkpoints. Source audit scans tracked and nonignored untracked files;
staged blobs are audited again before each explicit-path commit. No history rewrite,
force push or main merge is part of this batch. The one approved unpublished
checkpoint email correction was completed earlier without changing its files.

Key choices were the approved host-controller boundary, one active worker plus one
queued/admitting run, finite fixed limits, plain JSON IPC, SQLite DELETE/EXTRA for
a single writer, immutable snapshot/live-availability separation, encrypted offline
backup, finite original preservation and explicit loopback HTTP policy. No ML
loading, URL visitation, attachment execution or distributed task system was added.

## What remains before a professional release

| Priority | Required work | Present limitation |
|---|---|---|
| P0 | Qualify actual phishing/deception analyzers and their evidence/coverage contracts | Batch 2 inventories MIME only; URL, QR, impersonation and attachment-content inspection remain Batch 3 work |
| P0 | Establish licensed, privacy-reviewed, independent evaluation data and release acceptance criteria | The inspected 883 phishing-source records, with date/identity anomalies, cannot alone establish detection quality or false-positive rates; benign/uncertain and source/time-separated evaluation are required before any ML claim |
| P0 | Complete supported-platform security/recovery gates | Separate-device LAN refusal, manual Windows browser behavior, physical power-loss/storage behavior and restored-installation activation drill remain unproved |
| P0 | Profile ordinary and bounded worst-case latency and repeat startup/reanalysis under the fixed resource limits | A small multipart input reached the analysis deadline and an intermediate reanalysis failed before dispatch; the final check passed, but consistent timing/readiness and a latency/throughput target are unqualified |
| P1 | Independent security review, dependency/image vulnerability review and release artifact provenance | Component/container tests do not replace adversarial review or a maintained vulnerability response process |
| P1 | Professional UI/accessibility qualification | The initial escaped, responsive server-rendered UI is functional; full keyboard/screen-reader/visual redesign and manual Edge/Firefox coverage remain |
| P1 | Operational release packaging and upgrade support | Restore is verified staging only; capacity limits, upgrade/rollback drills, installer/operator support and signing need release work |

The local Linux headless Chromium attempt was blocked by missing `libnspr4.so`;
native Windows Chrome supplied real browser evidence with its sandbox enabled.
Disk-I/O throttling remains unavailable. A Starlette/httpx deprecation warning
does not fail current tests but should be resolved during dependency maintenance.
Host disk encryption, privileged administrator resistance and physical power-loss
durability are not established by SIGKILL tests. Existing data-strategy and
qualification records remain authoritative; this batch does not approve new
dataset acquisition or training.
