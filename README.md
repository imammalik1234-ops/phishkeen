# PhishKeen

PhishKeen inspects bounded email files offline in disposable Linux workers. It
connects MIME structure, decoded text, URL/domain observations, PNG/JPEG QR
payloads, sender-field consistency and selected attachment indicators to an
application-owned evidence graph and qualitative report. Uploaded content is
never executed, rendered as email HTML or followed to an external URL.

Batch 2 now includes FastAPI handlers, local browser sessions, server-rendered
views, SQLite persistence, encrypted backup/restore and authenticated Unix worker
IPC. The rootless container workflow and native Windows Chrome upload-to-report
workflow have been demonstrated. The current
[pairing lifecycle remediation](reports/batch2/pairing-lifecycle-remediation.md)
replaces stale startup-file credentials with live, on-demand issuance and renewal.
It includes native Windows Chrome acceptance on the existing installation. See the
[Batch 2 implementation report](BATCH2_IMPLEMENTATION_REPORT.md) for evidence,
remaining qualification results and release gates.
The owner has functionally accepted Batch 2. Outstanding professional-release
requirements carry forward in the [release qualification ledger](docs/implementation/release-qualification.md).
Batch 3 adds the [offline static engines and evidence views](docs/implementation/static-analysis.md).
The [Batch 3 report](BATCH3_IMPLEMENTATION_REPORT.md) records image-specific
qualification and remaining work. ZIP member contents, PDF semantics and unknown
formats remain uninspected. No finding count becomes a risk score; absence of
indicators does not establish safety or professional release readiness.

## Development setup

Use Python **3.13 or 3.14** on Linux. The qualified development execution in this
repository uses Ubuntu under WSL. Native Windows can inspect sources, but Linux
descriptor-relative storage and subprocess resource tests intentionally fail closed
there. Docker Desktop and other deployment platforms have not been qualified.

From a Linux/WSL shell in the repository:

```sh
python3 -m venv .venv/app
.venv/app/bin/python -m pip install -r requirements-app.lock
.venv/app/bin/python -B tools/test_all.py
.venv/app/bin/python -B tools/demo_offline.py
```

The application lock pins direct and transitive dependencies. The original
`requirements.txt` remains the historical core lock. No email corpus, model
artifact, browser, Docker daemon, or network access is needed for component tests
after dependencies are installed. Container and browser qualification are separate. The aggregate
runner discovers test directories under `tests/` and `poc/`, runs each in a fresh
interpreter, and rejects empty suites. This includes the original research tests,
Day 1 unit tests, Day 2 contracts, Day 3 input tests, and Batch 1 parser tests.

To retain new verification evidence without replacing historical records:

```sh
.venv/app/bin/python -B tools/test_all.py --report reports/batch2/my-checks.json
.venv/app/bin/python -B tools/demo_offline.py --report reports/batch1/my-demo.json
```

The demo constructs an inert synthetic mixed/alternative email with repeated
headers and attachment metadata. It prints a content-free summary of hashes,
coverage, evidence counts, reference revocation, and scratch cleanup.

## Code and contracts

| Location | Purpose |
|---|---|
| `phishkeen_input/` | Byte admission, hashing, private temporary storage, cancellable Unix-socket reads |
| `phishkeen_parser/` | Versioned descriptors, guarded parser, finite subprocess supervisor, offline evidence adapter |
| `phishkeen_analysis/` | Bounded offline URL, identity, attachment and QR engines, fixed child entry point and closed output admission |
| `phishkeen_contracts/` | Existing API/IPC v1.0.0 validation and reference state models |
| `phishkeen_app/` | Guarded FastAPI application, bounded orchestration, immutable reports, SQLite/object storage and browser views |
| `phishkeen_runtime/` | Host lifecycle controller, authenticated worker IPC, disposable worker and fixed ingress |
| `tools/phishkeen.py` | Rootless build, start, stop, diagnostics and offline backup/restore commands |
| `docs/contracts/v1/` | Existing API/IPC/evidence contract; historical schema unchanged |
| `docs/contracts/descriptors/v1/` | Separately selected descriptor v1.0.0 payload schema |
| `docs/implementation/offline-parser.md` | Descriptor semantics, budgets, enforcement ownership, and containment limits |
| `scripts/`, `docs/research/`, `reports/dataset-inspection/` | Preserved dataset qualification work |
| `poc/day1-architecture-validation/` | Historical three-container experiments and evidence |

API/IPC envelopes remain version 1.0.0. New MIME payloads explicitly identify the
separate descriptor version. Old readers and fixture bytes remain intact. Derived
observations retain `analyzer_reported` trust after independent hash verification.

## Preservation and data handling

Ordinary regression tests do not assert that historical source files can never
change. Historical preservation comparisons are a separate, explicit operation:

```sh
.venv/app/bin/python -B tools/check_preservation.py reports/batch1/baseline.json
```

This command reports changed or missing baseline files and exits nonzero when it
finds any. Batch 1 intentionally changes `.gitignore` and `phishkeen_contracts/ipc.py`;
the comparison records these changes rather than rewriting the old baseline.
Old Day 2/3 verification runners and their results remain archival evidence.

Private datasets and generated content belong under ignored `data/`; source
mailboxes remain outside the repository. Intended CSV reports under `reports/`
can be tracked. Credentials and newly generated model binaries are ignored.
Previously tracked `phishing_model.pkl` and `vectorizer.pkl` remain preserved
locally and in old history; the checkpoint policy removes them from current tracking.

The legacy `main.py` training script and `phishing_ui.py` demo are preserved.
They are outside the reproducible offline-parser entry point; this batch does
not load, retrain, or qualify their ML artifacts.

The approved host controller in
[ADR-004](docs/architecture/decisions/ADR-004-contract-boundary.md) now dispatches
fresh workers in the qualified local development installation. The profile remains
explicitly unqualified for a professional release.

Current integration boundaries are described in
[application-runtime.md](docs/implementation/application-runtime.md), with storage
and recovery semantics in [persistence.md](docs/implementation/persistence.md).

For the qualified WSL/rootless development installation:

```sh
.venv/app/bin/python -B tools/phishkeen.py build
.venv/app/bin/python -B tools/phishkeen.py start
.venv/app/bin/python -B tools/phishkeen.py pair-code
# Open http://127.0.0.1:18766/pair
.venv/app/bin/python -B tools/phishkeen.py stop
```

[Operations](docs/implementation/operations.md) covers prerequisites, private
pairing, retained state, backup/restore and separate container/browser checks.

The owner authorizes reviewed, tested checkpoints and pushes on the development
branch. Follow [AGENTS.md](AGENTS.md); inspect staged content with
`python3 -B tools/audit_git_checkpoint.py` before every commit. Granular per-message
research JSON remains local alongside the ignored source datasets. Existing model
binaries are retained locally while being removed from future Git tracking; old
commits are preserved and can still contain those historical artifacts.
