<div align="center">
  <img src="phishkeen_app/assets/mark.svg" width="76" height="76" alt="PhishKeen inspection mark">
  <h1>PhishKeen</h1>
  <p><strong>Clarity before you click.</strong></p>
  <p>Private, evidence-linked inspection of suspicious email and attachments.</p>
</div>

PhishKeen is a local cybersecurity application for investigating suspicious
email without opening links, executing attachments or sending message content
to an enrichment service. It turns a submitted message into a structured,
traceable report so an analyst can review what was inspected, what was found
and where inspection stopped.

<p align="center">
  <img src="docs/media/investigation-report.png" alt="PhishKeen investigation report showing an elevated static assessment, findings and evidence navigation" width="1200">
</p>

## Core capabilities

### Evidence-linked email investigations

Inspect MIME structure, sender and reply-to relationships, displayed links,
selected attachment signals and QR-code payloads. Reports connect observations
to source evidence and record analyzer coverage. Findings are rule-based signals,
not a probability score or a claim that a message is malicious. A clean result
does not prove that an email is safe.

<p align="center">
  <img src="docs/media/analysis-progress.png" alt="PhishKeen investigation workspace showing local analysis progress and the inspection stages" width="1000">
</p>

### Private local workspace

The application runs on the analyst’s machine and exposes its interface on
loopback. It has no external enrichment path. Original bytes use private
temporary storage and are removed after use unless the analyst explicitly
enables source preservation. An immutable report snapshot can be saved
separately.

<p align="center">
  <img src="docs/media/workspace-overview.png" alt="PhishKeen local workspace overview with investigation history and analysis status" width="1000">
</p>

### Deliberately inert content

Email HTML is converted to inert text for review. Links are displayed as
evidence and are never followed by the application. Attachments are identified
and selectively inspected under limits; they are not launched. Unsupported or
incomplete inspection is reported explicitly.

<p align="center">
  <img src="docs/media/workspace-mobile.png" alt="Responsive PhishKeen workspace on a mobile screen" width="420">
</p>

## System architecture

PhishKeen uses three isolated containers and a dedicated trusted host-side
lifecycle controller. The controller provisions fixed disposable workers; no
container receives Docker API access. Only the ingress publishes the local web
port.

```mermaid
flowchart LR
    Browser[Analyst browser] -->|loopback HTTP| Ingress[Ingress container]
    Ingress -->|private HTTP socket| App[Application container]
    App -->|authenticated bounded Unix IPC| Worker[Disposable worker container]
    Controller[Trusted host lifecycle controller] -->|fixed worker lifecycle| Worker
    App --> State[(Private state volume)]
    App -->|scoped handles| Worker
    Worker -->|validated observations and objects| App
```

Application and worker containers run without network access, with dropped
capabilities, read-only roots, bounded scratch space, no-new-privileges, and
fixed CPU, memory and process limits. Workers receive scoped input handles
rather than host paths. The host controller owns Docker operations and checks
the effective worker policy before provisioning.

## Engineering implementation

- **Bounded ingestion:** size and time limits, private temporary storage,
  streaming reads, hashing and cleanup on success, error or cancellation.
- **Guarded MIME parsing:** structural traversal with explicit depth, part,
  header, metadata, retained-output and deadline budgets.
- **Static analysis:** offline URL and identity observations, selected
  attachment signals and bounded QR decoding in a separately limited child.
- **Evidence and contracts:** versioned API, IPC and descriptor schemas;
  authenticated message sequencing; immutable reports with source-linked
  evidence, analyzer provenance and explicit coverage.
- **Efficient control validation:** discriminator-based message dispatch still
  validates the selected complete schema branch. In the recorded 100-message
  benchmark, this used about 88% less validation CPU than validating every
  `oneOf` alternative. This is a measured microbenchmark, not an end-to-end
  performance guarantee.
- **Lifecycle and persistence:** a trusted host controller, disposable worker
  generations, private SQLite/object storage, explicit retention and encrypted
  backup/restore operations.
- **Browser experience:** responsive investigation workspace, findings,
  evidence views, saved reports, settings and keyboard-accessible workflows.

## Cybersecurity and AI research

The current application performs deterministic offline inspection. It does not
load a trained phishing classifier. The separate research work covers dataset
source qualification, provenance, label semantics, privacy review and
reproducible ingestion. Raw email collections and per-message derivatives are
not included in this repository. Acquisition and redistribution rights must be
reviewed for each source; dataset scripts require an explicitly registered local
source and never fetch a corpus implicitly. Obtain restricted material directly
from an authorized source holder, follow its access and use terms, and keep the
raw files outside this repository. The current source register records that the
original acquisition location for its approved email collections has not been
independently verified; confirm the source and its terms before obtaining them.
The ingestion utility also checks exact registered checksums and refuses a
different version until it has a separate source qualification.

Research scripts and methodology:

- `scripts/audit_mbox_metadata.py` — read-only metadata and duplicate audit.
- `scripts/ingest_nazario.py` — reproducible ingestion for registered local
  source files.
- `docs/research/datasets/` — source register, label boundaries and acquisition
  qualification guidance.

Do not infer phishing labels from spam labels, or treat synthetic fixtures as
real-world model evaluation. The research documents distinguish implemented
static analysis from future supervised-learning experiments.

## Technology stack

Python 3.13/3.14, FastAPI, Uvicorn, SQLite, JSON Schema, authenticated Unix
sockets, Linux namespaces/cgroups/seccomp, rootless Docker, server-rendered
HTML, JavaScript and CSS. The supported development and qualification target is
Linux x86-64 under Ubuntu on WSL with a rootless Docker context.

## Engineering and quality assurance

The verified local release checkpoint records:

- **331 passing regression tests** across research, analysis, application,
  contracts, input, parser and runtime suites.
- **45 Chrome browser checks** covering primary workflows, responsive layouts,
  keyboard interaction, report handling and inert content.
- **Eight successful security qualification scenarios** against the corrected
  local runtime image.
- Repeated completion of the synthetic suspicious-email investigation, explicit
  rejection of oversized uploads, responsive session probes and disposable
  worker cleanup.
- Runtime checks for no-network containers, separated mounts, resource limits,
  dropped capabilities and source/dependency identity.

These results apply to the recorded local development image and synthetic
fixtures. They do not claim independent accessibility certification, broad
production deployment, or real-world detection accuracy.

## Getting started

### Component tests and offline demo

From Ubuntu on WSL, install Python 3.13 or 3.14 and create the application
environment:

```sh
python3 -m venv .venv/app
.venv/app/bin/python -m pip install -r requirements-app.lock
.venv/app/bin/python -B tools/test_all.py
.venv/app/bin/python -B tools/demo_offline.py
```

The component suite needs no Docker daemon, browser, dataset or network after
the pinned dependencies are installed.

### Local application

The full local workflow additionally requires rootless Docker and its `rootless`
context. Build and start the isolated containers, then request a one-time
pairing code in the terminal:

```sh
.venv/app/bin/python -B tools/phishkeen.py build
.venv/app/bin/python -B tools/phishkeen.py start
.venv/app/bin/python -B tools/phishkeen.py pair-code
```

Open <http://127.0.0.1:18766/pair> and enter the code. Treat the code as a
credential; do not copy it into logs or Git. Stop the local installation with:

```sh
.venv/app/bin/python -B tools/phishkeen.py stop
```

See [`docs/implementation/operations.md`](docs/implementation/operations.md)
for runtime prerequisites, lifecycle, storage and backup details. Native
Windows, Docker Desktop, remote hosting and multi-user deployment are not
qualified targets.

## Ownership and licensing

PhishKeen and its original source materials are proprietary. All rights are
reserved by the project owner. No license is granted to use, copy, modify,
distribute, sublicense, train models on, or commercially exploit this material
except where the owner gives separate written permission or applicable GitHub
terms expressly require otherwise. Third-party components remain subject to
their own licenses; see the pinned dependency manifests and upstream notices.
Dataset rights are separate and are not granted by publication of ingestion
code or research notes.
