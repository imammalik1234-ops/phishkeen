<div align="center">
  <img src="phishkeen_app/assets/mark.svg" width="92" height="92" alt="PhishKeen logo">
  <h1>PhishKeen</h1>
  <p><strong>Clarity before you click.</strong></p>
  <p>Private, evidence-linked inspection of suspicious email and attachments.</p>
</div>

PhishKeen is a local cybersecurity application for investigating suspicious
email. It creates a structured report without opening links, executing
attachments or sending message content to an enrichment service.

<p align="center">
  <img src="docs/media/investigation-report.png" alt="Full PhishKeen investigation report with risk assessment, findings, coverage and linked evidence" width="1200">
</p>

## Investigate with evidence

Inspect MIME structure, sender and reply-to relationships, displayed links,
selected attachment signals and QR-code payloads. Findings are rule-based
signals, not a probability score or a claim that a message is malicious. Reports
link observations to evidence and show where inspection stopped. A clean result
does not prove an email is safe.

<p align="center">
  <img src="docs/media/analysis-progress.png" alt="Investigation workflow and analysis stages" width="1000">
</p>

## A private, inert workspace

Analysis runs locally on loopback without external enrichment. Email HTML is
converted to inert text; links are evidence and are never followed. Attachments
are selectively inspected within limits, never launched. Source bytes use
private temporary storage and are removed after processing unless preservation
is explicitly enabled.

### Workspace views

<table>
  <tr>
    <td width="50%"><img src="docs/media/new-desktop.png" alt="Desktop email investigation form with privacy controls"></td>
    <td width="50%"><img src="docs/media/history-empty-desktop.png" alt="Saved reports with search and filtering"></td>
  </tr>
  <tr>
    <td align="center">Start an email investigation</td>
    <td align="center">Find saved investigations</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/settings-desktop.png" alt="Retention settings and local privacy boundaries"></td>
    <td width="50%"><img src="docs/media/workspace-mobile.png" alt="Responsive PhishKeen workspace on a mobile screen"></td>
  </tr>
  <tr>
    <td align="center">Control retention and review safeguards</td>
    <td align="center">Use the workspace on mobile</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/new-mobile.png" alt="Mobile email investigation form"></td>
    <td width="50%"><img src="docs/media/workspace-overview.png" alt="Desktop workspace overview and investigation history"></td>
  </tr>
  <tr>
    <td align="center">Submit a message from a phone</td>
    <td align="center">Review the investigation workspace</td>
  </tr>
</table>

## Isolated by design

Three isolated containers handle ingress, the application and disposable
analysis workers. A dedicated trusted host-side lifecycle controller provisions
fixed workers; containers have no Docker API access. Only ingress publishes the
local web port. Application and worker containers have no network access,
read-only roots, dropped capabilities, bounded scratch space and fixed CPU,
memory and process limits.

```mermaid
flowchart LR
    Browser[Analyst browser] -->|loopback HTTP| Ingress[Ingress container]
    Ingress -->|private HTTP socket| App[Application container]
    App -->|authenticated bounded Unix IPC| Worker[Disposable worker container]
    Controller[Trusted host lifecycle controller] -->|fixed worker lifecycle| Worker
    App --> State[(Private state volume)]
```

## Engineering highlights

- Bounded ingestion, streaming reads, hashing and cleanup on success, error or
  cancellation.
- Guarded MIME traversal with depth, part, header, metadata, output and deadline
  budgets.
- Offline URL and identity observations, selected attachment signals and
  bounded QR decoding in a separately limited child process.
- Versioned API, IPC and descriptor schemas; authenticated message sequencing;
  immutable reports with source-linked evidence and explicit coverage.
- Discriminator-based control-message dispatch retains full schema validation.
  A recorded 100-message benchmark measured about **88% less parser validation
  CPU** than validating every `oneOf` alternative.
- Responsive browser workflows for investigations, findings, evidence, saved
  reports and retention settings.

## Research

Dataset engineering covers source qualification, provenance, label semantics,
privacy review and reproducible ingestion. Raw email collections and
per-message derivatives are not distributed here. The current source register
does not independently verify the original acquisition location for approved
collections; it does not invent acquisition links or grant dataset rights.
Research and ML work are separate from the application's implemented
deterministic static inspection: the application does not load a trained
phishing classifier. Synthetic fixtures are not real-world model evaluation.

Research tools include `scripts/audit_mbox_metadata.py`,
`scripts/ingest_nazario.py` and the methodology in
`docs/research/datasets/`.

## Verification

- **331 passing regression tests**
- **45 verified Chrome checks** across primary workflows, responsive layouts,
  keyboard interaction, reports and inert content
- **Eight successful security qualification scenarios** against the corrected
  local runtime image
- Repeated suspicious-email completion, oversized-input rejection, responsive
  session probes and disposable worker cleanup
- Runtime verification of network isolation, mount separation, resource limits,
  dropped capabilities and source/dependency identity

Parser CPU savings are a measured microbenchmark, not an end-to-end performance
claim. Results cover the recorded local development image and synthetic
fixtures; they do not establish real-world detection accuracy.

## Run locally

The qualified development target is Linux x86-64 under Ubuntu on WSL with a
rootless Docker context.

```sh
python3 -m venv .venv/app
.venv/app/bin/python -m pip install -r requirements-app.lock
.venv/app/bin/python -B tools/demo_offline.py
```

For the isolated application, build and start the local runtime, then obtain a
one-time pairing code:

```sh
.venv/app/bin/python -B tools/phishkeen.py build
.venv/app/bin/python -B tools/phishkeen.py start
.venv/app/bin/python -B tools/phishkeen.py pair-code
```

Open <http://127.0.0.1:18766/pair>. Treat the code as a credential. Stop with
`.venv/app/bin/python -B tools/phishkeen.py stop`. See
[`docs/implementation/operations.md`](docs/implementation/operations.md) for
runtime and storage details.

## Ownership

PhishKeen and its original source materials are proprietary. All rights are
reserved; no licence to use, copy, modify, distribute or commercially exploit
this material is granted except by separate written permission or applicable
GitHub terms. Third-party components and datasets remain subject to their own
terms.