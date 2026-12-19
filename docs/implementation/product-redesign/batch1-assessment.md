# Product redesign Batch 1 — repository assessment

19 December 2026. Baseline: `9881794ab9d41155132dc15b12b99d3ae218be76`,
branch `chore/rename-phishkeen`. Local and remote match; no unrelated changes.
This redesign batch is distinct from the historical parser Batch 1 and UI Batch 4.

## Repository and implemented behavior

The current stack is Python 3.13/3.14, FastAPI/Starlette, escaped server-rendered
HTML, local CSS/JavaScript/SVG and SQLite. Rootless Linux containers provide fixed
ingress, application and disposable workers; a trusted host controller owns Docker
operations. Existing authentication, CSRF, retention, evidence integrity and Unix
IPC must remain intact. No framework rewrite or additional dependency is needed.

Working email analysis supports bounded .eml upload, MIME inventory, sender-header
consistency, lexical URLs, selected attachment signatures/ZIP/PDF byte observations,
PNG/JPEG QR decoding, immutable evidence-linked reports, source-preservation policy,
saved history, cancellation, export, reanalysis and local browser pairing.
The existing sidebar, feedback region, upload controls, report renderer, evidence
preview, filters, settings and secure API client are reusable.

`main.py` and `phishing_ui.py` are historical training/Streamlit experiments.
Their old model artifacts are not part of the reproducible application. ML,
external threat intelligence and standalone URL investigation are not qualified
product capabilities. This batch does not train models or fetch submitted targets.

## Research and verification

`scripts/`, `docs/research/datasets/` and `reports/dataset-inspection/` preserve
MBOX acquisition, inspection, auditing, ingestion and source-qualification research.
The aggregate inventory records 402 and 481 actual emails in the two inspected
mailboxes, with missing/duplicate IDs and anomalous dates. These are research
observations, not an approved training set or evidence of accuracy. Raw content,
granular derivatives, credentials and model binaries remain outside Git/assets.
Dataset permissions, label quality and independent source/time-separated evaluation
remain unresolved release gates. Existing source registers retain their decisions.

The aggregate regression covers architecture, research, analysis, application,
contracts, admission, parsing and runtime. CI tests Python 3.13 and 3.14. Native
Windows Chrome, effective container controls and security checks are separate
qualification tools. Existing results remain historical; new results use new paths
under `reports/product-redesign/batch1/`. Screenshots stay in ignored `.runtime/`.

## Product problems and direction

The current interface leads with operational counts, rather than explaining what
to submit. Dense technical terminology suits investigators but creates friction
for first-time consumers. Standalone URLs and clearly separated demonstrations are
missing. Existing findings and limitations are valuable, but need a more legible
consumer introduction, contextual education and a deliberate visual identity.

Choose an editorial field-guide identity: warm paper, deep evergreen ink, sharp
typography, lime action accents and restrained line illustrations. Prioritize one
clear journey: choose email or URL, understand what happens locally, inspect
observations, learn the next safe action. Avoid decorative KPI tiles. Preserve
real email inspection; introduce typed, immutable synthetic examples and a clearly
labeled URL demonstration workspace. Arbitrary pasted URLs must not receive a
fictional detection result or be transmitted/fetched.

Inspiration was studied from primary product pages: Mozilla Monitor's clear
input-to-guidance sequence ([how it works](https://monitor.mozilla.org/en/how-it-works)),
Proton's explicit destination confirmation ([link confirmation](https://proton.me/support/link-confirmation)),
and Google's separation of tools, education and privacy controls
([Safety Center](https://safety.google/)). These are design inferences, not copied
layouts, capability claims or endorsements. No external assets are imported.

## Boundaries and next integration

Keep schema/API v1 snapshots and historical compatibility. Presentation-specific
demonstration types must remain separate from real ReportSnapshot objects and
persisted scan history. Future Batch 2 can adapt a real standalone URL service to
the presentation contract, with explicit source, evidence, coverage and limits.
That service needs independent admission, cancellation, privacy and security
qualification; it must not silently become live website scanning. The complete
research, security/accessibility/platform and operational release gates carry forward.
