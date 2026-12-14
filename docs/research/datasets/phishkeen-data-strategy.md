# PhishKeen data strategy

Decision recorded: 2026-11-16 (Asia/Singapore).
Status: **human-agreed architecture; source qualification remains separate**.
The project owner explicitly agreed to this multi-source, multi-layer strategy.
This decision does not approve a dataset, acquisition, ingestion or training run.

## Three layers and their evidence boundaries

| Layer | Purpose | Required distinction |
| --- | --- | --- |
| 1. Email intelligence | Email classification; sender/header analysis; URL extraction/inspection; body/language analysis; MIME parsing and attachment identification | Preserve complete source email records wherever possible. Text-only supplements cannot establish MIME or attachment-handling performance. |
| 2. Attachment intelligence | Static inspection of PDF, Word, Excel, HTML and archives; macros, scripts, embedded files, suspicious structures, malicious links; credential lures, fake invoices and fraudulent payment instructions | File maliciousness and content deception are separate targets. A standalone document is not evidence of its parent email or delivery context. |
| 3. Synthetic and controlled tests | Safe fixtures, MIME/parser cases, nested attachments, known-answer integration and end-to-end tests | Generated or deliberately assembled cases remain distinct from naturally occurring training/evaluation evidence. |

Layer 1 owns the email and its MIME tree. Layer 2 receives an identified file or
part with a link back to that tree and returns separate findings for the two
attachment dimensions. Layer 3 supplies controlled inputs with known expected
outcomes; passing those tests does not demonstrate real-world detection accuracy.
No layer requires sample execution or retrieval of embedded URLs.

## Layer 1: email intelligence

Retain source bytes, original headers, MIME boundaries/part order, encodings,
message identifiers, body alternatives and attachment relationships in the
rights-approved raw archive. Extracted/normalised text and features are derived
representations with explicit transformation records; they do not replace the
original. Record missing, altered, truncated, malformed or undecodable content.
Parser failure is an observed outcome, not permission to drop a record silently.

Keep source-provided ham, legitimate, spam, phishing and uncertain labels intact.
Store project validation and eligibility separately. Ham means the source's
non-spam category unless a documented protocol establishes more; spam does not
automatically mean phishing. Mailbox or business origin does not establish
legitimacy. Email-only text benchmarks must state that headers, MIME, original
URLs or attachments were unavailable when that is the case.

## Layer 2: attachment intelligence

Maintain two classification dimensions on every file, including files whose
content cannot be inspected. Source labels and the evidence supporting any
PhishKeen validation remain separate.

| Dimension | Allowed project classes | Interpretation |
| --- | --- | --- |
| File maliciousness | **Benign**, **Malicious**, **Suspicious**, **Unknown** | Technical file behaviour/structure under a documented assessment protocol. Suspicious requires specified evidence; Unknown includes insufficient evidence, unsupported formats or unresolved inspection. |
| Content deception | **Benign**, **Phishing or fraudulent lure**, **Unknown** | Whether the document deceptively solicits credentials, payment, disclosure or another harmful action, assessed with content/context evidence. |

Do not equate a macro, script, embedded file or link with maliciousness on its own.
Benign documents can contain active features. A malicious exploit/dropper need
not be a phishing lure, and a deceptive invoice or credential form need not
contain executable malware. Technical benignness cannot fill in content
deception as Benign; absence of malware evidence can leave both judgments Unknown.
Likewise, a suspicious file label must not automatically become a phishing label.

Keep three research problems explicit:

- **A. Malicious-file detection:** macros, scripts, payloads, exploits and
  technically harmful embedded structures. Evaluate technical security labels.
- **B. Deceptive-document detection:** fraudulent invoices/payment requests,
  credential forms, deceptive QR codes and other lures. Evaluate independently
  supported content-deception labels, including malware-free positives.
- **C. Benign-document classification:** independently assessed legitimate
  documents, with real/crawled and synthetic origins reported separately.

A binary experiment may collapse classes only with a stated target, justified
mapping and reported exclusions. Preserve the original two dimensions so another
experiment can recover them. Unknown/Suspicious cannot silently become Benign.

Preserve file bytes, container membership and nesting where licensed. An
extracted feature row, screenshot, OCR text or rendered PDF is not the original
document and cannot certify its embedded objects, macros, links or archive
members. Record encryption, absent passwords, unavailable external resources,
unsupported members and inspection limits. A transport ZIP containing samples
is not itself a labelled malicious archive sample.

## Layer 3: synthetic and controlled test data

Use safe, inert fixtures for MIME encodings, multipart boundaries, alternate
bodies, missing headers, duplicated filenames, nested archives, embedded files,
encrypted/unsupported cases and resource limits. Represent macro/script/lure
markers without live exploit execution; use inert local/example URL references.
Keep expected parsing, extraction, refusal and aggregation outcomes explicit.

Record generator/template/version, seed where applicable, parent fixtures,
injected markers and expected results. Fixture labels describe construction and
test expectations, not observed real-world maliciousness. Generated benign
spreadsheets and QR images must also retain synthetic origin even when an
external source calls them benign. A real document transformed or repackaged
into a fixture retains its source rights and ancestry.

Do not mix fixture success rates into natural-email/document precision or recall.
Keep any synthetic model-development experiment separately identified and keep
its scenario/template families out of a claimed independent synthetic holdout.

## Provenance and qualification requirements

For each approved source/version, the future dataset foundation must record:

1. Official source and version/DOI, acquisition location/date, collection method,
   rights covering records, attribution/notices and permitted output scope.
2. Original-byte integrity hashes and custody, stable record IDs, file format and
   completeness, source labels with definitions/verdict dates, and independent
   validation with evidence/uncertainty. Do not invent absent label mappings.
3. Real, crawled, synthetic and transformed origin; source-family ancestry,
   collection period, language evidence and benign/malicious selection criteria.
4. For email attachments, the actual parent email ID/hash, MIME part path,
   filename/media type/disposition and containing-file chain. Standalone sources
   have no parent-email provenance unless the publisher supplies it.
5. Privacy review, access/retention requirements, safe handling location,
   transformation lineage, split/group assignments and per-task eligibility.

Preserve licensed originals separately from sanitised research derivatives.
Consent, anonymisation and rights authority need source-specific evidence;
public availability, a paper licence or a repository software licence alone does
not establish rights over all included documents. Malware/AV verdicts describe
their own time and methodology, not necessarily content deception or legal use.

## Separate evaluations

| Evaluation | Unit and necessary truth | What it can establish |
| --- | --- | --- |
| Email detection | One independently qualified email; target labels and available body/header/language strata | Email-level classification and false positives, with explicit representation limits |
| Attachment detection | One original file/member with separate maliciousness and deception judgments; format/origin strata | Per-file technical and content-deception performance, including benign active-content hard negatives |
| End-to-end email and attachment detection | One intact email with its actual attachment graph, plus component and email-level expected outcomes | MIME discovery, extraction, file scoring and declared aggregation policy together; failures and abstentions included |

Do not randomly attach unrelated malware to legitimate email and present the
result as an observed phishing campaign. Such combinations are controlled Layer
3 integration tests. Standalone attachment corpora cannot independently validate
the end-to-end system. Publish component results and end-to-end results separately;
a failed extractor must remain visible even if a different component flags the email.

Before splitting, perform rights-approved exact-byte and near-duplicate checks
within/across sources, including extracted members, text, visual/layout or
structure signatures as appropriate. Preserve originals; duplicate flags and
eligibility decisions are separate evidence. Different filenames, encodings,
archives or feature schemas do not make documents independent.

Group shared source families, threads, campaigns, templates, original/rewritten
variants, generated variants and parent/container/member relationships across
splits. Use temporal and source-held-out evaluation where supported. Treat
documented ancestry as dependence until resolved; do not claim no overlap from
different dataset names or dates. Fit preprocessing, feature selection,
normalisation, thresholds and hyperparameters only on training/development data.
Freeze the independent evaluation set before tuning.

Report precision, recall, F1 and false-positive rate for each declared target,
with TP/FP/TN/FN counts and class support; FPR is FP/(FP+TN) on the qualified
negative population. Report per-class/macro results for multiclass experiments,
and separate file-maliciousness and deception results. Include confidence
intervals reflecting grouped samples, realistic prevalence considerations and
breakdowns by format, language, source, time and real/synthetic origin. State
positive-class definitions and denominators. Balanced benchmark accuracy alone
does not establish deployment precision.

Report coverage, parser/extraction failures, unsupported/encrypted cases and
Unknown/Suspicious or abstention rates alongside detection metrics. Do not
improve scores by quietly removing failures or labelling unknown negatives.
Where relevant, report precision-recall curves, recall at a fixed FPR, and
resource/latency limits, with thresholds chosen before independent evaluation.

## Acquisition and handling boundary

Research documentation is separate from permission to acquire. A future concrete
proposal must identify version, artefacts, rights/privacy basis, manifest/count
questions, intended role, restricted storage, integrity checks, label-validation
plan and split/overlap plan. Raw availability and complete structures must be
verified in a later authorised inspection, never inferred from feature records.

Live samples require a dedicated restricted analysis environment, separated from
the normal development workspace, with no automatic previews, indexing, Office
launching, macro execution or embedded-URL retrieval. Use inert metadata-first
inspection, isolated parsers, bounded decoding/unpacking and controlled egress.
Encrypted containers and synthetic labels are not proof of safety. Do not
upload samples/content to external services without applicable rights and scope.

**No model training until the dataset foundation and evaluation methodology are
qualified.** That includes permission/privacy review, provenance and label audit,
integrity/representation checks, leakage controls, a frozen evaluation plan and
an explicit project decision on eligible data. Architecture agreement does not
waive those gates.

## Related research and preserved work

- [Email source review](phase2-legitimate-source-review.md): existing decisions
  remain unchanged; text-only and restricted sources retain their recorded limits.
- [Attachment source review](phase2-attachment-source-review.md): separate
  evidence review for Layer 2 and selected parser/fixture roles.
- [Source register](dataset-source-register.md): candidate status and intended
  role; a candidate entry does not extend the approved Phase 1 manifest.
- [Phase 1 ingestion](phase1-ingestion.md): retained source records, labels,
  integrity evidence and human decisions remain intact.

This change records strategy and documentary research only. No dataset/sample
download, document/email processing, application change, ingestion or training.
