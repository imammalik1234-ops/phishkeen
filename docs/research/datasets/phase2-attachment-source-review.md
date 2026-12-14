# Phase 2 attachment source review

Documentary review: **2026-11-16**, Asia/Singapore.
Status: **no source approved for acquisition, ingestion or training**.

This review implements the human-agreed [three-layer strategy](phishkeen-data-strategy.md).
It supplements, and does not amend, the [email source review](phase2-legitimate-source-review.md).
Candidate statuses and next gates are recorded in the [source register](dataset-source-register.md).

## Scope and evidence standard

Research used original papers, author repositories, official landing pages,
licences and catalogue/repository metadata. No dataset archives, feature/label
tables, sample documents or embedded URLs were fetched or processed. Metadata
counts are not local file inventories. Advertised raw availability is distinct
from verified transfer, integrity, completeness and label correspondence.

**Verified** below means supported by the cited documentation, not independently
verified against samples. **Assessment** is PhishKeen's interpretation. **Unknown**
identifies evidence still required. A software/paper licence, public visibility
or a publisher's dataset declaration cannot establish every third-party right.

| Research problem | Required evidence | Inference prohibited |
| --- | --- | --- |
| A. Malicious-file detection | Technical maliciousness verdict and validation protocol | Macro, script or suspicious structure automatically means malware or phishing |
| B. Deceptive-document detection | Content/context assessment of fraud, credential collection or another deceptive lure | Every malware document is a phishing lure; every lure contains malware |
| C. Benign-document classification | Validated negative population, provenance and real/synthetic designation | Crawled/public, AV-undetected or synthetically generated means legitimate |

All candidates lack a verified PhishKeen-ready, per-document two-dimension mapping.
Preserve their original labels; leave unsupported project judgments **Unknown**.
None establishes authentic parent-email/MIME-part relationships for end-to-end
email evaluation. File headers and structures are not original email headers/MIME.

## Comparison and qualification priority

Ranks prioritise further qualification for original-file technical detection.
They are not approvals or a ranking of published model accuracy.

| Priority / candidate | Documented representation and counts | Best prospective role | Current decision |
| --- | --- | --- | --- |
| 1. Invoice #31415 | Paper: 18,307 source Office files, 2,736 benign / 15,571 malicious; static features also advertised | A: Office research, including benign macros; later file-level evaluation if independent | **INSUFFICIENT EVIDENCE FOR ACQUISITION; first further qualification** |
| 2. CIC-Trap4Phish 2025 | Four document classes, each 20,000: 10,000 benign / 10,000 malicious; features, QR images and URL strings also described; totals need reconciliation | A: multi-format research; B: potentially HTML/QR after label audit | **INSUFFICIENT EVIDENCE** |
| 3. DikeDataset | Repository tree: 11,923 file entries; Office subset 1,971, comprising 100 benign-folder / 1,871 malware-folder entries | A: Office soft-label research; PE files outside initial attachment scope | **INSUFFICIENT EVIDENCE** |
| 4. RIT-PDFMal-2026 | 24,337 feature rows: 13,235 benign / 11,102 malicious; advertised 42 features | A: feature baseline | **FEATURE-ONLY LEAD; identified release rejected as raw-document/parser source** |
| 5. CIC-Evasive-PDFMal2022 | 10,025 selected feature records: 4,468 benign / 5,557 malicious | A: feature baseline with source-family controls | **FEATURE-BASELINE LEAD; raw-document role unqualified** |
| 6. Contagio Malware Dump | Historical post advertises 16,800 clean / 11,960 malicious mixed-format files; mutable subcollections | Limited file-type/security-testing lead only if terms resolved | **REJECTED for document-content training under published clean-file terms; other roles on hold** |
| Additional: GovDocs1 | Approximately one million crawled files; no security class counts | Format-diversity/parser lead | **REJECTED as automatically benign; parser role conditional, not approved** |

### 1. Invoice #31415: malicious Microsoft Office documents

**Primary evidence.** Koutsokostas et al., *Invoice #31415 attached: Automated
analysis of malicious Microsoft Office documents*, Computers & Security 114,
102582 (2022), [publication](https://doi.org/10.1016/j.cose.2021.102582),
[university record](https://www.research.unipd.it/handle/11577/3438958),
[author paper, sections 3–5](https://www.research.unipd.it/bitstream/11577/3438958/2/1-s2.0-S0167404821004053-main.pdf).

The paper reports 2,736 benign and 15,571 malicious documents and 40 extracted
features. Formats include Word, Excel and a small PowerPoint component. Benign
files were crawled from government/educational sites, retaining macro-bearing
documents and checking with Triage/VirusTotal. They are real crawled hard
negatives, not generated examples. Malicious sources include AppAny, Virusign
and Malshare, with historical observations spanning 2006–2020. The reported
14,264 malware samples detected by at least one AV engine are fewer than the
malicious total: do not claim unanimous AV-confirmed ground truth. Published
format subtotals and the aggregate require a release-level manifest reconciliation.
The invoice title does not supply per-file fraudulent-invoice labels.

**Release and rights.** [Zenodo version 4559436](https://zenodo.org/records/4559436),
DOI `10.5281/zenodo.4559436` (concept DOI `10.5281/zenodo.4559435`), and its
[official metadata](https://zenodo.org/api/records/4559436) explicitly describe
benign/malicious documents plus static features. Metadata declares **CC BY 4.0**,
open access, dated 2021-02-24; one ZIP is listed, 2,813,397,010 bytes, publisher MD5
`370a255d61e90819712b2f009b719b5b`. This is a dataset-level declaration, not
merely a paper licence. No ZIP or manifest was retrieved.

**Assessment and gaps.** Raw documents are advertised, but byte fidelity,
embedded objects/macros/URLs, archive membership and file-to-verdict mapping
remain unverified. No documented PII anonymisation or per-file authority for
crawled third-party content was established. Malware may expose victim details;
public benign documents may contain personal data. Language distribution is
unknown. No direct Nazario/PDFMal2022 reuse was established; malware-portal
hash/template overlap remains possible. Prospective A training/evaluation needs
rights, label and independence checks; B needs new deception annotations; C
must acknowledge macro-only selection. It cannot yet be a representative benign
population or an independent phishing benchmark.

### 2. CIC-Trap4Phish 2025

**Primary evidence.** [Official CIC source and access link](https://www.unb.ca/cic/datasets/trap4phish2025.html);
Nejati et al., *CIC-Trap4Phish: A Unified Multi-Format Dataset for Phishing and
Quishing Attachment Detection*, [original preprint, February 2026](https://arxiv.org/html/2602.09015v1).
The release name is 2025; the cited paper is 2026.

The landing page describes DOC/DOCX, XLS/XLSX, PDF, HTML, QR and URL data, with
static feature sets for documents. Its QR classes, 430,000 benign and 575,000
malicious, sum to **1,005,000**, matching paper Table II but not the landing
page's 1,000,000 total. URL classes, 433,918 and 614,656, sum to **1,048,574**,
not its listed 1,048,576. These are separate representations, not one unique-file
count. An access form is linked; no form was submitted or payload obtained.

Paper section III describes benign Word content crawled and saved as DOCX,
**synthetic benign Excel**, MalwareBazaar malicious Office sources, PDFMal2022
PDF sources, and crawled/PhishTank HTML. QR images are **generated from URLs**;
Nazario and other phishing corpora appear in their ancestry. Source/community
verdicts are not a uniform independent technical-and-deception annotation audit.
The claimed 10,000 per PDF class cannot be a without-replacement subset of the
final PDFMal2022 release's 4,468/5,557 classes. An earlier raw pool or resampling
may explain it, but neither is established here.

**Rights, fidelity and privacy.** The [CIC dataset FAQ](https://www.unb.ca/cic/datasets/index.html)
affirmatively permits dataset use, redistribution, republication and mirroring
with dataset/paper citation, including its commercial-use answer. This supports
the advertised ML research purpose; it is not absent permission. Transformation
and output terms, third-party content authority and upstream restrictions still
need source-specific resolution. The paper's arXiv licence is not the dataset
licence. Raw collection is described; an accessible original-file manifest,
intact embedded structures and preservation of external HTML resources are
unverified. No adequate per-record privacy/anonymisation account was found.

**Assessment.** Strong multi-format lead, with substantial A/B label conflation,
source shortcuts and synthetic/real mixing to resolve. HTML/QR may support B
after URL-truth and content audits; technical Office labels alone cannot.
Document language proportions are unknown. Independence is blocked by explicit
PDFMal2022/Nazario ancestry and possible shared MalwareBazaar material. Generated
spreadsheets/QR cases are separately identified controlled evidence, not natural
benign attachments. No complete parent-email MIME benchmark is demonstrated.

### 3. DikeDataset

**Primary evidence.** The [creator repository and methodology](https://github.com/iosifache/DikeDataset)
is the authenticated original release; no inaugural peer-reviewed DikeDataset
paper was established. Later papers citing it do not become its collection paper.

The README describes raw PE and Office files, SHA-256 filenames, and label CSVs.
Office inputs include DOC/DOCX/DOCM, XLS/XLSX/XLSM and PPT/PPTX/PPTM renamed
`.ole`: this suffix does not prove every file is binary OLE. Benign Office files
were manually downloaded from DuckDuckGo results; benign PE came from an upstream
Figshare dataset. Malicious Office material came from twelve monthly MalwareBazaar
daily archives. Malice is a **soft score**, `2*m/(2*m+b)` from VirusTotal malicious
and benign votes, with normalised malware-family memberships. Benign labels are
zero by construction. The README's 0.4 threshold is an example, not a universal
gold binary class. No separate content-fraud labels are documented.

**Counts, metadata only.** The [GitHub tree metadata](https://api.github.com/repos/iosifache/DikeDataset/git/trees/5200762e5db1d33b77a125a6964fed49b3c2dd2d?recursive=1)
at tree `5200762e5db1d33b77a125a6964fed49b3c2dd2d`, non-truncated, lists
982 benign-folder PE, 100 benign-folder Office, 8,970 malware-folder PE and
1,871 malware-folder Office entries. These total 11,923 files, 1,971 Office.
They are path counts, not inspected samples, CSV row counts or counts after
applying a soft-label threshold. No files/labels were downloaded.

**Rights and gaps.** The [repository MIT text](https://github.com/iosifache/DikeDataset/blob/main/LICENSE)
permits copying/modification/distribution of covered material with notice.
The README attributes licences to upstream sources, but those assertions do
not independently clear every crawled Office document or malware submission.
AI training is an explicit intended application; raw-content redistribution,
privacy review and per-file rights remain unresolved. No anonymisation/language
census was established. Raw files are represented in the repository; completeness
of embedded objects and unchanged original format still require authorised
validation. Shared MalwareBazaar provenance with Trap4Phish is a leakage risk;
specific duplicates or direct Nazario/PDFMal2022 inclusion are unproven.

**Assessment.** Potential A research using preserved soft labels, not B ground
truth. The small, source-defined benign Office population needs independent
review before C use. Future parser tests need original-format identification;
neither the `.ole` rename nor the folder name certifies fidelity or benignness.
No independent evaluation or acquisition is currently qualified.

### 4. RIT-PDFMal-2026

**Primary evidence.** Alani and Damiani, *RIT-PDFMal-2026: A Comprehensive
Benchmark Dataset for PDF Malware Detection*, IEEE Access 14 (2026),
97841–97855, [publication](https://doi.org/10.1109/ACCESS.2026.3707213),
[author-uploaded paper](https://www.researchgate.net/publication/408100426_RIT-PDFMal-2026_A_Comprehensive_Benchmark_Dataset_for_PDF_Malware_Detection);
[official author repository](https://github.com/Mo-Alani/RIT-PDFMal-2026).

Repository documentation reports 13,242 benign and 11,243 malicious collected
PDFs, excluding 7 and 141 corrupt files respectively. The resulting **24,337
rows**, 13,235 benign / 11,102 malicious, describe extracted features, not a
verified raw-PDF release. It advertises 42 features; the encrypted distribution
is named `rit-pdfmal-2026.csv.zip`, alongside a feature-description workbook.
No raw PDFs are listed in that release. Malicious files came from VirusTotal
submissions during 2017–2025; benign PDFs were web-crawled. Feature definitions
include binary label **0 benign / 1 malicious**. These are real source files,
not documented synthetic benign PDFs.

**Rights and gaps.** The [MIT repository licence](https://github.com/Mo-Alani/RIT-PDFMal-2026/blob/main/LICENSE)
supports reuse/adaptation/distribution of covered repository artefacts with
notice, not automatic clearance of underlying VirusTotal/crawled PDFs. The
paper's CC BY-NC-ND terms apply to the paper, not automatically to the dataset.
The paper describes collection/analysis safeguards but does not establish a
uniform independently validated deception label, PII anonymisation or a language
census. A fixed multi-engine ground-truth threshold was not established here.
Source-domain, size-filter and corrupt-file exclusions can bias results.

**Assessment.** Useful A feature-baseline lead, subject to label/rights review;
not a raw-document, B content-deception, embedded-object or parser benchmark.
Feature counts cannot reconstruct document content, links or nested structures.
VirusTotal ancestry may intersect PDFMal2022/other malware collections; specific
overlap is unmeasured, and a citation alone does not prove reuse. Independent
feature evaluation needs source/hash controls and exclusion of identifiers from
predictors. Original-file acquisition would require a separate authenticated
release and rights assessment.

### 5. CIC-Evasive-PDFMal2022

**Primary evidence.** [Official source, methodology, rights and access link](https://www.unb.ca/cic/datasets/pdfmal-2022.html);
Issakhani et al., *PDF Malware Detection based on Stacking Learning*, ICISSP
2022, 562–570, [original publication](https://doi.org/10.5220/0010908400003120),
[publisher paper record](https://www.scitepress.org/Papers/2022/109084/).

The official source reports collecting 11,173 Contagio malicious, 20,000
VirusTotal malicious and 9,109 Contagio benign PDFs: **40,282 source files**.
After feature-record deduplication and K-means selection, the final **10,025
records** are 5,557 malicious / 4,468 benign. Original source labels determine
the classes; selection for falling in the opposite cluster defines their
"evasive" feature profile, not a newly verified exploit or fraud label.
Feature deduplication is not proof of byte-level uniqueness. The documentation
mentions 32 extracted features and a proposed 37-feature table; the paper
abstract reports 28. The release schema must be reconciled, not guessed.

The official page explicitly permits redistribution, republication and
mirroring with citation for use. Research/ML use is its stated purpose; the
permission is not a software-licence inference. Authority over upstream
documents, transformed outputs and source restrictions remains a separate
question, especially Contagio's clean-content terms below. A raw source pool
was collected, but a downloadable raw-PDF release corresponding to the final
rows has **not** been verified. Structural feature values are not embedded objects.

**Assessment and gaps.** Retain as an A feature-baseline lead; do not substitute
the table for original PDFs, B labels or parser evidence. Benign source PDFs
are collected documents, not documented synthetic negatives, but their class
does not establish absence of deception. No sufficient per-record privacy,
anonymisation or language documentation was established. Contagio ancestry and
Trap4Phish reuse prevent a presumption of independence; VirusTotal overlap is
also possible. Nazario record overlap is unknown. Rights, source-label audit,
schema and row-to-file mapping must precede any future proposal.

### 6. Contagio Malware Dump

**Primary evidence.** Mila Parkour's [original mixed clean/malicious file post](https://contagiodump.blogspot.com/2013/03/16800-clean-and-11960-malicious-files.html)
is a curator release, not one frozen academic corpus. Its headline advertises
16,800 clean / 11,960 malicious files across PDF, Office/RTF, archives and
executables. Clean documents are collected from public sources; some archives
are deliberately assembled. Revisions and subcollections prevent treating those
totals as a current unique manifest. The post offers raw encrypted archives;
links/password access and file completeness were not tested.

The curator reserves original authors' copyright and expressly restricts clean
documents to file-type samples, **prohibiting use for their content**. A
security-testing invitation is not unrestricted content-ML/redistribution
permission. The post also records corrected clean-set mistakes. No uniform
fraud-label validation or PII anonymisation account is established.

**Decision:** reject document-content/deception training under these published
terms; hold narrower file-type/parser roles pending a specific rights basis and
release manifest. Clean active-content files need not be malware. Contagio
feeds PDFMal2022 and thus Trap4Phish ancestry; independence is not demonstrated.

### Additional documented lead: GovDocs1

**Why include it?** The [official Digital Corpora documentation](https://digitalcorpora.org/corpora/file-corpora/files/)
offers real-file format diversity and provenance metadata, unlike synthetic
benign spreadsheets. It links Garfinkel et al., *Bringing Science to Digital
Forensics with Standardized Forensic Corpora*, DFRWS 2009,
[original paper](https://www.simson.net/clips/academic/2009.DFRWS.Corpora.pdf).
The paper identity was verified on the official page; its full text was not
available to this review.

The documentation describes approximately one million verbatim web files from
search-driven `.gov` crawling, numbered storage, downloadable shards and
source-URL/hash metadata. It notes a later removal of roughly 13,722 files and
that the metadata server is down. Exact current counts/availability are unknown.
Crucially, it acknowledges **known malware intentionally retained**. There are
no verified security-class counts or deception labels. Originals are real
crawled files, not synthetic; original structure is claimed, not locally tested.

Its research availability/qualified redistributability statement is not a
per-file licence or proof every `.gov` document is public domain. ML,
transformation, personal data and third-party rights need review. No adequate
anonymisation or language census was established. Public-crawl overlap remains
unmeasured. **Reject automatic benign labelling; retain only as a conditional
format/parser-diversity lead**, not an approved acquisition or negative gold set.

## Permission and independence conclusions

For covered material, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/legalcode.en)
allows copying, adaptation and redistribution with attribution, a licence link,
change notices and no additional restrictions. This can accommodate research,
ML and transformed datasets within the licensor's authority. It does not grant
unheld copyright, privacy, publicity or other excluded rights. Dataset-level
CC BY evidence for Invoice #31415 is stronger than a software-only inference,
but not proof every underlying document is cleared. MIT notices on Dike/RIT,
the CIC custom permission, and Contagio's restricted invitation have different
scopes; do not homogenise them into one permissive licence. No public release
of raw files, derived content or trained models is automatically cleared here.

| Relationship | Evidence level | Consequence |
| --- | --- | --- |
| Contagio → PDFMal2022 → Trap4Phish PDFs | Explicit source lineage in original documentation/paper; precise release correspondence unresolved | Treat as one related family until file-level reconciliation; no independent holdout claim |
| Nazario → Trap4Phish QR URL ancestry | Explicit paper source; match to Phase 1 2024/2025 records not established | Retain ancestry flag; future cross-layer URL/content checks required |
| MalwareBazaar → Trap4Phish Office / Dike Office | Shared upstream collection, exact duplicates unknown | Future hash, template/campaign and collection-period checks |
| VirusTotal → PDFMal2022 / RIT; other malware portals → Invoice | Shared portal risk, no quantitative overlap measurement | Repository names/date differences do not prove independence |
| Crawled benign documents across candidates | Plausible shared URLs/content, unmeasured | Future exact/near-duplicate checks; preserve real/generated source distinctions |

No samples were hashed or compared, and no overlap percentage is asserted.
Language distributions are unqualified across these sources. Neither multilingual
coverage nor true email-delivery provenance should be claimed from format diversity.

## Next qualification and future handling

**Best next candidate: Invoice #31415, for A rather than an assumed B task.**
Its dataset-specific CC BY declaration, advertised raw files, published methods
and benign macro hard negatives justify first documentary qualification.
This is not acquisition approval. Trap4Phish is second for breadth, subject to
the more substantial count, ancestry, raw-release and mixed-origin questions.

Obtain authoritative documentation or a publisher-supplied non-payload manifest
addressing these gates before proposing acquisition:

1. Exact release inventory, file hashes/true formats and file-to-original-label
   mapping, including features versus originals and count discrepancies.
2. Content-rights scope for crawled/submitted files, attribution/redistribution
   obligations, permitted transformations/model outputs and relevant exclusions.
3. Privacy/anonymisation procedure, residual PII/tokens/victim information,
   lawful research basis, access/retention and acceptable publication limits.
4. Verdict dates/thresholds, ambiguous cases, benign verification and separate
   deception evidence; no fraud labels inferred from a paper title.
5. Original-byte and embedded-object/macros/URL preservation statement;
   parent-email availability if any; source, campaign and duplicate controls.

No external contact was made. If these artefacts are not public, prepare a
specific clarification request for separately authorised contact; do not fetch
samples to work around missing permission or documentation.

A later, expressly authorised acquisition proposal must define a bounded version,
role and manifest, restricted storage outside Git and the normal development
environment, and integrity/custody checks. Disable previews/indexing and
Office launches; isolate static parsers with resource limits, bounded unpacking
and controlled egress. Do not execute macros/samples, follow embedded URLs or
upload content to external scanners by default. Preserve licensed originals;
make sanitised derivatives traceable. Encrypted delivery is not a safety verdict.
Synthetic/inert fixtures remain separately identified and cannot demonstrate
natural-file detection performance. No training begins until the foundation,
label/privacy/rights gates and evaluation methodology are qualified.

## Change boundary

This task creates the strategy and attachment review and appends the source
register. Existing email research, source citations and Phase 1 decisions/data
remain preserved. No application code, scripts, tests or reports are changed;
no acquisition, sample processing, execution, ingestion or training is authorised
by this document.

## Invoice #31415 final release qualification: 2026-11-16

**Decision: INSUFFICIENT EVIDENCE. Acquisition remains on hold.**
This release-specific qualification refines the initial comparison above and
controls the next acquisition decision. The research collection and the public
archive must not be treated as identical without a release manifest. In
particular, **usable raw documents from both classes are advertised, but their
actual inclusion, class counts and label correspondence are not established by
the public documentation inspected**. This is an evidence gap, not a finding
that malicious files are absent, safe, sanitised or withheld.

### Evidence inspected and access boundary

| ID | Primary source | Evidence obtained |
| --- | --- | --- |
| I1 | [Zenodo record 4559436](https://zenodo.org/records/4559436), [official JSON metadata](https://zenodo.org/api/records/4559436) | Release description, licence, identifiers, dates and top-level uploaded-file metadata; JSON retrieved directly when browser retrieval failed |
| I2 | [Official file-list metadata](https://zenodo.org/api/records/4559436/files), [version-list metadata](https://zenodo.org/api/records/4559436/versions) | One uploaded ZIP and one published version in this record family; no separately listed README, manifest, feature CSV or analysis JSON |
| I3 | [Original publication](https://doi.org/10.1016/j.cose.2021.102582), [university bibliographic record](https://www.research.unipd.it/handle/11577/3438958), [university-hosted paper](https://www.research.unipd.it/bitstream/11577/3438958/2/1-s2.0-S0167404821004053-main.pdf) | Publication identity retained; direct publisher/PDF retrieval failed. Relevant publication text was read through the author-uploaded copy below |
| I4 | [Full paper uploaded by coauthor Constantinos Patsakis](https://www.researchgate.net/publication/357214120_Invoice_31415_attached_Automated_analysis_of_malicious_Microsoft_Office_documents) | Original article text, especially sections 2.1, 3 and 4; distinguishes the paper itself from ResearchGate's later citing-paper excerpts |
| I5 | [Corresponding author's university homepage, Datasets section](https://cssites.cs.unipi.gr/kpatsak/) | Indexed author documentation advertises tagged documents of both classes with VBA/DDE and extracted static features in CSV. Direct page retrieval failed; no linked payload was followed |
| I6 | [CC BY 4.0 legal code](https://creativecommons.org/licenses/by/4.0/legalcode.en), especially sections 1, 2, 3 and 5 | Scope of licensed rights, adaptation/sharing, attribution and excluded rights |
| I7 | [MalShare's official description](https://malshare.com/about.php) | Explicit warning that not every repository file is malicious; repository membership is not sufficient validation |

Only HTML documentation and JSON catalogue/file-list metadata were inspected.
Zenodo's advertised archive-container metadata endpoint returned **HTTP 403**;
no member listing was obtained. No ZIP content, range request, member preview,
sample, feature table or analysis output was fetched. A failed metadata listing
does not establish that no manifest exists inside the archive.

### Public archive composition: what is and is not established

I1–I2 expose this complete **top-level upload list**, not an internal file tree:

```text
Zenodo record 4559436
└── Malicious MS Office documents dataset.zip
    └── internal paths, members and counts: undocumented in retrieved metadata
```

The listed upload is 2,813,397,010 bytes; publisher checksum
`md5:370a255d61e90819712b2f009b719b5b`. The release is dated 2021-02-24;
metadata's last modification is 2021-02-24T12:27:18.704127+00:00. These are
publisher metadata, not a locally verified archive size/checksum or scan date.
Version DOI is `10.5281/zenodo.4559436`; `10.5281/zenodo.4559435` is its concept
DOI, not evidence of a separate feature deposit. [I1–I2]

| Question | Documentary finding | Qualification consequence |
| --- | --- | --- |
| What is advertised? | Release description names benign/malicious Office documents and extracted static features; the author page additionally identifies CSV features and tagged documents [I1, I5] | Substantive raw-document advertisement, not an authenticated member inventory |
| Are original malicious and benign files both in the ZIP? | Both classes are advertised; exact members and preservation history are not documented in the retrieved evidence | **Both-class raw availability remains unverified**; do not assert either presence or absence as inspected fact |
| Are all 15,571 malicious files public? | That number describes the paper's research pool, not an official archive-member count [I4, section 4] | Full release coverage unknown |
| Are all 2,736 benign files public? | Likewise a research count, without release-level correspondence [I4, sections 3–4] | Full release coverage unknown |
| Is only a subset shared? | No explicit subset inventory or inclusion/exclusion statement located | Neither full inclusion nor a particular subset can be inferred from size/title |
| Is there a filename/hash-to-label manifest? | Tagged documents are advertised; no externally exposed sample-level map, filename convention or class directory scheme was established [I2, I5] | Existence inside the unread ZIP is unknown; do not invent paths or map filenames to classes |
| Are features a separate deposit/release? | Same release advertises features; I2 returns one family version and one uploaded ZIP, with no linked separate feature release established | No evidence for a distinct public feature deposit; an internal CSV, name, schema and row count remain unverified |
| Are analysis JSON reports public? | The paper describes JSON as an analysis intermediate, not an authenticated release inventory [I4, section 3] | Do not assume the ZIP contains JSON, reports or complete VirusTotal history |

### The paper's "officially shared files" statement

In section 4, printed page 6, the original paper states:

> “Note that none of the officially shared files was reported to be malicious.”

It follows the reported VirusTotal detections and precedes discussion of
variation between AV engines and scans. The passage does **not explicitly
identify the referenced file set**, tie it to Zenodo archive members, give a
release class count or specify a sanitisation/withholding procedure. The record
description and author page do not explain this sentence. [I1, I4–I5]

**Unresolved:** do not reinterpret the sentence as proving a benign-only public
archive, sanitised malware, harmless samples, missing malware, or zero AV
detections for every archived document. Nor does the broad both-class
advertisement resolve its referent. No authoritative clarification or erratum
was established in the inspected publication/release documentation. This
ambiguity is a material release-qualification blocker; it is not permission to
inspect payloads under the current task.

### Labels, validation and sample provenance

**Documented collection [I4, sections 3–4].** AppAny, Virusign and Malshare
supplied the malicious pool; section 4 also names VirusTotal. Of 15,571 scanned
files, 14,264 had at least one malicious AV verdict. Reported results use the
last scan, averaging 9.39 scans per document. The stated 2006–2020 span describes
recorded sample dates, not an exact scan schedule. Benign collection queried
726 government and 1,010 educational sites for XLS/XLSX/DOC/DOCX, retained
macro-bearing files and screened them using Triage/VirusTotal, selecting 2,736.

**Assessment and unresolved evidence:**

- The at-least-one-AV count is a reported statistic, not a fully specified
  acceptance rule for all source labels. The remaining **1,307** cases need
  explanation. Do not invent a majority-vote threshold, relabel them benign,
  or assume that dynamic analysis independently confirmed each one.
- The paper's format subtotals, 13,518 + 1,996 + 13, sum to **15,527**, leaving
  **44** against its malicious aggregate [I4, section 4]. Do not silently assign
  those files a type or transfer the discrepancy into archive counts.
- No per-sample scan timestamps, engine/version snapshots, disagreement policy,
  benign rejection threshold or executable label-assignment specification was
  established. Later studies' thresholds are not this release's protocol.
- Collection provenance and supplementary AV evidence are documented, but
  whether repository provenance alone determined any final labels is unresolved.
  MalShare itself warns of non-malicious entries [I7].
- A public per-file source URL/repository, acquisition date, original filename,
  hash, source label and release-member mapping was not established. Aggregate
  source names are not sample-level provenance. Macro-bearing crawled negatives
  are useful potential hard negatives, not representative ordinary documents
  or independently validated absence of deceptive content.

### Rights and privacy

**Verified declaration:** I1's `metadata.license.id` is **`cc-by-4.0`**, with
`access_right: open`. It is a declaration on the release describing documents
and features; it should not be dismissed as merely a metadata/software licence.
The API catalogues the resource as `publication/article`, but that category does
not prove a different scope or establish rights over individual members. No
per-file exclusions or rights chain are exposed by the inspected metadata.

| Use | Supported scope | Remaining issue |
| --- | --- | --- |
| Research and ML training | CC BY grants reproduction and adaptation of covered material; the paper studies ML. This supports, rather than explicitly names, ML use [I4, I6] | Must identify actual released material, lawful processing basis and the licensor's authority over underlying documents |
| Modification / derived datasets | Covered material may be adapted and shared, retaining attribution, licence link, supplied notices and change indications [I6] | Third-party text/images/code, provenance and sanitisation rules still require resolution |
| Derived models / results | No research-only, noncommercial or share-alike restriction follows from this release's CC BY declaration [I6] | No release-specific model-output clause established; whether outputs reproduce protected material and which obligations attach is not automatically settled |
| Raw redistribution | CC BY permits sharing within licensed rights, subject to its conditions [I6] | Public download access and the declaration do not prove every third-party file is cleared for republication |

The article's **CC BY-NC-ND** notice concerns the article, not an automatic
replacement for Zenodo's CC BY dataset declaration [I4]. Conversely, the dataset
declaration does not relicense unheld rights. Exact applicable upstream terms,
their historical versions and per-file permissions/exclusions were not
established; do not assert either blanket clearance or a specific undocumented
third-party prohibition.

The paper relies on a public-source/implied-consent rationale [I4, section 3].
That is not documented individual consent, authorisation by all rights holders,
or a privacy/sanitisation protocol. No release-specific PII review, redaction
log or deletion policy was established. Author fields, document text, paths,
embedded victim information and tokens are potential exposures; their presence
in particular archive members was not inspected. CC BY does not itself license
privacy/publicity rights [I6]. Restricted future access and a documented privacy
assessment remain necessary; sanitisation must not be assumed from the sharing
sentence.

### Technical suitability: originals, features and JSON are distinct

The paper's analysis used metadata/VBA extraction and sandbox observations stored
as JSON, and reports static classification features [I4, sections 3 and 5].
This establishes what the researchers analysed, not which complete artefacts
they deposited. PhishKeen performed none of that processing.

| Requirement | Documentary position | Evidence required before claiming preservation |
| --- | --- | --- |
| OOXML packages and legacy Office compound-file structures | General format discussion in paper section 2.1; no authenticated archive format inventory | Member hashes, true formats, original/conversion history and format counts |
| VBA projects, source, p-code and macro-bearing documents | Dynamic-feature documents advertised [I5]; no release fidelity guarantee | Whether projects/streams are intact, removed, rewritten, password-protected or otherwise altered |
| Embedded OLE objects/files | No release-level completeness statement established | Object/member preservation and any stripping or deactivation policy |
| External relationships, hyperlinks and templates | No release-level completeness statement established | Retention of relationship parts/targets; absence of downloaded dependencies recorded separately |
| Document metadata | Research extraction does not establish original metadata retained in published files | Metadata sanitisation/removal history and original-byte correspondence |
| DDE/XLM, obfuscation and other dynamic features | Research discussion or feature indicators are not deposited executable structures | Actual per-format feature coverage and alteration history |
| Feature CSV | Advertised by author [I5]; internal filename/schema unverified | Per-row file identifier, label definition, extraction version, exclusions and raw-file mapping |
| Analysis JSON | Intermediate described by paper; release inclusion unverified | Report inventory/schema, sample mapping and distinction between observed behaviour and source truth |

Do not reconstruct a document from features/JSON or claim that extracted VBA is
the complete original Office file. External-link preservation does not imply
remote resources remain available, and must not prompt link retrieval. Original
email headers, MIME trees, delivery context and natural parent-email pairing
remain unestablished. Byte-fidelity inspection would be a later authorised task,
not something settled through public documentation alone.

### Research role and next decision gate

**Permissible now:** documentary research and planning only. No acquisition,
ingestion, model training or redistribution has been approved. If later
qualified, its strongest role remains **A: static malicious-Office detection**,
with independently reviewed macro-bearing negatives. Feature-only research would
need its own release/schema/rights qualification if originals are unavailable.
No source-level content-deception labels, representative benign population,
multilingual distribution or independent evaluation eligibility is established.
It cannot currently qualify B deception detection or natural end-to-end email
evaluation. A lack-of-macros shortcut must not become PhishKeen's general benign
rule.

**Next action: obtain authoritative release documentation before acquisition.**
The minimum resolving evidence is:

1. A non-payload member manifest: paths, hashes, actual format, original source
   class, counts and class mapping; identify omitted/transformed documents and
   feature/JSON artefacts. Explicitly answer whether all **15,571 / 2,736** are
   included, or provide the exact public subset and reconciliation.
2. A publisher explanation of the section 4 sharing statement, naming the set
   it refers to and any withholding, sanitisation or verdict policy.
3. Rights scope for underlying third-party documents, source restrictions and
   attribution/redistribution requirements; privacy review and alteration history.
4. Sample-level provenance/verdict protocol with scan dates, unresolved AV cases,
   benign screening criteria and original-structure preservation statement.

No single missing legal fact is inferred as a prohibition. Nevertheless, the
unresolved public-release composition alone prevents a defensible bounded
raw-document acquisition decision today. If no public supplement provides these
answers, the next step is a narrowly scoped author clarification request, with
contact separately authorised; **no contact was made**. Do not download the
archive to bypass the present restriction or to settle missing permissions.

This qualification appends evidence without deleting earlier research or
citations. Only this attachment review and the source register are updated.

### Final qualification recheck: 2026-11-16

**Release decision remains INSUFFICIENT EVIDENCE.** This recheck preserves the
earlier findings and citations above. It independently retrieved I1 and I2 as
official JSON metadata; it did not retrieve archive bytes or document members.
The browser could not retrieve Zenodo, but direct metadata requests succeeded.

| Rechecked evidence | Result and limit |
| --- | --- |
| Record metadata, I1 | Description advertises both document classes and static features; `metadata.license.id = cc-by-4.0`, `access_right = open`. The declaration is verified, while authority over every underlying third-party file remains unresolved |
| Uploaded-file metadata, I2 | Exactly one entry: `Malicious MS Office documents dataset.zip`, 2,813,397,010 bytes, `md5:370a255d61e90819712b2f009b719b5b`. No separately uploaded class manifest, README, feature table or JSON report is listed |
| Version metadata, I2 | `hits.total = 1`, record 4559436. This establishes one published version in this family, not that no other deposit exists anywhere. No separately identified feature deposit was established |
| Archive-member metadata | The advertised `/files/Malicious%20MS%20Office%20documents%20dataset.zip/container` endpoint again returned HTTP 403. Internal structure and any internal manifest remain unknown; no content endpoint, range request or member preview was used |
| Author documentation, I5 | Indexed university page again advertises tagged documents from both classes with VBA/DDE and static CSV features. This supports the advertisement, without supplying exact class coverage or an internal tree |

The coauthor-uploaded publication text (I4), sections 3–4, was rechecked directly.
It describes repository collection with supplementary VirusTotal information,
macro-bearing crawled negatives screened with Triage/VirusTotal, and latest-scan
results rather than first-scan results. It still supplies no reproducible final
label acceptance threshold, exact scan dates or public sample-to-source map.
The sharing sentence remains between the detection totals and scan-variation
discussion, without an explicit definition of its referenced set. No inspected
publication or repository documentation resolves that referent. These observations
do not establish repository-only labelling or a benign-only public release.

**Decisive answer:** usable malicious and benign raw documents are **advertised,
not established as a complete, labelled, structurally preserved public release**.
Neither all 15,571 malicious nor all 2,736 benign documents can be certified as
publicly included. A subset is also unproven. Original Office structures, VBA,
embedded objects, external relationships and metadata remain unverified; features
and intermediate JSON cannot establish their preservation. CC BY supports reuse
of covered material subject to its conditions (I6); third-party rights, upstream
restrictions and privacy/sanitisation evidence remain unresolved.

Permissible role now is documentary research only. A later qualified release
could support technical Office-malware research with reviewed macro-bearing
negatives, not automatic phishing/deception truth or paired email evaluation.
Before reconsidering bounded acquisition, obtain the non-payload class manifest,
count reconciliation, sharing-statement clarification, label/provenance protocol,
rights/privacy account and preservation history specified above. No samples were
downloaded, extracted, opened, executed or processed; no training or author
contact occurred. Only the two authorised Phase 2 review/register files changed.

### Current-session evidence and preservation audit: 2026-11-16

This audit preserves the earlier qualification and citations. A fresh direct
request to the [official record API](https://zenodo.org/api/records/4559436)
confirmed the description advertises benign and malicious Office documents plus
static features, `license.id = cc-by-4.0` and open access. Its uploaded-file list
contains one `Malicious MS Office documents dataset.zip`, 2,813,397,010 bytes,
`md5:370a255d61e90819712b2f009b719b5b`. These are catalogue facts, not an
inspection of archive members. The browser and initial restricted-network
request failed; the subsequent metadata-only request succeeded. Earlier member
endpoint failures remain historical observations, not a new member inventory.

The [coauthor-uploaded original article](https://www.researchgate.net/publication/357214120_Invoice_31415_attached_Automated_analysis_of_malicious_Microsoft_Office_documents)
was rechecked. Its sharing sentence does not identify a release member set.
It therefore cannot establish which original documents are publicly included.
The research totals, VirusTotal detection statistic and macro-bearing negative
selection remain research-collection evidence, not archive membership proof.
No newly inspected evidence resolves the earlier release, provenance, fidelity,
third-party-rights or privacy blockers. **INSUFFICIENT EVIDENCE** remains the
final qualification; neither acquisition nor training is approved. Obtain an
authoritative non-payload class/hash manifest and clarification of the sharing
sentence before reconsideration. The prospective role is technical Office-malware
research and reviewed benign macro testing, not invoice-fraud ground truth.

Preservation procedure: SHA-256 baseline and post-edit comparisons cover all
36 pre-existing files outside `.git` and `__pycache__`, excluding only the two
authorised review/register files. This includes Phase 1 scripts, tests, reports,
data and the existing application/model files. All 36 comparisons passed;
earlier bytes in both authorised documents were retained as exact prefixes.
No sample download, document processing, embedded-link visit, model training,
application change, commit or push was performed.

### Final acquisition gate verification: 2026-11-16

**Decision: INSUFFICIENT EVIDENCE. Do not acquire.** This verification retains
the preceding research and decisions. It independently reread official record,
file-list and version-list JSON [I1–I2], the coauthor-uploaded article [I4],
indexed author documentation [I5], CC BY legal code [I6] and MalShare's warning
[I7]. Restricted-network requests failed; metadata-only network access succeeded.
The container-list endpoint returned HTTP 403 again. No archive content endpoint,
range request, member preview or embedded document URL was accessed.

| Qualification question | Verified fact / interpretation / unresolved evidence |
| --- | --- |
| Exact public composition | **Verified catalogue:** one published family version; one upload, `Malicious MS Office documents dataset.zip`, 2,813,397,010 bytes, publisher `md5:370a255d61e90819712b2f009b719b5b`. No separate manifest, CSV or JSON upload is listed. Internal composition remains **unresolved** [I1–I2] |
| Usable original benign and malicious files | Both classes are explicitly **advertised**, alongside static features [I1, I5]. Actual member identities, original-byte fidelity and full coverage of either research class are **unresolved**. Neither 2,736 benign nor 15,571 malicious is a verified public member count; neither complete inclusion nor a particular subset is established |
| Research pool versus release | **Interpretation:** keep them distinct evidentiary objects until a member/class manifest connects them. This is not a verified claim that their contents differ |
| Filename-to-label and provenance map | **Unresolved:** no publicly exposed sample-level map established. An internal manifest may exist; the failed listing cannot prove its absence |
| Original files versus derivatives | Static CSV features are advertised separately as a representation, not a separate verified deposit [I5]. JSON is described as an analysis intermediate [I4]; public inclusion is unknown. Neither representation certifies preservation of Office packages, compound-file streams, VBA, embedded objects, external relationships, metadata or DDE/XLM structures |

The sharing statement's **literal claim** is no malicious reports for an
unspecified officially shared set in the VirusTotal discussion [I4, section 4].
It supplies no member mapping or explanation of exclusions/alterations. Its
referent remains unresolved; it proves neither benign-only publication nor
harmlessness, sanitisation or full publication of the research malware pool.
Detection is fallible evidence; no detection is not proof of benignness.

**Label assessment:** repository sourcing and supplementary VirusTotal evidence
are documented, not a reproducible universal acceptance threshold or complete
per-file scan-date/provenance history. Crawled macro-bearing negatives were
deliberately selected to challenge the classifier. They are real hard negatives,
not an ordinary-document population. See the detailed label audit above [I4, I7].

**Rights/privacy assessment:** verified dataset declaration is CC BY 4.0 [I1].
For rights actually held, it supports copying, adaptation and sharing with its
conditions; ML and derived-model use are not separately prohibited. Underlying
third-party authority, upstream restrictions, original-file redistribution and
model-output clearance remain unresolved. The article's CC BY-NC-ND 4.0 is
separate. No documented release privacy review or sanitisation was established
[I4, I6].

**Next action:** obtain a publisher-supplied non-payload path/hash/class manifest,
exact release counts, sharing-statement clarification, per-sample verdict and
source protocol, rights/privacy account and preservation history before another
acquisition decision. Prospective roles are static Office-malware detection,
reviewed benign macro-document testing and, only after fidelity qualification,
controlled parser evaluation. The title supplies no invoice-fraud labels.

**Preservation:** before/after SHA-256 comparison covers all 36 pre-existing
files outside `.git` and `__pycache__`, excluding only the two authorised Markdown
files. All 36 passed. Earlier bytes in both edited documents remain exact
prefixes. No samples, training, application/Phase 1 changes, commit or push.

## DikeDataset final qualification: 2026-11-16

**Decision: INSUFFICIENT EVIDENCE. No acquisition is approved.** This section
qualifies exactly **`iosifache/DikeDataset`**, located first in section 3 and the
register's attachment comparison. It preserves all earlier citations and
decisions. Other mirrors and the separate `iosifache/dike` analysis platform are
not substituted for the dataset release.

### Primary evidence and version

| ID | Official / original source | Evidence and boundary |
| --- | --- | --- |
| D1 | [Creator repository and methodology](https://github.com/iosifache/DikeDataset) | Dataset identity, collection/label protocol, intended ML use; documentation only |
| D2 | [Repository API](https://api.github.com/repos/iosifache/DikeDataset), [main commit](https://api.github.com/repos/iosifache/DikeDataset/commits/main), [history](https://github.com/iosifache/DikeDataset/commits/main/), [tags](https://api.github.com/repos/iosifache/DikeDataset/tags), [releases](https://api.github.com/repos/iosifache/DikeDataset/releases) | Fresh JSON: created 2021-03-10T10:59:27Z; main commit `5200762e5db1d33b77a125a6964fed49b3c2dd2d`, dated 2023-07-19T19:16:13Z; no tags or GitHub releases returned. History shows file/label publication in March 2021; creation is not a sample capture date |
| D3 | [Pinned recursive Git tree](https://api.github.com/repos/iosifache/DikeDataset/git/trees/e485348272b687b2abaa2e8dfd307442c2c17006?recursive=1) | Fresh non-truncated path/blob metadata; tree `e485348272b687b2abaa2e8dfd307442c2c17006` belongs to the D2 commit. Earlier section 3 calls `5200762...` a tree; precisely it is the commit accepted by the tree endpoint, not its root-tree object ID |
| D4 | [Collection script](https://github.com/iosifache/DikeDataset/blob/5200762e5db1d33b77a125a6964fed49b3c2dd2d/others/scripts/get_files.sh) | Source text inspected, never executed; extension filtering and hash renaming, with no Office conversion command |
| D5 | [Linked continuous VirusTotal scanner](https://github.com/iosifache/dike/blob/main/codebase/scripts/continuous_vt_scan.py) | Source text inspected, never executed; exact vote categories, report retrieval and output fields. This linked platform code is explanatory evidence, not proof of the exact code revision used for every published row |
| D6 | [Repository MIT licence](https://github.com/iosifache/DikeDataset/blob/5200762e5db1d33b77a125a6964fed49b3c2dd2d/LICENSE) | Copyright 2021 Iosif George-Andrei; software/documentation grant, notice condition and non-infringement disclaimer |
| D7 | [Upstream Figshare PE dataset](https://figshare.com/articles/dataset/Malware_Detection_PE-Based_Analysis_Using_Deep_Learning_Algorithm_Dataset/6635642) | Primary upstream description, posted 2018-06-22, CC BY 4.0; no archive fetched |
| D8 | [MalwareBazaar FAQ](https://bazaar.abuse.ch/faq/), [current abuse.ch terms](https://abuse.ch/terms-of-use/) | Current submission/access policy and AI-training restriction; distinguish from historical collection terms |
| D9 | [Creator's platform README](https://github.com/iosifache/dike), [linked bachelor thesis repository](https://github.com/iosifache/BachelorThesis) | Original academic context located: Romanian bachelor thesis, *Platform for Automatic Analysis of Malicious Applications Using Artificial Intelligence Algorithms*, Military Technical Academy Ferdinand I, Bucharest. Repository descriptions inspected; thesis PDF not downloaded or opened |
| D10 | [Trap4Phish original paper, section III](https://arxiv.org/html/2602.09015v1), [PDFMal2022 official methodology](https://www.unb.ca/cic/datasets/pdfmal-2022.html), [CIC-SGG-2024 official source](https://www.unb.ca/cic/datasets/sgg-dataset-2024.html) | Source lineage and downstream reuse, not file-level overlap measurements |

No inaugural peer-reviewed DikeDataset paper or dataset DOI was established.
The linked thesis is relevant original academic context, not a newly verified
peer-reviewed dataset paper. Papers listed as users of the dataset are later
uses. Use the commit above as the reproducible release identifier, not an
invented semantic version or the year of a later citation.

### Verified composition and raw availability

Counts below are independently counted **Git blob paths under `files/`** at D3.
They are not locally inspected originals, CSV row counts or thresholded verdicts.

| Published folder / suffix | Benign-folder entries | Malware-folder entries | Total |
| --- | ---: | ---: | ---: |
| Office, renamed `.ole` | 100 | 1,871 | **1,971** |
| PE, `.exe` | 982 | 8,970 | 9,952 |
| All sample entries | **1,082** | **10,841** | **11,923** |

All 11,923 sample stems match 64 lowercase hexadecimal characters; no duplicate
stems occur across these paths. This verifies filename identifiers only, not
their equality to SHA-256 of unacquired bytes. Git blob IDs are separate Git
object identifiers. No `.pdf`, `.html` or other sample suffix occurs in this
tree; this does not inspect embedded content or authenticate true file types.

**Raw-file answer: yes, public repository file blobs from both Office folders
are represented, not merely a feature table** [D1, D3–D4]. Downloadability is
documented by public Git hosting and the raw-file layout; no transfer was tested.
Original collected formats are documented as DOC/DOCX/DOCM, XLS/XLSX/XLSM and
PPT/PPTX/PPTM before `.ole` renaming [D4]. Per-format counts are unavailable.
The name `.ole` does not establish binary compound-file format for OOXML inputs.
Original bytes and completeness remain unverified.

D3 separately lists `labels/benign.csv` (94,228 bytes), `labels/malware.csv`
(1,934,989 bytes), `others/vt_data.csv` (13,346,620 bytes), explanatory scripts,
plots and tables. These are label/analysis artefacts, not replacements for raw
documents. No pre-extracted static-feature matrix was identified in the tree.
Sample-level hash-linked label manifests **exist as advertised CSVs** [D1, D3];
they were not fetched. Completeness, row-to-file equality and individual values
are not verified. This is stronger evidence than an absent manifest, but not a
completed manifest audit.

### Labels, validation and provenance

**Documented protocol [D1]:** malicious Office sources are twelve MalwareBazaar
daily archives; benign Office files are 100 manual DuckDuckGo-result downloads.
PE files derive from Figshare. Names use SHA-256. Malice is `2*m/(2*m+b)`;
family scores normalise scanner tag votes. Benign scores are assigned zero.
The suggested 0.4 cutoff is illustrative. ML training is an explicit intended
use. Neither independent benign validation nor per-file source URLs is
documented. Collection is human-assisted; malicious scores are automated,
not documented human-adjudicated truth.

**Important implementation refinement [D5]:** the scanner requests existing
VirusTotal `/files/{hash}` information and reads `last_analysis_results`; the
code does not request a fresh rescan. Both `malicious` and `suspicious`
categories increment `m`; every other category increments `b`. Thus a
non-detection or unsupported/error result can enter the denominator as a
"benign vote" rather than an affirmative clean verdict. It tokenises vendor
result strings and writes hash, two vote counts and tags, not per-engine
snapshots or scan dates. No scanner/API was run by PhishKeen.

| Field / label | Meaning and reliability limit |
| --- | --- |
| `hash` | Advertised SHA-256 join key; not a source URL or independently checked byte hash |
| `type` | Integer file-type field in published schema [D1]; exact numeric encoding was not established in inspected documentation; do not assume 0/1 encodes malice |
| `malice` | Weighted scanner score above; not a calibrated probability, analyst confidence or definitive security verdict |
| `generic`, `trojan`, `ransomware`, `worm`, `backdoor`, `spyware`, `rootkit`, `encrypter`, `downloader` | Normalised tag-derived broad malware-category memberships [D1], not necessarily exclusive named threat-actor families or demonstrated behaviours |
| Benign zero memberships | Assigned negative labels; zero is not proof of independent scanner agreement, macro absence or legitimate content |

**Assessment:** retain continuous labels and raw vote distinctions if ever
qualified. Engine disagreement is reflected in vote counts/soft memberships,
but engine correlation, false positives, temporal drift and category-mapping
errors remain. The README's summary reports malice as low as 0.235294 [D1],
so malware-folder membership cannot be substituted for a universal binary
threshold. Exact class totals after any threshold remain unknown without an
authorised label audit. No calibrated confidence intervals, adjudication study,
per-sample scan dates or independent benign Office verification were established.
Platform support for analyst-provided labels [D9] does not prove analysts
reviewed these dataset samples.

The collection script loops over the 15th of every month in **2020 and 2021**
[D4], whereas D1 describes twelve previous-month archives. This is a documented
reproduction discrepancy, not proof that all 24 requested archives succeeded or
that any particular file was captured on that date. Obtain the actual dates and
per-hash source export mapping. Exact original filenames, benign URLs, content
authors, sample capture times and rights evidence are not established by a hash.

Figshare reports 8,970 malware / 1,000 benign PE binaries, sourced from
VirusShare/Malicia and installed legitimate applications, with VirusTotal
verification [D7]. Dike's 982 benign PE paths leave an **18-file difference**;
deduplication or exclusions are not established explanations. Those upstream
PE claims do not validate the separately crawled Office negatives.

### Licensing and privacy qualification

**Verified:** MIT is the repository declaration [D6]. For covered material it
allows use, copying, modification, publication, redistribution, sublicensing
and sale with the copyright/permission notice; it has no academic-only or
noncommercial restriction. Its wording covers software and associated
documentation and disclaims non-infringement. It does not establish ownership
or permission for each third-party Office document. Research and ML intent
[D1] do not cure missing underlying rights or automatically clear trained models.

**Upstream distinction:** Figshare independently declares **CC BY 4.0** [D7];
retain its attribution/notice obligations where applicable, not MIT alone.
That declaration still does not demonstrate rights over every constituent
commercial executable. Search-engine discovery grants no document-content
licence. No per-document Office permission or rights chain was established.
Modification, redistribution and model publication of underlying content remain
unqualified even though MIT permits these uses of covered repository material.

**New material restriction to resolve:** D1 describes MalwareBazaar as CC0.
Current abuse.ch terms, effective **2025-11-04**, updated **2026-10-21**, include
MalwareBazaar and require Spamhaus' prior written consent for AI training using
Data or Confidential Information (section 7.3) [D8]. They also impose access/fair
use and possible commercial subscription conditions. Their express CC0 exception
names other platforms, not MalwareBazaar. This is a current upstream restriction,
not evidence that Dike's historical copy is automatically subject to it or that
a previously valid CC0 grant was revoked. Establish historical terms, scope,
licensor authority and any required permission before ML acquisition; do not
resolve that conflict by assuming either unrestricted rights or retroactivity.

**Privacy: unresolved.** No dataset-specific privacy review, informed consent,
PII inventory, sanitisation/redaction record or removal policy was established
in the inspected sources. Public discovery and hash renaming do not anonymise
document bodies or metadata. Author names, local paths, correspondence or victim
details are potential risks, not observed sample findings. No documents were
opened to test them. Require a source-side privacy account and a defined future
restricted review/retention basis before acquisition.

### Technical preservation and research roles

| Requirement | Supported evidence / unresolved limit |
| --- | --- |
| Office structures and VBA | D4 documents file selection and renaming without an explicit conversion step. This supports a raw-file lead; it does not certify intact legacy streams, OOXML members, VBA source/p-code, macro coverage or absence of corruption/encryption |
| Embedded objects, external relationships, links and metadata | No preservation guarantee, sanitisation history or per-file structure inventory established. Raw hosting alone cannot certify any of these; never retrieve linked resources |
| PDF structures and embedded PDF objects | No standalone PDF sample representation documented in D3; unsuitable as a qualified PDF benchmark. Embedded PDFs inside Office files remain unknown |
| HTML and scripts | No standalone HTML corpus documented; unsuitable as a qualified HTML/script benchmark. Embedded HTML/scripts remain unknown |
| Other static structures | Dike platform extractors [D9] are software capabilities, not proof of released per-file content or feature availability. Labels, VT outputs and plots cannot reconstruct original bytes |

| Proposed role | Assessment |
| --- | --- |
| Malicious-file detection | Conditional Office soft-label research lead; must resolve rights, labels, format mapping and source effects first. PE is outside this attachment-document qualification |
| Benign-document classification | Insufficient validation and only 100 source-selected Office negatives; not representative ordinary documents or verified legitimate/deception-free attachments |
| Hard-negative testing | Macro-bearing benign coverage is unestablished; cannot yet claim a benign-macro challenge set. Could qualify selected negatives after review |
| Parser/extraction testing | Conditional Office lead after true-format, fidelity, coverage and rights checks; no approved parser acquisition now |
| Independent evaluation | Not qualified: source/campaign leakage, label dependence, temporal sampling and prior reuse need controls |
| Deceptive-document detection | No per-file fraud, lure, invoice or credential-deception labels established; file maliciousness is a separate task |

**Overlap [D7, D10]:** MalwareBazaar is a documented shared upstream with
Trap4Phish's malicious Office data; exact hash/template/campaign intersections
are unknown. Trap4Phish citing Dike is not proof of direct sample reuse.
PDFMal2022 uses Contagio/VirusTotal PDFs; no direct Dike reuse or intersection is
established, and format labels alone cannot prove no embedded/shared material.
Dike inherits the Figshare PE pool and its VirusShare/Malicia lineage. CIC-SGG-2024
explicitly derives graphs from Dike and other PE datasets; these are related
evaluations, not independent corroboration. Invoice #31415/other malware portals
may share submissions, but no exact overlap was measured. No samples or CSVs
were acquired for comparison.

### Decision, remaining blockers and next action

**INSUFFICIENT EVIDENCE** retains the earlier acquisition hold. Both Office
classes have public raw-file entries and hash-linked label artefacts, which is
stronger raw availability evidence than a feature-only release. It is not
sufficient for permission, reliable negatives, intact structures or independence.
No acquisition, training or redistribution is approved by this review.

Next obtain a maintainer-supplied non-payload manifest linking hash, path, true
format, source/date, verdict protocol and applicable rights; reconcile label
rows, collection dates and the PE count difference. Request historical upstream
licence evidence and clarification of current AI-training restrictions, benign
validation/macro coverage, privacy/sanitisation and byte-preservation history.
Plan future source/hash/campaign split controls. Contact requires a separate
instruction; none was made. Only after these gates are resolved should a bounded
**Office-only** acquisition proposal be reconsidered.

**Preservation and scope:** SHA-256 baselines and post-edit checks cover all 36
pre-existing files outside `.git`/`__pycache__`, excluding only the two authorised
Markdown documents; all 36 passed. Earlier bytes in both edited documents remain
exact prefixes. This task read documentation, code as text and catalogue/tree
metadata only: no dataset/sample/label-table download, extraction, document
opening/execution/processing, embedded-URL visit, training, application or Phase 1
change, commit or push.
