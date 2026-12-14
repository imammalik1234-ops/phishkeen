# Dataset source register

Phase 1 includes only the approved Nazario 2024 and 2025 collections. Checksums
and per-source label provenance are pinned in [nazario-sources.json](nazario-sources.json).
Raw files remain in `%USERPROFILE%\Downloads`, outside the repository.

| Source | Collection | Source-provided label | Label methodology |
| --- | --- | --- | --- |
| phishing-2024.txt | Nazario 2024 | phishing | Original collector's manual classification |
| phishing-2025.txt | Nazario 2025 | phishing | Original collector's manual classification |

Label provenance was supplied by the project owner: the collector's dataset
description states that the collector manually classified the records. A source
URL or archived description was not supplied; this implementation does not claim
to have independently verified that description or the individual labels.
Labels may contain errors. Every email retains its source-provided label.

Future validation decisions are stored separately, initially null with status
`not_independently_verified`. No ingestion rule changes a label based on content,
dates, metadata gaps or duplicate candidates. Other datasets require their own
explicit source registration and methodology; this label is not a global default.

See [Phase 1 ingestion](phase1-ingestion.md) for reproducible commands and decisions.

## Phase 2 research candidates

Reviewed 2026-11-16 (Asia/Singapore). **None approved; no datasets downloaded or
ingested.** These entries do not expand the Phase 1 source manifest or change
existing records, labels or validation decisions. Full findings and ranking:
[Phase 2 legitimate source review](phase2-legitimate-source-review.md).

Latest discovery: **five new documentary leads; zero approved acquisitions**.
See [fresh-source register](#fresh-source-discovery-register-2026-11-16).
Avocado has the clearest content-specific ML permission; VNSED is the first
fresh raw-mail clarification lead. NEST-Phish is synthetic. Corpus 200
`1326657.v1` remains **INSUFFICIENT EVIDENCE; acquisition on hold**, including
bounded acquisition; its earlier evidence history and decision are preserved.

| Candidate | Status / research priority | Label and count evidence | Limitations and outstanding questions |
| --- | --- | --- | --- |
| Apache SpamAssassin Public Corpus, proposed 20030228 ham archives | **INSUFFICIENT EVIDENCE**; final documentary decision; acquisition on hold | Publisher ham strata are source labels, not validated phishing judgments; unique eligible count unverified | Exact corpus licence and academic/ML/retention/redistribution scope unresolved; software Apache-2.0 not established for emails. Partial obfuscation, historical bias and unverified MIME/attachments remain. |
| CMU Enron, advertised May 7, 2015 release | Current three-candidate rank 3; defer acquisition; not approved | Publisher reports mailbox volume, not legitimate gold labels; validated legitimate count unknown; folder labels are organisational | No explicit standard corpus licence identified; privacy, class qualification, source-family overlap, missing attachments, altered addresses and reported 2026 integrity concerns require resolution. |
| AUEB Enron-Spam raw ham subsets | Reserve historical candidate; not approved | Authors document ham-selection/filtering; raw and preprocessed forms distinguished | Enron derivative, not independent data. Confirm count, raw correspondence, permissions, PII and overlap; maintainer README fetch timed out. |

Evidence: [SpamAssassin README](https://spamassassin.apache.org/old/publiccorpus/readme.html)
and [official archive listing](https://spamassassin.apache.org/old/publiccorpus/);
[CMU publisher](https://www.cs.cmu.edu/~enron/) and
[PII research](https://arxiv.org/abs/2001.10374);
[AUEB maintainer](https://www2.aueb.gr/users/ion/data/enron-spam/) and
[authors' methods](https://nlp.cs.aueb.gr/pubs/ceas2006_paper.pdf).

Preserve legitimate/ham, spam and phishing separately. Spam labels never imply
phishing, and unlabelled Enron messages never default to legitimate. Research
distribution is not proof of unrestricted reuse. Any acquisition requires its
own explicit human approval and release-specific provenance and eligibility
review; this register records candidates only.


### SpamAssassin final qualification: 2026-11-16

**Result: INSUFFICIENT EVIDENCE. Acquisition remains on hold.** This supersedes
prior seek-clarification wording; it is not an approval or a categorical finding
that every use is prohibited. See the
[final documentary qualification](phase2-legitimate-source-review.md#1-apache-spamassassin-public-corpus-final-documentary-qualification)
for the category/count table, full distribution inventory, permission matrix,
MIME/privacy limits and overlap evidence.

Evidence: [official listing](https://spamassassin.apache.org/old/publiccorpus/),
[README](https://spamassassin.apache.org/old/publiccorpus/readme.html),
[obsolete versions](https://spamassassin.apache.org/old/publiccorpus/obsolete/),
[software licence statement](https://spamassassin.apache.org/full/4.0.x/doc/spamassassin.html)
and [ASF licensing overview](https://www.apache.org/licenses/).

The accessible official listing is not a verified archive payload or integrity
check. No dataset, internal licence or individual record was retrieved. Published
counts are nominal, not unique/usable/approved counts. Ham is non-spam, not a
verified non-phishing label; no separate phishing category is established. The
released message format appears useful for parsing, but exact original fidelity,
MIME and attachment completeness are unverified.

No comprehensive corpus grant covering PhishKeen academic research, ML training,
modification, raw redistribution and derived-record publication was established.
Copyright retention does not itself forbid licensing; public availability does
not establish the missing scope. Apache-2.0 applies to the software and cannot be
assumed for third-party correspondence. Publication intent does not imply raw
record redistribution rights. Privacy controls and attribution cannot supply a
missing permission basis.

Known source ancestry: [IWSPA-AP](https://www2.cs.uh.edu/~shahryar/files/IWSPA-AP.pdf)
uses selected SpamAssassin legitimate mail; [AUEB Enron-Spam](https://nlp.cs.aueb.gr/pubs/ceas2006_paper.pdf)
uses SpamAssassin spam, not evidence that its Enron ham came from SpamAssassin.
Direct record overlap with CMU Enron, Nazario and other candidates is unestablished;
no independence guarantee or hash comparison is claimed. Historical versions can
overlap. Partial obfuscation and historical cleanup are not privacy/safety audits.

**Proceed without contacting organisers:** close this documentary review now, but
do not proceed to acquisition/training under this qualification. Contact is one
possible way to obtain new evidence, not a universal legal prerequisite; a scoped
institutional assessment or applicable documented grant could be another route.
Neither has been established. Recommended next action: prioritise a source with
clear published data-use permissions; reopen SpamAssassin only on new evidence.
No organiser contact, source approval, dataset download, ingestion or training.

### Non-Enron alternatives: evidence review, 2026-11-16

**No new source approved or acquired. No candidate is verified to satisfy every
requirement.** Ranks indicate further qualification priority among real-mail
alternatives, replacing the initial research priorities above. Full source,
licence, methods, privacy and format findings appear in the
[alternative review](phase2-legitimate-source-review.md#alternative-source-search-2026-11-16).

| Candidate / status | Evidence and intended-use licence | Labels / approximate size | Technical fit, privacy limitations and outstanding questions |
| --- | --- | --- | --- |
| SpaPhish v5; alternative rank 1; seek clarification before acquisition; not approved | [Creators' repository](https://data.mendeley.com/datasets/hz2d6gz7pc/5), dataset-level CC BY 4.0; individual-record rights chain/file exceptions not audited | Per-record class and source hash; documented mapping 0 legitimate / 1 phishing; 664 legitimate of 1,395 | Prefer possible Spanish evaluation role. Anonymised CSV cannot reconstruct original headers/MIME. Consent evidence now documented; licence-purpose wording, v4/v5, binary adjudication, third-party rights and raw availability remain unresolved. |
| Corpus 200 Emails; INSUFFICIENT EVIDENCE for labelled-source approval; first future acquisition priority relative to Webis | Creator deposit metadata now checked directly: [1326657 API](https://api.figshare.com/v2/articles/1326657), [1326662 API](https://api.figshare.com/v2/articles/1326662); both data CC BY 4.0 | 1326657 declares 100 ham / 100 spam; individual class map and criteria unverified; three languages declared | 200 individual `.eml` files versus one archive; equivalent contents not proved. Full MIME, rights provenance and privacy protocol unresolved. Do not count 400 records or treat deposits as independent. |
| Ling-Spam; alternative rank 3; fails current permission/format gates | [AUEB publisher/download index](https://nlp.cs.aueb.gr/en/software_data.html); explicit data-use grant not established | Creators report approximately 2,412 list-derived legitimate and 481 spam messages | Subject/body benchmark lacks original headers and attachments; narrow historical topic. Need licence and sufficient privacy documentation; public-list origin is not consent. |
| Mirage Hamlet; separate parser-testing lead; excluded from legitimate training | [Maintainer repository](https://github.com/mirage/hamlet) explicitly applies CC0 to generated corpus | No semantic ham labels; published unique file count unverified; generation iterations are not dataset size | Generated, non-human-readable MIME fixtures, not real correspondence. Avoids inbox harvesting; attachment inventory unknown. Potential parser tests only, subject to separate scope/approval. |
| TREC 2006/2007; excluded from current acquisition | [NIST notice](https://trec.nist.gov/data/spam.html) says distribution ceased over PII concerns; no current authorised grant established | Historical ham/spam benchmarks, not phishing gold labels | Do not use mirrors to bypass withdrawal. No acceptable current privacy basis or official download; reconsider only a publisher-governed replacement. |

Licence interpretation: [CC BY terms](https://creativecommons.org/licenses/by/4.0/),
[CC AI guidance](https://creativecommons.org/faq/#artificial-intelligence-and-cc-licenses)
and [CC0](https://creativecommons.org/publicdomain/zero/1.0/).
Privacy/third-party rights remain separate from copyright permissions. A paper's
or mirror's licence never automatically supplies rights in original emails.

Prioritise SpaPhish clarification for a possible Spanish text-only study; Corpus
200 is a weaker documentation lead. Neither currently supplies a verified raw-ham
replacement. Keep SpamAssassin on hold. Preserve real/synthetic provenance and
ham/spam/phishing categories separately; do not turn valid MIME fixtures into ham
or pair only Spanish ham with English phishing. No training or Phase 1 changes.

### SpaPhish focused qualification: 2026-11-16

**Decision recommendation: seek clarification; no acquisition or approval.**
See the [focused qualification and use comparison](phase2-legitimate-source-review.md#a-spaphish-v5-focused-qualification-2026-11-16)
for verified documentary findings, inference and remaining questions. No data
files, downloaded schema, report archives or raw emails were inspected.

Evidence: [v5 data record](https://data.mendeley.com/datasets/hz2d6gz7pc/5),
[methods and ethics statement](https://pmc.ncbi.nlm.nih.gov/articles/PMC13273897/),
[companion README](https://github.com/lbustio/spa_phish),
[CC BY legal scope](https://creativecommons.org/licenses/by/4.0/legalcode.en).

The documented public representation is anonymised text plus derived metadata.
Per-record labels are identifiable; source hashes are not checksums of released
CSV rows. Companion code requiring `.eml` inputs is not evidence of public raw
email availability. Full transport/authentication headers, original HTML, MIME
alternatives and attachment payloads cannot be reconstructed from summaries.
No lossless original-email ingestion claim is justified.

The dataset-level licence is explicit, but file-specific exceptions and authority
over every original correspondent's content remain unaudited. Clarify the paper's
research/education-purpose wording against CC BY, release-version differences and
binary-class adjudication. Do not treat persuasion agreement as class accuracy.
Contributor consent for anonymised derivatives is documented; residual privacy
and third-party rights still require review, without demanding unredacted mail.

Recommended role order after clarification and explicit approval:

1. Spanish text-based independent evaluation, with overlap checks and no tuning
   on the reserved test data.
2. Spanish-language stratum in broader multilingual testing, with both classes
   represented per language; not a multilingual corpus by itself.
3. Supplemental Spanish text training only under a separate eligibility/split
   decision; annotation rationales and target-derived fields must not leak labels.

Any later CSV adapter must preserve the full release and all source fields,
missingness, provenance and capability limits separately from derived views.
Do not invent headers or use the Nazario MBOX pipeline unchanged. Proposed
controls remain restricted local storage, encrypted backups, retention/deletion
rules, no public raw text or external uploads, and inert parsing without remote
fetches, HTML rendering, OCR or attachment execution. No adapter or model was
implemented. SpamAssassin remains on hold; Phase 1 remains unchanged.

### IWSPA-AP / CSDMC2010 / CMU Enron follow-up: 2026-11-16

**Only these three candidates are ranked here; none approved or acquired.**
This ranking concerns evidence for a legitimate-email source, not volume, and
does not replace the earlier alternative-source comparison. Detailed counts,
versions, permissions, privacy, overlap and four-use comparison are in the
[focused three-candidate review](phase2-legitimate-source-review.md#iwspa-ap-csdmc2010-and-cmu-enron-qualification-2026-11-16).

| Rank / candidate | Source and label evidence | Format and overlap limits | Permission/privacy status and next step |
| --- | --- | --- | --- |
| 1. IWSPA-AP; seek organiser clarification | [Original organiser task](https://dasavisha.github.io/IWSPA-sharedtask/); explicit legitimate/phishing targets; [v1 methods and split counts](https://www2.cs.uh.edu/~shahryar/files/IWSPA-AP.pdf) | Transformed body-only/header-body variants; no attachments. Known Nazario, SpamAssassin and Enron source families plus synthetic and leaked-source material; exact intersections unmeasured | [Current organiser access page](https://www2.cs.uh.edu/~rmverma/book.html) offers v2 academic request under [NDA](https://www2.cs.uh.edu/~rmverma/NDA.pdf). Confirm purpose-limited use, transformations/model release, provenance and ethical subset exclusions; no unrestricted redistribution. |
| 2. CSDMC2010; clarification hold | [Historical competition page](https://csmining.org/index.php/spam-email-datasets-.html) timed out. Surviving documents describe filename-associated ham/spam training labels, but disagree on release/split counts | Raw `.eml` is described, not locally verified; MIME/attachment completeness unknown. Reproduced README mentions unspecified other public corpora; no exact overlap with named candidates established | No authenticated current corpus licence or sufficient privacy protocol established. Locate organiser-issued manifest/terms and annotation method before considering acquisition; no phishing ground truth. |
| 3. CMU Enron; defer acquisition | [CMU publisher](https://www.cs.cmu.edu/~enron/) provides custodial history and circa half-million total volume, not ham labels. [Original paper](https://bklimt.com/papers/2004_klimt_ceas.pdf) examines folders, not legitimate classification | Released text/headers altered; attachments excluded. Known ancestry of AUEB Enron-Spam, IWSPA-AP and TREC05; exact overlap unknown | Research intent is not a full licence grant. Need rights/privacy qualification and independent class labelling; cannot treat every record as legitimate or claim independent phishing evaluation. |

For CSDMC2010, evidence provenance is especially important: a
[third-party reproduced ADCG README](https://github.com/warmspringwinds/email_spam_filtering)
describes a 2,500/1,827 split, while a
[research-use paper](https://www.mdpi.com/2079-9292/14/6/1215) reports a 4,327-message
training population. These are leads, not authenticated competing releases we
have inspected. Do not reconcile counts by assumption or inherit a mirror's
code licence. Refer to the review for the separate claims and limitations.

Use disposition: IWSPA-AP is a conditional historical text-classification lead;
CSDMC2010 may offer non-spam training and raw parsing after qualification; CMU
needs new class qualification. None supplies verified multilingual evaluation or
complete attachment-bearing original MIME. Spam and phishing remain distinct.

**Recommended next action:** clarify IWSPA-AP v2 with its organiser before an
acquisition proposal, especially a legitimate subset excluding leaked private
collections, current agreement scope and overlap/provenance mapping. Existing v1
numbers do not establish v2 size. No NDA signed, institutional identity submitted,
message sent, dataset downloaded, ingestion performed or training begun. Only the
Phase 2 review and this register were updated; Phase 1 remains unchanged.


### Corpus 200 and Webis-Gmane-19: qualification, 2026-11-16

Latest comparison and [full evidence review](phase2-legitimate-source-review.md#corpus-200-and-webis-gmane-19-qualification-2026-11-16).
Earlier statements that Figshare deposit metadata was wholly inaccessible are
superseded: the HTML pages still returned 403, but official metadata APIs worked.
Only catalogue metadata was read; no dataset files or emails were retrieved.

| Candidate / version | Evidence and source identity | Labels, format and rights | Qualification / priority |
| --- | --- | --- | --- |
| Corpus 200, DOI `10.6084/m9.figshare.1326657.v1` | [Official API](https://api.figshare.com/v2/articles/1326657): creator David Ruano-Ordas, 200 `.eml` entries, 4,326,189 listed bytes, deposit CC BY 4.0 | Balanced aggregate ham/spam description; no per-file class map or operational definition in checked metadata. Spanish/English/Portuguese declared. Underlying rights, privacy and MIME completeness not audited | **INSUFFICIENT EVIDENCE** for source approval; first proposed bounded acquisition scope after gates and human approval |
| Corpus 200, DOI `10.6084/m9.figshare.1326662.v1` | [Official API](https://api.figshare.com/v2/articles/1326662): same creator/title, one `corpus_200_emls.tar.gz`, 2,228,745 listed bytes, deposit CC BY 4.0; description claims RFC2822 | Likely archive packaging of the same collection is an inference, not verified member equality. No label mapping, per-language split or anonymisation protocol established | **INSUFFICIENT EVIDENCE**; optional later packaging comparison, not independent extra data |
| Webis-Gmane-19 concept DOI `10.5281/zenodo.3766984`, v1 DOI `10.5281/zenodo.3766985` | [Creator page](https://webis.de/data/webis-gmane-19.html), [official DOI relationship](https://api.datacite.org/dois/10.5281/zenodo.3766984), [version record](https://zenodo.org/records/3766985) | Restricted researcher/institution access; non-academic use and redistribution prohibited. Parsed JSON with reduced/pseudonymised headers, plaintext, detected language and segment classes; no ham/phishing targets | **REJECTED for the current prelabelled raw legitimate-email role**; defer acquisition. Possible separately scoped academic dialog/language research only |

Corpus relationship: both deposits are v1, published 2015-03-05 minutes apart.
There is no explicit related-material mapping in checked Figshare metadata.
Treat them as one potentially overlapping family, not 400 unique messages.
Catalogue MIME types/checksums and `.eml` suffixes do not certify content, class,
untouched headers, attachment completeness or payload equality. Full RFC/MIME
inspection remains a task for later explicit authorisation.

CC BY applies at each Corpus 200 deposit level; it is stronger evidence than a
software or mirror licence. Its grant supports relevant research/ML copying and
transformation within the rights licensed, with attribution and notices when
sharing. It does not prove authority over every sender/quoted passage or clear
privacy rights. The [CC BY legal scope](https://creativecommons.org/licenses/by/4.0/legalcode.en)
and the review distinguish these points. Exact ham/spam annotation criteria and
file mapping remain unknown; spam must not be converted into phishing.

Webis evidence: [original ACL paper](https://aclanthology.org/2020.acl-main.108.pdf)
describes a Gmane crawl and MIME-to-text preprocessing, not a ham-label study.
A raw WARC crawl is discussed separately from the identified processed release;
raw payload availability and completeness are not established by that reference.
The creator-linked [Internet Archive catalogue](https://archive.org/metadata/webis-gmane-19)
also marks access restricted. Do not bypass controls or assign an inferred CC BY
licence to correspondence. Address pseudonyms and reduced headers do not guarantee
that subjects/body text lack PII. No access request was made.

Language and evaluation: Corpus 200's per-language/per-class counts are unknown;
Webis has detected multilingual data dominated by English, but no security-class
truth. Neither supports independent phishing evaluation from existing labels.
Corpus 200 could become a small ham false-positive/format pilot after validation.
Neither dataset name guarantees independence from Nazario, SpamAssassin, Enron or
other candidates. No exact overlaps or cross-source hash checks were established.
The separate Enron segmenter experiment in the Webis paper does not prove that
Enron messages were added to the Gmane crawl.

**Recommended next acquisition priority: Corpus 200 `1326657.v1`, conditionally.**
First establish class interpretation, collection/rights and privacy evidence, then
present its 200-file scope for human approval. Do not acquire under the present
research task. Keep Webis deferred for this role and SpamAssassin's existing hold.
No dataset downloads, ingestion, raw-email processing or training; only the two
Phase 2 documents changed. Phase 1 remains intact.

### Corpus 200: final pre-acquisition qualification, 2026-11-16

**Decision: INSUFFICIENT EVIDENCE.** Priority scope is DOI
`10.6084/m9.figshare.1326657.v1`; it is not approved for bounded acquisition,
training, evaluation or ingestion. This entry supersedes its earlier conditional
acquisition recommendation. Full decision and evidence limits:
[final source review](phase2-legitimate-source-review.md#corpus-200-final-pre-acquisition-qualification-2026-11-16).

| Evidence / requirement | Verified finding | Outstanding gate |
| --- | --- | --- |
| [Exact v1 metadata, 1326657](https://api.figshare.com/v2/articles/1326657/versions/1) | David Ruano-Ordas; published 2015-03-05 13:57:45 UTC; 200 numbered `.eml` files; 4,326,189 listed bytes; aggregate 100 ham/100 spam; Spanish, English, Portuguese; CC BY 4.0 | No individual filename-to-class map established. No label/README sidecar listed. Do not infer classes from numbering, ordering or MIME tags. Operational definitions and annotation provenance are missing. |
| [Exact v1 metadata, 1326662](https://api.figshare.com/v2/articles/1326662/versions/1) | Same creator/title/licence; published 14:11:17 UTC that day; one 2,228,745-byte `corpus_200_emls.tar.gz`; description claims RFC2822 | No explicit cross-deposit equivalence. No archive/member comparison performed. Potential same-family packaging, not 200 additional independent records. |
| [Original associated 2015 publication](https://link.springer.com/chapter/10.1007/978-3-319-19638-1_27), reference 8 | Explicitly cites 1326662; [creator-uploaded manuscript passages](https://www.researchgate.net/publication/277871028_Combining_Scheduling_Heuristics_to_Improve_e-mail_Filtering_Throughput) describe reuse from the [2013 scheduling study](https://www.sciencedirect.com/science/article/abs/pii/S0164121213001805) | Retrieved text supports experiment/reuse context, not original mailbox provenance, exact labels, consent or anonymisation. Full 2013 experimental account not obtained; publisher 2015 full text is restricted. |
| Licence scope | CC BY declared on email datasets, not inferred from a software licence; [legal code](https://creativecommons.org/licenses/by/4.0/legalcode.en) supports copying/adaptation within licensed rights | Sender/quoted-work/attachment rights authority and exclusions unestablished; privacy rights remain separate. No finding that permission is absent or that every record is cleared. |
| Privacy and fidelity | `.eml` delivery and an RFC2822 claim; no email content inspected | Need documented privacy/anonymisation basis and preservation/removal history. Headers, multipart bodies, encodings, URLs and attachment completeness remain unverified. |
| Language / overlap / use | Three declared languages, no verified distribution; same-family overlap plausible | Other source-family intersections unknown; citations to other filters/corpora do not prove inclusion. No phishing ground truth, multilingual/class balance or independent evaluation eligibility established. |

The [related Wirebrush4SPAM README](https://github.com/wirebrush4spam/v.1.1.0)
provides filter-use documentation, not a verified Figshare class map or email
licence. Test/helper script retrieval failed; no inference was made from them.
Both Figshare v1 metadata responses have empty references/related-materials/
custom-fields and no linked resource DOI/title. No supplementary annotation or
privacy documentation was established through those fields. Unread payloads
could contain further information; they were not fetched to resolve it.

**Required next evidence:** (1) authoritative 200-file ham/spam mapping and label
method; (2) original collection/selection account and underlying-content licensing
basis; (3) anonymisation/privacy review and residual-risk account; (4) source-side
header/body/URL/MIME/attachment preservation statement, followed only later by
separately approved validation. An archive-member map is additionally needed if
1326662 is proposed as equivalent. These are missing evidence artefacts, not a
request to infer labels or process messages.

**Next action:** documentation clarification first; no acquisition now. Use a
public authoritative supplement if available, otherwise prepare a creator
clarification request for separately authorised contact. No contact was made.
If eventually qualified, propose only 1326657.v1 initially as a small pilot;
archive packaging adds no demonstrated independent data. Spam remains spam,
ham remains a source label, and neither implies validated phishing status.
Privacy controls for any future proposal include restricted encrypted storage
outside Git, minimal retention/exposure and inert local inspection.

Only the two Phase 2 documents are updated by this qualification. No dataset
payload downloads, email processing, model training or Phase 1 changes.

## Fresh-source discovery register: 2026-11-16

**Five credible new leads; none approved, acquired or eligible for ingestion.**
Ranks compare present evidence, not corpus size or permission to proceed.
All findings are documentary, not local email inspection. Detailed methods,
licence scopes, format losses, language/overlap limits and next actions:
[fresh source review](phase2-legitimate-source-review.md#fresh-legitimate-email-discovery-2026-11-16).

| Rank / candidate / original access | Composition and labels | Status, key evidence and outstanding gates |
| --- | --- | --- |
| 1. **Avocado Research Email Collection**, [LDC2015T03](https://catalog.ldc.upenn.edu/LDC2015T03), DOI `10.35111/wqt6-jg60` | Historical corporate mail; **no ham/phishing ground truth**. English catalogue designation, not a per-record language audit | **RESTRICTED-ACCESS CANDIDATE; NOT APPROVED.** Strongest documented ML rights/privacy governance; requires institutional agreements, restricted outputs, new human legitimate labels and downstream-model scope review. Not complete original MIME. |
| 2. **NEST-Phish**, [creator's Kaggle deposit](https://www.kaggle.com/datasets/emilywinokur/synthetic-email-corpus) | **146 synthetic stimuli: 77 legit / 69 phish**; intended non-phishing/phishing classes. English-facing study; no multilingual census | **SYNTHETIC EVALUATION LEAD; NOT APPROVED.** Dataset CC BY-SA 4.0 verified in official metadata. Enron-derived seed/scenario ancestry needs rights/leakage review; CSV and cue flags, not raw MIME. Exclude participant-level data from any initial email-only proposal. |
| 3. **Turkish Spam V01**, [UCI dataset 530](https://archive.ics.uci.edu/dataset/530/turkish+spam+v01), DOI `10.24432/C5WG7F` | **826 Turkish emails: 496 normal / 330 spam**; text/classification CSV | **TEXT-ONLY CANDIDATE; PRIVACY/PROVENANCE HOLD; NOT APPROVED.** Dataset CC BY 4.0; no authenticated original collection paper or sufficient annotation/privacy/underlying-rights account. No raw/MIME release documented. |
| 4. **VNSED Vietnamese email collection**, [original methods paper](https://vjs.ac.vn/jcc/article/download/22392/2543256498/2543290161), DOI `10.15625/1813-9663/22392` | **6,008 emails: 3,368 HAM / 2,640 SPAM**; reported cross-checking/folder labels | **INSUFFICIENT EVIDENCE; NOT APPROVED.** Strongest fresh natural-mail EML follow-up; no authenticated dataset repository/release licence located. Construction EML does not establish distributable raw mail. Need rights, consent/privacy and annotation audit. |
| 5. **Turkish Mail Dataset (Normal/Spam), Simsek/Aydemir 2022**, [creator deposit](https://www.kaggle.com/datasets/emrahaydemr/turkish-mail-dataset-normalspam) | Reports **1,017 total**, but **502 normal + 517 spam = 1,019**; reconcile before asserting count | **INSUFFICIENT EVIDENCE; LICENSING HOLD; NOT APPROVED.** Official metadata licence is Unknown. Subject/body TXT with filename class convention; no original MIME. Need explicit email-content rights, count correction and privacy/label account. |

### Evidence links and next gates

| Candidate | Primary supporting evidence | Required next documentation |
| --- | --- | --- |
| Avocado | [README](https://catalog.ldc.upenn.edu/docs/LDC2015T03/README.txt), [organisational licence](https://catalog.ldc.upenn.edu/license/avocado-collection-organization-agreement.pdf), [end-user licence](https://catalog.ldc.upenn.edu/license/avocado-collection-individual-agreement.pdf), [early research paper](https://staff.fnwi.uva.nl/m.derijke/content/publications/sigir2014-sp-email.pdf) | Institutional eligibility/cost, restricted research/output plan, legitimate-label programme, privacy and redaction reconciliation; no agreement signed |
| NEST-Phish | [Preprint](https://arxiv.org/html/2609.04474v1), [official v4 catalogue metadata](https://www.kaggle.com/api/v1/datasets/view/emilywinokur/synthetic-email-corpus), [CC BY-SA legal scope](https://creativecommons.org/licenses/by-sa/4.0/legalcode.en) | Seed-rights account, scenario/ancestry leakage plan and permitted output scope; synthetic-only role, not natural ham |
| Turkish Spam V01 | [Official alternate catalogue](https://archive-beta.ics.uci.edu/dataset/530/turkish+spam+v01), [CC BY legal scope](https://creativecommons.org/licenses/by/4.0/legalcode.en) | Original collector/paper, annotation/encoding protocol, consent/privacy and underlying-rights account, preservation statement |
| VNSED | Original methods paper linked above | Authenticated release location and licence, consent/privacy account, label validation and distributable-format inventory |
| Turkish Mail 2022 | [Publisher paper](https://dergipark.org.tr/en/pub/jscai/article/1104694), [collection section 5.1](https://dergipark.org.tr/en/download/article-file/2379104), [official v1 metadata](https://www.kaggle.com/api/v1/datasets/view/emrahaydemr/turkish-mail-dataset-normalspam) | Explicit content licence, count reconciliation, privacy/consent and annotation audit |

Collection labels and licensed purpose remain separate from PhishKeen eligibility.
The review distinguishes each representation's header/body/URL/attachment loss,
language evidence and unmeasured overlaps. No source is assumed independent.
The dataset licence declarations are not blanket clearance of third-party or
privacy rights; no trained model's publication terms are inferred automatically.

### Discovery exclusions and next acquisition recommendation

Not counted as the five new leads: [SPEMC](https://arxiv.org/abs/2402.05296)
has spam-topic classes rather than ham; [EPVME](https://github.com/sunknighteric/EPVME-Dataset/)
adds malicious EML, with old-source benign baselines; [MeAJOR](https://zenodo.org/records/18471483)
merges earlier source families rather than documenting a new ham population.
[DataPhish's paper](https://arxiv.org/html/2511.21448v1) remains a secondary
clarification lead: its [official repository](https://github.com/DataPhish/PhishingSpamDataSet)
was unavailable and release identity/rights need authentication. These are
screening results, not qualifications or substituted permissions.

**Next controlled-acquisition proposal candidate: Avocado**, conditional on
accepting restricted processed text, institutional access terms and a new human
annotation programme. Review cost/eligibility and public feature/model release
before a proposal; do not assume the whole collection legitimate. No acquisition
is recommended immediately. If full raw MIME is mandatory, none of these five
is presently acquisition-ready: prioritise VNSED documentary clarification.
NEST-Phish may merit a separate synthetic evaluation proposal after inherited
seed-rights/leakage review, not replacement of natural legitimate mail.

Research accessed documentation/catalogue metadata only; a failed archive-URL
lookup returned no dataset content and supplied no evidence. No payloads,
email processing, ingestion, training, external contacts or agreements.
Only the two Phase 2 Markdown documents changed; earlier decisions/citations
and all Phase 1 files remain preserved.

## Attachment-source research register: 2026-11-16

The human-agreed [data strategy](phishkeen-data-strategy.md) separates email
intelligence, attachment intelligence and synthetic/controlled tests. Technical
file maliciousness and content deception are separate dimensions; real/crawled
and synthetic benign provenance must also remain distinct. Architecture agreement
does not approve any source or training run. Existing email-source findings and
citations above remain unchanged.

Detailed primary evidence, counts, licence scopes, overlap risks and acquisition
gates: [attachment source review](phase2-attachment-source-review.md).
The ranks below prioritise **further qualification**, not acquisition.

| Priority / candidate / official source | Intended role and evidence | Qualification status and outstanding questions |
| --- | --- | --- |
| 1. **Invoice #31415**, [Zenodo 4559436](https://zenodo.org/records/4559436), [original paper](https://doi.org/10.1016/j.cose.2021.102582) | Technical Office-file detection; raw documents plus static features advertised. Dataset metadata explicitly declares CC BY 4.0. Published benign macro-bearing documents are useful hard negatives | **INSUFFICIENT EVIDENCE FOR ACQUISITION; FIRST FURTHER QUALIFICATION.** Need exact archive manifest/label mapping and count reconciliation, third-party content rights/privacy account, verdict protocol and embedded-object fidelity. No per-file invoice-fraud truth inferred |
| 2. **CIC-Trap4Phish 2025**, [CIC source](https://www.unb.ca/cic/datasets/trap4phish2025.html), [original paper](https://arxiv.org/html/2602.09015v1) | Multi-format technical detection; possible separately qualified HTML/QR deception research. Crawled/derived Word, synthetic Excel and generated QR origins remain distinct | **INSUFFICIENT EVIDENCE.** [CIC FAQ](https://www.unb.ca/cic/datasets/index.html) affirmatively permits cited reuse/redistribution, but upstream scope remains unresolved. Need raw manifest, label audit, QR/URL count corrections and PDFMal2022 correspondence. Nazario URL ancestry and shared sources block presumed independence |
| 3. **DikeDataset**, [creator repository](https://github.com/iosifache/DikeDataset), [MIT text](https://github.com/iosifache/DikeDataset/blob/main/LICENSE) | Office-file technical detection with soft AV-derived malice/family labels; raw file paths represented. Repository-tree counts are not thresholded gold classes | **INSUFFICIENT EVIDENCE.** Repository MIT/upstream assertions do not clear all crawled documents. Need rights/privacy and benign-validation evidence, stable label manifest and true-format mapping for renamed `.ole` files. No deception truth; MalwareBazaar ancestry may intersect Trap4Phish |
| 4. **RIT-PDFMal-2026**, [author repository](https://github.com/Mo-Alani/RIT-PDFMal-2026), [paper](https://doi.org/10.1109/ACCESS.2026.3707213), [MIT text](https://github.com/Mo-Alani/RIT-PDFMal-2026/blob/main/LICENSE) | PDF feature-based technical baseline; identified release is an encrypted CSV ZIP, not original PDFs | **FEATURE-ONLY LEAD; REJECTED AS RAW DOCUMENT/PARSER SOURCE for this release.** Clarify feature rights, label consensus/privacy and source-family overlap. Paper licence does not govern dataset automatically. Content, URLs and embedded objects cannot be recovered from counts |
| 5. **CIC-Evasive-PDFMal2022**, [CIC source](https://www.unb.ca/cic/datasets/pdfmal-2022.html), [original paper](https://doi.org/10.5220/0010908400003120) | Selected PDF feature baseline; 10,025 records do not establish 10,025 distributable original PDFs | **FEATURE-BASELINE LEAD; RAW ROLE UNQUALIFIED.** Explicit cited reuse/redistribution permission exists; upstream rights, feature-schema inconsistency and row-to-file correspondence remain unresolved. Contagio ancestry and Trap4Phish reuse prevent presumed independent evaluation |
| 6. **Contagio Malware Dump**, [original curator post](https://contagiodump.blogspot.com/2013/03/16800-clean-and-11960-malicious-files.html) | Historical file-type/security-testing lead, not deception ground truth | **REJECTED FOR DOCUMENT-CONTENT TRAINING under published clean-file terms; other roles ON HOLD.** Content-use prohibition, retained author rights, mutable release counts and label/privacy gaps require resolution. Explicit ancestor of PDFMal2022 |
| Additional: **GovDocs1**, [official Digital Corpora source](https://digitalcorpora.org/corpora/file-corpora/files/) | Real-file format/parser-diversity lead; original-file and provenance metadata advertised | **REJECTED AS AUTOMATICALLY BENIGN; CONDITIONAL PARSER LEAD, NOT APPROVED.** Official documentation acknowledges malware. Need specific content rights, privacy review, restored provenance access and independent technical/deception labels before negative-class use |

### Shared gates and next action

No source above establishes paired original email/attachment provenance for
natural end-to-end evaluation. Language distributions, complete embedded-object
preservation and independent evaluation eligibility remain unqualified. No
sample hashes, feature rows or raw documents were inspected. Feature tables,
standalone malware, synthetic QR images and real benign attachments are different
evidence populations.

**Next action: documentary qualification of Invoice #31415.** Seek an authoritative
non-payload manifest, explicit underlying-content rights/privacy basis, original
label/verdict mapping and preservation statement before a bounded acquisition
proposal. The dataset's CC BY declaration is substantive evidence, but not proof
of every third-party right. No contact was made. Trap4Phish is the next broader
lead after ancestry/count and synthetic-origin questions are resolved.

Any later proposal needs isolated restricted storage/handling, bounded static
parsers, no execution or embedded-URL retrieval, attribution and publication
rules, and cross-source exact/near-duplicate/campaign controls. File maliciousness
does not establish a deceptive lure; technical benignness does not establish
legitimate content. Unsupported judgments remain Unknown. No model training
until the dataset foundation and evaluation methodology are qualified.

This attachment task changes only this register and the two new documents
linked above. No datasets/samples downloaded, documents processed, ingestion,
training, application changes or Phase 1 changes.

## Invoice #31415 final release qualification: 2026-11-16

**Rechecked 2026-11-16:** official record/file/version JSON again confirms one
2,813,397,010-byte ZIP, dataset-level `cc-by-4.0` and one published family version.
The archive-member metadata endpoint again returned HTTP 403; no payload was
retrieved. Both-class raw documents remain advertised, with exact public class
coverage, internal structure and file-to-label mapping unestablished. The
publication's sharing sentence remains unresolved. **INSUFFICIENT EVIDENCE**
continues to control acquisition; documentary research only is permissible now.
See the [recheck and decisive raw-file answer](phase2-attachment-source-review.md#final-qualification-recheck-2026-11-16).
This recheck preserves the earlier evidence history below.

**Current decision: INSUFFICIENT EVIDENCE. Acquisition remains on hold.**
This entry refines the initial attachment ranking above; priority for further
qualification does not establish eligibility to acquire. Full evidence and
question-by-question findings:
[final release qualification](phase2-attachment-source-review.md#invoice-31415-final-release-qualification-2026-11-16).
Earlier research and citations are preserved.

| Decision item | Verified documentation / unresolved issue |
| --- | --- |
| Official release | [Record 4559436](https://zenodo.org/records/4559436), [official metadata](https://zenodo.org/api/records/4559436): DOI `10.5281/zenodo.4559436`; concept `10.5281/zenodo.4559435` is the same family, not a feature-only deposit |
| Public payload inventory | [File metadata](https://zenodo.org/api/records/4559436/files) lists one ZIP, `Malicious MS Office documents dataset.zip`; [versions metadata](https://zenodo.org/api/records/4559436/versions) returns one published family version. No internal member list, class map or separate feature upload was established. Archive-container metadata access returned HTTP 403; no payload was fetched |
| Decisive raw-file question | Documents from both classes and features are advertised, including [tagged documents and CSV features on the author's university page](https://cssites.cs.unipi.gr/kpatsak/). Complete public coverage, subset composition and usable labelled originals remain **unverified**. Do not present the study's 15,571 malicious / 2,736 benign counts as archive counts |
| Ambiguous sharing statement | The [original article](https://doi.org/10.1016/j.cose.2021.102582), section 4/page 6, contains the statement about no officially shared files being reported malicious; [author-uploaded original text](https://www.researchgate.net/publication/357214120_Invoice_31415_attached_Automated_analysis_of_malicious_Microsoft_Office_documents) was inspected. Its referenced set is not explicitly resolved by the release documentation. It proves neither benign-only sharing nor sanitised/harmless malware |
| Labels / provenance | Collection and supplementary AV evidence are described, but no release-member-to-label/source map, complete scan timestamps or acceptance/disagreement policy was established. [MalShare itself warns](https://malshare.com/about.php) that repository entries are not uniformly malicious. Unflagged cases and format-count discrepancies require explanation |
| Rights / privacy | Official release declaration is **CC BY 4.0**. Its [legal scope](https://creativecommons.org/licenses/by/4.0/legalcode.en) supports copying/adaptation/sharing within licensed rights, with attribution and notices; it does not establish all underlying third-party rights or privacy clearance. Exact upstream restrictions, record-level authority and sanitisation remain unresolved; derived-model publication is not automatically cleared |
| Technical fidelity | No release guarantee for intact OOXML/legacy structures, VBA projects, embedded objects, links or metadata was established. Feature CSVs and analysis JSON are distinct from original documents; JSON release inclusion is unknown |
| Research role | **Documentary research only now.** Prospective static technical-malware research with reviewed macro-bearing negatives, conditional on qualification. No inferred content-deception truth, benign representativeness, natural parent-email pairing or independent evaluation eligibility |

**Next action:** obtain an authoritative non-payload member/hash/class manifest
and exact public counts; explicit explanation of the sharing statement; source
rights/privacy and preservation history; sample-level provenance/verdict protocol.
If public documentation cannot supply this, prepare a specific author
clarification request for separately authorised contact. No contact was made.
No acquisition is recommended while public both-class raw availability remains
unresolved. Do not infer a subset or inspect the ZIP to bypass this gate.

Only this register and the Phase 2 attachment review change in this
qualification. No archive or individual samples downloaded; no document
extraction/processing/execution, model training, application changes or Phase 1
changes.

### Current-session qualification audit: 2026-11-16

Fresh [official record metadata](https://zenodo.org/api/records/4559436) confirms
one ZIP upload (2,813,397,010 bytes), advertised benign/malicious Office documents
and static features, and dataset-level CC BY 4.0. This verifies the catalogue,
not the member inventory or all 15,571 malicious / 2,736 benign originals.
**INSUFFICIENT EVIDENCE** remains the final decision. The sharing sentence does
not establish a benign-only or complete both-class release. Existing rights,
privacy, label/provenance and original-structure blockers remain unresolved.
See the [current-session audit](phase2-attachment-source-review.md#current-session-evidence-and-preservation-audit-2026-11-16).
Next action remains an authoritative non-payload manifest and publisher
clarification; no acquisition or training is approved. All 36 preservation
SHA-256 comparisons passed; only the two authorised Markdown files changed.

### Final acquisition gate verification: 2026-11-16

**INSUFFICIENT EVIDENCE — acquisition remains on hold.** Fresh official
[record](https://zenodo.org/api/records/4559436),
[file-list](https://zenodo.org/api/records/4559436/files) and
[version-list](https://zenodo.org/api/records/4559436/versions) metadata confirm
one published version and one ZIP, 2,813,397,010 bytes, with dataset CC BY 4.0.
The member-list endpoint returned HTTP 403. Both raw classes and static features
are advertised; usable original benign/malicious membership, full research-count
coverage and a filename-to-label map remain unverified. No particular subset or
benign-only release is established. The paper's sharing statement remains
unresolved; repository/AV evidence is not definitive ground truth.

Third-party rights, privacy review and original-structure preservation remain
open gates. CSV features and research JSON must not substitute for originals.
Potential roles are Office-malware research, reviewed benign macro testing and
conditional parser evaluation, not invoice-fraud ground truth. Obtain a
non-payload member/hash/class manifest and publisher clarification before
reconsidering acquisition. See the
[final gate evidence](phase2-attachment-source-review.md#final-acquisition-gate-verification-2026-11-16).
All 36 before/after preservation hashes passed; earlier document bytes are
retained. Only these two authorised Markdown files changed; no payload access,
training, application/Phase 1 changes, commit or push occurred.

## DikeDataset final qualification: 2026-11-16

**Decision: INSUFFICIENT EVIDENCE. Acquisition remains on hold.** This is exactly
[`iosifache/DikeDataset`](https://github.com/iosifache/DikeDataset), already listed
in the attachment comparison, not a mirror or the separate `dike` platform.
Earlier citations and decisions are retained. Full evidence:
[DikeDataset final qualification](phase2-attachment-source-review.md#dikedataset-final-qualification-2026-11-16).

| Item | Verified documentary finding / limitation |
| --- | --- |
| Publication/version | Repository created March 2021; main commit `5200762e5db1d33b77a125a6964fed49b3c2dd2d`, 2023-07-19; no GitHub tags/releases returned. No inaugural peer-reviewed dataset paper/DOI established. Creator links a Romanian bachelor thesis through the platform; later usage papers are not the original collection paper |
| Composition | [Pinned non-truncated tree](https://api.github.com/repos/iosifache/DikeDataset/git/trees/e485348272b687b2abaa2e8dfd307442c2c17006?recursive=1): **1,971 Office paths, 100 benign-folder / 1,871 malware-folder**; **9,952 PE paths, 982 / 8,970**; total **11,923, 1,082 / 10,841**. These are folder counts, not thresholded ground truth |
| Raw files/manifests | Public raw sample blobs represented; not merely features. Office files renamed `.ole`; original selected extensions span Word/Excel/PowerPoint legacy and OOXML. Hash stems and `labels/benign.csv`, `labels/malware.csv`, `others/vt_data.csv` exist. No dataset tables or samples fetched; mapping completeness and byte hashes unverified |
| Labels | Weighted scanner malice and normalised category-tag memberships, not calibrated confidence or definitive maliciousness. [Linked scanner code](https://github.com/iosifache/dike/blob/main/codebase/scripts/continuous_vt_scan.py) counts suspicious plus malicious categories against all other outcomes; retrieves existing latest reports, without preserving scan dates/per-engine snapshots in its CSV output. Benign zero scores do not document independent Office validation |
| Provenance | MalwareBazaar Office; manually searched Office negatives; Figshare PE. Sample-level source URLs/dates and true-format mapping unresolved. Twelve-archive README versus 2020–2021 script loop and 1,000 upstream versus 982 benign PE entries need reconciliation |
| Rights | [MIT](https://github.com/iosifache/DikeDataset/blob/5200762e5db1d33b77a125a6964fed49b3c2dd2d/LICENSE) repository declaration; underlying document authority unestablished. Figshare declares CC BY 4.0. Current [abuse.ch terms](https://abuse.ch/terms-of-use/), effective 2025-11-04 / updated 2026-10-21, require prior written consent for AI training under section 7.3. Resolve historical grant/current scope; do not assume retroactive application or blanket CC0 clearance |
| Privacy/fidelity | No documented dataset privacy/sanitisation review or intact macro/object/relationship/metadata guarantee established. No standalone PDF/HTML representation documented; embedded content unknown |
| Roles/overlap | Conditional Office-malware soft-label and parser lead; negatives not representative, benign-macro hard-negative coverage unproven. No deception labels. Shared MalwareBazaar ancestry with Trap4Phish; direct PDFMal2022 overlap unestablished; Figshare PE lineage and downstream CIC-SGG reuse prevent presumed independence |

**Next action:** obtain non-payload hash/path/format/source/date/rights mapping,
label validation and count reconciliation, historical upstream terms and any
AI-training permission, privacy account and preservation statement. Reconsider
only an Office-scoped proposal after these gates; no acquisition or contact now.
All 36 before/after SHA-256 preservation checks passed; prior bytes in both
authorised documents retained. No dataset/sample/table download, document
processing, embedded-link visit, training, Phase 1/application change, commit
or push occurred.
