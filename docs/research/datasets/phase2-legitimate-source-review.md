# Phase 2: legitimate email source review

Research date: 2026-11-16 (Asia/Singapore). Status: **research only; no source approved**. This review used public documentation, not downloaded message archives. Counts are published claims, not local inspection results. No dataset download, ingestion, training, or Phase 1 modification was performed.

Latest work: [fresh discovery of five new candidate collections](#fresh-legitimate-email-discovery-2026-11-16). **None is approved or verified as ready-to-use, labelled, legitimate raw MIME.** Avocado has the strongest documented research/ML permission; VNSED is the strongest new natural-mail `.eml` follow-up. Corpus 200 `1326657.v1` remains **INSUFFICIENT EVIDENCE**, including for bounded acquisition; its [final pre-acquisition qualification](#corpus-200-final-pre-acquisition-qualification-2026-11-16) is unchanged.

## Decision framework

Keep source labels, independent validation, and training eligibility separate. Preserve **legitimate/ham, spam, and phishing** as distinct categories. Spam is not automatically phishing; a ham label is not proof that a message is free of deception. Unlabelled mailbox material stays unverified rather than becoming legitimate by default. Ambiguous messages need a separate review decision.

For PhishKeen, defensibility requires traceable collection and labels, documented research permission, manageable privacy exposure, usable email structure, and an evaluation design that does not merely distinguish historical corpora. Findings below distinguish publisher statements from our assessment and unresolved questions.

## 1. Apache SpamAssassin Public Corpus: final documentary qualification

Decision date: 2026-11-16 (Asia/Singapore). **Qualification result: INSUFFICIENT EVIDENCE.** This is the final decision on the present public documentary record, superseding earlier SpamAssassin follow-up wording. It is not source approval or a finding that all possible uses are unlawful. The corpus does not currently satisfy PhishKeen's requirement for a documented basis for the intended research, training and derived-data workflow without further rights evidence. Acquisition remains on hold; no organiser contact has been made.

### Evidence scope and official availability

The [official distribution index](https://spamassassin.apache.org/old/publiccorpus/) and [public README](https://spamassassin.apache.org/old/publiccorpus/readme.html) were readable on the decision date. The [legacy publiccorpus URL](https://spamassassin.apache.org/publiccorpus/) leads to Apache's 404 page directing visitors to `/old/`. Availability here means a live official listing with archive links: no archive was fetched, so successful payload transfer, checksum integrity and exact contents are **not verified**. No dataset or sample messages were downloaded or parsed. No archive-internal licence was inspected.

The main index lists these original distribution families:

| Archive date prefix | Listed category suffixes | Qualification interpretation |
| --- | --- | --- |
| `20021010_` | `easy_ham.tar.bz2`, `hard_ham.tar.bz2`, `spam.tar.bz2` | Historical versions, not additional independent populations |
| `20030228_` | `easy_ham.tar.bz2`, `easy_ham_2.tar.bz2`, `hard_ham.tar.bz2`, `spam.tar.bz2`, `spam_2.tar.bz2` | Proposed ham scope remains the three ham archives, if ever authorised |
| `20050311_` | `spam_2.tar.bz2` | Later spam_2 revision, not extra ham |

The [official obsolete directory](https://spamassassin.apache.org/old/publiccorpus/obsolete/) supplies further historical versions. Its contents are not new semantic classes. Do not add versions as unique samples.

### Published categories, counts and source labels

The README's published counts are:

| Source category | Meaning in documentation | Nominal messages |
| --- | --- | ---: |
| `easy_ham` | Non-spam; generally easy for spam filters | 2,500 |
| `hard_ham` | Non-spam with spam-like HTML/presentation | 250 |
| `easy_ham_2` | Additional non-spam | 1,400 |
| `spam` | Spam | 500 |
| `spam_2` | Additional spam | 1,397 |
| Ham subtotal, calculated | Three non-spam strata | 4,150 |
| Spam subtotal, calculated | Two spam strata | 1,897 |
| Total | Published overall count | 6,047 |

These are documentary counts, not release-specific measured counts, unique hashes, usable bodies or approved training examples. No separate phishing or uncertain class is documented. Archive dates indicate assembly/version naming, not a validated date range for every message. Actual counts and archive-to-README correspondence remain unresolved.

The collector describes public forums, knowingly public contributions, outgoing mail and public newsletters. Partial address/hostname changes and historical cleanup are documented. The change log includes duplicate/markup removals and a corrected spam misclassification. It does not establish annotator agreement, independent phishing review or class error rates. Preserve directory-based source labels separately from any later validation.

**Ham is a non-spam label.** Collection includes ordinary correspondence/newsletters, but does not prove every record authentic, safe or non-phishing under PhishKeen's definition. Conversely, spam is not automatically phishing. A three-class PhishKeen task cannot obtain a fully validated legitimate class just by renaming all ham, nor an attack class by renaming all spam. Hard ham is not a phishing category.

### Raw records, headers, MIME and fidelity

The distribution is message archives, not only a feature table. Documentation describes numbered/MD5-named messages and largely retained headers, but also edits and removals. The defensible description is **released email records with source alterations**, not byte-identical original received mail. Exact extension, MBOX layout, RFC conformance, multipart coverage, charset and transfer-encoding fidelity, nested messages and complete attachment availability are unverified without later authorised inspection. HTML content does not prove intact MIME or attachment coverage. Neither universal attachment inclusion nor universal attachment removal can be claimed.

Assessment: a promising format for offline parsing and body extraction if authorised, with less demonstrated loss than a body-only CSV. It is not yet certified for header-authentication, original rendering or attachment-based evaluation. Filename MD5 is provenance information, not our independently recorded integrity evidence. Do not generate a manifest, parse MIME or infer missing metadata under this research-only task.

### Licence, intended use and software/data separation

The README explicitly leaves message-text copyright with the original senders and describes a filter-testing purpose. No standard corpus licence or comprehensive grant covering the requested workflow was identified in the consulted official material. Copyright retention alone is compatible with licensing; the evidentiary gap is the scope of an actual grant, not the existence of copyright.

The [official software manual's copyright/licence section](https://spamassassin.apache.org/full/4.0.x/doc/spamassassin.html) identifies Apache-2.0 for SpamAssassin software. The [ASF licensing overview](https://www.apache.org/licenses/) discusses software/documentation licensing. Neither establishes that every third-party message is an Apache-licensed contribution. Website notices, a tool's MIME capabilities and licences on mirrors cannot fill this gap. **Do not label the email corpus Apache-2.0, public domain or unrestricted.**

| Requested use | Verified evidence / defensible conclusion | Qualification outcome for PhishKeen |
| --- | --- | --- |
| Academic research | Filter testing is an expressly described purpose; academic testing is consistent with that intent (interpretation). | No comprehensive grant/conditions established for the full intended workflow; academic status alone does not settle permission. |
| ML training | Filter-development context is documented. | No verified permission basis covering PhishKeen training, retained models or released weights. Lack of the literal words ?ML training? would not be a problem if a sufficient general grant existed; none was established here. |
| Modification/transformation | Published copies themselves have edits; that is publisher activity. | Does not establish downstream authority to transform, anonymise, derive features or publish transformed copies. |
| Retention and raw redistribution | Officially listed downloads show distribution by the host. | They do not establish our redistribution rights or retention conditions; no raw-data release approved. |
| Publication of derived datasets | No express comprehensive grant identified. | Copied, redacted, tokenised or feature-based records need their own scoped rights/privacy assessment; transformation does not automatically clear source rights. |
| Publication of aggregate results | The README invites notification of publications. | Supports an expectation of research reporting; does not warrant releasing message text. Numerical results and descriptions should not be equated with redistributing emails. No blanket ban on reporting research findings is inferred. |

No mandatory citation wording or complete redistribution obligations were established. Recommended scholarly attribution would preserve corpus title, official source, archive/version and supplied notices. An invitation to notify the project is not documented as compulsory notification, and attribution does not create a missing permission. This qualification does not adjudicate jurisdiction-specific copyright exceptions or declare every derived model a derivative work.

### Privacy and temporal limitations

Publisher-documented partial obfuscation is not a full anonymisation guarantee. Inference: headers, addresses, signatures, quoted third-party correspondence and URLs can identify people or relationships. Public posting or awareness of public distribution does not itself demonstrate consent for every later training/publication use. No comprehensive privacy audit, retention policy or correspondent-rights chain was established. Historical removal of some dangerous content does not certify a safe corpus.

The README warns against delivery into live mail systems and contemporary blacklist lookups; source-era domains and reputations can change. If a later use is independently authorised, proposed project controls include restricted local storage outside Git, encrypted backups, retention/deletion rules, immutable released bytes with separate working copies, minimal identifiers in outputs, and no external-service uploads or public text without a specific basis. Parse inertly; do not deliver mail, render HTML, retrieve links/images, resolve domains or execute attachments. These controls reduce exposure; **they do not supply a licence**.

The early archive dates and selected public-mail population limit claims about modern legitimate mail. Exact language distribution is unverified. Contemporary Nazario-versus-historical-ham training could learn source/era/format shortcuts. These would remain study-design limitations even if permissions were resolved.

### Known overlap and independence

| Relationship | Evidence level and scope |
| --- | --- |
| Versions within SpamAssassin | Official README states older corpora are generally included in newer ones; unique counts cannot be summed across versions. |
| IWSPA-AP | [Organisers' original paper, section 2.1](https://www2.cs.uh.edu/~shahryar/files/IWSPA-AP.pdf) explicitly uses selected SpamAssassin legitimate mail. Shared source ancestry is verified; exact message overlap is unmeasured. |
| AUEB Enron-Spam | [Creators' paper, section 3](https://nlp.cs.aueb.gr/pubs/ceas2006_paper.pdf) uses SpamAssassin **spam** among its spam sources, alongside Enron-derived ham. This does not prove SpamAssassin ham is Enron ham. |
| CMU Enron / Nazario | No direct record intersection or shared collection was established for SpamAssassin from the consulted corpus documentation. Shared inclusion in IWSPA does not make the original corpora identical. |
| CSDMC2010 / Ling-Spam / SpaPhish / other candidates | No verified record-level intersection established here; unspecified reused sources or similar formats are insufficient evidence of overlap or independence. |

No cross-dataset hash comparison was performed. Different years do not rule out repeated content, forwarded material or templates; transformed copies can evade raw hashes. Known ancestry should inform later split design, not be presented as measured contamination of Phase 1.

### Final decision and proceeding without organiser contact

**INSUFFICIENT EVIDENCE** is appropriate because the needed use-rights scope, legitimate-label validation and raw/MIME completeness are not established. **APPROVED** would overstate the evidence. **APPROVED WITH RESTRICTIONS** would wrongly imply that privacy controls resolve missing rights. **REJECTED** would overstate evidence of inherent unusability or a categorical prohibition.

**Can PhishKeen proceed without contacting organisers?** The documentary review can be closed now without contact. Acquisition/training/derived-data publication cannot proceed under this qualification on the current evidence. Contact is not asserted to be universally required by law: an independently documented applicable licence or scoped institutional rights assessment could provide another basis, but none has been established for PhishKeen. No archive download is authorised to search for a hypothetical internal licence.

**Recommended next action:** retain this final status and stop treating SpamAssassin as an acquisition-ready source. Prioritise candidates with an applicable published data-use basis. Reopen only when new rights evidence or a documented assessment covers the specified use; seek maintainer clarification only if the project chooses to pursue this source. Do not repeatedly infer approval from public availability, academic precedent, citation or Apache software terms. Technical and privacy qualification would still be required after a rights basis is established. No models, data, scripts, tests or Phase 1 reports were changed.

## 2. CMU Enron Email Dataset

**Published evidence.** [CMU's distribution page](https://www.cs.cmu.edu/~enron/) traces collection to FERC's investigation, followed by CALO/SRI preparation and integrity corrections. It reports roughly **0.5 million messages from about 150 users**, mostly senior managers; this is a total, **not a legitimate-labelled count**. The page advertises the May 7, 2015 release, notes employee-requested removals and rewritten invalid addresses, and explicitly excludes attachments. It offers research use but gives no explicit standard dataset licence. It also requests privacy sensitivity and, in an April 2026 update, flags newly reported impersonation/integrity concerns. The update is a publisher-reported caution, not evidence that every message is forged.

**Labels and original formats.** No ham/spam/phishing gold-standard assignment is documented on that landing page. Accordingly, the number of independently validated legitimate messages is **unknown**; do not report half a million legitimate examples. The mailbox/folder distribution offers email text and headers rather than a feature-only table, but the corrections and missing attachments prevent treating it as an untouched original email archive. Exact MIME structure and surviving HTML must be verified later. It cannot presently support attachment-complete evaluation.

**Privacy evidence.** A [2020 research paper](https://arxiv.org/abs/2001.10374) reports finding about 50,000 previously unreported PII instances in an Enron corpus. This is an author-reported result, not a privacy audit of the precise CMU release proposed here. It reinforces the need to inspect sensitive business and personal material even after historical redactions. Public investigative disclosure does not demonstrate consent for every downstream use.

**Rights and suitability assessment.** A research distribution statement is useful evidence of intent, but does not settle redistribution, commercial use, model training or rights in third-party correspondence. Obtain a documented permission basis for the intended PhishKeen use. Potential value is varied workplace prose and scale. Costs include independent legitimate-label qualification, PII controls, duplicate/thread grouping and release-specific integrity checks. Single-company, senior-management, historical energy-sector communication is not representative of current general mail. Financial misconduct context neither labels every email phishing nor certifies others legitimate. Treat quoted replies and repeated mailbox copies as possible split leakage. These are evaluation risks to investigate, not measured rates.

**Outstanding questions:** legitimate annotation method and validated yield; permission scope; exact version-specific counts and duplicates; privacy disposition; surviving MIME fidelity; significance of the publisher's 2026 integrity warning for authentication-related features. The original descriptive-paper link on CMU's page currently returns an unrelated error page, so it was not used as evidence.

## Additional candidate with a specific advantage

**AUEB Enron-Spam, raw ham subsets — reserve candidate, not approved.** Its [maintainer index](https://www2.aueb.gr/users/ion/data/enron-spam/) separates raw ham/spam from preprocessed benchmarks. The [authors' methodological paper](https://nlp.cs.aueb.gr/pubs/ceas2006_paper.pdf) documents six mailbox collections, filtering to remove spam, constructed class ratios and preprocessing. The clear advantage over unlabelled CMU material is documented ham-selection work plus a raw-format option. It is an Enron derivative, not an independent population; never count it as independent corroboration or place overlapping Enron material across evaluation splits. The preprocessed form removes headers/HTML and is a poor choice for preserving email evidence. Counts, raw-to-processed correspondence, privacy and permissions require separate verification. The maintainer's README request timed out during this review. Keep this as a targeted follow-up, not a replacement approved source. Its spam remains spam unless separately validated as phishing.

The following follow-up broadens the search to non-Enron sources with clearer terms, provenance or privacy documentation. Earlier Enron assessments remain historical context, not current acquisition priorities.

## Alternative-source search: 2026-11-16

**Result: no investigated alternative is yet verified to satisfy all six requirements together.** Explicitly licensed text data, raw-email engineering fixtures, and historically labelled mail each offer different benefits. Do not describe a text-only or synthetic resource as a qualified original-mail ham dataset. Rankings below concern further qualification, not permission to download.

Licence interpretation uses the licence issuer's [CC BY 4.0 terms](https://creativecommons.org/licenses/by/4.0/) and [AI-use guidance](https://creativecommons.org/faq/#artificial-intelligence-and-cc-licenses). CC BY permits copying and adaptation, including commercial use, with credit, a licence link and change notices; its copyright permissions extend to ML use subject to conditions. Privacy and third-party rights remain separate. An author's data licence is stronger evidence than a mirror's metadata, but cannot license rights the author does not hold. Never infer an email-data licence from the licence of accompanying code or a paper.

### A. SpaPhish v5: focused qualification, 2026-11-16

**Recommendation: seek clarification; retain as an unapproved candidate for Spanish text-based evaluation.** It does not currently meet PhishKeen's requirement for publicly available original email records. No dataset files, schema attachments, report archives or email payloads were downloaded or inspected. Findings verify what documentation states, not record-level correctness. This section supersedes the earlier brief SpaPhish assessment.

#### Verified release documentation

The [creators' v5 repository](https://data.mendeley.com/datasets/hz2d6gz7pc/5), DOI `10.17632/hz2d6gz7pc.5`, reports 1,395 messages: **664 legitimate and 731 phishing**, each with a hash and class label. It specifies CC BY 4.0 and a UTF-8 semicolon-separated CSV containing subject/body and derived URL, routing and attachment attributes. Original collection used RFC-822 files and raw-message SHA-256 deduplication. It describes three independent class annotators and majority voting. These are explicit publisher statements, not our validation.

The [methods paper](https://pmc.ncbi.nlm.nih.gov/articles/PMC13273897/) specifies `label=0` legitimate, `label=1` phishing; generic spam is excluded. Spanish is the selection language, allowing minor other-language fragments. Mail came from co-author inboxes through convenience selection. It reports contributor consent for anonymised derivatives, manual substitutions and a final identifier check. HTML becomes text. Agreement statistics concern persuasion dimensions; binary-class agreement is not separately established. The paper contains v4/v5 inconsistencies and research/education-only wording.

The [companion README](https://github.com/lbustio/spa_phish) says data is excluded from version control and users supply `.eml` files. It references v4, documents optional OCR/remote-image functionality and supports generating a comparable CSV. A processing tool is not evidence that its raw inputs are public.

#### Original records, MIME and recoverability

**Public raw MIME availability remains unconfirmed.** The documented inventory supports an anonymised tabular release, not a downloadable raw-mail collection. No documented public `.eml`, MBOX or attachment-payload archive was established. That is an availability finding, not a claim that the authors no longer retain originals. Do not interpret the words “raw text,” a raw-message hash, or a script's `.eml` input option as evidence of public original-message delivery.

Inference for PhishKeen: the released representation cannot establish byte-level fidelity, reconstruct full transport headers, recover multipart alternatives or rerun body selection. Its source hash identifies a pre-transformation artifact; hashing an anonymised CSV row will not reproduce it. Attachment counts/types/sizes are useful features but cannot establish payload integrity or safety. Routing depth cannot reconstruct a Received chain. HTML-to-text conversion prevents later analysis of the original HTML structure and visual presentation.

The documented fields do not establish retention of Message-ID, From/To/Reply-To, Return-Path, full Received values, Authentication-Results, DKIM signatures, MIME boundaries or transfer-encoding declarations. These fields should be considered **unavailable in the proposed representation unless later evidence proves otherwise**, not silently assumed absent in the original email.

#### Individually identifiable labels and methodological limits

At the documentary level, **yes: each row is identifiable by its source hash and its legitimate/phishing class**. Preserve the original numeric value plus an explicit mapping; keep source-provided classification separate from independent validation and eligibility. Inspect actual spelling/case (`Label` versus `label`), types, completeness and mapping against the release dictionary only after an authorised acquisition. Do not infer classes from row order, filenames, persuasion annotations or attachment presence.

The expert protocol is a credible basis for a candidate label, not a guarantee of accuracy. The documented claim of fourth-person adjudication after “full disagreement” needs clarification for three binary judgments, which ordinarily always have a majority. Confirm abstentions, ambiguous cases and actual adjudication triggers. Per-annotator persuasion fields should not be represented as independently available per-annotator class votes without a schema confirming that distinction. A reported quality-control sample is not a full independent audit. Do not use persuasion agreement scores as phishing-label accuracy.

Exact raw deduplication does not settle duplicates after anonymisation, repeated templates, reply chains, campaigns or contributor overlap. These are unresolved evaluation dependencies. The convenience sample and small size limit population claims; records should not be assumed statistically independent merely because rows are distinct.

#### Licence scope: dataset-level declaration versus underlying rights

Verified scope is a **dataset-level CC BY 4.0 declaration** on v5, with no class-specific exclusion identified in the consulted landing page. It supports treating both classes and released annotations as covered by the stated release licence, subject to confirmation of any deposited file notices. It does **not** verify a rights chain for every original correspondent, external quoted passage or linked resource, nor grant access to unreleased originals. No individual dataset record or deposited licence file was inspected.

Under [CC BY 4.0 legal code, sections 2–5](https://creativecommons.org/licenses/by/4.0/legalcode.en), the grant covers rights the licensor can grant, permits reproduction/adaptation and database reuse, and requires attribution and change notices when sharing. Privacy and other third-party rights are not comprehensively licensed; warranties are disclaimed. Research and ML use are supported by these copyright permissions, as explained in [CC's AI guidance](https://creativecommons.org/faq/#artificial-intelligence-and-cc-licenses). This is separate from the journal article's CC BY-NC licence and from any licence on companion software.

The paper's ethics language describing research/educational release sits uneasily with the repository's unrestricted CC BY designation. Do not silently convert CC BY into a noncommercial licence or claim the wording invalidates the licence. Ask whether it describes purpose or an intended additional restriction. Also ask the authors to confirm v5's complete record/annotation coverage, exceptions, correspondent-rights basis and any licence on a possible anonymised raw release. Retain attribution to the creators, version DOI, licence URL, supplied notices and a transformation history in any later authorised work. These questions concern scope and conflicting documentation, not a demand for a new ML clause where valid CC BY already supplies relevant rights.

#### Privacy evidence and proposed project safeguards

Contributor consent and manual de-identification are now documented; the earlier question about whether any consent procedure exists is answered. The authors' claim that direct identifiers were removed is not our privacy audit, and inbox-owner consent does not independently demonstrate every correspondent's consent or copyright authority. Context, quoted history, URL paths/query tokens and free-text rationales can still merit inspection. Cross-record identity linkage and replacement artefacts also need review.

If acquisition is later approved, proposed required controls for PhishKeen are: restricted local storage outside Git; encrypted backups and a defined retention/deletion process; preserved released bytes and source notices; separate minimised derivatives; no public raw excerpts or external-service uploads without a separate basis. Treat text and URLs as inert. Do not fetch links, render report HTML, resolve domains, run OCR or open attachments. The companion tool's optional capabilities are not authorised for PhishKeen. Seek only a privacy-reviewed raw representation if one exists; do not request unredacted personal correspondence to restore missing headers.

#### Ingestion feasibility without further avoidable loss

**CSV preservation is feasible; original-email preservation from this release is not established.** If authorised later, preserve the full released CSV and every field in a source-specific intermediate representation, then derive task-specific views. Keep original strings/list serialisations, missingness, dates, labels, source hashes and provenance. Distinguish missing or unprovided metadata from true zero counts. Record source hashes separately from checksums of acquired bytes. Do not manufacture `.eml` wrappers, invent headers or claim MIME equivalence.

Local inspection of `scripts/ingest_nazario.py` confirms its documented scope is registered Nazario sources. SpaPhish needs a separately reviewed tabular adapter and schema mapping; no such implementation was made. Never pass it through the existing MBOX path as if it were a source mailbox. Carry explicit capability limits so downstream header/attachment features do not mistake unavailable evidence for normal legitimate-mail behaviour. Parsing the CSV faithfully cannot undo transformations performed before release.

#### Suitability by intended use: our assessment

| Use | Suitability | Conditions and limits |
| --- | --- | --- |
| Training | Conditional supplemental Spanish text training; lower priority initially | Small, selected and anonymised; validate classes and duplicates, exclude answer-bearing annotation/justification columns, and use matched class/language coverage. No support for raw-header, attachment-payload or MIME-feature training from the documented release. |
| Independent evaluation | Preferred initial role after clarification and approval | Keep the chosen evaluation partition outside training, prompt examples, feature selection and threshold tuning. Check exact/near duplicates, templates and campaigns against all development data. Independence is a protocol to establish, not a property guaranteed by a new dataset name. Only evaluates the available text/metadata view. |
| Multilingual testing | Strongest relative use: an additional Spanish-language test stratum | Both classes are Spanish; minor foreign fragments do not make it a balanced multilingual corpus. Pair with separately governed language strata and report per-language/per-class results. Never use Spanish ham only against English phishing, or count translations as independent real messages. |

The evidence does not justify calling it an English legitimate-email replacement or a universal multilingual benchmark. Do not reuse the same records for training and then claim untouched external evaluation. Preserve generic spam as a separate category; SpaPhish cannot independently test that category because its design excludes it.

#### Decision and concrete remaining questions

**Seek clarification before controlled acquisition.** Prioritise the anonymised CSV for a possible Spanish evaluation proposal, rather than primary training or raw-MIME qualification. No approval is recorded. Ask the authors to reconcile v4/v5 and label schema, explain binary adjudication, confirm licence coverage and purpose wording, describe third-party-rights handling, and state whether any privacy-reviewed raw representation with header/MIME inventory is publicly distributable. No author contact has been made. Once answered, prepare a version-specific acquisition proposal with capability limits and privacy controls for human review. Raw MIME remains a blocking requirement for original-email ingestion, even if a narrower text-only study is later approved.

### B. Corpus 200 Emails: updated two-deposit qualification

The earlier Figshare access gap is partly resolved: official JSON metadata now
confirms both deposits, licences and file inventories without downloading emails.
See [Corpus 200 and Webis-Gmane qualification](#corpus-200-and-webis-gmane-19-qualification-2026-11-16)
for the current findings, including the distinction between 200 individual `.eml`
files and a separate archive. Exact class definitions, per-record label mapping,
privacy coverage and payload equivalence remain unresolved. Status remains
**INSUFFICIENT EVIDENCE for labelled-source approval**, with Corpus 200 the first
future controlled-acquisition priority in that comparison.

### C. Ling-Spam: credible ham provenance, permission and raw-format gaps

**Original source/access:** [AUEB NLP group's maintained data page](https://nlp.cs.aueb.gr/en/software_data.html), which links its Ling-Spam download. Follow that publisher link only after approval; historical archive URLs and mirrors are not an acquisition instruction. The [creators' paper](https://www2.aueb.gr/users/ion/docs/ir_memory_based_antispam_filtering.pdf) is indexed as describing **2,412 legitimate Linguist-list messages and 481 author-received spam messages**, with list digests sampled and separated into messages. Full PDF retrieval failed during this review; those details were available through the indexed primary-source excerpt.

The [research evaluation by Bratko and colleagues](https://www.jmlr.org/papers/volume7/bratko06a/bratko06a.pdf) describes subject/body material with other headers and attachments removed. This is useful text, not preserved raw MIME. Moderated-list provenance is a ham-selection rationale, not message-level proof of non-phishing status or an adjudicated error estimate.

**Assessment:** The accessible publisher page does not establish an explicit data licence permitting PhishKeen research/ML, nor a sufficient anonymisation/consent protocol. A public mailing list does not remove privacy or copyright concerns. Historical, specialist linguistics content would introduce strong topic and source bias. Seek rights and privacy clarification if pursued; it fails the current licensing/raw-format evidence gates. Do not substitute a mirror's permissive licence for creator permission.

### D. Mirage Hamlet: clear licence and MIME value, excluded as real ham training data

**Source/access:** [maintainers' repository and README](https://github.com/mirage/hamlet), including `mails/` and `COPYING`. It explicitly licences the corpus under CC0 and documents seeded random generation with `mrmime`, rather than collection of personal correspondence. Messages are not human-readable. Its checks cover multipart structure, selected parsed headers and content. A generation command specifies one million test iterations; this is **not a verified count of published unique message files**. Released count and attachment coverage are unknown without later inventory.

**Permissions:** [CC0](https://creativecommons.org/publicdomain/zero/1.0/) permits copying/modification without a copyright attribution condition to the extent of the dedication; record provenance anyway. ML reuse is not restricted by that copyright dedication, but that does not establish a useful training label. The repository licence text was linked but the file page could not be rendered during research; its README explicitly applies CC0 to the corpus.

**Assessment:** Strong candidate only for a separately scoped parser/MIME robustness task. Generation avoids harvesting inboxes; it does not warrant that every generated string is harmless or that no address could coincide with a real one. Keep parsing offline. No documented legitimate-versus-malicious content annotation is provided, and RFC validity is not a ham label. Do not turn these fixtures into legitimate training examples. Synthetic MIME coverage cannot demonstrate real-world legitimate-email coverage.

### E. TREC 2006/2007: exclude from acquisition consideration

[NIST's current Spam Track page](https://trec.nist.gov/data/spam.html) states these corpora are no longer distributed because of PII concerns. Its TREC 2005 link concerns a different, Enron-derived corpus and is not a substitute for the non-Enron search.

**Historical context, not an acquisition source:** TREC07p is reported as roughly 75,000 messages with about 25,000 ham from a server stream in the [2007 track overview](https://trec.nist.gov/pubs/trec16/papers/SPAM.OVERVIEW16.pdf). Historical labels and raw-mail utility do not overcome withdrawal. No currently authorised download, acceptable current privacy treatment or current licence grant was established here. Do not obtain mirror copies to bypass the publisher's withdrawal. Ranking: excluded for current acquisition; reassess only if the publisher releases a properly governed replacement.

### Evidence ranking and requirement coverage

Strong evidence means a checked publisher statement, not independent examination of message files. No candidate is automatically approved. `Unverified` denotes a missing or inaccessible documentary answer.

| Follow-up rank / candidate | Evidence quality | Licensing clarity | Ham labels | Raw/MIME technical fit | Privacy documentation | Disposition |
| --- | --- | --- | --- | --- | --- | --- |
| 1. SpaPhish v5 | Strong primary repository + methods, with noted inconsistencies | Explicit data CC BY 4.0; research/ML supported subject to terms | Explicit legitimate class and expert protocol | Public text/metadata; raw MIME and payloads not confirmed | Manual substitutions documented; residual risk/rights remain | Prioritise clarification; text-only multilingual option |
| 2. Corpus 200 Emails (historical ranking; see latest follow-up) | Official metadata API now checked for both deposits | Explicit deposit-level CC BY 4.0; underlying rights not audited | Balanced class counts for 1326657; record map/criteria unknown | 200 `.eml` entries and a separate archive confirmed; completeness unverified | Unverified | Insufficient evidence; first future acquisition priority relative to Webis |
| 3. Ling-Spam | Publisher page and established research | Explicit grant not established | Moderated-list ham; not phishing adjudication | Subject/body; original headers/attachments removed | Adequate safeguards not established | Does not meet current gates |
| Separate engineering rank 1. Hamlet | Maintainer documents generation | Explicit corpus CC0 | No semantic ham annotation | Generated MIME fixtures; attachment inventory unknown | Synthetic rather than inbox harvesting | Parser-only lead; exclude from legitimate training |
| Excluded. TREC06/07 | Authoritative NIST withdrawal | Current authorised terms not established | Historical ham labels | Historical raw mail; unavailable officially | PII withdrawal | Do not acquire |

This is a qualification priority ranking, not a numerical quality score or a claim that rank 2 meets the requirements. **No fully qualified, explicitly licensed, real raw-ham alternative was established in this search.** The best evidenced licensed real-email option loses MIME and changes the language population; the clearest raw-MIME option is synthetic and lacks ham labels. These tradeoffs must remain visible.

## IWSPA-AP, CSDMC2010 and CMU Enron qualification: 2026-11-16

This follow-up ranks **these three candidates only**, by evidence supporting a defensible legitimate class and usable email representation. It does not supersede SpamAssassin's hold or approve any source. Earlier candidate rankings concern different comparisons. Only documentation and research papers were consulted; no dataset archives, sample emails or label files were retrieved. Documentary verification does not establish actual file counts, rights in each email or parser behaviour.

### IWSPA-AP: strongest task-specific candidate, restricted and transformed

**Original source/access and version identity.** University of Houston's [2018 organiser site](https://dasavisha.github.io/IWSPA-sharedtask/) describes `.txt` messages, body-only and header/body tasks, and filename-level prediction labels: **1 legitimate, 0 phishing**. This mapping is opposite to SpaPhish's documented mapping. The site expressly invites classifier training and feature engineering; that establishes intended competition use, not a general redistribution licence. The [current organiser access page](https://www2.cs.uh.edu/~rmverma/book.html) offers **v2.0 by academic request with institutional verification and a signed NDA**, and identifies the 2018 task as v1.0. Do not apply v1 counts or preprocessing guarantees to v2. No request or identity submission was made.

**v1 composition and construction.** The [organisers' original paper, sections 2.1–2.2 and Table 1](https://www2.cs.uh.edu/~shahryar/files/IWSPA-AP.pdf) documents:

| v1 representation | Training legitimate / phishing | Test legitimate / phishing | Total messages in representation |
| --- | --- | --- | --- |
| No-header | 5,088 / 612 | 3,825 / 475 | 10,000 |
| Header/body | 4,082 / 501 | 3,699 / 496 | 8,778 |

Legitimate sources include Enron, SpamAssassin and WikiLeaks collections, including DNC, Hacking Team and Sony. Phishing sources include university IT reports, Nazario and synthetic Dada-engine attacks based on Nazario grammar. URLs were replaced with a placeholder; attachments, Base64 text and non-English messages were removed, with further name/domain/thread and HTML cleanup. These are transformed benchmark representations, not intact original MIME. Header/body does not mean lossless original headers. The paper does not establish independent multi-annotator verification of every class label. Treat them as organiser-provided classifications, with source and synthetic provenance retained. The two representations' counts must not be added as unique emails without an overlap map. **Exact v2 counts and its correspondence to v1 remain unresolved.**

**Rights and permitted uses.** The [organiser-hosted IWSPA-AP NDA](https://www2.cs.uh.edu/~rmverma/NDA.pdf), clauses 1–3 and 6–9, limits copying/use to the stated academic purpose, requires confidentiality with limited need-to-know disclosure, permits return/no-retention demands, and reserves copyright to the discloser and other interested parties. It grants no broader IP licence beyond purpose-limited copying. Obligations continue indefinitely, subject to the agreement's exceptions. This is a documented restricted access instrument, not an executed agreement with PhishKeen or a corpus-wide open licence.

| Activity | Present evidence / unresolved scope |
| --- | --- |
| Academic research and ML training | Explicit task intent plus an academic-purpose access route; confirm PhishKeen's proposed use and current agreement with the organiser. |
| Modification / derived features | Competition feature engineering is contemplated; seek written scope for transformed copies, annotations, derived datasets and model release under the current agreement. |
| Redistribution | No unrestricted right; raw emails, excerpts, public repositories, external services and derived-record releases need agreement-specific review. |
| Attribution | Organiser specifies a CCS 2019 citation for v2.0. Obtain that release's citation and terms together; cite the 2018 overview for v1. |

The [CEUR proceedings' paper-copying terms](https://ceur-ws.org/Vol-2124/) apply to papers, not underlying correspondence. Public leaks do not prove contributor consent or third-party licensing authority. Normalising names to hide source artefacts is not a demonstrated comprehensive privacy audit. Ask for the version-specific lawful/ethical basis and exclusions, and whether a subset avoiding leaked private collections can be provided with its own counts and provenance. Restrict access, avoid identity recovery and public text exposure, and honour any approved retention terms.

**Overlap and interpretation.** Source-family dependence on Nazario, SpamAssassin and Enron is verified; record-level intersections are unmeasured. The 2018 release cannot directly contain a later-created 2024/2025 email merely by collection chronology, but replayed content, templates and campaigns can persist. Do not claim independence from Phase 1 without later approved overlap analysis. v2 relationships and synthetic-source flags need confirmation. Phishing is the attack class here, not a blanket rebranding of spam; the initial call mentions spam, but the released-task paper reports a binary legitimate/phishing composition, not a separate spam count.

**Recommendation:** first choice among these three for **organiser clarification**, particularly an ethically scoped legitimate subset. It is a historical text-classification benchmark; URL/authentication and full-MIME conclusions are not defensible from v1. Do not describe v2 as acquired, approved or verified merely because an access route exists.

### CSDMC2010: potential raw ham, weak release/provenance certainty

**Original location and evidence boundary.** The historical competition source is [CSMining's spam-email dataset page](https://csmining.org/index.php/spam-email-datasets-.html). Both host variants timed out during this review. It is a historically cited official location, **not a verified working download**. No current organiser-issued licence, archive manifest or annotation protocol was established. A surviving [third-party reproduction of an ADCG competition README](https://github.com/warmspringwinds/email_spam_filtering) and [researchers' methods paper](https://www.mdpi.com/2079-9292/14/6/1215) provide qualified documentary leads; they are not equivalent to checking an authenticated original release.

**Counts and labels must remain version-specific.** The research paper describes a TRAINING population of **4,327 messages: 2,949 ham and 1,378 spam**. The reproduced README instead describes **2,500 labelled training messages: 1,721 ham and 779 spam**, plus **1,827 test messages**, with a filename-associated label file and `1=ham`, `0=spam`. Both total 4,327 but do not document the same split. A different [conversion repository](https://github.com/zrz1996/Spam-Email-Classifier-DataSet) reports 2,929 ham and 1,378 spam. Do not silently correct or combine these claims, or assume a mirror's test labels were released by organisers. The exact target release, count and label map remain unverified.

Ham means **non-spam in a spam-filtering competition**, not independently validated non-phishing intent. Individual training labels are described in surviving documentation; labeller identity, criteria, adjudication and error rates are unknown. No separate phishing labels are established. A spam example cannot become a phishing evaluation positive without another supported decision.

**Collection, formats and privacy.** The reproduced README claims mostly retained headers with obfuscated addresses/hostnames, public or knowingly public contributions, some unspecified material from other public corpora, sender-retained copyright and RFC822 `.eml` files. It describes a helper extracting only subject and first body part. Its reported MIME/attachment support is a technical lead, not a verified inventory or a guarantee of complete attachment payloads. The later research paper independently discusses header-based parsing and address substitutions, but it cannot certify every historical source file or a mirror's fidelity.

Therefore headers, bodies, HTML and URLs may be accessible in a properly identified raw release, while multipart validity, attachment presence/completeness and original URL fidelity remain unmeasured. Do not substitute converted body-only archives for released `.eml`. Partial obfuscation is not proof that signatures, quoted correspondence, routing traces or links contain no PII. Full consent, de-identification coverage and deletion handling are unresolved.

**Licence and overlap.** Testing intent is described, but no explicit grant covering PhishKeen research, ML training, modification or redistribution was verified. Sender copyright and a mirror's code licence do not provide it. The reproduced README's unspecified public-corpus reuse makes overlap a material unknown: **SpamAssassin, Enron and Nazario intersections are neither confirmed nor excluded**. Similar README wording is not proof of shared records. Request source inventories and release-level attribution/permission evidence before any acquisition proposal.

**Recommendation:** second for clarification because described filename labels and `.eml` could support legitimate training/parser work. It does not currently pass permission, provenance or privacy gates, and it is not a phishing-labelled benchmark. Prioritise locating an authenticated original manifest/README and organiser terms over downloading a convenient mirror.

### CMU Enron: strongest primary custody evidence, no legitimate-class gold labels

**Source and composition.** [CMU's publisher page](https://www.cs.cmu.edu/~enron/) advertises the May 7, 2015 tar/gzip release, roughly **0.5 million messages from about 150 users**, through FERC disclosure and CALO/SRI preparation. It reports removed attachments, requested redactions and rewritten invalid addresses, welcomes research, and warns about privacy. It does not supply ham/phishing labels or a standard corpus licence. Its 2026 update flags reported impersonation/integrity concerns. These facts apply to CMU, not an attachment-bearing alternative linked from that page.

The previously failing descriptive-paper link can now be supplemented with [Klimt and Yang's original 2004 paper on the author's site](https://bklimt.com/papers/2004_klimt_ceas.pdf). That historical analysis gives **619,446 raw and 200,399 cleaned messages across 158 users**, studies user folder organisation, removes duplicate-heavy/generated folders and describes an apparently spam-like repeated thread. These are historical versions, not exact counts of the 2015 release. Folder placement is an organisational target, not a legitimate/ham annotation, and the example directly undermines blanket ham assumptions. **Validated legitimate count remains unknown.**

**Formats and retained evidence.** The proposed CMU representation is folder-organised email text/header records, not a feature-only CSV; no MBOX or untouched SMTP-source fidelity is established by that description. Exact file extension is not an integrity guarantee. Body wording and URLs may remain useful, but completeness of HTML, original links, MIME alternatives, Received/authentication headers and encodings is not certified. Attachments are explicitly absent. Sanitisation and extraction history prevent equating released records with complete original MIME. Never extend an attachment-bearing EDRM variant's claims or licence to CMU's release.

**Rights and privacy.** Research distribution is evidence of intent, not a verified grant for all research, ML training, modifications and redistribution of third-party email content. Clarify these activities and attribution requirements with the publisher/appropriate rights authority. Redaction is incomplete protection: the [PII investigation](https://arxiv.org/abs/2001.10374) reports substantial exposed personal information in an Enron corpus; it is not our privacy audit of the exact 2015 files. Do not assume employees or correspondents consented to PhishKeen because records became public during an investigation. Use only an independently governed, privacy-reviewed subset if one is ever approved.

**Overlap and suitability.** Enron ancestry is explicit in AUEB Enron-Spam and IWSPA-AP; the [TREC05 construction paper](https://trec.nist.gov/pubs/trec14/papers/SPAM.OVERVIEW.pdf) also describes Enron-sourced legitimate material, though from a different extraction. Related source families need overlap-aware splits, not automatic exact-match claims. No direct Nazario or SpamAssassin intersection in CMU was established. Exact intersections and cross-repository redaction differences remain unmeasured.

This is historical workplace communication, not a representative modern legitimate-email population or multilingual benchmark. It would require a new legitimate-label programme before training and cannot independently evaluate phishing detection without separately validated attack labels. Scale does not compensate for that missing target. **Recommendation: third for this legitimate-source objective; defer acquisition.** It remains valuable for email organisation/text research, subject to permission/privacy review, with limited parser utility and no attachment completeness.

### Three-candidate use comparison and evidence ranking

All entries below are assessments, conditional on future permission and qualification, not measured results or approvals.

| Rank / candidate | Legitimate training | Independent phishing evaluation | Multilingual evaluation | Parser / MIME testing |
| --- | --- | --- | --- | --- |
| 1. IWSPA-AP | Best task-specific class evidence; require version-specific provenance, permissions and ethical subset review | Conditional historical text benchmark; known source reuse prevents automatic independence; never pool train and test | v1 excludes non-English; no multilingual claim supported | Limited transformed-text/header tests; attachments removed and Base64/HTML altered; no complete-MIME claim |
| 2. CSDMC2010 | Possible non-spam subset, after authentic release, label and licence confirmation | No: spam labels do not establish phishing truth | No documented per-language distribution or multilingual design | Potential `.eml` parsing value; completeness and attachments unverified |
| 3. CMU Enron | No blanket use: legitimate labels must first be established | No phishing gold labels; substantial overlap risk with derivatives | No verified multilingual labels/design | Possible historical text/header parsing; altered source and missing attachments limit MIME coverage |

**Strongest candidate among these three: IWSPA-AP for further clarification, not immediate acquisition.** It has original task documentation, class definitions, published splits and an organiser-controlled academic access route. Its restrictions, leaked-source privacy concerns and transformations are substantive limits. CSDMC2010 has a closer potential raw-mail fit but weaker authenticated release evidence. CMU has clear custodial provenance but lacks the class labels needed for the objective. None meets all original-email, permission and privacy requirements yet.

Recommended next action: prepare a non-sending clarification checklist for the IWSPA organiser covering v2 counts/manifest, legitimate-only provenance, leak-source exclusions, retained headers/URL transformations, class-label audit, agreement scope for training/modifications/model and result release, third-party rights and overlap maps. **No agreement has been signed, no contact made and no source approved.** Keep an evaluation holdout separate from any future training pool; acquisition and source eligibility need a subsequent explicit human decision.

## Corpus 200 and Webis-Gmane-19 qualification: 2026-11-16

**Current comparison result:** Corpus 200 deserves the first bounded acquisition proposal; neither candidate is approved for acquisition or labelled legitimate-email use now. The recommendation ranks follow-up effort, not a permission already granted. This section supersedes earlier Corpus 200 statements that only institutional licence metadata was accessible. Other candidates retain their existing dispositions.

Research accessed landing pages, papers and official catalogue/API metadata only. The Figshare HTML pages returned 403, but their official metadata APIs were accessible. No `.eml`, archive, WARC, corpus JSON, label payload or report file was fetched or processed. Comparing catalogue entries is not email inspection; reported sizes and inventories are publisher metadata, not independently checked bytes.

### Corpus 200 Emails: two separate deposits, not two verified independent datasets

**Official sources:** David Ruano-Ordas's deposits [1326657](https://figshare.com/articles/dataset/Corpus_200_Emails/1326657) and [1326662](https://figshare.com/articles/dataset/Corpus_200_Emails/1326662), checked through [official API 1326657](https://api.figshare.com/v2/articles/1326657) and [official API 1326662](https://api.figshare.com/v2/articles/1326662). The university corroborates the [balanced corpus description](https://portalcientifico.uvigo.gal/documentos/668fc445b9e7c03b01bd8498) and [RFC2822 description](https://portalcientifico.uvigo.gal/documentos/668fc445b9e7c03b01bd84a4).

| Metadata finding | DOI 10.6084/m9.figshare.1326657 | DOI 10.6084/m9.figshare.1326662 |
| --- | --- | --- |
| Current returned version | `1326657.v1` | `1326662.v1` |
| Published UTC | 2015-03-05 13:57:45 | 2015-03-05 14:11:17 |
| Description | 200 multilingual emails, 100 ham and 100 spam | 200 multilingual emails structured according to RFC2822 |
| File listing | 200 files, `1.eml` through `200.eml`; no other files listed | One file, `corpus_200_emls.tar.gz` |
| Listed total size | 4,326,189 bytes across individual files | 2,228,745 bytes compressed |
| Published deposit licence | CC BY 4.0 | CC BY 4.0 |
| Explicit relationship in checked metadata | No references or related-material links supplied | No references or related-material links supplied |

Same creator/title, near-consecutive publication and complementary packaging support the **hypothesis of individual-file and archive forms of the same collection**. They do not establish byte identity, archive contents, transformations or a source-to-copy map. These are two deposit identifiers, each v1, not evidence that one is v2 of the other. Do not count 400 unique messages or split deposits between training and evaluation as independent data. Comparing the archive's checksum to individual-file checksums cannot establish member identity. Later authorised comparison would need archive membership and per-email hashes; none was performed.

The Figshare publication dates supersede the earlier reliance on a university portal's 2016 version-creation dates for release timing. File suffixes and repository-assigned MIME types are evidence of delivery format, not parsed RFC/MIME validity or semantic class labels.

**Collection and exact label meaning:** the creator explicitly declares aggregate ham/spam counts for 1326657. Ham is presented as the non-spam category, but an operational definition, collector population, sampling period, original mailbox provenance, annotator protocol, adjudication and phishing screening are not supplied in the checked metadata. No numeric label convention or per-file class map was found there. The individual-file inventory contains no separately listed label/README file. Labels might be embedded in records or the archive, but that remains unverified; do not guess that file numbers 1?100 denote either class. The 1326662 description alone does not independently assert the 100/100 split. **Non-spam is not a certified non-phishing intent label, and spam is not phishing.**

**Licence scope:** unlike the earlier review, CC BY 4.0 is now confirmed directly in each creator deposit's official metadata, not merely in a mirror or university catalogue. The declaration is attached to the dataset containing the email files, with no exclusions disclosed in that metadata. Under the [CC BY 4.0 legal code](https://creativecommons.org/licenses/by/4.0/legalcode.en), relevant copyright permissions support research, ML use, technical transformations and sharing of licensed material/derivatives, subject to attribution, licence/notice retention and change identification. No additional ML-specific sentence is required for an otherwise applicable grant.

However, the deposit declaration cannot independently establish that the depositor holds all correspondent/quoted-content rights or that privacy rights are cleared. No underlying contributor permissions or exclusions were documented in the checked descriptions. This is an explicit data licence with an unresolved provenance/rights basis, not a proven absence of permission. Record creator, exact version DOI and notices; do not claim that every underlying email has been legally audited or that transformed data automatically loses restrictions.

**Raw/MIME and content preservation:** 1326657 establishes public individual `.eml` delivery at the metadata level, and 1326662 expressly claims RFC2822 structure. That is stronger raw-format evidence than the previously considered text-only resources. It does not prove untouched original capture, intact transport/authentication headers, multipart alternatives, HTML, charsets, embedded resources, attachment payloads, original URLs or consistent parsing. RFC2822 structure alone does not certify MIME or attachments. No payload inventory, truncation check or content comparison has been conducted. A future acquisition proposal should preserve released bytes and source identifiers, then inspect eligible inline text and attachment metadata inertly; do not normalise away headers before qualification.

**Privacy/language:** Spanish, English and Portuguese are explicitly declared for both deposits; per-language and per-class counts, code switching and language annotation methods are unknown. No anonymisation protocol, consent/ethics account or residual-PII audit was established. Raw headers, quoted text, signatures, URL tokens and any attachments could expose people or account details. This is a risk assessment, not a finding that particular records contain PII. Any future inspection needs restricted local storage outside Git, encrypted backups, defined retention, minimal report content and no external uploads, link retrieval or attachment execution.

**Overlap:** no documented original-source relationship to Nazario, SpamAssassin, Enron, IWSPA-AP, SpaPhish or Webis was established. That does not certify independence. The two Corpus 200 deposits should be treated as one potentially overlapping family until compared. Public-mail reuse, forwarding or shared templates could create intersections with other sources. No raw or content hash comparison against Phase 1 was performed.

**Qualification: INSUFFICIENT EVIDENCE for approved legitimate-email training/evaluation.** Reasons are missing per-record class interpretation, collection/privacy documentation and unresolved underlying rights/fidelity. It nevertheless ranks first for a **future tightly bounded acquisition proposal** because explicit creator-applied data terms, a small balanced description and an individual-email inventory are concrete advantages. Prefer **1326657.v1's individual files as the initial proposed scope**: its inventory is explicit and its description states the class balance. Treat 1326662.v1 as an optional packaging comparison, not extra training/evaluation data. No acquisition is authorised by this review; obtain a documented privacy/rights basis and a plan to establish class mappings first.

### Webis-Gmane-19: credible corpus, unsuitable as prelabelled legitimate mail

**Source and DOI identity:** the [creators' Webis page](https://webis.de/data/webis-gmane-19.html) links the requested concept DOI `10.5281/zenodo.3766984`. The [official DataCite metadata](https://api.datacite.org/dois/10.5281/zenodo.3766984) explicitly identifies [version v1, DOI 3766985](https://zenodo.org/records/3766985) through `HasVersion`. They are a concept/version relationship, not separate corpora. The [Zenodo API](https://zenodo.org/api/records/3766985) corroborates the restricted version. No access request was submitted.

**Verified release description:** the version record documents gzip-compressed Elasticsearch-bulk JSON: UUID, reduced headers, plaintext body, detected language, Gmane group and predicted text-segment spans. Headers include message ID, date, subject, sender/recipients, reply/reference fields and list ID. Segment labels identify functions such as paragraphs and quotations; **no ham/spam/phishing target is provided in this schema**. It grants access only to researchers/institutions and prohibits non-academic use and redistribution. Anonymised headers are a stated privacy measure. These release terms override an inference of open reuse from a search index or the paper's accessibility.

**Original methodology:** [Bevendorff et al., ACL 2020, sections 3 and 5 and Table 3](https://aclanthology.org/2020.acl-main.108.pdf) describe the 2019 Gmane NNTP crawl: 153,310,330 usable messages, 14,699 groups attempted and 14,635 nonempty. MIME was converted to plaintext and headers reduced; addresses were replaced by truncated SHA-256-derived pseudonyms. A 604-GiB compressed WARC crawl is described, separately from the processed release. Approximate detected counts are 137.8M English, 1.9M German, 1.8M French and 2.1M unidentified, with other languages also present. The paper describes public-list provenance and restricted academic release. These are corpus/segmentation facts, not a legitimate-class audit.

**Licence and rights:** no applicable corpus-wide CC BY grant was established on the primary release. The current repository restrictions must not be replaced by automatically inferred CC BY metadata or a paper/code licence. Academic research is contemplated, but access must be granted and PhishKeen's use must fit those terms. Purpose-compatible ML research may be possible; modification, training-derived artefact sharing and model release need scope confirmation. Raw/derived record redistribution is not generally permitted. Aggregate research results are distinct from releasing correspondence, but excerpts or outputs reproducing records require review. The host's authority over all correspondents' contents remains unverified; a restriction statement is not proof of complete underlying rights ownership.

**Raw availability and metadata loss:** the identified DOI release is **processed text/selected headers, not complete RFC2822/MIME**. It cannot reconstruct original header bytes, routing/authentication chains, MIME boundaries, HTML link targets or attachment payloads. Bodies may retain visible URLs; an intact URL inventory or original HTML hyperlink relationship is not established. The WARC collection mentioned in the paper cannot be assumed downloadable, licensed identically or attachment-complete. The creators' [Internet Archive link](https://archive.org/details/webis-gmane-19) has [catalogue metadata](https://archive.org/metadata/webis-gmane-19) marking access restricted; public entries exposed to this metadata check were catalogue/image artefacts, not email payloads. Do not use an archive route to bypass the restricted release.

**Privacy and label limitations:** address pseudonyms reduce trivial harvesting but do not guarantee anonymity: message text, subjects, relationships and predictable-address hashes can support linkage. Lists being public does not constitute per-message consent to every downstream use. The publisher's controls must be honoured, and any approved subset needs contextual-PII review and private handling. Group/topic or segment labels cannot be converted into a ham class. Mailing lists can contain unsolicited, forwarded or malicious material; no measured contamination rate is established. A separate independent legitimate annotation programme would be needed before supervised ham use.

**Language/overlap:** detected multilingual metadata is useful for stratified sampling, not independently verified per-language/class truth. English dominates; technical and software-list biases remain. The paper's separate Enron segmenter evaluation is not evidence that Enron was merged into the main Gmane crawl. No direct intersection with PhishKeen's Nazario 2024/2025 messages was established; the crawl predates those collection years, but replayed content and earlier templates can recur. SpamAssassin's public-mail origins make shared mailing-list content plausible, not verified. Cross-posts, quotes and threads can undermine train/test independence even within Gmane. A new source name is not proof of an independent test population.

**Qualification:** **REJECTED for the current role of an already labelled, raw legitimate-email source.** Its published representation lacks the required class labels and full MIME, while access and redistribution are restricted. This rejects the proposed role, not the corpus's academic value. Retain only as a possible separately scoped, access-approved dialog/segmentation or multilingual-sampling resource. Its size is not a reason to acquire it before Corpus 200.

### Comparative decision and acquisition priority

| Intended use | Corpus 200 deposits | Webis-Gmane-19 identified release |
| --- | --- | --- |
| Legitimate training | Conditional small pilot after class-map/privacy/rights qualification; not a large training population | Not presently qualified; no legitimate target and restricted access |
| Independent phishing evaluation | Cannot score phishing from spam labels; possible ham false-positive set after validation; keep both deposits in one family | No phishing target; would require new annotations and overlap-controlled sampling |
| Multilingual evaluation | Three declared languages, unknown class/language balance; requires validation and language-matched classes | Useful language-sampling lead only, with detected-language errors and no security labels |
| Parser/MIME testing | Individual `.eml` delivery makes bounded future inspection plausible; actual MIME/attachments unverified | Processed JSON supports adapter/segment testing, not original MIME or attachment tests |
| Acquisition order | **First: propose 1326657.v1 only, after outstanding gates and human approval** | **Defer; not a ready ham source** |

If the question is whether either can be acquired immediately under this task, the answer is **no**. If choosing where to spend the next qualification/acquisition effort, choose Corpus 200: establish label interpretation, collection/permission and privacy evidence, then present the small explicit file scope for approval. Do not count archive packaging as independent data or call either dataset phishing-labelled. Only the Phase 2 review and source register were updated; no dataset bytes were retrieved and no model work began.

## Corpus 200 final pre-acquisition qualification: 2026-11-16

**Decision: INSUFFICIENT EVIDENCE. Acquisition remains on hold.** This focused decision supersedes the earlier conditional acquisition recommendation for `1326657.v1`; it does not change other candidates' dispositions. The record-to-class map, original collection account and privacy/underlying-rights basis remain unestablished. This is a qualification failure on available evidence, not a finding that the dataset is unlawful or technically defective.

### Primary evidence and access limits

The exact-version official metadata endpoints, [1326657.v1](https://api.figshare.com/v2/articles/1326657/versions/1) and [1326662.v1](https://api.figshare.com/v2/articles/1326662/versions/1), were checked without following file download URLs. Each returns empty `references`, `related_materials` and `custom_fields`, and no `resource_doi` or `resource_title`. Neither lists a separate annotation manifest, README or supplement. This establishes a documentation gap in these metadata responses, not the absence of annotations inside unread records or the archive.

The original associated publication is Ruano-Ordas et al., [*Combining Scheduling Heuristics to Improve e-mail Filtering Throughput* (2015)](https://link.springer.com/chapter/10.1007/978-3-319-19638-1_27), pp. 235-242, DOI `10.1007/978-3-319-19638-1_27`. Its publisher-hosted reference 8 explicitly cites **1326662**, not 1326657. The [authors' research-group bibliography](https://www.sing-group.org/publications) corroborates the paper. The publisher offers only a subscription preview; relevant section 4 text was available through indexed [creator-uploaded manuscript text](https://www.researchgate.net/publication/277871028_Combining_Scheduling_Heuristics_to_Improve_e-mail_Filtering_Throughput). Direct manuscript-page access failed; findings below are limited to the retrieved passages, not a claim to have inspected every page or supplement.

Section 4 identifies a 200-message multilingual corpus reused from reference 7, with aggregate ham/spam experiments. It concerns filter scheduling/throughput. Reuse is a provenance lead, not an original collection protocol or per-file ground truth. Reference 7 is [*Effective scheduling strategies for boosting performance on rule-based spam filtering frameworks* (2013)](https://www.sciencedirect.com/science/article/abs/pii/S0164121213001805), DOI `10.1016/j.jss.2013.07.036`. Its accessible publisher abstract does not resolve collection or annotation; the full experimental account was not obtained. **A 2013 reuse claim does not establish the capture dates or sources of the deposited messages.**

The related [Wirebrush4SPAM repository README](https://github.com/wirebrush4spam/v.1.1.0) documents filter compilation and ham/spam learning options. It does not establish a Figshare filename-to-label map. Attempts to retrieve its test/helper script pages failed; they are not evidence for a class convention. A framework's software licence or filter score cannot establish email-content permissions or source annotation truth. No code was executed and no sample-email files were opened.

### Exact-version comparison: catalogue metadata only

| Field | Priority release `1326657.v1` | Comparison release `1326662.v1` |
| --- | --- | --- |
| Creator / title | David Ruano-Ordas / Corpus 200 Emails | Same creator / title |
| Published UTC | 2015-03-05 13:57:45 | 2015-03-05 14:11:17 |
| Description | 200 messages; 100 ham, 100 spam; Spanish, English, Portuguese | 200 multilingual messages in those languages; RFC2822 structure claimed |
| Listed delivery | 200 individual files, `1.eml` through `200.eml` | One `corpus_200_emls.tar.gz` |
| Listed bytes | 4,326,189 summed across files | 2,228,745 compressed |
| Deposit licence | CC BY 4.0 | CC BY 4.0 |
| Explicit cross-deposit equivalence / class sidecar | Neither supplied | Neither supplied |

Source: the two exact-version APIs above. They are separate **v1 deposits**, not consecutive versions of one DOI. Same collection in different packaging remains a hypothesis. Publication reference 8 strengthens the archive's research connection but does not prove its members equal the individual files. No archive listing, member hashes or byte comparison was acquired. Keep a single potential source family; do not claim 400 unique messages or independent train/test releases.

### Findings against the qualification requirements

| Requirement | Verified evidence | Unresolved finding and decision effect |
| --- | --- | --- |
| Individual `.eml` labels | Priority deposit declares 100 ham and 100 spam; numbered files are listed | **No authoritative mapping established for any filename.** Counts do not assign classes. Do not infer `1-100` versus `101-200`, ordering, content or classes from repository MIME tags. A source-issued map or documented, unambiguous encoding is required. |
| Collection and selection | Creator/deposit identity and the publication/reuse chain above | Original mailboxes or corpora, collection dates, contributor population, sampling/exclusion criteria, duplicate treatment, label authors, operational ham/spam definitions and adjudication remain unknown. A throughput experiment does not establish representative legitimate correspondence or phishing screening. |
| Anonymisation / review | No protocol identified in retrieved metadata and academic passages | No verified redaction, consent, ethics/privacy review, residual-PII audit or removal procedure. This does not establish either that records are anonymised or that they contain particular PII. A documented collection/privacy account is missing. |
| Underlying-content rights | Creator explicitly applies CC BY 4.0 to the dataset deposits containing emails | This is a dataset licence declaration, stronger than a metadata-only inference. It does **not independently verify** authority over each correspondent's text, quoted work or attachment. No source-specific permissions/exclusions account was established. |
| Raw/MIME fidelity | Individual `.eml` delivery documented; archive description claims RFC2822 | No verified untouched capture, complete original headers, MIME boundaries/encodings, multipart alternatives, HTML, original URL targets, inline parts or attachments. Neither universal attachment removal nor preservation is established. |
| Independence / language | Three languages declared; two possibly equivalent deposits | Per-language/class counts and language annotation are unknown. No original-source inventory establishes or excludes Nazario, SpamAssassin, Enron or other candidate overlap. Publication citations to SpamAssassin or Enron-Spam are not proof that their records were included. |

The table's metadata findings use the exact-version APIs; publication findings use the primary sources above. Negative findings mean **not established within this documentary scope**, not proof that supporting material never existed.

**Licence interpretation.** [CC BY 4.0, sections 1, 2, 3 and 5](https://creativecommons.org/licenses/by/4.0/legalcode.en), grants reproduction, sharing and adaptation within rights the licensor can grant. Research/ML copying and transformation can fall within that broad grant; no separate ML prohibition was identified. On sharing covered raw/derived material, preserve supplied attribution/notices, link the licence/source and identify changes. Privacy/personality rights are outside the general grant and title/non-infringement is not warranted. Thus **deposit-level coverage is verified; comprehensive underlying-email clearance is unresolved**. Public availability, the paper's publication rights and the filter's software licence do not close that gap.

**Technical interpretation.** [RFC2822](https://www.rfc-editor.org/rfc/rfc2822) defines message syntax; [MIME RFC2045](https://www.rfc-editor.org/rfc/rfc2045) supplies body/encoding extensions. A claim of RFC2822 structure is insufficient to certify MIME fidelity or attachment presence. Catalogue MIME types are file metadata, not a parsed part inventory. A source-side preservation statement and non-payload inventory could improve pre-acquisition evidence; actual completeness remains subject to a separately authorised inspection.

**Privacy assessment and future controls.** Unreviewed mail could expose names, addresses, routing traces, signatures, quoted private correspondence, URL tokens and attachment contents. This is a prospective risk, not an observed dataset finding. Any later proposal should require a documented privacy basis, restricted encrypted local storage outside Git, minimal retention/reporting, no external uploads, no URL fetching and no attachment execution. Controls cannot substitute for missing provenance or licence authority.

### Evidence required to reopen acquisition

1. **Labels:** a source-authoritative mapping of all 200 filenames (preferably tied to file IDs/checksums) to original ham/spam labels, with operational definitions, assignment method and known errors. A count or a model-generated relabelling does not satisfy this.
2. **Collection/rights:** the actual source mailboxes/corpora and selection/transformation history, plus a documented basis for licensing underlying correspondence/quoted material/attachments and any exclusions. Confirm the intended CC BY coverage rather than treating the declaration as absent.
3. **Privacy:** an anonymisation/review account, consent or other documented basis appropriate to the collection, residual-risk description and removal/retention handling. No assertion of anonymisation is currently defensible.
4. **Fidelity:** an authoritative account of removed/rewritten headers, bodies, URLs, MIME parts and attachments, and, if available, a non-payload feature inventory. Later bounded validation would still be necessary; it is not authorised here.
5. **Release relationship:** if 1326662 is proposed, a source-issued archive-member map or other documentary equivalence evidence. This is not a prerequisite to research 1326657 alone, but it is required before treating the archive as its equivalent; it must never be counted as independent data without evidence.

**Recommendation:** retain `1326657.v1` as the first *documentation follow-up* within the Corpus 200 family; **do not acquire it yet**. Seek the missing documentary artefacts from a public supplement or, if none is available, prepare a creator clarification request for a separately authorised contact. No contact was made. Without those artefacts, the decision remains **INSUFFICIENT EVIDENCE**, including for a bounded acquisition proposal. If later qualified, its small historical multilingual sample could support a ham false-positive pilot or parser study; it is not currently an eligible training set, independent phishing benchmark or validated multilingual evaluation set. Preserve ham/spam/phishing distinctions throughout.

Only metadata, documentation and publication evidence were researched. No dataset payloads, archive member lists or emails were downloaded, ingested or processed; no training was performed. Existing citations are retained. Phase 1 files, scripts, tests and reports are outside this change.

## Fresh legitimate-email discovery: 2026-11-16

**Outcome: five credible new leads, zero fully qualified acquisition sources.** These collections were not previously reviewed here: Avocado, NEST-Phish, Turkish Spam V01, the VNSED Vietnamese collection, and Simsek/Aydemir's Turkish Mail Dataset. A credible lead means an identifiable primary research/repository record, not that it satisfies every PhishKeen requirement. The two Turkish collections have distinct deposits and collection claims; their mutual overlap is unknown. The eight user-excluded sources were not requalified. References to them below concern ancestry or overlap only.

Research used papers, official catalogues, a public README and licence agreements. Public Kaggle **catalogue metadata only** was read through `/api/v1/datasets/view/...`; no file, preview, email, archive member, dataset viewer or data-loading API was used to inspect records. A mistaken historical archive-URL lookup failed and returned no dataset content; it supplied no findings and was not pursued. Published counts are not measured locally. No source was contacted, agreement signed, dataset acquired, or model trained.

### 1. Avocado Research Email Collection: strongest governed natural-mail lead

**Original release and academic connection.** Oard, Webber, Kirsch and Golitsynskiy's 2015 release is [LDC2015T03](https://catalog.ldc.upenn.edu/LDC2015T03), DOI `10.35111/wqt6-jg60`. Official access is through LDC under organisational and end-user agreements; fees/access eligibility require checking, and no purchase or application was made. An early primary study is Graus et al., [*Recipient Recommendation in Enterprises Using Communication Graphs and Email Content*, SIGIR 2014](https://staff.fnwi.uva.nl/m.derijke/content/publications/sigir2014-sp-email.pdf), DOI `10.1145/2600428.2609514`. Its use of both Enron and Avocado does not make Avocado an Enron derivative.

**Provenance/composition.** LDC identifies 279 retained accounts of a defunct IT company, including employee, shared and system accounts, extracted from 282 PST sources. Its catalogue identifies English. These are historical company-mailbox records, not a balanced security benchmark. **No ham/legitimate/phishing ground truth is supplied in the checked release documentation.** Folder, reply and sensitivity metadata are not security labels; business origin is not a legitimate annotation. LDC also warns of reported malicious code in the collection. [Official catalogue](https://catalog.ldc.upenn.edu/LDC2015T03).

The [official README v1.0.3, sections 4-6](https://catalog.ldc.upenn.edu/docs/LDC2015T03/README.txt), lists **938,035 email items** (614,461 after duplicate accounting) and 325,506 attachment items. Delivery is XML and UTF-8 `.txt`; original PST/EML/MBOX is not promised. SMTP headers are documented as retained; Exchange headers/addresses are reconstructed. Attachment metadata/text is represented, not intact binaries/MIME. HTML/RTF removal and encoding damage limit fidelity; URLs are not certified complete. Partial redaction replaces selected identifiers/company references and removes selected items/metadata. Its private/personal-message redaction policy and the statistics table's zero email-redaction count need reconciliation. No per-language census is supplied.

**Actual-content licence and permitted use.** The [organisational agreement, clauses 1-5](https://catalog.ldc.upenn.edu/license/avocado-collection-organization-agreement.pdf), identifies the collection owners, explicitly permits research/technology development including **machine learning**, controls access, prohibits general redistribution, and requires additional instructed redactions. For-profit commercial technology needs owners' prior written permission. The [end-user agreement, clauses 1-6](https://catalog.ldc.upenn.edu/license/avocado-collection-individual-agreement.pdf), bars public reproduction even as paper examples and restricts Internet-accessible derived work to authenticated, signed users in the organisation; it requires appropriate organisational human-subject training/approval. These terms govern collection contents, not merely metadata. Internal research processing is contemplated; unrestricted transformed-data or model-weight publication is **not established** and needs scope review. Aggregate results must avoid reproducing protected content. None of these agreements has been executed by PhishKeen.

**Assessment / open gates.** Best documented permission and privacy governance among these new natural-mail leads, but **not eligible as an automatically labelled legitimate corpus**. Any acquisition proposal must fund a bounded human annotation/contamination review, accept restricted outputs, resolve derived-model sharing, and preserve its documented transformations. Not a full-MIME testing source or multilingual benchmark. No documented shared-source ancestry with the excluded corpora was established; cross-correspondence, quotations and templates still need later authorised overlap checks. Status: **RESTRICTED-ACCESS CANDIDATE; NOT APPROVED**.

### 2. NEST-Phish: documented synthetic evaluation lead, not natural ham

**Paper / official access.** Winokur et al., [*NEST-Phish*, September 2026 preprint](https://arxiv.org/html/2609.04474v1), links the [creator's Kaggle release](https://www.kaggle.com/datasets/emilywinokur/synthetic-email-corpus): **146 retained stimuli, 77 legitimate and 69 phishing**. Generation/team review define classes; participant judgments measure difficulty. Legitimate means **synthetic non-phishing**, not received correspondence. The 40-message seed partly derives legitimate scenarios from Enron and uses public phishing examples. Exact inherited content/other intersections remain unmeasured. The English-facing study reports human-subject approval/consent and anonymised responses, but no language census. Synthetic mail reduces disclosure risk without settling seed rights or pretraining contamination.

**Dataset terms / representation.** The [official public metadata response](https://www.kaggle.com/api/v1/datasets/view/emilywinokur/synthetic-email-corpus), checked 2026-11-16, identifies **version 4**, updated 2026-09-08, and **CC BY-SA 4.0**. This is the dataset declaration; the paper's CC BY 4.0 is a different licence. Metadata describes `phish`/`legit` classes, message metadata, themes and six cue indicators; the main release is `final_email_dataset.csv`. Other files include seed data, a dictionary and human-response tables. Do not request the participant-level files merely to obtain emails. No original EML/MBOX/MIME is documented; link/attachment indicators do not supply production URLs, attachment bytes or MIME boundaries.

Within covered rights, research/ML copying, modification and sharing are supported by [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/legalcode.en); attribution/change notices and ShareAlike apply when sharing covered adaptations. Do not automatically extend ShareAlike to all model weights or assume all seed content is cleared. Resolve the inherited Enron/public-example scope before qualification. Status: **SYNTHETIC EVALUATION LEAD; NOT APPROVED**. Conditional value is controlled cue/error testing; avoid training on it if retaining it as a synthetic holdout, group related scenarios, and never report it as independent natural-email evaluation.

### 3. Turkish Spam V01: explicitly licensed text, sparse collection governance

**Original repository:** [UCI dataset 530](https://archive.ics.uci.edu/dataset/530/turkish+spam+v01), DOI `10.24432/C5WG7F`, deposited 2019. UCI reports **826 emails: 496 normal and 330 spam**, from several personal accounts, in Turkish. The listed representation is `trspam.csv` with text and classification. The [official catalogue's earlier interface](https://archive-beta.ics.uci.edu/dataset/530/turkish+spam+v01) has no introductory paper or named authors; no original collection paper was authenticated. Later users of the corpus are not a substitute for its collection protocol.

UCI expressly licenses **the dataset** under CC BY 4.0, supporting research/ML copying, adaptation and sharing within licensed rights, with credit/change notices; this is not merely an inferred website-metadata licence. [Repository declaration](https://archive.ics.uci.edu/dataset/530/turkish+spam+v01); [licence scope](https://creativecommons.org/licenses/by/4.0/legalcode.en).

**Unresolved / suitability.** Individual classification values are documented, but their exact encoding, annotators, operational definition of normal, adjudication and phishing screening remain unknown. No consent, anonymisation, residual-PII audit or correspondent-rights account was established. No original `.eml`/`.mbox`, headers, MIME or attachment release is listed; subject/URL fidelity is not documented. A text/class CSV is usable text, not a feature-only table, but cannot reconstruct original email evidence. Per-language/class validation and dates are missing. Personal-account provenance does not establish independence from old corpora or the 2022 Turkish collection. Conditional use: a small Turkish non-spam/false-positive pilot after privacy and label review, not a phishing gold set or parser benchmark. Status: **TEXT-ONLY CANDIDATE; PRIVACY/PROVENANCE HOLD; NOT APPROVED**.

### 4. VNSED Vietnamese collection: strongest fresh natural-mail raw-format lead

Nguyen Tan Cam and Ngo Thanh Binh's [*VNSED*, JCSC 42(1), 41-56 (2026)](https://vjs.ac.vn/jcc/article/download/22392/2543256498/2543290161), DOI `10.15625/1813-9663/22392`, describes **6,008 emails: 3,368 HAM and 2,640 SPAM**. Section 3.1/Algorithm 1 describe personal mail, user spam/not-spam reports, cross-checking, `.eml` storage and folder labels. HAM denotes checked not-spam reports; SPAM includes advertising and phishing, not a single attack class. Reviewer agreement and detailed capture dates/population are unresolved.

Subject/body processing removes links, addresses and signatures before CSV export. **Construction EML is not verified distributable raw MIME.** No authenticated dataset repository/version, email-content licence, consent or release-side privacy account was located. Authors' experiments do not grant our training, modification or redistribution rights; text cleaning does not establish anonymisation.

**Assessment:** **INSUFFICIENT EVIDENCE; NOT APPROVED**. First raw-mail clarification priority: obtain release/rights/privacy documents, label audit and a preservation inventory. Language mixing and prior-source overlap are unmeasured; new collection claims cannot guarantee independence. Possible Vietnamese text pilot after qualification, not intact URL/header/MIME evaluation or existing phishing ground truth.

### 5. Turkish Mail Dataset (Normal/Spam), Simsek and Aydemir: new personal-mail text, unknown licence

**Original paper / creator repository.** Simsek and Aydemir, [*Classification of Unwanted E-Mails (Spam) with Turkish Text by Different Algorithms in Weka Program* (2022)](https://dergipark.org.tr/en/pub/jscai/article/1104694), DOI `10.55195/jscai.1104694`, explicitly links [Aydemir's Kaggle deposit](https://www.kaggle.com/datasets/emrahaydemr/turkish-mail-dataset-normalspam). [Original paper, section 5.1](https://dergipark.org.tr/en/download/article-file/2379104), describes newly collected mail sent to/from 20 Gmail/Hotmail accounts, not a ready-made benchmark, with Turkish subject/content only. Filename conventions are explicit: `norm1.txt` through `norm502.txt` for regular mail and `spam1.txt` through `spam517.txt` for spam. It defines spam as unsolicited mail, not a synonym for phishing. Annotator criteria/adjudication and comprehensive privacy review are not documented.

**Count conflict and rights.** Both the paper and [official Kaggle metadata](https://www.kaggle.com/api/v1/datasets/view/emrahaydemr/turkish-mail-dataset-normalspam) report total **1,017**, but **502 regular + 517 spam = 1,019**. Preserve both claims; do not silently repair them or claim a locally verified count. The metadata response identifies version 1, updated 2022-04-16, with `licenseName: Unknown` and a request to cite the paper. Citation is not an explicit ML/modification/redistribution grant. Neither the paper's availability nor Weka's GPL licenses these emails.

**Assessment / gaps.** Subject/body `.txt` is not original RFC/MIME. Headers and attachment payloads are outside that representation; original URL fidelity is not promised, and later ARFF/word-vector preprocessing loses more text detail. No raw EML/MBOX release, collection consent/anonymisation procedure, capture-period breakdown or per-record language audit was established. New personal-account collection is a provenance claim, not a measured independence guarantee; UCI Turkish V01 and other candidates could share bulk/template content. Conditional Turkish non-spam training/false-positive use requires explicit rights, privacy evidence, label validation and count reconciliation. No phishing-class or parser/MIME evaluation eligibility. Status: **INSUFFICIENT EVIDENCE; LICENSING HOLD; NOT APPROVED**.

### Ranking across the six requested evidence dimensions

This orders the strength of the present evidence and usefulness of the next research step, not approval or a numeric quality score. Synthetic controls and unlabelled natural mail are different roles. No candidate satisfies all six dimensions.

| Rank / candidate | Label reliability | Provenance | Licensing clarity | Privacy safeguards | Raw email availability | Training / independent evaluation |
| --- | --- | --- | --- | --- | --- | --- |
| 1. Avocado | No security labels; new annotation required | Strong institutional release and extraction account | Strongest explicit ML grant; restrictive signed terms | Documented partial redaction and access obligations; residual sensitivity | Processed text/XML; reconstructed fields; not complete original MIME | Governed annotation/training pilot only; no existing phishing gold labels; no guaranteed independence |
| 2. NEST-Phish | Explicit designed classes and team review; synthetic truth | Clear generation method; inherited seed dependence | Dataset CC BY-SA 4.0 verified; seed rights need review | Fictional mail; human-response data separate and anonymised | Structured CSV only; flags are not attachments | Controlled synthetic evaluation or supplemental training, separately; no natural-email generalisation claim |
| 3. Turkish Spam V01 | Per-record non-spam/spam target; annotation process unknown | Official repository; original-paper/collector gaps | Dataset CC BY 4.0 verified; underlying permissions account missing | No adequate collection/privacy account established | Text/class CSV; no raw/MIME release documented | Conditional Turkish text pilot; spam is not phishing; no independent phishing test |
| 4. VNSED collection | Reports cross-checking and ham/spam folders; no agreement audit | Primary methods paper; no authenticated dataset release located | No verified email-content terms | Consent/anonymisation/release governance unresolved | EML used during construction; distributable raw form unknown | Best fresh raw-mail clarification lead; CSV is transformed; evaluation needs new validation |
| 5. Turkish Mail 2022 | Filename classes documented; count inconsistency | Primary creator paper and deposit | Catalogue explicitly says Unknown | No adequate privacy/consent account established | Subject/body TXT; not RFC/MIME | Conditional Turkish text pilot after gates; no phishing or MIME benchmark |

English-facing resources do not replace native Turkish/Vietnamese strata. Conversely, adding Turkish/Vietnamese ham to English phishing can make language a label shortcut. A future multilingual test needs validated classes in each language and held-out sources/threads/scenarios. No payload-level overlap or language measurement was performed in this research.

### Additional discoveries screened out of the five strongest leads

| Lead / original evidence | Reason not advanced as a fresh legitimate source |
| --- | --- |
| [SPEMC-15K-E/S, original authors' paper](https://arxiv.org/abs/2402.05296) | The two English/Spanish resources label **spam topics**, not a legitimate class. Do not turn spam-topic categories into ham. |
| [MeAJOR, official release](https://zenodo.org/records/18471483) | A new merged/preprocessed research release, but stated sources reuse TREC/Nazario/Nigerian Fraud rather than establishing a new legitimate-mail collection. Do not infer new independent ham provenance or accept phishing truth from a spam source label. |
| [EPVME, creator repository](https://github.com/sunknighteric/EPVME-Dataset/) | New EML release is described as malicious-only; the work's benign baselines refer to earlier corpora. Not a new ham source; no archives opened. |
| [DataPhish, original preprint](https://arxiv.org/html/2511.21448v1) | Promising new collection plus reused public data and LLM rephrases, with three classes and reported consent/manual privacy cleanup. However the paper's [official repository link](https://github.com/DataPhish/PhishingSpamDataSet) returns 404. A [related public copy](https://github.com/HarmJ0y/PhishingSpamDataSet) was not authenticated as the official replacement, nor was an email-content licence established. The paper also describes approximately 3,000 per class in one passage but 3,000 original messages in its expansion account. Do not invent an exact legitimate count, treat model predictions as human gold, infer language proportions, or count rephrases as new independent mail. |

### Recommended next acquisition candidate and stopping conditions

**Avocado is the strongest candidate for preparing a future controlled acquisition proposal**, because the content-specific agreements explicitly permit ML and provide concrete privacy/access obligations. That recommendation is conditional on PhishKeen accepting **restricted, processed, initially unlabelled corporate mail** and resourcing an independent legitimate-label programme. It is not permission to acquire now and it does not meet an immutable complete-MIME requirement. Before a proposal: establish organisational eligibility/cost and exact release scope, review downstream feature/model sharing under the agreement, define a limited sampling/annotation plan and privacy controls, and obtain a human decision. No agreement, access request or contact has been made.

**If original raw EML is mandatory, recommend no acquisition yet.** Prioritise VNSED release/permission/privacy clarification instead; evidence that authors stored EML is not evidence that we may obtain it. **If a separate synthetic evaluation stratum is useful**, NEST-Phish is the best documented new option, subject to seed-rights and leakage qualification; it must not supply the project's natural legitimate class. Turkish V01 offers a small licensed text lead after privacy clarification. Keep Turkish Mail 2022 on a licensing/count hold.

There are **five credible documentary leads, not five qualified legitimate datasets**. None currently supports a claim of an independently labelled, privacy-qualified, original-MIME legitimate source. Earlier source holds remain in force. The only edits are this review and the source register; all Phase 1 data, reports, scripts and tests remain untouched.

## Recommendation and approval boundary

For the latest **fresh discovery**, prioritise an Avocado controlled-acquisition
proposal only if restricted text and new human labels meet the project scope;
otherwise prioritise VNSED documentation clarification. No immediate acquisition
is recommended. NEST-Phish is a separate synthetic evaluation lead. This new
ranking supersedes earlier research priorities for the current discovery task,
while preserving all earlier source-specific decisions and citations.

The latest **Corpus 200 final pre-acquisition result is INSUFFICIENT EVIDENCE**.
Prioritise `1326657.v1` documentation follow-up, not acquisition, until the exact
label map, collection/rights and privacy gaps above are closed. The earlier
Corpus 200 / Webis comparison remains conditional: Webis is rejected for the
current prelabelled raw-ham role. Neither source is approved.

For the separate **IWSPA-AP / CSDMC2010 / CMU Enron comparison**, prioritise IWSPA-AP
organiser clarification, then CSDMC2010 release authentication; defer CMU Enron
as an unlabelled candidate. No acquisition is recommended until the specific
permission, privacy and representation questions above are resolved. The earlier
alternative-source recommendations remain relevant in their separate scope:

1. **Prioritise SpaPhish documentation clarification** for a possible separately approved Spanish evaluation stratum, before considering supplemental training. The focused review documents consent evidence, per-record class mapping, licence-scope questions and irreversible header/MIME loss. Confirm Corpus 200's documentation as the next real-mail lead. Neither is verified to meet the raw-record requirement.
2. **SpamAssassin final documentary status: INSUFFICIENT EVIDENCE; acquisition remains on hold.** Enron-derived sources remain conditional historical candidates; their earlier priority numbers do not supersede this alternative-source ranking.
3. **Treat Hamlet only as a parser-testing option.** Ling-Spam does not pass current permission/format gates, and TREC06/07 withdrawal rules out mirror acquisition.

This ranks research priorities, not approved training sources. Before any acquisition, prepare a concrete version/URL proposal with permission evidence, label provenance, privacy handling and planned integrity checks for human approval. Any later ingestion must preserve original records and labels, keep validation separate, inventory MIME without executing content, and establish dataset-specific eligibility. Phase 1 approvals do not extend to Phase 2.
