"""Read-only Phase 1 diagnostics; output contains no email text or addresses."""
import json
import re
from collections import Counter
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from itertools import combinations
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import ingest_nazario as ingestion
else:
    import ingest_nazario as ingestion


ROOT = Path(__file__).resolve().parents[1]


def load_rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def tokens(value):
    return re.findall(r"\w+", value.casefold())


def equality(left, right):
    return None if left is None or right is None else left == right


def pair_metadata(left, right):
    result = {"left": left["record_id"], "right": right["record_id"]}
    a, b = left["audit_metadata"], right["audit_metadata"]
    for field in ("date_utc", "sender_sha256", "recipient_sha256"):
        result[field + "_equal"] = equality(a[field], b[field])
    ids_a = {value for value in a["message_id_header_sha256"] if value}
    ids_b = {value for value in b["message_id_header_sha256"] if value}
    result["shared_message_id"] = bool(ids_a & ids_b) if ids_a and ids_b else None
    result["dates_utc"] = [a["date_utc"], b["date_utc"]]
    result["different_source_files"] = left["source_file"] != right["source_file"]
    result["raw_bytes_equal_excluding_mbox_separator"] = left["raw_message_sha256"] == right["raw_message_sha256"]
    return result


def diagnose_message(message, expected_body):
    """Instrument only eligible inline text decoding in the unchanged extractor."""
    parts = []
    locations = {}

    def topology(part, path="1", excluded=False):
        excluded = excluded or bool(part.get_filename()) or part.get_content_disposition() == "attachment" or part.get_content_maintype() == "message"
        locations[id(part)] = (path, excluded)
        parts.append({"part_path": path, "mime_type": part.get_content_type(),
                      "excluded_from_body": excluded,
                      "defects": [type(d).__name__ for d in part.defects]})
        if part.is_multipart():
            for index, child in enumerate(part.iter_parts(), 1):
                topology(child, f"{path}.{index}", excluded)
    topology(message)
    decoded = {}
    details = {}
    original_decode = ingestion.decode_text

    def observed_decode(part, flags):
        path, excluded = locations[id(part)]
        assert not excluded, "Attempt to decode an excluded MIME part"
        original_payload = part.get_payload
        captured = []

        def observe_payload(*args, **kwargs):
            payload = original_payload(*args, **kwargs)
            if kwargs.get("decode"):
                captured.append(payload)
            return payload

        with patch.object(part, "get_payload", observe_payload):
            text = original_decode(part, flags)
        payload = captured[0]
        declared = part.get_content_charset()
        charset = declared or "utf-8"
        failure = None
        try:
            payload.decode(charset, errors="strict")
        except (LookupError, UnicodeError) as error:
            failure = type(error).__name__
        decoded[id(part)] = text
        details[path] = {"part_path": path, "mime_type": part.get_content_type(),
                         "declared_charset": declared, "strict_decode_error": failure,
                         "fallback_encoding": "utf-8 with replacement" if failure else None,
                         "decoded_characters": len(text), "replacement_characters": text.count("\ufffd"),
                         "replacement_fraction": text.count("\ufffd") / max(1, len(text)),
                         "non_ascii_characters": sum(ord(c) > 127 for c in text)}
        return text

    with patch.object(ingestion, "decode_text", observed_decode):
        body, flags, skipped, defects = ingestion.extract_text(message)

    def select(part, depth=0):
        path, excluded = locations[id(part)]
        if excluded or depth > 30:
            return []
        if part.is_multipart():
            children = [select(child, depth + 1) for child in part.iter_parts()]
            if part.get_content_type() == "multipart/alternative":
                plain = [values for values in children if any(kind == "plain" for kind, _, _ in values)]
                return plain[0] if plain else next((values for values in children if values), [])
            return [value for values in children for value in values]
        if id(part) not in decoded:
            return []
        if part.get_content_type() == "text/html":
            parser = ingestion.VisibleText()
            parser.feed(decoded[id(part)])
            parser.close()
            value = "".join(parser.text)
            details[path]["visible_text_characters"] = len(ingestion.clean(value))
            class Structure(ingestion.VisibleText):
                def __init__(self):
                    super().__init__()
                    self.tags = Counter()
                    self.comments = 0
                    self.link_attributes = 0
                    self.text_attribute_characters = 0

                def handle_starttag(self, tag, attrs):
                    self.tags[tag] += 1
                    self.link_attributes += sum(name in {"src", "href"} for name, _ in attrs)
                    self.text_attribute_characters += sum(len(value or "") for name, value in attrs
                                                          if name in {"alt", "title", "aria-label"})
                    super().handle_starttag(tag, attrs)

                def handle_comment(self, data):
                    self.comments += 1
            structure = Structure()
            structure.feed(decoded[id(part)])
            structure.close()
            details[path]["html_structure"] = {
                "tag_count": sum(structure.tags.values()),
                "image_tags": structure.tags["img"], "link_tags": structure.tags["a"],
                "script_tags": structure.tags["script"], "style_tags": structure.tags["style"],
                "comment_count": structure.comments, "link_attribute_count": structure.link_attributes,
                "text_attribute_characters": structure.text_attribute_characters}
            return [("html", path, value)]
        return [("plain", path, decoded[id(part)])]
    selected = select(message)
    assert "\n".join(text for _, _, text in selected) == body
    for item in details.values():
        item["selected_for_body"] = item["part_path"] in {p for _, p, _ in selected}
    # Transfer decoding can add defects after the initial topology pass.
    def update(part):
        path, _ = locations[id(part)]
        next(item for item in parts if item["part_path"] == path)["defects"] = [type(d).__name__ for d in part.defects]
        if part.is_multipart():
            for child in part.iter_parts():
                update(child)
    update(message)
    return {"parts": parts, "inline_text_parts": list(details.values()),
            "body_matches_intermediate": body == expected_body,
            "extracted_characters": len(body), "body_replacement_characters": body.count("\ufffd"),
            "processed_body_characters": len(ingestion.clean(body)),
            "flags": flags, "skipped_parts": skipped, "defects": defects}


def write_markdown(result):
    lines = ["# Phase 1 dataset quality review", "",
        "## Executive summary", "",
        "Reviewed all 883 retained records (402 from 2024, 481 from 2025), both intermediate and processed "
        "representations, all 42 normalized-text groups (99 records, 86 within-group pairs), and all 101 "
        "near-candidate pairs (85 records). Candidate memberships overlap: 165 unique records participate "
        "in either duplicate-candidate inventory. No records, labels or dataset files were changed.", "",
        "All three charset fallbacks contain replacement characters. All seven MIME-defect records yield "
        "body text, but source fidelity is not established. The empty-body record is HTML containing a linked "
        "image with no selectable text. No extractor failure was demonstrated in the investigated records.", "",
        "Readiness: suitable for continued controlled quality qualification, but not an unqualified finalized "
        "text corpus. Resolve or explicitly accept the extraction issues and document candidate grouping "
        "decisions before the next stage that depends on complete text or independent examples. "
        "No label validation, automatic deduplication or model training was performed.", "",
        "## Character encoding", "",
        "Fallback was UTF-8 with replacement in every case, following a strict UnicodeDecodeError. Counts "
        "below refer to the selected processed body, not HTML markup. Nonempty text is available for lexical "
        "review, but lost characters make fidelity incomplete; semantic usability is not independently certified.", "",
        "| Source and original record | Declared charset | Replacement characters / processed characters | Severity and treatment |",
        "| --- | --- | --- | --- |",
        "| phishing-2024.txt:53 | Absent; UTF-8 assumed | 11 / 361 (3.05%) | Moderate; partial text usable, localized loss is material; manual encoding review |",
        "| phishing-2024.txt:385 | UTF-8 on selected plain part | 1 / 591 (0.17%) | Moderate; mostly retained text, verify the lost character and alternative branch |",
        "| phishing-2025.txt:104 | Absent; UTF-8 assumed | 1 / 340 (0.29%) | Moderate; mostly retained text, manual encoding review |", "",
        "For 2024 record 385, the unselected HTML alternative strictly decodes as declared UTF-8 with zero "
        "replacement characters and 604 normalized visible characters. The extractor selects plain text by "
        "design, not because it validated which alternative has higher fidelity. Do not silently substitute "
        "the HTML branch. For records 53 and 104, the actual source encoding remains undetermined. No "
        "guess-based recoding was performed. Replacement characters demonstrate corruption; their low count "
        "alone cannot prove that important content survived. No full text is exposed in this report.", "",
        "## MIME defects", "",
        "All seven affected bodies exactly match independent re-extraction from the originals. This proves "
        "reproducibility, not full source fidelity. Each defect occurred once in the parser; none was confined "
        "to an excluded attachment. No attachment payload was decoded or written.", "",
        "| Source and original record | Defect and location | Body extracted (processed chars) | Impact; severity; manual review |",
        "| --- | --- | --- | --- |",
        "| phishing-2024.txt:67 | CloseBoundaryNotFoundDefect, outer multipart | Yes (861) | Structural/truncation risk, not merely metadata; moderate; yes |",
        "| phishing-2024.txt:386 | InvalidMultipartContentTransferEncodingDefect, outer multipart | Yes (3053) | Invalid container declaration; child UTF-8 text intact in observed extraction; low-to-moderate; yes |",
        "| phishing-2025.txt:260 | InvalidBase64CharactersDefect, selected HTML part | Yes (751) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |",
        "| phishing-2025.txt:262 | InvalidBase64CharactersDefect, selected HTML part | Yes (681) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |",
        "| phishing-2025.txt:396 | InvalidBase64CharactersDefect, selected HTML part | Yes (810) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |",
        "| phishing-2025.txt:413 | InvalidBase64CharactersDefect, selected HTML part | Yes (799) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |",
        "| phishing-2025.txt:421 | InvalidBase64CharactersDefect, selected HTML part | Yes (799) | Direct transfer-decoding tolerance; completeness uncertain; moderate; yes |", "",
        "None of these seven selected bodies contains replacement characters. Base64 tolerance can ignore "
        "invalid characters, so zero replacements does not guarantee lossless decoding. Container defects "
        "did not prevent extraction, but should not be certified as harmless metadata-only errors. Retain "
        "all seven and review parser tolerance/completeness separately; no repair is proposed as part of this task.", "",
        "## Empty body", "",
        "**phishing-2025.txt:132** has a multipart/mixed container with one selected UTF-8 text/html part. "
        "Its 435 decoded HTML characters contain seven tags, one image and one link, no script/style tags "
        "and no alt/title/aria-label text. Extraction returns whitespace (12 characters), which correctly "
        "normalizes to an empty body. No MIME defects, charset fallbacks, skipped attachments or other "
        "non-text MIME parts were observed.", "",
        "The email is not empty: it contains linked image content. HTML was extracted; it has no selectable "
        "body text under the documented policy. This is an image-based text-coverage limitation, not an "
        "observed parser failure. The image was not fetched, opened or decoded. Severity is high for any "
        "stage requiring nonempty body text. Manually document body availability and eligibility without "
        "changing its source label or silently deleting it.", "",
        "## Duplicate candidate review", "",
        "All 42 groups were revalidated against processed subject/body equality, and all 101 near pairs "
        "were recomputed using the existing threshold. Zero exact message-record byte groups exist. "
        "All 42 normalized groups also have case-sensitive processed subject/body equality: 38 already "
        "have exactly equal intermediate text, while groups 1, 2, 23 and 33 become equal after documented "
        "NFKC/whitespace normalization. These are text equivalences, not proof of identical full emails.", "",
        "35 of 42 groups contain different parsed dates; 21 contain different sender hashes. Group 23 "
        "crosses collection years. Full message bytes differ even where text matches, so distinct delivery "
        "events or repeated campaigns remain plausible. Pairwise date, sender, recipient and shared-ID "
        "comparisons, including null for unavailable metadata, are in the JSON companion.", "",
        "Near pairs were further compared by ordered case-folded word sequences, not just shingle sets. "
        "Seven pairs have identical word sequences with punctuation/symbol differences; 18 have small "
        "ordered token edits (added plus removed tokens divided by combined token count <= 2%); 76 have "
        "larger ordered edits despite similar templates. These are diagnostic buckets, not semantic truth "
        "or new dataset labels. A single changed identifier, amount or URL can be important even in a "
        "minor-edit pair. No near candidate is certified as a duplicate.", "",
        "All 101 near pairs have different parsed UTC dates, and none shares an available Message-ID. "
        "22 also have different sender hashes (16 larger-edit, six minor-edit pairs). Dates and metadata "
        "provide useful distinctions; all may be genuinely distinct emails. Same words do not establish "
        "equivalent intent or delivery. Severity is moderate for corpus qualification and high for any "
        "future stage assuming independent examples. Retain all and review group-aware handling separately.", "",
        "### All normalized-text groups", "",
        "References use source filename and original one-based MBOX record number. Intermediate equality "
        "is equality before normalization. Different metadata counts below are pair counts within each group.", "",
        "| Group | Record references | Intermediate text identical | Different-date pairs | Different-sender pairs |",
        "| --- | --- | --- | ---: | ---: |"]
    for group in result["normalized_text_groups"]:
        lines.append(f"| {group['group']} | {', '.join(group['record_ids'])} | "
                     f"{'yes' if group['intermediate_subject_body_exact'] else 'no; normalization-equivalent'} | "
                     f"{sum(p['date_utc_equal'] is False for p in group['pairs'])} | "
                     f"{sum(p['sender_sha256_equal'] is False for p in group['pairs'])} |")
    lines += ["", "### All near-candidate pairs", "",
        "Buckets: W = same ordered words, punctuation/symbol variation; M = minor ordered token changes; "
        "T = similar template with larger content/order differences. Every pair has different UTC dates. "
        "Similarity is Jaccard over word-trigram sets; it is not a probability of duplication.", "",
        "| Left record | Right record | Jaccard | Bucket | Added/removed word tokens | Sender hashes agree |",
        "| --- | --- | ---: | --- | --- | --- |"]
    for pair in result["near_candidate_pairs"]:
        bucket = {"same_word_sequence_punctuation_or_layout_candidate": "W", "minor_token_change_candidate": "M",
                  "similar_template_distinct_content_candidate": "T"}[pair["category"]]
        same = {True: "yes", False: "no", None: "unknown"}[pair["sender_sha256_equal"]]
        lines.append(f"| {pair['left']} | {pair['right']} | {pair['jaccard']:.6f} | {bucket} | "
                     f"{pair['added_tokens']}/{pair['removed_tokens']} | {same} |")
    lines += ["", "## Manual review priorities and readiness", "",
        "Priority extraction review comprises 11 distinct records: " + ", ".join(result["manual_review"]["priority_extraction_records"]) + ".", "",
        "The complete 165-record duplicate-candidate queue is identified by the group/pair tables above "
        "and by `manual_review.duplicate_candidate_records` in the JSON. Review candidates before making "
        "any future merge, exclusion or independent-sample decision; no such decisions were made here. "
        "Previously documented date anomalies (2024 record 39, 2025 record 14), metadata gaps and the "
        "agreeing repeated Date headers in 2025 record 332 remain flagged in the original audit.", "",
        "Next action: conduct a separate, controlled manual qualification pass on the 11 extraction "
        "records first, recording acceptance or unresolved fidelity concerns separately from source labels; "
        "then document duplicate-candidate handling before advancing to a finalized processing stage. "
        "Do not infer replacement labels or discard records from these diagnostics.", "",
        "## Investigation limitations and implementation assessment", "",
        "This is a systematic structural/text-difference review, not manual semantic authentication of "
        "883 messages. Usability observations mean retained nonempty text, not verified meaning or "
        "collector-label correctness. No attachment content, embedded image text, remote images or links "
        "were inspected. Actual missing charsets cannot be reliably inferred from decoding success. "
        "Successful extraction cannot establish that a malformed source is complete. Header metadata "
        "can be missing or spoofed; hashed matches do not prove sender identity. Normalization discards "
        "formatting; shingle sets discard order and multiplicity. The review uses ordered edit diagnostics "
        "to qualify this limitation, not to relabel pairs.", "",
        "No demonstrated ingestion defect requiring a change was found in these investigated records. "
        "Empty text for the linked-image email and plain-over-HTML selection in record 385 follow the "
        "documented policy. If higher-fidelity alternative selection is desired, propose a separate "
        "corrective/enhancement task with per-part provenance and synthetic regression tests before "
        "regenerating any dataset. That change was not performed here. No new tests were necessary "
        "to reproduce an implementation defect; the existing 12 synthetic tests all passed.", "",
        "## Reproducibility, privacy and integrity", "",
        "Run from the repository root in Windows CMD:", "", "```bat",
        '"%LOCALAPPDATA%\\Python\\pythoncore-3.13-64\\python.exe" scripts\\review_phase1_quality.py',
        '"%LOCALAPPDATA%\\Python\\pythoncore-3.13-64\\python.exe" -m unittest discover -s tests -v', "```", "",
        "The review utility reads existing fields, validates coverage/normalization/source labels, "
        "recomputes duplicate candidates and instruments only eligible inline text decoding. It does "
        "not modify the ingestion utility or dataset. The JSON companion contains per-part diagnostic "
        "counts, every candidate comparison, schema field names and before/after SHA-256 evidence.", "",
        "Both originals, both intermediate/processed JSONL pairs (including the reproducibility run), "
        "and both local run summaries were hashed before and after: all eight files were unchanged. "
        "Original hashes also matched the recorded Phase 1 source hashes. All 883 processed rows matched "
        "normalization of their corresponding intermediate rows; all source labels and null validation "
        "decisions remained intact. All 11 targeted raw-message hashes matched the processed provenance, "
        "and re-extracted bodies matched intermediate text exactly. Python compilation and whitespace "
        "checks passed. No dependencies, commits, pushes or training were introduced. Reports expose "
        "no raw subjects, addresses, Message-IDs or bodies; existing comparison hashes are pseudonymous "
        "and still require controlled distribution.", ""]
    (ROOT / "reports/dataset-inspection/phase1-quality-review.md").write_text("\n".join(lines), encoding="utf-8")


def review():
    data = ROOT / "data/ingestion/phase1"
    raw_paths = [Path.home() / "Downloads" / f"phishing-{year}.txt" for year in (2024, 2025)]
    protected = raw_paths + sorted((ROOT / "data/ingestion").rglob("*.jsonl")) + sorted((ROOT / "data/ingestion").rglob("*.json"))
    before = {str(path): ingestion.file_hash(path) for path in protected}
    intermediate = load_rows(data / "intermediate/emails.jsonl")
    processed = load_rows(data / "processed/emails.jsonl")
    by_id = {row["record_id"]: row for row in processed}
    originals = {row["record_id"]: row for row in intermediate}
    summary = json.loads((ROOT / "reports/dataset-inspection/phase1-ingestion-summary.json").read_text(encoding="utf-8"))
    assert len(by_id) == len(originals) == len(processed) == len(intermediate) == 883
    assert set(by_id) == set(originals)
    for row in processed:
        original = originals[row["record_id"]]
        assert row["body"] == ingestion.clean(original["body"])
        assert row["subject"] == ingestion.clean(original["subject"])
        assert row["source_label"] == "phishing" and row["validation"]["decision"] is None
    assert ingestion.duplicate_report(processed) == summary["duplicates"]
    targets = {row["record_id"] for row in processed if any(flag in row["ingestion_flags"]
               for flag in ("charset_fallback_utf8_replacement", "mime_parser_defects", "empty_body"))}
    diagnoses = {}
    for path in raw_paths:
        source = next(source for source in summary["sources"] if source["source_file"] == path.name)
        assert before[str(path)] == source["source_sha256"]
        for number, (raw, raw_hash) in enumerate(ingestion.records(path), 1):
            record_id = f"{path.name}:{number}"
            if record_id in targets:
                assert raw_hash == by_id[record_id]["raw_message_sha256"]
                diagnoses[record_id] = diagnose_message(BytesParser(policy=policy.default).parsebytes(raw), originals[record_id]["body"])
                assert diagnoses[record_id]["body_matches_intermediate"]
                assert diagnoses[record_id]["defects"] == by_id[record_id]["parser_defects"]
    assert set(diagnoses) == targets
    exact_groups = []
    for number, group in enumerate(summary["duplicates"]["normalized_content_sha256"], 1):
        members = group["record_ids"]
        values = [originals[key] for key in members]
        exact_groups.append({"group": number, **group,
            "intermediate_subject_body_exact": len({(v["subject"], v["body"]) for v in values}) == 1,
            "processed_subject_body_exact": len({(by_id[key]["subject"], by_id[key]["body"]) for key in members}) == 1,
            "pairs": [pair_metadata(by_id[a], by_id[b]) for a, b in combinations(members, 2)]})
    near = []
    for candidate in summary["duplicates"]["near_duplicate_candidates"]:
        a, b = by_id[candidate["left"]], by_id[candidate["right"]]
        ta, tb = tokens(a["subject"] + " " + a["body"]), tokens(b["subject"] + " " + b["body"])
        edits = SequenceMatcher(None, ta, tb, autojunk=False).get_opcodes()
        added = sum(j2 - j1 for tag, i1, i2, j1, j2 in edits if tag != "equal")
        removed = sum(i2 - i1 for tag, i1, i2, j1, j2 in edits if tag != "equal")
        fraction = (added + removed) / max(1, len(ta) + len(tb))
        category = ("same_word_sequence_punctuation_or_layout_candidate" if ta == tb else
                    "minor_token_change_candidate" if fraction <= 0.02 else
                    "similar_template_distinct_content_candidate")
        near.append({**candidate, **pair_metadata(a, b), "category": category,
                     "subject_equal_casefolded": a["subject"].casefold() == b["subject"].casefold(),
                     "body_equal_casefolded": a["body"].casefold() == b["body"].casefold(),
                     "word_counts": [len(ta), len(tb)], "added_tokens": added,
                     "removed_tokens": removed, "token_edit_fraction": fraction})
    all_pairs = [pair for group in exact_groups for pair in group["pairs"]]
    duplicate_members = sorted({key for group in exact_groups for key in group["record_ids"]}
                               | {pair[key] for pair in near for key in ("left", "right")})
    integrity = []
    for path in protected:
        after = ingestion.file_hash(path)
        assert after == before[str(path)], "Protected data changed"
        label = ("Downloads/" + path.name) if path in raw_paths else path.relative_to(ROOT).as_posix()
        integrity.append({"file": label, "sha256_before": before[str(path)], "sha256_after": after, "unchanged": True})
    result = {"reviewed_records": len(processed), "schema_fields": {
                  "intermediate": sorted(intermediate[0]), "processed": sorted(processed[0])},
              "flagged_record_diagnostics": diagnoses,
              "normalized_text_groups": exact_groups, "near_candidate_pairs": near,
              "near_category_counts": dict(Counter(pair["category"] for pair in near)),
              "normalized_group_statistics": {
                  "unique_records": len({key for group in exact_groups for key in group["record_ids"]}),
                  "pairs": len(all_pairs),
                  "intermediate_exact_groups": sum(g["intermediate_subject_body_exact"] for g in exact_groups),
                  "groups_with_different_dates": sum(any(p["date_utc_equal"] is False for p in g["pairs"]) for g in exact_groups),
                  "groups_with_different_senders": sum(any(p["sender_sha256_equal"] is False for p in g["pairs"]) for g in exact_groups)},
              "manual_review": {"priority_extraction_records": sorted(targets),
                                "duplicate_candidate_records": duplicate_members},
              "integrity": integrity}
    target = ROOT / "reports/dataset-inspection/phase1-quality-review.json"
    target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    write_markdown(result)
    print(json.dumps({"reviewed_records": len(processed),
                      "near_category_counts": result["near_category_counts"],
                      "normalized_groups": len(exact_groups), "protected_files_unchanged": len(integrity)}, indent=2))


if __name__ == "__main__":
    review()
