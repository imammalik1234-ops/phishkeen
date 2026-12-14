"""Reproducible, offline ingestion of explicitly registered Nazario sources."""
import argparse
import hashlib
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from itertools import combinations
from pathlib import Path

if __package__:
    from .audit_mbox_metadata import file_hash, header_values
else:
    from audit_mbox_metadata import file_hash, header_values


MAX_RECORD_BYTES = 32 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
NEAR_THRESHOLD = 0.85


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def clean(value):
    return " ".join(unicodedata.normalize("NFKC", value).split())


class VisibleText(HTMLParser):
    """Extract text without rendering, fetching links, or interpreting scripts."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "noscript", "template"}:
            self.hidden.append(tag)
        if not self.hidden:
            self.text.append(" ")

    def handle_endtag(self, tag):
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()
        if not self.hidden:
            self.text.append(" ")

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def decode_text(part, flags):
    payload = part.get_payload(decode=True)
    if payload is None:
        flags.add("text_payload_unavailable")
        return ""
    if len(payload) > MAX_TEXT_BYTES:
        flags.add("text_part_over_limit")
        return ""
    charset = part.get_content_charset() or "utf-8"
    if not part.get_content_charset():
        flags.add("charset_assumed_utf8")
    try:
        return payload.decode(charset, errors="strict")
    except (LookupError, UnicodeError):
        flags.add("charset_fallback_utf8_replacement")
        return payload.decode("utf-8", errors="replace")


def extract_text(message):
    flags = set()
    skipped = Counter()

    def visit(part, depth=0):
        if depth > 30:
            flags.add("mime_depth_over_limit")
            return []
        # Check before descending or decoding: even text attachments are excluded.
        if part.get_content_disposition() == "attachment" or part.get_filename():
            skipped["attachment_parts"] += 1
            return []
        if part.get_content_maintype() == "message":
            skipped["attached_message_parts"] += 1
            return []
        if part.is_multipart():
            children = [visit(child, depth + 1) for child in part.iter_parts()]
            if part.get_content_type() == "multipart/alternative":
                plain = [values for values in children if any(kind == "plain" for kind, _ in values)]
                if plain:
                    return plain[0]
                return next((values for values in children if values), [])
            return [value for values in children for value in values]
        if part.get_content_type() not in {"text/plain", "text/html"}:
            skipped["non_body_parts"] += 1
            return []
        text = decode_text(part, flags)
        if part.get_content_type() == "text/html":
            parser = VisibleText()
            parser.feed(text)
            parser.close()
            return [("html", "".join(parser.text))]
        return [("plain", text)]

    values = visit(message)
    defects = Counter(type(defect).__name__ for part in message.walk() for defect in part.defects)
    if defects:
        flags.add("mime_parser_defects")
    body = "\n".join(value for _, value in values)
    if not body.strip():
        flags.add("empty_body")
    return body, sorted(flags), dict(skipped), dict(defects)


def records(path):
    """Same separator convention and byte domain as the metadata audit."""
    with path.open("rb") as stream:
        chunks = []
        size = 0
        digest = None
        for line in stream:
            if line.startswith(b"From "):
                if digest is not None:
                    yield b"".join(chunks) if size <= MAX_RECORD_BYTES else None, digest.hexdigest()
                chunks, size, digest = [], 0, hashlib.sha256()
            elif digest is not None:
                digest.update(line)
                size += len(line)
                if size <= MAX_RECORD_BYTES:
                    chunks.append(line)
                else:
                    chunks.clear()
        if digest is not None:
            yield b"".join(chunks) if size <= MAX_RECORD_BYTES else None, digest.hexdigest()


def shingles(text):
    tokens = re.findall(r"\w+", text.casefold())
    return {tuple(tokens[i:i + 3]) for i in range(len(tokens) - 2)} if len(tokens) >= 3 else set()


def duplicate_report(rows):
    groups = {}
    for key in ("raw_message_sha256", "normalized_content_sha256"):
        buckets = defaultdict(list)
        for row in rows:
            if row[key] is not None:
                buckets[row[key]].append(row["record_id"])
        groups[key] = [{"sha256": value, "record_ids": ids}
                       for value, ids in sorted(buckets.items()) if len(ids) > 1]
    features = [shingles(row["subject"] + " " + row["body"]) if row["body"] else set()
                for row in rows]
    near = []
    for i, j in combinations(range(len(rows)), 2):
        left, right = features[i], features[j]
        if not left or not right or rows[i]["normalized_content_sha256"] == rows[j]["normalized_content_sha256"]:
            continue
        if min(len(left), len(right)) / max(len(left), len(right)) < NEAR_THRESHOLD:
            continue
        intersection = len(left & right)
        score = intersection / (len(left) + len(right) - intersection)
        if score >= NEAR_THRESHOLD:
            near.append({"left": rows[i]["record_id"], "right": rows[j]["record_id"],
                         "jaccard": round(score, 6)})
    groups["near_duplicate_candidates"] = near
    groups["near_duplicate_threshold"] = NEAR_THRESHOLD
    return groups


def ingest(paths, manifest, audit):
    if audit.get("schema_version") != 2:
        raise ValueError("Expected metadata audit schema 2")
    approved = {source["source_file"]: source for source in manifest["sources"]}
    audited = {source["source_file"]: source for source in audit["sources"]}
    if len(paths) != len(approved) or {p.name for p in paths} != set(approved):
        raise ValueError("Provide each registered source exactly once")
    intermediate, processed, source_results = [], [], []
    for path in sorted(paths, key=lambda p: p.name):
        if path.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
            raise ValueError("Raw sources must be outside the repository")
        registration = approved[path.name]
        source = audited[path.name]
        before = file_hash(path)
        if before != source["source_sha256"] or before != registration["source_sha256"]:
            raise ValueError("Source checksum does not match approval and audit")
        metadata = {record["record_number"]: record for record in source["records"]}
        seen = set()
        total = 0
        for number, (raw, raw_hash) in enumerate(records(path), 1):
            total = number
            if number in source["internal_record_numbers"]:
                continue
            record = metadata[number]
            if raw_hash != record["raw_message_sha256"]:
                raise ValueError("Record hash differs from metadata audit")
            seen.add(number)
            flags, skipped, defects = [], {}, {}
            subject, body, original_ids = "", "", []
            if raw is None:
                flags.append("record_over_limit")
            else:
                try:
                    message = BytesParser(policy=policy.default).parsebytes(raw)
                    original_ids = header_values(message, "Message-ID")
                    subject = "\n".join(str(value) for value in message.get_all("Subject", []))
                    body, flags, skipped, defects = extract_text(message)
                except (ValueError, TypeError, LookupError, RecursionError, UnicodeError):
                    flags = ["message_parse_failed"]
            record_id = f"{path.name}:{number}"
            provenance = {"record_id": record_id, "source_file": path.name,
                          "source_sha256": before, "record_number": number,
                          "source_label": registration["source_label"],
                          "label_provenance": registration["label_provenance"],
                          "validation": {"status": "not_independently_verified", "decision": None},
                          "audit_metadata": record, "ingestion_flags": sorted(flags),
                          "skipped_parts": skipped, "parser_defects": defects}
            intermediate.append({**provenance, "original_message_ids": original_ids,
                                 "subject": subject, "body": body})
            subject, body = clean(subject), clean(body)
            processed.append({**provenance, "subject": subject, "body": body,
                              "raw_message_sha256": raw_hash,
                              "normalized_content_sha256": sha(json.dumps([subject.casefold(), body.casefold()],
                                                                         ensure_ascii=True)) if body else None})
        after = file_hash(path)
        if before != after or seen != set(metadata) or total != source["total_mbox_records"]:
            raise ValueError("Source changed or audit record coverage differs")
        source_results.append({"source_file": path.name, "source_sha256": before,
                               "source_unchanged": True, "email_records": len(seen),
                               "internal_records_excluded": source["internal_record_numbers"]})
    duplicates = duplicate_report(processed)
    summary = {"schema_version": 1, "sources": source_results, "email_records": len(processed),
               "ingestion_flag_counts": dict(sorted(Counter(flag for row in processed
                                                            for flag in row["ingestion_flags"]).items())),
               "duplicates": duplicates}
    return intermediate, processed, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--manifest", type=Path, default=Path("docs/research/datasets/nazario-sources.json"))
    parser.add_argument("--audit", type=Path, default=Path("reports/dataset-inspection/metadata-audit.json"))
    parser.add_argument("--output", type=Path, default=Path("data/ingestion/phase1"))
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    # Refuse arbitrary destinations: private content only in the ignored data tree.
    if not args.output.resolve().is_relative_to(repo / "data") or args.output.exists():
        parser.error("Output must be a new directory under the repository's ignored data directory")
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    audit = json.loads(args.audit.read_text(encoding="utf-8"))
    intermediate, processed, summary = ingest(args.files, manifest, audit)
    summary.update(manifest_sha256=file_hash(args.manifest), audit_sha256=file_hash(args.audit),
                   utility_sha256=file_hash(Path(__file__)), python_version=sys.version.split()[0])
    for name, rows in (("intermediate", intermediate), ("processed", processed)):
        target = args.output / name
        target.mkdir(parents=True)
        with (target / "emails.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for row in rows:
                stream.write(json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n")
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Ingested {summary['email_records']} emails. Private output: {args.output}")


if __name__ == "__main__":
    main()
