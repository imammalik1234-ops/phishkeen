"""Read-only MBOX metadata audit; never parses MIME payloads."""
import argparse
import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from datetime import timezone
from email import policy
from email.parser import BytesHeaderParser
from email.utils import getaddresses, parsedate_to_datetime
from itertools import combinations
from pathlib import Path


INTERNAL_SUBJECT = "DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA"


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize(value):
    return " ".join(unicodedata.normalize("NFKC", str(value)).split()).casefold()


def file_hash(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def raw_records(path):
    """Hash stored bytes after each From separator, retaining only headers.

    Like Python's mailbox.mbox, an unescaped line starting 'From ' is a
    separator. Line endings and trailing separator whitespace are significant.
    """
    with path.open("rb") as source:
        raw_hash = None
        headers = bytearray()
        in_headers = True
        for line in source:
            if line.startswith(b"From "):
                if raw_hash is not None:
                    yield bytes(headers), raw_hash.hexdigest()
                raw_hash = hashlib.sha256()
                headers = bytearray()
                in_headers = True
            elif raw_hash is not None:
                raw_hash.update(line)
                if in_headers:
                    headers.extend(line)
                    if line in (b"\n", b"\r\n"):
                        in_headers = False
        if raw_hash is not None:
            yield bytes(headers), raw_hash.hexdigest()


def address_hash(message, names):
    values = [str(v) for name in names for v in message.get_all(name, [])]
    addresses = sorted(normalize(address) for _, address in getaddresses(values))
    return digest(json.dumps(addresses, ensure_ascii=True)) if values else None


def header_values(message, name):
    # Preserve all field values, including malformed/extra IDs that the header
    # registry might otherwise normalize or truncate. Unfold continuation lines.
    return [re.sub(r"\r?\n[ \t]+", " ", value).strip()
            for key, value in message.raw_items() if key.casefold() == name.casefold()]


def inspect_date(value, year, index):
    result = {"header_index": index, "value_sha256": digest(value),
              "status": "missing" if not value else "unparseable",
              "parsed_date": None, "date_utc": None, "timezone_assumed_utc": False}
    if value:
        try:
            parsed = parsedate_to_datetime(value)
            assumed = parsed.tzinfo is None
            if assumed:
                parsed = parsed.replace(tzinfo=timezone.utc)
            utc = parsed.astimezone(timezone.utc).isoformat()
            result.update(status=("outside_expected_year" if year is not None
                                  and parsed.year != year else "valid"),
                          parsed_date=parsed.isoformat(), date_utc=utc,
                          timezone_assumed_utc=assumed)
        except (TypeError, ValueError, OverflowError):
            pass
    return result


def audit_file(path):
    match = re.search(r"(?<!\d)((?:19|20)\d{2})(?!\d)", path.stem)
    year = int(match.group(1)) if match else None
    before = file_hash(path)
    records = []
    internal = []
    for number, (headers, raw_hash) in enumerate(raw_records(path), 1):
        message = BytesHeaderParser(policy=policy.default).parsebytes(headers)
        if str(message.get("Subject", "")).strip() == INTERNAL_SUBJECT:
            internal.append(number)
            continue
        date_values = header_values(message, "Date")
        dates = [inspect_date(value, year, index)
                 for index, value in enumerate(date_values, 1)]
        first_date = dates[0] if dates else inspect_date("", year, None)
        ids = header_values(message, "Message-ID")
        identifier = ids[0] if ids and ids[0] else None
        id_hashes = [digest(value) if value else None for value in ids]
        subjects = [normalize(value) for value in message.get_all("Subject", [])]
        records.append({
            "source_file": path.name,
            "record_number": number,
            "message_id_sha256": digest(identifier) if identifier else None,
            "message_id_header_count": len(ids),
            "multiple_message_id_headers": len(ids) > 1,
            "message_id_header_sha256": id_hashes,
            "message_id_values_conflict": len(set(ids)) > 1,
            "date_header_count": len(date_values),
            "multiple_date_headers": len(dates) > 1,
            "date_headers": dates,
            "date_values_conflict": len(set(date_values)) > 1,
            "date_instants_conflict": len({d["date_utc"] for d in dates
                                          if d["date_utc"] is not None}) > 1,
            "date_status": first_date["status"],
            "parsed_date": first_date["parsed_date"],
            "date_utc": first_date["date_utc"],
            "timezone_assumed_utc": first_date["timezone_assumed_utc"],
            "subject_sha256": digest(json.dumps(subjects, ensure_ascii=True)) if subjects else None,
            "sender_sha256": address_hash(message, ["From", "Sender"]),
            "recipient_sha256": address_hash(message, ["To", "Cc", "Bcc"]),
            "raw_message_sha256": raw_hash,
        })
    after = file_hash(path)
    if before != after:
        raise RuntimeError("Source changed during audit")
    counts = Counter(record["date_status"] for record in records)
    ids = Counter(value for r in records for value in set(r["message_id_header_sha256"])
                  if value is not None)
    return {
        "source_file": path.name, "expected_year": year,
        "source_sha256": before, "source_unchanged": True,
        "total_mbox_records": len(records) + len(internal),
        "internal_record_numbers": internal, "actual_email_records": len(records),
        "date_status_counts": {key: counts[key] for key in
                               ("valid", "missing", "unparseable", "outside_expected_year")},
        "all_date_header_status_counts": dict(Counter(d["status"] for r in records
                                                     for d in r["date_headers"])),
        "multiple_date_header_records": [r["record_number"] for r in records if r["multiple_date_headers"]],
        "multiple_message_id_header_records": [r["record_number"] for r in records if r["multiple_message_id_headers"]],
        "missing_message_ids": sum(not any(r["message_id_header_sha256"]) for r in records),
        "duplicate_message_id_occurrences": sum(n - 1 for n in ids.values()),
        "records": records,
    }


def build_audit(paths):
    paths = [Path(path) for path in paths]
    if len({p.name for p in paths}) != len(paths):
        raise ValueError("Source filenames must be unique for traceability")
    sources = [audit_file(path) for path in paths]
    groups = defaultdict(list)
    for source in sources:
        for record in source["records"]:
            for identifier in sorted({v for v in record["message_id_header_sha256"] if v}):
                groups[identifier].append(record)
    duplicates = []
    fields = ["subject_sha256", "date_utc", "sender_sha256", "recipient_sha256"]
    for identifier, records in sorted(groups.items()):
        if len(records) < 2:
            continue
        pairs = []
        for left, right in combinations(records, 2):
            exact = left["raw_message_sha256"] == right["raw_message_sha256"]
            pairs.append({
                "left": [left["source_file"], left["record_number"]],
                "right": [right["source_file"], right["record_number"]],
                "classification": "identical_message_record_bytes_excluding_mbox_separator" if exact else "shared_id_different_bytes",
                "metadata_matches": {field: (None if left[field] is None or right[field] is None
                                              else left[field] == right[field]) for field in fields},
            })
        duplicates.append({"message_id_sha256": identifier,
                           "across_collections": len({r["source_file"] for r in records}) > 1,
                           "record_count": len(records), "pairs": pairs})
    return {"schema_version": 2, "sources": sources, "duplicate_message_id_groups": duplicates}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+")
    parser.add_argument("--output", default="reports/dataset-inspection/metadata-audit.json")
    args = parser.parse_args()
    result = build_audit(args.files)
    output = Path(args.output)
    if output.resolve() in {Path(p).resolve() for p in args.files}:
        parser.error("Output must not overwrite an input")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Audit complete: {output}")


if __name__ == "__main__":
    main()
