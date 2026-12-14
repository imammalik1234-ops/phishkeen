
import argparse
import csv
import json
import mailbox
from collections import Counter
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path


INTERNAL_SUBJECT = "DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA"


def inspect_mbox(file_path: Path) -> dict:
    mailbox_file = mailbox.mbox(str(file_path))

    total_records = 0
    actual_emails = 0
    internal_records = 0
    missing_message_id = 0
    missing_date = 0
    invalid_dates = 0
    attachment_parts = 0
    attachment_types = Counter()
    mime_types = Counter()
    message_ids = Counter()
    dates = []

    for message in mailbox_file:
        total_records += 1

        subject = str(message.get("Subject", "")).strip()

        if subject == INTERNAL_SUBJECT:
            internal_records += 1
            continue

        actual_emails += 1

        message_id = message.get("Message-ID")
        if message_id:
            message_ids[message_id.strip()] += 1
        else:
            missing_message_id += 1

        date_value = message.get("Date")
        if not date_value:
            missing_date += 1
        else:
            try:
                parsed_date = parsedate_to_datetime(date_value)
                if parsed_date:
                    if parsed_date.tzinfo is None:
                        parsed_date = parsed_date.replace(
                            tzinfo=timezone.utc
                        )
                    dates.append(parsed_date)
                else:
                    invalid_dates += 1
            except (TypeError, ValueError, OverflowError):
                invalid_dates += 1

        for part in message.walk():
            content_type = part.get_content_type()
            mime_types[content_type] += 1

            filename = part.get_filename()
            disposition = part.get_content_disposition()

            if disposition == "attachment" or filename:
                attachment_parts += 1
                attachment_types[content_type] += 1

    duplicate_ids = sum(
        count - 1
        for count in message_ids.values()
        if count > 1
    )

    dates.sort()

    return {
        "file": file_path.name,
        "file_size_bytes": file_path.stat().st_size,
        "total_mbox_records": total_records,
        "internal_mailbox_records": internal_records,
        "actual_email_records": actual_emails,
        "emails_with_message_id": actual_emails - missing_message_id,
        "emails_missing_message_id": missing_message_id,
        "emails_missing_date": missing_date,
        "invalid_dates": invalid_dates,
        "date_range_start": dates[0].isoformat() if dates else None,
        "date_range_end": dates[-1].isoformat() if dates else None,
        "unique_message_ids": len(message_ids),
        "duplicate_message_id_occurrences": duplicate_ids,
        "attachment_parts": attachment_parts,
        "attachment_mime_types": dict(attachment_types),
        "mime_part_types": dict(mime_types),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Safely inspect MBOX metadata without extracting content."
    )
    parser.add_argument("files", nargs="+", help="MBOX file paths")
    parser.add_argument(
        "--output",
        default="reports/dataset-inspection",
        help="Report output directory",
    )
    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    results = []

    for filename in args.files:
        path = Path(filename)

        if not path.is_file():
            print(f"ERROR: File not found: {path}")
            continue

        print(f"Inspecting: {path.name}")
        try:
            results.append(inspect_mbox(path))
        except Exception as error:
            print(f"ERROR inspecting {path.name}: {error}")

    if not results:
        raise SystemExit("No files were successfully inspected.")

    json_path = output_dir / "mbox-inspection.json"
    csv_path = output_dir / "mbox-inspection.csv"

    json_path.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8",
    )

    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "file",
                "file_size_bytes",
                "total_mbox_records",
                "internal_mailbox_records",
                "actual_email_records",
                "emails_with_message_id",
                "emails_missing_message_id",
                "emails_missing_date",
                "invalid_dates",
                "date_range_start",
                "date_range_end",
                "unique_message_ids",
                "duplicate_message_id_occurrences",
                "attachment_parts",
            ],
        )
        writer.writeheader()

        for result in results:
            writer.writerow({
                key: result[key]
                for key in writer.fieldnames
            })

    print("\nInspection complete.")
    print(f"JSON report: {json_path}")
    print(f"CSV report:  {csv_path}")


if __name__ == "__main__":
    main()
