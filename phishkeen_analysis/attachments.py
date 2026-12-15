"""Static bytes and ZIP central-directory inspection. No extraction or execution."""
import io
from pathlib import PurePosixPath
import re
import zipfile

EXECUTABLE = {"exe", "scr", "com", "bat", "cmd", "ps1", "js", "vbs", "hta", "msi", "lnk", "sh"}


def inspect(raw, filename, declared):
    rules, gaps = [], []
    name = (filename or "").rstrip(". ").lower()
    extension = name.rsplit(".", 1)[-1]
    actual = None
    if raw.startswith((b"MZ", b"\x7fELF", b"#!")) or extension in EXECUTABLE:
        rules.append("attachment.executable")
    if extension in EXECUTABLE and re.search(r"\.(?:pdf|docx?|xlsx?|png|jpe?g)\.[^.]+$", name):
        rules.append("attachment.double_extension")
    if raw.startswith(b"%PDF-"):
        actual = "application/pdf"
        # Literal byte indicators only: obfuscation and PDF semantics remain uninspected.
        if re.search(rb"/(?:JavaScript|JS|OpenAction|Launch)(?=[\s/<>()\[\]]|$)", raw):
            rules.append("attachment.pdf_actions")
        gaps.append("pdf_semantics_and_streams_not_inspected")
    elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
        actual = "image/png"
    elif raw.startswith(b"\xff\xd8\xff"):
        actual = "image/jpeg"
    elif raw.startswith(b"PK\x03\x04"):
        actual = "application/zip"
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                members = archive.infolist()
                if len(members) > 256:
                    return rules, ["archive_member_limit"]
                expanded = 0
                for member in members:
                    path = member.filename.replace("\\", "/")
                    if (path.startswith("/") or re.match(r"^[A-Za-z]:", path)
                            or ".." in PurePosixPath(path).parts):
                        rules.append("attachment.archive_path")
                    if member.flag_bits & 1:
                        rules.append("attachment.archive_encrypted")
                        gaps.append("encrypted_members_not_inspected")
                    expanded += member.file_size
                    if expanded > 16 * 1024 * 1024 or member.file_size > max(1, member.compress_size) * 100:
                        rules.append("attachment.archive_expansion")
                    if path.casefold().endswith("/vbaproject.bin"):
                        rules.append("attachment.macro")
                gaps.append("archive_member_contents_not_inspected")
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            gaps.append("invalid_archive_directory")
    else:
        gaps.append("attachment_format_not_inspected")
    # Office OOXML is a ZIP container; do not mislabel its declaration as spoofing.
    compatible = actual == "application/zip" and (declared or "").startswith("application/vnd.")
    if actual and declared not in {None, "application/octet-stream", actual} and not compatible:
        rules.append("attachment.type_mismatch")
    return list(dict.fromkeys(rules)), list(dict.fromkeys(gaps))
