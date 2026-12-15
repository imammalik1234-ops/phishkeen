"""Child-only MIME-to-static-evidence pipeline with finite cumulative budgets."""
import base64
import binascii
import quopri
import re

from phishkeen_contracts.validation import canonical
from phishkeen_parser.parser import InventoryParser
from . import ANALYZERS, LIMITATION, finding
from .attachments import inspect as inspect_attachment
from .identity import inspect as inspect_identity
from .qr import decode as decode_qr
from .urls import extract, link_rules

MAX_BYTES = 196608
MAX_NODES = 96
MAX_FINDINGS = 64
MAX_BODY = 65536


class AnalysisLimit(Exception):
    pass


def transfer(raw, encoding):
    if len(raw) > MAX_BODY:
        raise ValueError("encoded_part_limit")
    if encoding in {None, "7bit", "8bit", "binary"}:
        return raw
    if encoding == "base64":
        try:
            return base64.b64decode(re.sub(rb"[\r\n\t ]", b"", raw), validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("transfer_decode_failed") from None
    if encoding == "quoted-printable":
        if re.search(rb"=(?![0-9A-Fa-f]{2}|\r?\n)", raw):
            raise ValueError("transfer_decode_failed")
        return quopri.decodestring(raw)
    raise ValueError("transfer_encoding_unsupported")


class Pipeline:
    def __init__(self, raw, policy):
        self.parser = InventoryParser(raw, policy)
        self.raw, self.policy = raw, policy
        self.nodes, self.findings, self.used = [], [], 0
        self.gaps = {name: [] for name in ANALYZERS}
        self.seen_findings = set()

    def gap(self, engine, reason):
        if reason and reason not in self.gaps[engine]:
            self.gaps[engine].append(reason)

    def node(self, raw, representation, parent, transform, engine):
        self.parser.checkpoint()
        if len(self.nodes) >= MAX_NODES or self.used + len(raw) > MAX_BYTES:
            raise AnalysisLimit()
        candidate = "analysis_" + str(len(self.nodes))
        value = {"candidate_id": candidate, "parent_candidate": parent, "representation": representation,
                 "transformation": {"name": transform, "version": "1.0.0", "analyzer": ANALYZERS[engine],
                                    "source_locator": {"type": "message"}, "limitations": [LIMITATION]},
                 "bytes_base64": base64.b64encode(raw).decode("ascii")}
        self.nodes.append(value)
        self.used += len(raw)
        return candidate

    def findings_for(self, rules, evidence):
        for rule in rules:
            key = (rule, evidence)
            if key in self.seen_findings:
                continue
            if len(self.findings) >= MAX_FINDINGS:
                raise AnalysisLimit()
            self.seen_findings.add(key)
            self.findings.append(finding(rule, evidence) | {"candidate_id": "finding_" + str(len(self.findings))})

    def urls(self, text, parent, *, html=False, qr=False):
        links, truncated = extract(text, html=html, maximum=32)
        if qr and text.lower().startswith(("javascript:", "data:", "vbscript:")):
            links = [[text, ""]]
        self.gap("url", "url_count_limit" if truncated else None)
        for target, display in links:
            self.parser.checkpoint()
            try:
                host, rules = link_rules(target, display)
            except ValueError:
                self.gap("url", "url_invalid_or_unsupported")
                continue
            node = self.node(target.encode("utf-8"), "extracted_url", parent, "extract_url", "url")
            self.findings_for(rules, node)
            if host:
                self.node(host.encode("ascii"), "normalized_domain", node, "normalize_domain", "url")

    def run(self):
        message, parts = self.parser.parse()
        roots = {p["part_id"]: "descriptor_" + str(i + 1) for i, p in enumerate(parts)}
        try:
            if parts:
                rules, gaps = inspect_identity(parts[0]["headers"])
                self.findings_for(rules, roots[parts[0]["part_id"]])
                for reason in gaps:
                    self.gap("identity", reason)
            else:
                self.gap("identity", "mime_inventory_unavailable")
            for part in parts:
                if part["body_kind"] in {"multipart", "embedded_message"}:
                    continue
                if not part["headers_complete"] or part["defects"]:
                    for engine in ("url", "attachment", "qr"):
                        self.gap(engine, "mime_part_ambiguous")
                    continue
                start, end, metadata = self.parser.body_spans[part["part_id"]]
                content_type = part["effective_content_type"]
                attachment = part["body_kind"] == "attachment"
                if end - start > MAX_BODY:
                    for engine in ("url", "attachment", "qr"):
                        self.gap(engine, "encoded_part_limit")
                    continue
                try:
                    decoded = transfer(self.raw[start:end], part["declared"]["transfer_encoding"])
                except ValueError as error:
                    for engine in ("url", "attachment", "qr"):
                        self.gap(engine, str(error))
                    continue
                parent = roots[part["part_id"]]
                engine = "attachment" if attachment else "url" if content_type.startswith("text/") else "qr"
                body = self.node(decoded, "decoded_bytes", parent, "decode_transfer", engine)
                if attachment:
                    rules, gaps = inspect_attachment(decoded, part["declared"]["filename"], content_type)
                    self.findings_for(rules, body)
                    for reason in gaps:
                        self.gap("attachment", reason)
                if content_type in {"text/plain", "text/html"}:
                    charset = metadata.get_content_charset() if metadata is not None else None
                    # No arbitrary Python codec selection from email metadata.
                    charset = (charset or "us-ascii").lower()
                    if charset not in {"utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin-1", "windows-1252"}:
                        self.gap("url", "charset_unsupported")
                        continue
                    try:
                        text = decoded.decode(charset, "strict")
                    except UnicodeError:
                        self.gap("url", "charset_decode_failed")
                        continue
                    text_node = self.node(text.encode("utf-8"), "decoded_text", body, "decode_charset", "url")
                    self.urls(text, text_node, html=content_type == "text/html")
                elif content_type in {"image/png", "image/jpeg"} or decoded.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
                    raster, payloads, gap = decode_qr(decoded)
                    self.gap("qr", gap)
                    if raster is not None:
                        raster_node = self.node(raster, "raster_image", body, "identify_image", "qr")
                        for payload in payloads:
                            try:
                                text = payload.decode("utf-8", "strict")
                            except UnicodeError:
                                self.gap("qr", "qr_text_encoding_unsupported")
                                self.gap("url", "qr_text_encoding_unsupported")
                                continue
                            qr = self.node(payload, "qr_payload", raster_node, "decode_qr", "qr")
                            self.urls(text, qr, qr=True)
                elif content_type.startswith("image/"):
                    self.gap("qr", "image_codec_unsupported")
                elif not attachment:
                    self.gap("attachment", "inline_format_not_inspected")
            if message["outcome"] != "completed":
                for engine in ANALYZERS:
                    self.gap(engine, "mime_inventory_incomplete")
        except AnalysisLimit:
            for engine in ANALYZERS:
                self.gap(engine, "static_output_limit")
        self.parser.checkpoint()
        coverage = [{"target_candidate": "input", "analyzer": analyzer,
                     "outcome": "partial" if self.gaps[engine] else "completed",
                     "reason_code": self.gaps[engine][0] if self.gaps[engine] else "static_inspection_completed",
                     "limits": [], "diagnostic_id": None} for engine, analyzer in ANALYZERS.items()]
        return {"analysis_version": "1.0.0", "message": message, "parts": parts,
                "nodes": self.nodes, "findings": self.findings, "coverage": coverage}
