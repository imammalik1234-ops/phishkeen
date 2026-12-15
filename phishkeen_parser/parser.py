"""Guarded structural MIME inventory; bodies are never decoded or rendered.

Only a bounded header block is submitted to BytesHeaderParser. MIME traversal
operates on spans in one size-bounded byte buffer, stopping before constructing
an over-budget child. This is deliberately a conservative inventory parser.
"""
import base64
from collections import Counter
from email import policy as email_policy
from email.parser import BytesHeaderParser
import hashlib
import re
import time

from phishkeen_contracts.validation import canonical
from .contracts import part_id
from .version import ANALYZER, parser_identity


HEADER_NAME = re.compile(rb"^[A-Za-z0-9-]{1,128}$")
MEDIA_TYPE = re.compile(r"^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+$")


class ParserStopped(ValueError):
    pass


class BudgetStop(Exception):
    pass


class InventoryParser:
    def __init__(self, raw, policy, *, clock=time.monotonic, cancelled=lambda: False):
        if not isinstance(raw, bytes) or not raw:
            raise ValueError("INVALID_INPUT")
        if len(raw) > policy.raw_input_bytes:
            raise ValueError("INPUT_LIMIT")
        self.raw, self.policy = raw, policy
        self.clock, self.cancelled = clock, cancelled
        self.deadline = clock() + policy.analysis_ms / 1000
        self.parts, self.limits, self.reasons = [], [], []
        # Internal byte spans for the separately selected bounded analysis child.
        # They never change the historical MIME descriptor wire format.
        self.body_spans = {}
        self.metadata_used = 0
        self.unsupported = False

    def checkpoint(self):
        if self.cancelled():
            raise ParserStopped("PARSER_CANCELLED")
        if self.clock() >= self.deadline:
            raise ParserStopped("PARSER_TIMEOUT")

    def reason(self, code):
        if code not in self.reasons and len(self.reasons) < 32:
            self.reasons.append(code)

    def limit(self, name, maximum, observed, unit):
        if not any(item["name"] == name for item in self.limits):
            self.limits.append({"name": name, "maximum": maximum, "observed": observed, "unit": unit})
        self.reason(name + "_limit")

    def _line(self, start, end, maximum=None):
        # Bound header scans before allocating a line; body scans keep spans only.
        stop = min(end, start + maximum + 1) if maximum is not None else end
        lf = self.raw.find(b"\n", start, stop)
        cr = self.raw.find(b"\r", start, lf + 1 if lf >= 0 else stop)
        delimiters = [index for index in (lf, cr) if index >= 0]
        if not delimiters:
            return stop, stop, stop < end
        newline = min(delimiters)
        width = 2 if self.raw.startswith(b"\r\n", newline, end) else 1
        return newline + width, newline, False

    def headers(self, start, end, key):
        position = start
        fields, current = [], None
        complete, defects = True, []
        body_start = end
        while position < end:
            self.checkpoint()
            remaining = self.policy.header_bytes - (position - start)
            next_pos, line_end, over = self._line(position, end, remaining)
            if over or next_pos - start > self.policy.header_bytes:
                self.limit("header_bytes", self.policy.header_bytes, self.policy.header_bytes + 1, "bytes")
                complete = False
                break
            content_end = line_end - (1 if line_end > position and self.raw[line_end - 1] == 13 else 0)
            line = self.raw[position:content_end]
            if not line:
                body_start = next_pos
                if current is not None:
                    fields.append(current)
                current = None
                break
            if line.startswith((b" ", b"\t")) and current is not None:
                current[2] = content_end
            else:
                if current is not None:
                    fields.append(current)
                    current = None
                colon = line.find(b":")
                if colon < 1 or not HEADER_NAME.fullmatch(line[:colon]):
                    defects.append("invalid_header_or_missing_separator")
                    body_start = position
                    complete = False
                    break
                if len(fields) >= self.policy.header_count:
                    self.limit("header_count", self.policy.header_count, len(fields) + 1, "items")
                    complete = False
                    break
                current = [line[:colon], position + colon + 1, content_end]
            if current is not None and current[2] - current[1] > self.policy.header_value_bytes:
                self.limit("header_value_bytes", self.policy.header_value_bytes, current[2] - current[1], "bytes")
                current = None
                complete = False
                break
            position = next_pos
        else:
            if current is not None:
                fields.append(current)
            defects.append("missing_header_body_separator")
            complete = False

        occurrences = Counter()
        headers = []
        block = bytearray()
        for index, (name_bytes, value_start, value_end) in enumerate(fields):
            value_bytes = self.raw[value_start:value_end]
            name = name_bytes.decode("ascii")
            header_raw = name_bytes + b":" + value_bytes + b"\r\n"
            header_defects = []
            decoded = None
            try:
                header_message = BytesHeaderParser(policy=email_policy.default).parsebytes(header_raw + b"\r\n")
                value = header_message[name]
                decoded = str(value).encode("utf-8", "replace").decode("utf-8")
                header_defects = list(dict.fromkeys(type(d).__name__ for d in getattr(value, "defects", [])))[:32]
                if len(decoded.encode("utf-8")) > self.policy.header_value_bytes:
                    self.limit("decoded_header_bytes", self.policy.header_value_bytes,
                               len(decoded.encode("utf-8")), "bytes")
                    decoded = None
                    complete = False
            except (ValueError, TypeError, LookupError, UnicodeError, IndexError, RecursionError):
                header_defects = ["header_decode_failed"]
            headers.append({"header_id": f"{key}/h{index}", "index": index, "name": name,
                            "occurrence": occurrences[name.lower()],
                            "raw_value_base64": base64.b64encode(value_bytes).decode("ascii"),
                            "decoded_value": decoded, "decode_defects": header_defects})
            occurrences[name.lower()] += 1
            block.extend(header_raw)
        if not complete:
            self.reason("headers_incomplete")
        try:
            metadata = BytesHeaderParser(policy=email_policy.default).parsebytes(bytes(block) + b"\r\n")
        except (ValueError, TypeError, LookupError, UnicodeError, IndexError, RecursionError):
            metadata = None
            defects.append("header_metadata_failed")
        return headers, complete, defects, metadata, body_start

    def children(self, start, end, boundary, descriptor):
        marker = b"--" + boundary
        position, child_start = start, None
        closed = False
        opened = False
        while position < end:
            self.checkpoint()
            next_pos, line_end, _ = self._line(position, end)
            # Compare prefix first; never allocate an arbitrary body-sized line.
            if self.raw.startswith(marker, position, line_end):
                suffix_start = position + len(marker)
                closing = self.raw.startswith(b"--", suffix_start, line_end)
                tail = suffix_start + (2 if closing else 0)
                # A MIME boundary delimiter permits trailing horizontal whitespace.
                valid = True
                while tail < line_end:
                    if self.raw[tail] not in (9, 13, 32):
                        valid = False
                        break
                    tail += 1
                    if tail % 4096 == 0:
                        self.checkpoint()
                if valid:
                    if child_start is not None:
                        yield child_start, position
                    if closing:
                        if not opened:
                            descriptor["defects"].append("empty_multipart")
                            descriptor["children_complete"] = False
                            self.reason("malformed_boundary")
                        closed = True
                        break
                    opened = True
                    child_start = next_pos
            position = next_pos
        if not closed:
            if child_start is not None and child_start < end:
                yield child_start, end
            descriptor["defects"].append("missing_close_boundary" if child_start is not None
                                          else "missing_start_boundary")
            descriptor["children_complete"] = False
            self.reason("malformed_boundary")

    def visit(self, start, end, path, *, default_type="text/plain"):
        self.checkpoint()
        if len(path) > self.policy.mime_depth:
            self.limit("mime_depth", self.policy.mime_depth, len(path), "depth")
            raise BudgetStop()
        if len(self.parts) >= self.policy.mime_parts:
            self.limit("mime_parts", self.policy.mime_parts, len(self.parts) + 1, "items")
            raise BudgetStop()
        # Reserve a small descriptor before parsing another header block.
        if self.metadata_used + 2048 > self.policy.metadata_bytes:
            self.limit("metadata_bytes", self.policy.metadata_bytes, self.metadata_used + 2048, "bytes")
            raise BudgetStop()
        key = part_id(path)
        headers, headers_complete, defects, metadata, body_start = self.headers(start, end, key)
        self.body_spans[key] = (body_start, end, metadata)
        declared = {"content_type": None, "disposition": None, "transfer_encoding": None, "filename": None}
        content_type, boundary = default_type, None
        if metadata is not None:
            try:
                for name in ("Content-Type", "Content-Disposition", "Content-Transfer-Encoding"):
                    if len(metadata.get_all(name, [])) > 1:
                        defects.append("ambiguous_" + name.lower().replace("-", "_"))
                if "Content-Type" in metadata:
                    declared["content_type"] = str(metadata["Content-Type"]).split(";", 1)[0].strip().lower()
                    content_type = declared["content_type"]
                    if not MEDIA_TYPE.fullmatch(content_type):
                        content_type = "application/octet-stream"
                        defects.append("invalid_content_type")
                if "Content-Disposition" in metadata:
                    declared["disposition"] = str(metadata["Content-Disposition"]).split(";", 1)[0].strip().lower()
                if "Content-Transfer-Encoding" in metadata:
                    declared["transfer_encoding"] = str(metadata["Content-Transfer-Encoding"]).strip().lower()
                filename = metadata.get_filename()
                declared["filename"] = (str(filename).encode("utf-8", "replace").decode("utf-8")
                                        if filename is not None else None)
                boundary = metadata.get_boundary()
                if (len(content_type) > 256 or any(v is not None and len(v) > (1024 if k == "filename" else 128)
                                                 for k, v in declared.items() if k != "content_type")):
                    raise ValueError("metadata value")
            except (ValueError, TypeError, LookupError, UnicodeError, IndexError, RecursionError):
                defects.append("invalid_mime_metadata")
                declared = {name: None for name in declared}
                content_type, boundary = "application/octet-stream", None
        kind = {"text/plain": "plain_text", "text/html": "html"}.get(content_type, "opaque")
        if content_type.startswith("multipart/"):
            kind = "multipart"
        elif content_type in {"message/rfc822", "message/global"}:
            kind = "embedded_message"
        elif declared["disposition"] == "attachment" or declared["filename"]:
            kind = "attachment"
        descriptor = {"descriptor_version": "1.0.0", "kind": "mime_part", "part_id": key, "path": path,
                      "parent_part_id": part_id(path[:-1]) if path else None, "child_part_ids": [],
                      "headers": headers, "headers_complete": headers_complete, "children_complete": True,
                      "declared": declared, "effective_content_type": content_type, "body_kind": kind,
                      "encoded_body_bytes": end - body_start, "defects": list(dict.fromkeys(defects)),
                      "complete": False, "truncated": not headers_complete and bool(self.limits)}
        size = len(canonical(descriptor))
        if self.metadata_used + size + 512 > self.policy.metadata_bytes:
            self.limit("metadata_bytes", self.policy.metadata_bytes, self.metadata_used + size + 512, "bytes")
            descriptor.update(headers=[], headers_complete=False, truncated=True, children_complete=False)
            descriptor["declared"] = {name: None for name in declared}
            size = len(canonical(descriptor))
        self.metadata_used += size + 512  # reserve references and completion/defect updates
        self.parts.append(descriptor)
        can_descend = headers_complete and descriptor["headers_complete"] and not descriptor["defects"]
        cte = declared["transfer_encoding"]
        child_spans = []
        if kind in {"multipart", "embedded_message"}:
            if not can_descend:
                descriptor["children_complete"] = False
            elif cte not in {None, "7bit", "8bit", "binary"}:
                descriptor["defects"].append("unsupported_container_encoding")
                descriptor["children_complete"] = False
                self.unsupported = True
                self.reason("unsupported_container_encoding")
            elif kind == "embedded_message":
                child_spans = [(body_start, end)]
            else:
                try:
                    boundary_bytes = boundary.encode("ascii") if boundary else b""
                except UnicodeError:
                    boundary_bytes = b""
                if not 1 <= len(boundary_bytes) <= 70 or any(c < 32 or c > 126 for c in boundary_bytes):
                    descriptor["defects"].append("missing_or_invalid_boundary")
                    descriptor["children_complete"] = False
                    self.reason("malformed_boundary")
                else:
                    child_spans = self.children(body_start, end, boundary_bytes, descriptor)
            try:
                for index, (child_start, child_end) in enumerate(child_spans):
                    child = self.visit(child_start, child_end, path + [index],
                                       default_type="message/rfc822" if content_type == "multipart/digest" else "text/plain")
                    descriptor["child_part_ids"].append(child["part_id"])
                    if not child["complete"]:
                        descriptor["children_complete"] = False
            except BudgetStop:
                descriptor["children_complete"] = False
                descriptor["truncated"] = True
        elif content_type.startswith("message/"):
            descriptor["defects"].append("unsupported_message_type")
            self.unsupported = True
            self.reason("unsupported_message_type")
        descriptor["complete"] = (descriptor["headers_complete"] and descriptor["children_complete"]
                                    and not descriptor["defects"] and not descriptor["truncated"]
                                    and not any(h["decode_defects"] for h in headers))
        if descriptor["defects"] or not descriptor["complete"]:
            self.reason("part_incomplete")
        return descriptor

    def parse(self):
        try:
            self.visit(0, len(self.raw), [])
        except BudgetStop:
            pass
        self.checkpoint()
        complete = bool(self.parts) and all(p["complete"] for p in self.parts) and not self.limits
        outcome = ("limit_exceeded" if self.limits else "completed" if complete else
                   "unsupported" if self.unsupported else "partial")
        message = {"descriptor_version": "1.0.0", "kind": "parsed_message",
                   "parser": parser_identity(),
                   "input_sha256": hashlib.sha256(self.raw).hexdigest(), "input_bytes": len(self.raw),
                   "policy_sha256": self.policy.sha256,
                   "root_part_id": "part:root" if self.parts else None,
                   "part_ids": [p["part_id"] for p in self.parts], "complete": complete,
                   "truncated": any(p["truncated"] for p in self.parts), "outcome": outcome,
                   "limits": self.limits, "reasons": self.reasons}
        return message, self.parts


def parse_email(raw, policy, **options):
    return InventoryParser(raw, policy, **options).parse()
