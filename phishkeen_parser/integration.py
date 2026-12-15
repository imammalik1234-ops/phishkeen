"""Application-owned offline byte-to-evidence workflow; no live worker dispatch."""
from contextlib import contextmanager
from dataclasses import dataclass, field

from phishkeen_contracts.validation import check_coverage, identifier, validate, validate_graph, verify_object
from phishkeen_input import InputLimits, InputStore
from .contracts import decode_bundle
from .parser import ANALYZER
from .policy import ParserPolicy
from .supervisor import run_worker, WorkerFailure

LIMITATION = "Parser observations remain analyzer-reported; hashes establish byte identity only."


@dataclass
class OfflineEvidence:
    graph: dict
    coverage_plan: list
    coverage: list
    message: dict | None
    parts: list
    _descriptor_bytes: dict = field(repr=False)
    closed: bool = False
    findings: list = field(default_factory=list)

    def read_descriptor(self, object_id):
        if self.closed:
            raise ValueError("INPUT_UNAVAILABLE")
        return self._descriptor_bytes[object_id]

    def close(self):
        self._descriptor_bytes.clear()
        self.closed = True


def _result(admitted, message=None, parts=None, materials=None, *, failure=None, policy=None):
    original = admitted.manifest
    graph = {"schema_version": "1.0.0", "investigation_id": original["investigation_id"],
             "run_id": original["run_id"], "objects": [original], "evidence": [admitted.evidence], "edges": []}
    root = graph["evidence"][0]
    by_part, descriptor_bytes = {}, {}
    parsed_id = None
    for descriptor, raw in zip([message, *(parts or [])] if message else [], materials or []):
        object_id, evidence_id = identifier("object"), identifier("evidence")
        import hashlib
        manifest = {"schema_version": "1.0.0", "id": object_id,
                    "investigation_id": graph["investigation_id"], "run_id": graph["run_id"],
                    "byte_length": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                    "representation": descriptor["kind"], "character_length": None,
                    "retention": "temporary_result", "storage_state": "finalized_unreferenced"}
        verify_object(manifest, raw)
        if descriptor["kind"] == "parsed_message":
            parent, locator, transformation = root["id"], {"type": "message"}, "parse_message"
            parsed_id = evidence_id
        else:
            parent_key = descriptor["parent_part_id"]
            parent = by_part[parent_key] if parent_key else parsed_id
            locator = {"type": "mime_part", "path": descriptor["path"][-1:] if parent_key else []}
            transformation = "select_mime_part"
            by_part[descriptor["part_id"]] = evidence_id
        evidence = {"schema_version": "1.0.0", "id": evidence_id,
                    "investigation_id": graph["investigation_id"], "run_id": graph["run_id"],
                    "kind": descriptor["kind"], "representation": descriptor["kind"],
                    "object_id": object_id, "sha256": manifest["sha256"], "trust": "analyzer_reported",
                    "parent_ids": [parent], "locator": locator, "analyzer": dict(ANALYZER),
                    "limitations": [LIMITATION]}
        graph["objects"].append(manifest)
        graph["evidence"].append(evidence)
        graph["edges"].append({"parent_id": parent, "child_id": evidence_id,
                               "transformation": {"name": transformation, "version": "1.0.0",
                                                  "analyzer": dict(ANALYZER), "source_locator": locator,
                                                  "limitations": [LIMITATION]},
                               "child_sha256": manifest["sha256"]})
        descriptor_bytes[object_id] = raw
    if failure:
        outcome, limits = "failed", []
        if failure in {"PARSER_TIMEOUT", "PARSER_OUTPUT_LIMIT"}:
            outcome = "limit_exceeded"
            limits = [{"name": "analysis_ms" if failure == "PARSER_TIMEOUT" else "parser_transport_bytes",
                       "maximum": policy.analysis_ms if failure == "PARSER_TIMEOUT" else policy.transport_bytes,
                       "observed": None, "unit": "milliseconds" if failure == "PARSER_TIMEOUT" else "bytes"}]
        elif failure == "PARSER_CANCELLED":
            outcome = "skipped"
        reason, source = failure.lower(), "application"
    else:
        outcome, limits = message["outcome"], message["limits"]
        reason = message["reasons"][0] if message["reasons"] else "inventory_completed"
        source = "analyzer_reported"
    coverage = {"target_id": root["id"], "analyzer": dict(ANALYZER), "outcome": outcome,
                "reason_code": reason, "limits": limits, "source": source,
                "diagnostic_id": identifier("diagnostic") if outcome == "failed" else None}
    validate_graph(graph)
    validate("Coverage", coverage)
    check_coverage(coverage)
    return OfflineEvidence(graph, [{"target_id": root["id"], "analyzer": dict(ANALYZER)}],
                           [coverage], message, parts or [], descriptor_bytes)


def admit_result(raw_bundle, admitted, policy):
    """Treat every worker field as untrusted, including hashes and local IDs."""
    manifest = admitted.manifest
    message, parts, materials = decode_bundle(raw_bundle, policy, input_sha256=manifest["sha256"],
                                             input_bytes=manifest["byte_length"])
    return _result(admitted, message, parts, materials)


@contextmanager
def investigate(stream, *, parent, policy=None, expected_bytes=None, cancelled=lambda: False, runner=run_worker):
    """Yield ephemeral evidence only while the admitted original remains open.

    The runner parameter is trusted dependency injection for synthetic tests,
    never selected by an uploaded request or a parser result.
    """
    policy = policy or ParserPolicy()
    limits = InputLimits(policy.raw_input_bytes, 65536, 1000, 120000, 1, policy.raw_input_bytes)
    with InputStore(limits, parent=parent) as store:
        with store.receive(stream, investigation_id=identifier("investigation"), run_id=identifier("run"),
                           expected_bytes=expected_bytes, cancelled=cancelled) as admitted:
            try:
                output = runner(admitted, policy, parent=parent, cancelled=cancelled)
            except WorkerFailure as error:
                if error.code not in {"PARSER_TIMEOUT", "PARSER_CANCELLED", "PARSER_FAILURE", "PARSER_OUTPUT_LIMIT"}:
                    raise
                result = _result(admitted, failure=error.code, policy=policy)
            else:
                result = admit_result(output, admitted, policy)
            try:
                yield result
            finally:
                result.close()
