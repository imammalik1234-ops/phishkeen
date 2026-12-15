"""Application side of authenticated v1 worker IPC; persistence owns committed ACKs."""
from datetime import datetime, timedelta, timezone
import time

from phishkeen_contracts.ipc import Admission, decode_frame, verify
from phishkeen_contracts.validation import canonical, load_json, require, validate_graph
from phishkeen_parser.contracts import encode_bundle
from phishkeen_parser.integration import _result, admit_result
from phishkeen_parser.version import ANALYZER
from phishkeen_analysis import ANALYZERS, admission_rules
from phishkeen_analysis.transport import decode as decode_analysis, encode as encode_analysis
from phishkeen_app.config import POLICY
from .channel import Channel, Peer


class Session:
    def __init__(self, sock, registration, manifest, admitted, lease, *, cancelled=lambda: False):
        self.admission = Admission(registration, manifest, rules=admission_rules(),
            expected_coverage={("input", a["id"]) for a in [ANALYZER, *ANALYZERS.values()]})
        self.peer = Peer(Channel(sock), registration)
        self.admitted, self.lease, self.cancelled = admitted, lease, cancelled
        self.materials, self.begin = {}, {}
        self.cancel_time = None

    def receive(self):
        admission, peer = self.admission, self.peer
        waiting_deadline = time.monotonic() + 10
        while not peer.channel.ready(0.02):
            if admission.scope is not None and admission.phase not in {"committed", "closed"}:
                admission.check_deadlines()
                if self.cancelled() and self.cancel_time is None:
                    admission.cancel()
                    peer.send("cancel", {"reason": "analyst_request"})
                    self.cancel_time = time.monotonic()
                if self.cancel_time is not None and time.monotonic() - self.cancel_time >= 2:
                    raise TimeoutError("CANCEL_DEADLINE")
            require(time.monotonic() < waiting_deadline, "IPC_DEADLINE")
        deadline = admission.analysis_deadline if admission.scope is not None and admission.phase not in {"committed", "closed"} else None
        frame = peer.channel.receive(deadline=deadline)
        if frame[4:5] == b"\1":
            ticket = admission.accept_binary(frame)
            begin_id = self.begin[ticket[0]]
            for kind in ("ack_received", "ack_accepted"):
                peer.send(kind, {"message_id": begin_id, "sequence": ticket[1]})
            admission.acknowledge(ticket)
            return None
        message = decode_frame(frame)
        verify(message, admission.registration.key)
        handshake = message["type"] in {"hello", "ready"}
        if not handshake:
            peer.send("ack_received", {"message_id": message["message_id"], "sequence": message["sequence"]})
        material = None
        if message["type"] == "object_end":
            stream = message["payload"]["stream_id"]
            require(stream in admission.streams, "UNKNOWN_STREAM")
            offer = admission.streams[stream]
            material = (offer["candidate_id"], bytes(offer["bytes"]))
        reply = admission.admit(message)
        if not handshake:
            peer.send("ack_accepted", {"message_id": message["message_id"], "sequence": message["sequence"]})
        if not handshake and message["sequence"] in admission.inflight:
            admission.acknowledge(message["sequence"])
        if reply.get("stage") == "committed":
            peer.send("ack_committed", {k:reply[k] for k in ("message_id", "snapshot_id", "snapshot_sha256")})
            return None
        if message["type"] == "object_offer":
            peer.send("object_grant", {k:reply[k] for k in ("candidate_id", "handle", "stream_id")})
        if message["type"] == "object_begin":
            self.begin[message["payload"]["stream_id"]] = message["message_id"]
        if material:
            self.materials[material[0]] = material[1]
        return message

    def expected(self, kind):
        message = self.receive()
        while message is None:
            message = self.receive()
        require(message is not None and message["type"] == kind, "DIRECTION_OR_PHASE")
        return message

    def result(self, reason):
        admission = self.admission
        if reason != "finished":
            return _result(self.admitted, failure="PARSER_CANCELLED" if reason == "cancelled" else "PARSER_FAILURE", policy=POLICY)
        names = ["descriptor_" + str(i) for i in range(sum(n.startswith("descriptor_") for n in self.materials))]
        extras = ["analysis_" + str(i) for i in range(len(self.materials) - len(names))]
        require(set(names + extras) == set(self.materials) == set(admission.offers), "DESCRIPTOR_ORDER")
        values = [load_json(self.materials[n], maximum=POLICY.retained_bytes) for n in names]
        require(all(canonical(v) == self.materials[n] for n,v in zip(names, values)), "DESCRIPTOR_CANONICAL")
        require(bool(values), "DESCRIPTOR_COUNT")
        result = admit_result(encode_bundle(values[0], values[1:]), self.admitted, POLICY)
        require(len(admission.candidates) == len(names + extras) + 1, "TERMINAL_COUNTS")
        replacements = {}
        for index, name in enumerate(names):
            obj, node = result.graph["objects"][index+1], result.graph["evidence"][index+1]
            claim = admission.candidates[name]
            expected_transform = result.graph["edges"][index]["transformation"]
            require(claim["source_claim"]["transformation"] == expected_transform, "DESCRIPTOR_PROVENANCE")
            # Compare authoritative parent IDs after the complete ID mapping below.
            replacements[obj["id"]] = claim["object_id"]
            replacements[node["id"]] = claim["id"]
        def replace(value):
            if isinstance(value, dict): return {k:replace(v) for k,v in value.items()}
            if isinstance(value, list): return [replace(v) for v in value]
            return replacements.get(value, value) if isinstance(value, str) else value
        result.graph = replace(result.graph)
        result._descriptor_bytes = {replacements[k]:v for k,v in result._descriptor_bytes.items()}
        for index, name in enumerate(names):
            actual = [admission.candidates[p]["id"] for p in admission.candidates[name]["source_claim"]["parent_candidates"]]
            require(actual == result.graph["evidence"][index+1]["parent_ids"], "DESCRIPTOR_PROVENANCE")
        coverage = admission.coverage[("input", ANALYZER["id"])]
        expected = result.coverage[0]
        require(all(coverage[k] == expected[k] for k in ("analyzer", "outcome", "reason_code", "limits")), "DESCRIPTOR_COVERAGE")
        import base64
        claims = []
        for name in extras:
            claim = admission.candidates[name]["source_claim"]
            require(len(claim["parent_candidates"]) == 1, "ANALYSIS_PARENT")
            claims.append({"candidate_id": name, "parent_candidate": claim["parent_candidates"][0],
                "representation": claim["representation"], "transformation": claim["transformation"],
                "bytes_base64": base64.b64encode(self.materials[name]).decode("ascii")})
        findings = [admission.findings["finding_" + str(i)]["source_claim"] for i in range(len(admission.findings))]
        advanced_coverage = [admission.coverage[("input", a["id"])] for a in ANALYZERS.values()]
        decode_analysis(encode_analysis({"analysis_version": "1.0.0", "message": values[0], "parts": values[1:],
            "nodes": claims, "findings": findings, "coverage": advanced_coverage}), POLICY,
            input_sha256=self.admitted.manifest["sha256"], input_bytes=self.admitted.manifest["byte_length"])
        for name in extras:
            admitted = admission.candidates[name]
            claim = admitted["source_claim"]
            obj = dict(admission.objects[claim["handle"]], schema_version="1.0.0",
                investigation_id=result.graph["investigation_id"], run_id=result.graph["run_id"],
                retention="temporary_result", storage_state="finalized_unreferenced")
            raw = self.materials[name]
            if obj["representation"] in {"decoded_text", "extracted_url", "normalized_domain"}:
                obj["character_length"] = len(raw.decode("utf-8"))
            parent = admission.candidates[claim["parent_candidates"][0]]["id"]
            transform = claim["transformation"]
            node = {"schema_version": "1.0.0", "id": admitted["id"], "investigation_id": result.graph["investigation_id"],
                "run_id": result.graph["run_id"], "kind": obj["representation"], "representation": obj["representation"],
                "object_id": obj["id"], "sha256": obj["sha256"], "trust": "analyzer_reported", "parent_ids": [parent],
                "locator": transform["source_locator"], "analyzer": transform["analyzer"], "limitations": transform["limitations"]}
            result.graph["objects"].append(obj)
            result.graph["evidence"].append(node)
            result.graph["edges"].append({"parent_id": parent, "child_id": node["id"], "transformation": transform, "child_sha256": obj["sha256"]})
            result._descriptor_bytes[obj["id"]] = raw
        scope = {"investigation_id": result.graph["investigation_id"], "run_id": result.graph["run_id"]}
        for claim in findings:
            result.findings.append({"schema_version": "1.0.0", "id": admission.findings[claim["candidate_id"]]["id"],
                **scope, **{k: v for k, v in claim.items() if k not in {"candidate_id", "evidence_candidates"}},
                "trust": "analyzer_reported", "evidence_ids": [admission.candidates[n]["id"] for n in claim["evidence_candidates"]]})
        root = self.admitted.evidence["id"]
        for coverage in advanced_coverage:
            result.coverage_plan.append({"target_id": root, "analyzer": coverage["analyzer"]})
            result.coverage.append({"target_id": root, **{k: v for k, v in coverage.items() if k != "target_candidate"}, "source": "analyzer_reported"})
        validate_graph(result.graph)
        return result

    def run(self, chunks, *, assigned, commit):
        admission, peer = self.admission, self.peer
        peer.send("challenge", {"nonce": admission.nonce, "supported_versions": ["1.0.0"]})
        hello = self.expected("hello")
        peer.send("register", {"key_id": admission.registration.key_id, "image_digest": admission.registration.image_digest})
        admission.acknowledge(hello["sequence"])
        ready = self.expected("ready")
        admitted = self.admitted
        admission.assign(admitted.manifest["investigation_id"], admitted.manifest["run_id"], self.lease,
                         admitted.evidence["id"], admitted.manifest)
        peer.scope = admission.scope
        assigned()
        expires = (datetime.now(timezone.utc) + timedelta(seconds=120)).isoformat().replace("+00:00", "Z")
        peer.send("job_assign", {"input_handle": admission.input_handle, "input_stream_id": admission.input_stream_id,
            "input_sha256": admitted.manifest["sha256"], "input_bytes": admitted.manifest["byte_length"],
            "lease_expires_at": expires, "manifest": admission.manifest})
        admission.acknowledge(ready["sequence"])
        offset = 0
        for chunk in chunks:
            peer.send_binary(admission.input_stream_id, offset, chunk)
            self.expected("input_chunk_ack")
            offset += len(chunk)
        self.expected("input_received")
        while True:
            message = self.receive()
            if message is not None and message["type"] == "terminal":
                result = self.result(message["payload"]["reason"])
                try:
                    snapshot = commit(result, message["payload"]["reason"])
                    outcome = admission.record_durable_commit(snapshot["id"], snapshot["snapshot_sha256"])
                    peer.send("ack_committed", {k:outcome[k] for k in ("message_id", "snapshot_id", "snapshot_sha256")})
                    reason = {"finished": "committed", "cancelled": "cancelled", "failed": "failed"}[message["payload"]["reason"]]
                    peer.send("shutdown", {"reason": reason})
                    self.expected("shutdown_ack")
                    return snapshot
                finally:
                    result.close()
