"""In-memory reference admission model, not a worker service or launcher."""
from dataclasses import dataclass
from copy import deepcopy
import hashlib
import hmac
import struct
import time
import uuid
from .validation import (ContractError, LIMITS, TRANSFORMS, canonical, digest, identifier,
                         load_json, require, validate, validate_manifest, check_coverage, check_locator)


def sign(message, key):
    unsigned = {name: value for name, value in message.items() if name != "auth_tag"}
    return message | {"auth_tag": hmac.new(key, b"PK-CONTROL1\0" + canonical(unsigned), hashlib.sha256).hexdigest()}


def verify(message, key):
    validate("WorkerMessage", message)
    require(hmac.compare_digest(sign(message, key)["auth_tag"], message["auth_tag"]), "AUTHENTICATION")


def control_frame(message, key):
    raw = canonical(sign(message, key))
    require(len(raw) <= LIMITS["control_frame_bytes"], "FRAME_SIZE")
    payload = b"\0" + raw
    return struct.pack("!I", len(payload)) + payload


def decode_frame(frame):
    require(isinstance(frame, bytes) and len(frame) >= 5, "TRUNCATED_FRAME")
    size = struct.unpack("!I", frame[:4])[0]
    require(1 <= size <= 1 + 16 + 8 + LIMITS["binary_chunk_bytes"] + 32, "FRAME_SIZE")
    require(len(frame) == size + 4, "FRAME_LENGTH")
    if frame[4] == 0:
        return load_json(frame[5:], maximum=LIMITS["control_frame_bytes"], ipc=True)
    require(frame[4] == 1 and size >= 58, "FRAME_KIND")
    return frame[5:]


@dataclass(frozen=True)
class Registration:
    application_epoch: str
    worker_generation: str
    image_digest: str
    key_id: str
    key: bytes


class Admission:
    def __init__(self, registration, manifest, *, rules, expected_coverage, clock=time.monotonic):
        # Registration must originate in trusted application/deployment code.
        # No default registration provider/host controller exists in this package.
        validate("EpochId", registration.application_epoch)
        validate("GenerationId", registration.worker_generation)
        validate("Name", registration.key_id)
        require(isinstance(registration.key, bytes) and len(registration.key) >= 32, "KEY_STRENGTH")
        validate_manifest(manifest)
        require(registration.image_digest == manifest["worker_image_digest"], "IMAGE_IDENTITY")
        self.registration, self.manifest = registration, deepcopy(manifest)
        self.clock, self.rules = clock, deepcopy(rules)
        self.analyzers = {item["id"]: item for item in manifest["analyzers"]}
        self.expected_coverage = set(expected_coverage)
        self.nonce = uuid.uuid4().hex + uuid.uuid4().hex
        self.phase, self.sequence, self.last_heartbeat = "challenge", 0, clock()
        self.scope = None
        self.deadline = None
        self.analysis_deadline = None
        self.inflight = {}
        self.candidates, self.objects, self.findings, self.coverage = {}, {}, {}, {}
        self.offers, self.streams = {}, {}
        self.reserved = 0
        self.output_metadata_bytes = 0
        self.message_ids = set()
        self.terminal = self.commit_outcome = self.commit_time = None

    def _identity(self, message):
        require(message["application_epoch"] == self.registration.application_epoch, "STALE_EPOCH")
        require(message["worker_generation"] == self.registration.worker_generation, "STALE_GENERATION")

    def _credit(self, ticket, size, *, binary=False):
        require(len(self.inflight) < LIMITS["unacknowledged_messages"] and
                sum(self.inflight.values()) + size <= LIMITS["unacknowledged_bytes"], "BACKPRESSURE")
        require(ticket not in self.inflight, "DUPLICATE_MESSAGE")
        charge = 61 if binary else size + 5
        require(self.reserved + self.output_metadata_bytes + charge <= LIMITS["cumulative_output_bytes"], "OUTPUT_LIMIT")

    def acknowledge(self, ticket):
        """Trusted transport calls this only after its accepted ACK is written."""
        require(ticket in self.inflight, "UNKNOWN_ACK")
        del self.inflight[ticket]

    def assign(self, investigation_id, run_id, lease_id, input_evidence_id, input_manifest):
        require(self.phase == "ready", "NOT_READY")
        for name, value in (("InvestigationId", investigation_id), ("RunId", run_id), ("LeaseId", lease_id), ("EvidenceId", input_evidence_id)):
            validate(name, value)
        validate("ObjectManifest", input_manifest)
        require(input_manifest["investigation_id"] == investigation_id and input_manifest["run_id"] == run_id and input_manifest["representation"] == "raw_eml", "INPUT_SCOPE")
        require(input_manifest["byte_length"] <= self.manifest["resource_limits"]["raw_input_bytes"], "INPUT_LIMIT")
        # Validate before mutating assignment state; a rejected assignment can be retried.
        self.scope = (investigation_id, run_id, lease_id)
        self.input_manifest = deepcopy(input_manifest)
        self.input_handle = identifier("handle")
        self.input_stream_id, self.input_acked = identifier("stream"), 0
        self.candidates["input"] = {"id": input_evidence_id, "handle": self.input_handle, "object_id": input_manifest["id"], "representation": "raw_eml", "trust": "application_verified_bytes"}
        self.phase = "assigned"
        self.deadline = self.clock() + LIMITS["lease_ms"] / 1000
        self.analysis_deadline = self.clock() + self.manifest["resource_limits"]["analysis_ms"] / 1000
        self.last_heartbeat = self.clock()
        return self.input_handle

    def check_deadlines(self):
        require(self.deadline is not None and self.clock() < self.deadline, "EXPIRED_LEASE")
        require(self.analysis_deadline is not None and self.clock() < self.analysis_deadline, "ANALYSIS_TIMEOUT")
        require(self.clock() - self.last_heartbeat <= LIMITS["heartbeat_expiry_ms"] / 1000, "HEARTBEAT_EXPIRED")

    def cancel(self):
        require(self.phase in {"assigned", "running", "finalizing"}, "CANCEL_CONFLICT")
        self.phase = "cancelling"
        self.terminal = None
        # Incomplete, unverified transfer buffers never survive cancellation.
        self.offers = {key: value for key, value in self.offers.items() if value["done"]}
        self.streams = {value["stream_id"]: value for value in self.offers.values()}
        self.reserved = sum(value["byte_length"] for value in self.offers.values())

    def admit(self, message):
        verify(message, self.registration.key)
        self._identity(message)
        signature = digest(message)
        if self.terminal is not None and message["type"] == "terminal":
            require(signature == self.terminal["digest"], "TERMINAL_REPLAY_CONFLICT")
            if self.commit_outcome is not None:
                require(self.clock() - self.commit_time <= LIMITS["replay_grace_ms"] / 1000, "REPLAY_EXPIRED")
                return self.commit_outcome.copy()
            return {"stage": "accepted", "message_id": self.terminal["message_id"]}
        require(message["sequence"] == self.sequence + 1, "SEQUENCE")
        require(message["sequence"] <= LIMITS["control_messages"], "CONTROL_MESSAGE_LIMIT")
        require(message["message_id"] not in self.message_ids, "DUPLICATE_MESSAGE_ID")
        ticket = message["sequence"]
        size = len(canonical(message))
        require(size <= LIMITS["control_frame_bytes"], "FRAME_SIZE")
        self._credit(ticket, size)
        kind, payload = message["type"], message["payload"]
        if kind in {"hello", "ready"}:
            require(self.scope is None, "HANDSHAKE_REPLAY")
            if kind == "hello":
                require(self.phase == "challenge" and payload["nonce"] == self.nonce, "HANDSHAKE")
                require(payload["image_digest"] == self.registration.image_digest, "IMAGE_IDENTITY")
                self.phase = "registered"
            else:
                require(self.phase == "registered", "HANDSHAKE")
                require(payload["profile_id"] == self.manifest["profile_id"] and payload["manifest_sha256"] == digest(self.manifest), "MANIFEST_IDENTITY")
                self.phase = "ready"
            reply = {"stage": "accepted"}
        else:
            require(self.scope is not None and (message["investigation_id"], message["run_id"], message["lease_id"]) == self.scope, "LEASE_SCOPE")
            if kind == "shutdown_ack":
                require(self.phase == "committed" and self.commit_outcome is not None, "SHUTDOWN_BEFORE_COMMIT")
                require(self.clock() - self.commit_time <= LIMITS["replay_grace_ms"] / 1000, "REPLAY_EXPIRED")
                expected_reason = {"finished":"committed", "cancelled":"cancelled", "failed":"failed"}[self.terminal["reason"]]
                require(payload["reason"] == expected_reason, "SHUTDOWN_REASON")
                self.phase = "closed"
                self.sequence = message["sequence"]
                self.inflight[ticket] = size
                self.message_ids.add(message["message_id"])
                self.output_metadata_bytes += size + 5
                return {"stage":"accepted", "message_id":message["message_id"]}
            self.check_deadlines()
            require(self.phase in {"assigned", "running", "cancelling", "finalizing", "committed"}, "RUN_STATE")
            if self.phase == "cancelling":
                require(kind == "terminal" and payload["reason"] in {"cancelled", "failed"}, "LEASE_REVOKED")
            else:
                require(self.phase in {"assigned", "running"}, "TERMINAL_IMMUTABLE")
            if self.phase == "assigned":
                require(kind in {"input_chunk_ack", "input_received", "heartbeat"} or
                        (kind == "terminal" and payload["reason"] == "failed"), "INPUT_NOT_RECEIVED")
            if kind == "input_chunk_ack":
                require(self.phase == "assigned" and payload["stream_id"] == self.input_stream_id, "STREAM_SCOPE")
                require(payload["offset"] == self.input_acked and self.input_acked + payload["byte_length"] <= self.input_manifest["byte_length"], "STREAM_OFFSET")
                self.input_acked += payload["byte_length"]
                reply = {"stage":"accepted"}
            elif kind == "input_received":
                require(self.phase == "assigned" and payload["stream_id"] == self.input_stream_id and payload["handle"] == self.input_handle, "STREAM_SCOPE")
                require(self.input_acked == payload["byte_length"] == self.input_manifest["byte_length"] and payload["sha256"] == self.input_manifest["sha256"], "INPUT_INTEGRITY")
                self.phase = "running"
                reply = {"stage":"accepted"}
            elif kind == "heartbeat":
                self.last_heartbeat = self.clock()
                reply = {"stage": "accepted"}
            elif kind == "progress":
                require(payload["completed_targets"] <= len(self.expected_coverage), "INVENTED_PROGRESS")
                reply = {"stage": "accepted"}
            elif kind == "object_offer": reply = self._offer(payload, size+5)
            elif kind == "object_begin":
                offer = self._stream(payload)
                require(not offer["started"], "STREAM_STATE")
                offer["started"] = True
                reply = {"stage": "accepted"}
            elif kind == "object_end": reply = self._finish(payload)
            elif kind == "observation": reply = self._observation(payload)
            elif kind == "terminal":
                self._terminal(payload)
                self.terminal = {"digest": signature, "message_id": message["message_id"], "reason":payload["reason"]}
                self.phase = "finalizing"
                reply = {"stage": "accepted"}
            else:
                raise ContractError("DIRECTION_OR_PHASE")
        self.sequence = message["sequence"]
        self.inflight[ticket] = size
        self.message_ids.add(message["message_id"])
        self.output_metadata_bytes += size + 5
        return deepcopy(reply | {"message_id": message["message_id"]})

    def _offer(self, payload, pending_control_bytes):
        require(payload["candidate_id"] not in self.offers, "DUPLICATE_OBJECT")
        require(len(self.offers) < min(LIMITS["objects"], self.manifest["resource_limits"]["object_count"]), "OBJECT_COUNT")
        require(self.reserved + payload["byte_length"] <= min(LIMITS["cumulative_output_bytes"], self.manifest["resource_limits"]["derived_bytes"]), "OUTPUT_LIMIT")
        require(self.reserved + payload["byte_length"] + self.output_metadata_bytes + pending_control_bytes <= LIMITS["cumulative_output_bytes"], "OUTPUT_LIMIT")
        handle, stream = identifier("handle"), identifier("stream")
        self.offers[payload["candidate_id"]] = payload | {"handle": handle, "stream_id": stream, "started": False, "done": False, "bytes": bytearray()}
        self.streams[stream] = self.offers[payload["candidate_id"]]
        self.reserved += payload["byte_length"]
        return {"stage": "accepted", "candidate_id": payload["candidate_id"], "handle": handle, "stream_id": stream}

    def _stream(self, payload):
        require(payload["stream_id"] in self.streams, "UNKNOWN_STREAM")
        offer = self.streams[payload["stream_id"]]
        require(offer["handle"] == payload["handle"] and not offer["done"], "STREAM_SCOPE")
        return offer

    def binary_context(self):
        return canonical({"application_epoch": self.registration.application_epoch, "worker_generation": self.registration.worker_generation,
                          "investigation_id": self.scope[0], "run_id": self.scope[1], "lease_id": self.scope[2]})

    def accept_binary(self, frame):
        require(self.phase == "running", "LEASE_REVOKED")
        self.check_deadlines()
        require(frame[4:5] == b"\1", "FRAME_KIND")
        payload = decode_frame(frame)
        stream = "stream_" + str(uuid.UUID(bytes=payload[:16]))
        offset = struct.unpack("!Q", payload[16:24])[0]
        data, tag = payload[24:-32], payload[-32:]
        expected = hmac.new(self.registration.key, b"PK-BIN1\0" + self.binary_context() + payload[:-32], hashlib.sha256).digest()
        require(hmac.compare_digest(expected, tag), "AUTHENTICATION")
        require(stream in self.streams, "UNKNOWN_STREAM")
        offer = self.streams[stream]
        require(offer["started"] and not offer["done"], "STREAM_STATE")
        require(offset == len(offer["bytes"]), "STREAM_OFFSET")
        require(0 < len(data) <= LIMITS["binary_chunk_bytes"] and offset + len(data) <= offer["byte_length"], "OBJECT_LENGTH")
        ticket = (stream, offset)
        self._credit(ticket, len(frame), binary=True)
        offer["bytes"].extend(data)
        self.inflight[ticket] = len(frame)
        self.output_metadata_bytes += 61
        return ticket

    def _finish(self, payload):
        offer = self._stream(payload)
        require(offer["started"], "STREAM_STATE")
        require(len(offer["bytes"]) == offer["byte_length"], "OBJECT_LENGTH")
        require(hashlib.sha256(offer["bytes"]).hexdigest() == offer["sha256"], "OBJECT_DIGEST")
        object_id = identifier("object")
        character_length = None
        if offer["representation"] in {"decoded_text", "extracted_url", "qr_payload", "normalized_domain"}:
            try: character_length = len(offer["bytes"].decode("utf-8"))
            except UnicodeError: raise ContractError("OBJECT_ENCODING") from None
        self.objects[offer["handle"]] = {"id": object_id, "byte_length": offer["byte_length"],
            "sha256": offer["sha256"], "representation": offer["representation"], "character_length": character_length}
        offer["done"] = True
        offer["bytes"].clear()
        return {"stage": "accepted"}

    def _analyzer(self, analyzer):
        require(self.analyzers.get(analyzer["id"]) == analyzer, "UNKNOWN_ANALYZER")

    def _observation(self, observation):
        kind, value = observation["kind"], observation["value"]
        if kind == "evidence":
            require(value["candidate_id"] not in self.candidates, "DUPLICATE_ID")
            require(len(self.candidates) < 256, "EVIDENCE_COUNT")
            require(value["handle"] in self.objects, "UNVERIFIED_OBJECT")
            require(all(parent in self.candidates for parent in value["parent_candidates"]), "UNKNOWN_PARENT")
            require(value["representation"] == self.objects[value["handle"]]["representation"], "REPRESENTATION")
            transform = value["transformation"]
            self._analyzer(transform["analyzer"])
            for parent in value["parent_candidates"]:
                require([self.candidates[parent]["representation"], value["representation"]] in TRANSFORMS[transform["name"]], "TRANSFORMATION_PAIR")
                parent_node = self.candidates[parent]
                parent_material = self.input_manifest if parent == "input" else self.objects[parent_node["handle"]]
                locator = deepcopy(transform["source_locator"])
                if "representation_handle" in locator:
                    require(locator.pop("representation_handle") == parent_node["handle"], "LOCATOR_REPRESENTATION")
                    locator["representation_id"] = parent_material["id"]
                check_locator(locator, parent_material)
            admitted = {"id": identifier("evidence"), "trust": "analyzer_reported", "representation": value["representation"],
                        "handle": value["handle"], "object_id": self.objects[value["handle"]]["id"], "source_claim": deepcopy(value)}
            self.candidates[value["candidate_id"]] = admitted
        elif kind == "finding":
            require(value["candidate_id"] not in self.findings, "DUPLICATE_ID")
            require(len(self.findings) < 256, "FINDING_COUNT")
            self._analyzer(value["analyzer"])
            require(self.rules.get(value["rule_id"]) == (value["analyzer"]["id"], value["ruleset_version"]), "UNKNOWN_RULE")
            require(all(key in self.candidates for key in value["evidence_candidates"]), "UNKNOWN_EVIDENCE")
            admitted = {"id": identifier("finding"), "trust": "analyzer_reported", "interpretation_verified": False,
                        "source_claim": deepcopy(value)}
            self.findings[value["candidate_id"]] = admitted
        else:
            self._analyzer(value["analyzer"])
            key = (value["target_candidate"], value["analyzer"]["id"])
            require(key in self.expected_coverage and value["target_candidate"] in self.candidates, "INVENTED_COVERAGE")
            require(key not in self.coverage, "DUPLICATE_COVERAGE")
            check_coverage(value)
            self.coverage[key] = deepcopy(value)
            admitted = {"trust": "analyzer_reported", "source_claim": deepcopy(value)}
        return {"stage": "accepted", "admitted": admitted}

    def _terminal(self, payload):
        require(all(offer["done"] for offer in self.offers.values()), "OPEN_STREAM")
        counts = {"evidence_count": len(self.candidates)-1, "finding_count": len(self.findings),
                  "coverage_count": len(self.coverage), "object_count": len(self.objects)}
        require(all(payload[key] == value for key, value in counts.items()), "TERMINAL_COUNTS")
        if payload["reason"] == "finished":
            require(set(self.coverage) == self.expected_coverage, "MISSING_COVERAGE")

    def record_durable_commit(self, snapshot_id, snapshot_sha256):
        """Trusted app callback AFTER persistence. This model does not persist."""
        validate("SnapshotId", snapshot_id); validate("Digest", snapshot_sha256)
        require(self.phase == "finalizing" and self.terminal is not None, "COMMIT_STATE")
        self.commit_outcome = {"stage": "committed", "message_id": self.terminal["message_id"],
                               "snapshot_id": snapshot_id, "snapshot_sha256": snapshot_sha256}
        self.commit_time = self.clock()
        self.phase = "committed"
        return self.commit_outcome.copy()


def binary_frame(session, stream_id, offset, data):
    require(isinstance(data, bytes) and 0 < len(data) <= LIMITS["binary_chunk_bytes"], "FRAME_SIZE")
    raw = uuid.UUID(stream_id.removeprefix("stream_")).bytes + struct.pack("!Q", offset) + data
    tag = hmac.new(session.registration.key, b"PK-BIN1\0" + session.binary_context() + raw, hashlib.sha256).digest()
    payload = b"\1" + raw + tag
    return struct.pack("!I", len(payload)) + payload
