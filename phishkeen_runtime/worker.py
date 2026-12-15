"""One investigation per container. Private stdin provisioning never reaches the parser."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import socket
import struct
import sys
import threading
import time

from phishkeen_contracts.ipc import Registration
from phishkeen_contracts.validation import digest, identifier, load_json, require, validate
from phishkeen_input import InputLimits, InputStore
from phishkeen_analysis.transport import decode as decode_analysis
from phishkeen_analysis.supervisor import run_analysis
from phishkeen_parser.integration import LIMITATION
from phishkeen_parser.version import ANALYZER
from phishkeen_app.config import POLICY
from .channel import Channel, Peer


class Cancelled(Exception):
    pass


def expected(peer, kind):
    message = peer.receive()
    if message["type"] == "cancel":
        raise Cancelled()
    require(message["type"] == kind, "DIRECTION_OR_PHASE")
    return message


def acknowledgements(peer, message_id, sequence):
    for kind in ("ack_received", "ack_accepted"):
        value = expected(peer, kind)["payload"]
        require(value == {"message_id": message_id, "sequence": sequence}, "ACK_IDENTITY")


def exchange(peer, kind, payload):
    message = peer.send(kind, payload)
    acknowledgements(peer, message["message_id"], message["sequence"])
    return message


def analyze(raw, provision, cancelled):
    limits = InputLimits(POLICY.raw_input_bytes, 65536, 1000, 120000, 1, POLICY.raw_input_bytes)
    with InputStore(limits, parent="/tmp") as store:
        with store.receive(io.BytesIO(raw), investigation_id=provision["investigation_id"],
                           run_id=provision["run_id"], expected_bytes=len(raw)) as admitted:
            return run_analysis(admitted, POLICY, parent="/tmp", cancelled=cancelled.is_set)


def serve(sock, provision):
    registration = Registration(provision["application_epoch"], provision["worker_generation"],
                                provision["image_digest"], provision["key_id"], bytes.fromhex(provision["key"]))
    peer = Peer(Channel(sock), registration)
    challenge = expected(peer, "challenge")["payload"]
    require("1.0.0" in challenge["supported_versions"], "VERSION_INCOMPATIBLE")
    peer.send("hello", {"nonce": challenge["nonce"], "selected_version": "1.0.0", "image_digest": registration.image_digest})
    registered = expected(peer, "register")["payload"]
    require(registered == {"key_id": registration.key_id, "image_digest": registration.image_digest}, "IMAGE_IDENTITY")
    # Fixed trusted deployment manifest; the job must subsequently match it exactly.
    from phishkeen_app.config import manifest
    frozen = manifest(registration.image_digest)
    peer.send("ready", {"profile_id": frozen["profile_id"], "manifest_sha256": digest(frozen)})
    peer.scope = (provision["investigation_id"], provision["run_id"], provision["lease_id"])
    assignment = expected(peer, "job_assign")["payload"]
    require(assignment["manifest"] == frozen and 0 < assignment["input_bytes"] <= POLICY.raw_input_bytes, "MANIFEST_IDENTITY")
    raw = bytearray()
    counts = {"evidence_count": 0, "finding_count": 0, "coverage_count": 0, "object_count": 0}
    cancelled = threading.Event()
    reason = "finished"
    try:
        while len(raw) < assignment["input_bytes"]:
            offset = len(raw)
            chunk = peer.receive_binary(assignment["input_stream_id"], offset)
            require(len(raw) + len(chunk) <= assignment["input_bytes"], "INPUT_LIMIT")
            raw.extend(chunk)
            exchange(peer, "input_chunk_ack", {"stream_id": assignment["input_stream_id"], "offset": offset, "byte_length": len(chunk)})
        require(hashlib.sha256(raw).hexdigest() == assignment["input_sha256"], "INPUT_INTEGRITY")
        exchange(peer, "input_received", {"handle": assignment["input_handle"], "stream_id": assignment["input_stream_id"],
                                         "byte_length": len(raw), "sha256": assignment["input_sha256"]})
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(analyze, bytes(raw), provision, cancelled)
            analysis_started = time.monotonic()
            last_heartbeat = time.monotonic()
            while not future.done():
                if peer.channel.ready(0.05):
                    message = peer.receive()
                    require(message["type"] == "cancel", "DIRECTION_OR_PHASE")
                    cancelled.set()
                    try: future.result(timeout=3)
                    except Exception: pass
                    raise Cancelled()
                if time.monotonic() - last_heartbeat >= 3:
                    exchange(peer, "heartbeat", {"elapsed_ms": int((time.monotonic() - analysis_started) * 1000)})
                    last_heartbeat = time.monotonic()
            output = future.result()
        message, parts, materials, nodes, findings, coverage = decode_analysis(output, POLICY,
            input_sha256=assignment["input_sha256"], input_bytes=len(raw))
        parents = {}
        for index, (descriptor, material) in enumerate(zip([message, *parts], materials)):
            name = "descriptor_" + str(index)
            exchange(peer, "object_offer", {"candidate_id": name, "byte_length": len(material),
                     "sha256": hashlib.sha256(material).hexdigest(), "representation": descriptor["kind"]})
            grant = expected(peer, "object_grant")["payload"]
            require(grant["candidate_id"] == name, "STREAM_SCOPE")
            binding = {"handle": grant["handle"], "stream_id": grant["stream_id"]}
            begin = exchange(peer, "object_begin", binding)
            for offset in range(0, len(material), 65536):
                peer.send_binary(grant["stream_id"], offset, material[offset:offset+65536])
                acknowledgements(peer, begin["message_id"], offset)
            exchange(peer, "object_end", binding)
            counts["object_count"] += 1
            if index == 0:
                parent, locator, transform = "input", {"type": "message"}, "parse_message"
                parsed_candidate = name
            else:
                parent = parents[descriptor["parent_part_id"]] if descriptor["parent_part_id"] else parsed_candidate
                locator = {"type": "mime_part", "path": descriptor["path"][-1:] if descriptor["parent_part_id"] else []}
                transform = "select_mime_part"
                parents[descriptor["part_id"]] = name
            exchange(peer, "observation", {"kind": "evidence", "value": {"candidate_id": name,
                "parent_candidates": [parent], "handle": grant["handle"], "representation": descriptor["kind"],
                "transformation": {"name": transform, "version": "1.0.0", "analyzer": dict(ANALYZER),
                                   "source_locator": locator, "limitations": [LIMITATION]}}})
            counts["evidence_count"] += 1
        for node, material in nodes:
            name = node["candidate_id"]
            exchange(peer, "object_offer", {"candidate_id": name, "byte_length": len(material),
                "sha256": hashlib.sha256(material).hexdigest(), "representation": node["representation"]})
            grant = expected(peer, "object_grant")["payload"]
            require(grant["candidate_id"] == name, "STREAM_SCOPE")
            binding = {"handle": grant["handle"], "stream_id": grant["stream_id"]}
            begin = exchange(peer, "object_begin", binding)
            for offset in range(0, len(material), 65536):
                peer.send_binary(grant["stream_id"], offset, material[offset:offset+65536])
                acknowledgements(peer, begin["message_id"], offset)
            exchange(peer, "object_end", binding)
            counts["object_count"] += 1
            exchange(peer, "observation", {"kind": "evidence", "value": {"candidate_id": name,
                "parent_candidates": [node["parent_candidate"]], "handle": grant["handle"],
                "representation": node["representation"], "transformation": node["transformation"]}})
            counts["evidence_count"] += 1
        for finding in findings:
            exchange(peer, "observation", {"kind": "finding", "value": finding})
            counts["finding_count"] += 1
        exchange(peer, "observation", {"kind": "coverage", "value": {"target_candidate": "input", "analyzer": dict(ANALYZER),
            "outcome": message["outcome"], "reason_code": message["reasons"][0] if message["reasons"] else "inventory_completed",
            "limits": message["limits"], "diagnostic_id": None if message["outcome"] != "failed" else identifier("diagnostic")}})
        counts["coverage_count"] += 1
        for item in coverage:
            exchange(peer, "observation", {"kind": "coverage", "value": item})
            counts["coverage_count"] += 1
    except Cancelled:
        cancelled.set()
        reason = "cancelled"
    except Exception:
        cancelled.set()
        reason = "failed"
    terminal = exchange(peer, "terminal", {"reason": reason, **counts})
    committed = expected(peer, "ack_committed")["payload"]
    require(committed["message_id"] == terminal["message_id"], "ACK_IDENTITY")
    shutdown = expected(peer, "shutdown")["payload"]
    expected_reason = {"finished": "committed", "cancelled": "cancelled", "failed": "failed"}[reason]
    require(shutdown["reason"] == expected_reason, "SHUTDOWN_REASON")
    exchange(peer, "shutdown_ack", shutdown)


def main():
    prefix = sys.stdin.buffer.read(4)
    require(len(prefix) == 4, "PROVISIONING")
    size = struct.unpack("!I", prefix)[0]
    require(1 <= size <= 4096, "PROVISION_LIMIT")
    provision = load_json(sys.stdin.buffer.read(size), maximum=4096)
    require(set(provision) == {"application_epoch", "investigation_id", "run_id", "worker_generation", "lease_id", "image_digest", "key_id", "key"}, "PROVISIONING")
    for schema, field in (("EpochId", "application_epoch"), ("InvestigationId", "investigation_id"), ("RunId", "run_id"),
                          ("GenerationId", "worker_generation"), ("LeaseId", "lease_id")):
        validate(schema, provision[field])
    require(len(bytes.fromhex(provision["key"])) == 32, "KEY_STRENGTH")
    sys.stdin.close()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect("/ipc/worker.sock")
        serve(sock, provision)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Docker logs are disabled, and no exception payload is printed.
        raise SystemExit(2) from None
