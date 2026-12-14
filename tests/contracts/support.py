import hashlib
import json
from pathlib import Path
from phishkeen_contracts.ipc import Admission, Registration, sign, binary_frame
from phishkeen_contracts.validation import digest

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name): return json.loads((FIXTURES / (name + ".json")).read_text())
def id_(prefix, n=1): return f"{prefix}_00000000-0000-4000-8000-{n:012x}"


def seal(report):
    report["snapshot_sha256"] = digest({key:value for key,value in report.items() if key != "snapshot_sha256"})
    return report


class Harness:
    def __init__(self, *, manifest=None, expected=None, ready=True):
        self.now = 0
        self.key = bytes(range(32))  # Synthetic fixture only, never deploy.
        self.manifest = manifest or fixture("manifest")
        registration = Registration(id_("epoch"), id_("gen"), self.manifest["worker_image_digest"], "fixture-key", self.key)
        self.session = Admission(registration, self.manifest, rules={"fixture.url": ("fixture.static", "1.0.0")},
            expected_coverage=expected if expected is not None else {("input", "fixture.static")}, clock=lambda: self.now)
        self.prejob = True
        if ready:
            self.send("hello", {"nonce": self.session.nonce, "selected_version": "1.0.0", "image_digest": self.manifest["worker_image_digest"]})
            self.send("ready", {"profile_id": self.manifest["profile_id"], "manifest_sha256": digest(self.manifest)})
            self.session.assign(id_("inv"), id_("run"), id_("lease"), id_("ev"), fixture("graph")["objects"][0])
            self.prejob = False
            material=fixture("graph")["objects"][0]
            self.send("input_chunk_ack",{"stream_id":self.session.input_stream_id,"offset":0,"byte_length":material["byte_length"]})
            self.send("input_received",{"handle":self.session.input_handle,"stream_id":self.session.input_stream_id,
                "byte_length":material["byte_length"],"sha256":material["sha256"]})

    def message(self, kind, payload, **changes):
        return {"schema_version": "1.0.0", "protocol_version": "1.0.0", "type": kind,
            "message_id": id_("msg", self.session.sequence+1), "application_epoch": id_("epoch"), "worker_generation": id_("gen"),
            "sequence": self.session.sequence+1, "investigation_id": None if self.prejob else id_("inv"),
            "run_id": None if self.prejob else id_("run"), "lease_id": None if self.prejob else id_("lease"),
            "payload": payload, "auth_tag": "0"*64, **changes}

    def send(self, kind, payload, *, release=True, **changes):
        message = sign(self.message(kind, payload, **changes), self.key)
        reply = self.session.admit(message)
        if release and message["sequence"] in self.session.inflight:
            self.session.acknowledge(message["sequence"])
        return reply

    def transfer(self, raw=b"synthetic descriptor", representation="parsed_message", name="object1"):
        offer = self.send("object_offer", {"candidate_id": name, "byte_length": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(), "representation": representation})
        payload = {"handle": offer["handle"], "stream_id": offer["stream_id"]}
        self.send("object_begin", payload)
        ticket = self.session.accept_binary(binary_frame(self.session, offer["stream_id"], 0, raw))
        self.session.acknowledge(ticket)
        self.send("object_end", payload)
        return offer

    def coverage(self, outcome="completed"):
        return self.send("observation", {"kind": "coverage", "value": {"target_candidate": "input",
            "analyzer": {"id": "fixture.static", "version": "1.0.0"}, "outcome": outcome,
            "reason_code": "fixture_only", "limits": [], "diagnostic_id": None}})

    def terminal(self, reason="finished"):
        return self.message("terminal", {"reason": reason, "evidence_count": len(self.session.candidates)-1,
            "finding_count": len(self.session.findings), "coverage_count": len(self.session.coverage), "object_count": len(self.session.objects)})
