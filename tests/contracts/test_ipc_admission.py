import copy
import hashlib
import struct
import unittest
from phishkeen_contracts.ipc import binary_frame, control_frame, decode_frame, sign
from phishkeen_contracts.validation import ContractError, LIMITS, validate
from support import Harness, fixture, id_


def finding(**changes):
    return {"kind":"finding","value":{"candidate_id":"finding1","rule_id":"fixture.url","ruleset_version":"1.0.0",
        "analyzer":{"id":"fixture.static","version":"1.0.0"},"category":"indicator","concern":"high",
        "statement":"A synthetic analyzer makes an unverified claim.","explanation":"Fixture only.",
        "limitations":["Not independently established."],"evidence_candidates":["input"],**changes}}


class IPCTests(unittest.TestCase):
    def test_authenticated_hello_ready_and_assignment(self):
        value=Harness(); self.assertEqual(value.session.phase,"running")
        self.assertEqual(value.session.sequence,4)

    def test_wrong_key_challenge_image_and_version(self):
        value=Harness(ready=False)
        payload={"nonce":value.session.nonce,"selected_version":"1.0.0","image_digest":value.manifest["worker_image_digest"]}
        message=value.message("hello",payload)
        with self.assertRaisesRegex(ContractError,"AUTHENTICATION"): value.session.admit(sign(message,b"wrong"*8))
        for field,bad in (("nonce","f"*64),("image_digest","sha256:"+"1"*64),("selected_version","2.0.0")):
            with self.subTest(field=field), self.assertRaises(ContractError): value.send("hello",payload|{field:bad})

    def test_ready_before_hello(self):
        value=Harness(ready=False)
        with self.assertRaises(ContractError): value.send("ready",{"profile_id":value.manifest["profile_id"],"manifest_sha256":"0"*64})

    def test_valid_control_framing_and_tampering(self):
        value=Harness(); message=value.message("heartbeat",{"elapsed_ms":1})
        parsed=decode_frame(control_frame(message,value.key))
        value.session.admit(parsed)
        parsed["payload"]["elapsed_ms"]=2
        with self.assertRaisesRegex(ContractError,"AUTHENTICATION"): value.session.admit(parsed)

    def test_truncated_oversized_and_unknown_frame_kind(self):
        for raw in (b"",b"\0\0",struct.pack("!I",2**32-1)+b"x",struct.pack("!I",2)+b"\0{}",struct.pack("!I",1)+b"\2"):
            with self.subTest(raw=raw[:8]), self.assertRaises(ContractError): decode_frame(raw)
        raw=b"{}"+b" "*65536
        with self.assertRaises(ContractError): decode_frame(struct.pack("!I",len(raw)+1)+b"\0"+raw)

    def test_direction_and_unauthorized_instruction_fields(self):
        value=Harness()
        for field,bad in (("path","../../private"),("command","ignored-command"),("docker",{}),("assessment",{"concern":"high"}),("state","completed")):
            with self.subTest(field=field),self.assertRaises(ContractError):
                value.send("progress",{"phase":"fixture","completed_targets":0,field:bad})
        with self.assertRaises(ContractError): value.send("cancel",{"reason":"analyst_request"})

    def test_stale_epoch_generation_run_and_lease(self):
        for key,prefix in (("application_epoch","epoch"),("worker_generation","gen"),("run_id","run"),("lease_id","lease"),("investigation_id","inv")):
            value=Harness()
            with self.subTest(key=key),self.assertRaises(ContractError): value.send("heartbeat",{"elapsed_ms":1},**{key:id_(prefix,999)})

    def test_expired_lease_and_missing_heartbeat(self):
        value=Harness(); value.now=121
        with self.assertRaisesRegex(ContractError,"EXPIRED_LEASE"): value.send("heartbeat",{"elapsed_ms":121000})
        value=Harness(); value.now=16
        with self.assertRaisesRegex(ContractError,"HEARTBEAT_EXPIRED"): value.send("heartbeat",{"elapsed_ms":16000})

    def test_out_of_order_sequence_does_not_advance(self):
        value=Harness(); before=value.session.sequence
        with self.assertRaisesRegex(ContractError,"SEQUENCE"): value.send("heartbeat",{"elapsed_ms":1},sequence=before+2)
        self.assertEqual(value.session.sequence,before)
        value.send("heartbeat",{"elapsed_ms":1})

    def test_unacknowledged_window_backpressure(self):
        value=Harness()
        for index in range(8): value.send("heartbeat",{"elapsed_ms":index},release=False)
        with self.assertRaisesRegex(ContractError,"BACKPRESSURE"): value.send("heartbeat",{"elapsed_ms":9},release=False)
        value.session.acknowledge(min(value.session.inflight))
        value.send("heartbeat",{"elapsed_ms":10})

    def test_object_transfer_verifies_bytes_and_app_assigns_ids(self):
        value=Harness(); grant=value.transfer()
        material=value.session.objects[grant["handle"]]
        validate("ObjectId",material["id"])
        self.assertEqual(material["sha256"],hashlib.sha256(b"synthetic descriptor").hexdigest())

    def test_object_offer_cannot_choose_path_or_storage_id(self):
        for key,bad in (("path","/host/private"),("object_id",id_("obj")),("handle",id_("handle"))):
            value=Harness()
            payload={"candidate_id":"obj1","byte_length":1,"sha256":"0"*64,"representation":"parsed_message",key:bad}
            with self.subTest(key=key),self.assertRaises(ContractError): value.send("object_offer",payload)

    def test_invalid_hash_is_not_admitted(self):
        value=Harness(); grant=value.send("object_offer",{"candidate_id":"bad","byte_length":3,"sha256":"0"*64,"representation":"parsed_message"})
        payload={"handle":grant["handle"],"stream_id":grant["stream_id"]}
        value.send("object_begin",payload)
        value.session.acknowledge(value.session.accept_binary(binary_frame(value.session,grant["stream_id"],0,b"abc")))
        with self.assertRaisesRegex(ContractError,"OBJECT_DIGEST"): value.send("object_end",payload)
        self.assertEqual(value.session.objects,{})

    def test_short_and_swapped_objects(self):
        value=Harness(); grants=[]
        for name,raw in (("a",b"abc"),("b",b"def")):
            grants.append(value.send("object_offer",{"candidate_id":name,"byte_length":3,"sha256":hashlib.sha256(raw).hexdigest(),"representation":"parsed_message"}))
        payload={"handle":grants[0]["handle"],"stream_id":grants[0]["stream_id"]}
        value.send("object_begin",payload)
        with self.assertRaisesRegex(ContractError,"OBJECT_LENGTH"): value.send("object_end",payload)
        value.session.acknowledge(value.session.accept_binary(binary_frame(value.session,grants[0]["stream_id"],0,b"def")))
        with self.assertRaisesRegex(ContractError,"OBJECT_DIGEST"): value.send("object_end",payload)

    def test_binary_tamper_offset_and_overflow(self):
        value=Harness(); grant=value.send("object_offer",{"candidate_id":"a","byte_length":3,"sha256":hashlib.sha256(b"abc").hexdigest(),"representation":"parsed_message"})
        payload={"handle":grant["handle"],"stream_id":grant["stream_id"]}; value.send("object_begin",payload)
        frame=binary_frame(value.session,grant["stream_id"],0,b"abc")
        with self.assertRaisesRegex(ContractError,"AUTHENTICATION"): value.session.accept_binary(frame[:-1]+bytes([frame[-1]^1]))
        with self.assertRaisesRegex(ContractError,"STREAM_OFFSET"): value.session.accept_binary(binary_frame(value.session,grant["stream_id"],1,b"a"))
        with self.assertRaisesRegex(ContractError,"OBJECT_LENGTH"): value.session.accept_binary(binary_frame(value.session,grant["stream_id"],0,b"abcd"))
        with self.assertRaises(ContractError): binary_frame(value.session,grant["stream_id"],0,b"x"*(LIMITS["binary_chunk_bytes"]+1))

    def test_output_and_object_count_limits_before_allocation(self):
        manifest=fixture("manifest"); manifest["resource_limits"]["derived_bytes"]=4; manifest["resource_limits"]["object_count"]=1
        value=Harness(manifest=manifest)
        with self.assertRaisesRegex(ContractError,"OUTPUT_LIMIT"):
            value.send("object_offer",{"candidate_id":"large","byte_length":5,"sha256":"0"*64,"representation":"parsed_message"})
        self.assertEqual(value.session.reserved,0)
        value.send("object_offer",{"candidate_id":"one","byte_length":1,"sha256":"0"*64,"representation":"parsed_message"})
        with self.assertRaisesRegex(ContractError,"OBJECT_COUNT"):
            value.send("object_offer",{"candidate_id":"two","byte_length":1,"sha256":"0"*64,"representation":"parsed_message"})

    def test_evidence_object_provenance_and_trust(self):
        value=Harness(); grant=value.transfer()
        observation={"kind":"evidence","value":{"candidate_id":"parsed","parent_candidates":["input"],"handle":grant["handle"],
            "representation":"parsed_message","transformation":{"name":"parse_message","version":"1.0.0",
                "analyzer":{"id":"fixture.static","version":"1.0.0"},"source_locator":{"type":"message"},"limitations":[]}}}
        reply=value.send("observation",observation)
        self.assertEqual(reply["admitted"]["trust"],"analyzer_reported")
        bad=copy.deepcopy(observation); bad["value"]["candidate_id"]="unknownparent"; bad["value"]["parent_candidates"]=["missing"]
        with self.assertRaisesRegex(ContractError,"UNKNOWN_PARENT"): value.send("observation",bad)
        bad=copy.deepcopy(observation); bad["value"]["candidate_id"]="badtransform"; bad["value"]["transformation"]["name"]="decode_qr"
        with self.assertRaisesRegex(ContractError,"TRANSFORMATION_PAIR"): value.send("observation",bad)

    def test_worker_locator_uses_only_scoped_handles(self):
        value=Harness(); grant=value.transfer()
        observation={"kind":"evidence","value":{"candidate_id":"parsed","parent_candidates":["input"],"handle":grant["handle"],
            "representation":"parsed_message","transformation":{"name":"parse_message","version":"1.0.0",
                "analyzer":{"id":"fixture.static","version":"1.0.0"},"source_locator":{"type":"original_bytes",
                "representation_handle":id_("handle",999),"start":0,"end":1},"limitations":[]}}}
        with self.assertRaisesRegex(ContractError,"LOCATOR_REPRESENTATION"): value.send("observation",observation)
        observation["value"]["transformation"]["source_locator"]["representation_handle"]=value.session.input_handle
        value.send("observation",observation)

    def test_forged_authority_rejected_false_claim_remains_unverified(self):
        value=Harness()
        with self.assertRaises(ContractError): value.send("observation",finding(trust="application_verified_bytes"))
        with self.assertRaisesRegex(ContractError,"UNKNOWN_RULE"): value.send("observation",finding(rule_id="unknown.admin"))
        reply=value.send("observation",finding(statement="Fixture falsely claims account compromise is certain."))
        self.assertFalse(reply["admitted"]["interpretation_verified"])
        self.assertEqual(reply["admitted"]["trust"],"analyzer_reported")

    def test_unknown_analyzer_and_invented_coverage(self):
        value=Harness()
        with self.assertRaisesRegex(ContractError,"UNKNOWN_ANALYZER"): value.send("observation",finding(analyzer={"id":"invented","version":"1.0.0"}))
        bad={"kind":"coverage","value":{"target_candidate":"invented","analyzer":{"id":"fixture.static","version":"1.0.0"},
            "outcome":"completed","reason_code":"fixture","limits":[],"diagnostic_id":None}}
        with self.assertRaisesRegex(ContractError,"INVENTED_COVERAGE"): value.send("observation",bad)

    def test_terminal_counts_and_missing_coverage(self):
        value=Harness()
        with self.assertRaisesRegex(ContractError,"MISSING_COVERAGE"): value.session.admit(sign(value.terminal(),value.key))
        value.coverage()
        terminal=value.terminal(); terminal["payload"]["finding_count"]=99
        with self.assertRaisesRegex(ContractError,"TERMINAL_COUNTS"): value.session.admit(sign(terminal,value.key))

    def test_commit_only_after_accepted_terminal_and_exact_replay(self):
        value=Harness()
        with self.assertRaisesRegex(ContractError,"COMMIT_STATE"): value.session.record_durable_commit(id_("snap"),"a"*64)
        value.coverage(); message=sign(value.terminal(),value.key)
        accepted=value.session.admit(message); self.assertEqual(accepted["stage"],"accepted")
        self.assertIsNone(value.session.commit_outcome)
        committed=value.session.record_durable_commit(id_("snap"),"a"*64)
        self.assertEqual(value.session.admit(message),committed)
        altered=copy.deepcopy(message); altered["payload"]["reason"]="failed"
        with self.assertRaisesRegex(ContractError,"TERMINAL_REPLAY_CONFLICT"): value.session.admit(sign(altered,value.key))
        value.now=16
        with self.assertRaisesRegex(ContractError,"REPLAY_EXPIRED"): value.session.admit(message)

    def test_commit_replay_after_lease_expiry_does_not_admit_new_work(self):
        value=Harness(); value.coverage(); message=sign(value.terminal(),value.key)
        value.session.admit(message); committed=value.session.record_durable_commit(id_("snap"),"a"*64)
        value.session.deadline=1; value.now=2
        self.assertEqual(value.session.admit(message),committed)
        with self.assertRaises(ContractError): value.send("progress",{"phase":"late","completed_targets":1})

    def test_cancel_discards_incomplete_streams_retains_admitted_claims(self):
        value=Harness(); value.send("observation",finding())
        value.send("object_offer",{"candidate_id":"unfinished","byte_length":3,"sha256":"0"*64,"representation":"parsed_message"})
        value.session.cancel(); self.assertEqual(value.session.streams,{})
        with self.assertRaisesRegex(ContractError,"LEASE_REVOKED"): value.send("observation",finding(candidate_id="late"))
        message=sign(value.terminal("cancelled"),value.key)
        value.session.admit(message)
        self.assertEqual(len(value.session.findings),1)

    def test_shutdown_not_authorized_before_commit(self):
        value=Harness()
        with self.assertRaises(ContractError): value.send("shutdown_ack",{"reason":"committed"})

    def test_shutdown_ack_after_commit(self):
        value=Harness(); value.coverage(); value.session.admit(sign(value.terminal(),value.key))
        value.session.record_durable_commit(id_("snap"),"a"*64)
        value.send("shutdown_ack",{"reason":"committed"})
        self.assertEqual(value.session.phase,"closed")

    def test_cancel_wins_before_durable_commit(self):
        value=Harness(); value.coverage(); terminal=sign(value.terminal(),value.key)
        value.session.admit(terminal); value.session.cancel()
        with self.assertRaises(ContractError): value.session.record_durable_commit(id_("snap"),"a"*64)
        with self.assertRaises(ContractError): value.session.admit(terminal)
        value.session.admit(sign(value.terminal("cancelled"),value.key))
        value.session.record_durable_commit(id_("snap"),"b"*64)
        with self.assertRaises(ContractError): value.session.cancel()

    def test_input_receipt_cannot_swap_handle_or_hash(self):
        value=Harness()
        value.session.phase="assigned"
        payload={"handle":value.session.input_handle,"stream_id":value.session.input_stream_id,
            "byte_length":value.session.input_manifest["byte_length"],"sha256":"f"*64}
        with self.assertRaisesRegex(ContractError,"INPUT_INTEGRITY"): value.send("input_received",payload)
        with self.assertRaisesRegex(ContractError,"INPUT_NOT_RECEIVED"): value.send("observation",finding())

    def test_message_ids_and_lifetime_control_budget(self):
        value=Harness()
        with self.assertRaisesRegex(ContractError,"DUPLICATE_MESSAGE_ID"):
            value.send("heartbeat",{"elapsed_ms":0},message_id=id_("msg",1))
        value.session.sequence=LIMITS["control_messages"]
        with self.assertRaisesRegex(ContractError,"CONTROL_MESSAGE_LIMIT"): value.send("heartbeat",{"elapsed_ms":0})

    def test_metadata_counts_toward_cumulative_output(self):
        value=Harness(); value.session.output_metadata_bytes=LIMITS["cumulative_output_bytes"]-1
        with self.assertRaisesRegex(ContractError,"OUTPUT_LIMIT"): value.send("progress",{"phase":"fixture","completed_targets":0})
