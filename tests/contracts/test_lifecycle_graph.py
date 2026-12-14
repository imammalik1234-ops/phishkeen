import copy
import hashlib
import unittest
from phishkeen_contracts.lifecycle import TERMINAL, TRANSITIONS, OBJECT_TRANSITIONS, transition, object_transition
from phishkeen_contracts.validation import ContractError, validate_graph, validate_report, validate_human_report, verify_object, validate, digest
from phishkeen_contracts.persistence import SnapshotLedger, validate_backup_bytes
from support import fixture, id_, seal


class LifecycleTests(unittest.TestCase):
    def test_every_declared_transition_and_invalid_event(self):
        events = {event for edges in TRANSITIONS.values() for event in edges}
        for state, edges in TRANSITIONS.items():
            for event in events:
                with self.subTest(state=state, event=event):
                    if event in edges: self.assertEqual(transition(state,event,actor="application"),edges[event])
                    else:
                        with self.assertRaises(ContractError): transition(state,event,actor="application")

    def test_worker_cannot_own_state(self):
        with self.assertRaisesRegex(ContractError,"STATE_AUTHORITY"): transition("running","worker_terminal",actor="worker")

    def test_terminal_immutable_and_restart(self):
        for state in TERMINAL:
            self.assertEqual(transition(state,"application_restart",actor="application"),state)
            with self.assertRaises(ContractError): transition(state,"cancel_requested",actor="application")
        for state in TRANSITIONS:
            self.assertEqual(transition(state,"application_restart",actor="application"), "awaiting_input" if state=="awaiting_input" else "interrupted")

    def test_cancel_completion_serialized_winner(self):
        self.assertEqual(transition("finalizing","commit_completed",actor="application"),"completed")
        cancelled = transition("finalizing","cancel_requested",actor="application")
        with self.assertRaises(ContractError): transition(cancelled,"commit_completed",actor="application")
        self.assertEqual(transition(cancelled,"cancel_confirmed",actor="application"),"cancelled")

    def test_object_state_table_and_restore_guard(self):
        for source, targets in OBJECT_TRANSITIONS.items():
            for target in targets: self.assertEqual(object_transition(source,target,independently_verified=True),target)
        with self.assertRaises(ContractError): object_transition("deleted","available",independently_verified=True)
        with self.assertRaises(ContractError): object_transition("corrupt","available")


class GraphTests(unittest.TestCase):
    def test_valid_graph_and_actual_bytes(self):
        raw = {key:bytes.fromhex(value) for key,value in fixture("object-bytes-hex").items()}
        self.assertEqual(len(validate_graph(fixture("graph"),raw)),10)

    def test_unknown_parent_and_missing_object(self):
        for mutate in (lambda g:g["evidence"][1]["parent_ids"].__setitem__(0,id_("ev",999)),
                       lambda g:g["objects"].pop(0)):
            value=fixture("graph"); mutate(value)
            with self.assertRaises(ContractError): validate_graph(value)

    def test_self_reference(self):
        value=fixture("graph"); value["evidence"][1]["parent_ids"]=[value["evidence"][1]["id"]]
        with self.assertRaisesRegex(ContractError,"SELF_REFERENCE"): validate_graph(value)

    def test_valid_type_cycle_rejected(self):
        value=fixture("graph")
        node=copy.deepcopy(value["evidence"][2]); material=copy.deepcopy(value["objects"][2])
        node.update(id=id_("ev",99),object_id=id_("obj",99),parent_ids=[value["evidence"][2]["id"]])
        material["id"]=node["object_id"]; value["objects"].append(material); value["evidence"].append(node)
        value["evidence"][2]["parent_ids"].append(node["id"])
        for parent,child in ((value["evidence"][2],node),(node,value["evidence"][2])):
            edge=copy.deepcopy(value["edges"][1]); edge.update(parent_id=parent["id"],child_id=child["id"],child_sha256=child["sha256"])
            value["edges"].append(edge)
        with self.assertRaisesRegex(ContractError,"CYCLE"): validate_graph(value)

    def test_duplicate_ids(self):
        value=fixture("graph"); node=copy.deepcopy(value["evidence"][1]); node["limitations"].append("different")
        value["evidence"].append(node)
        with self.assertRaisesRegex(ContractError,"DUPLICATE_ID"): validate_graph(value)

    def test_invalid_transformation_and_representation(self):
        for mutate in (lambda g:g["edges"][0]["transformation"].update(name="execute"),
                       lambda g:g["edges"][0]["transformation"].update(name="decode_qr"),
                       lambda g:g["evidence"][1].update(representation="raw_eml")):
            value=fixture("graph"); mutate(value)
            with self.assertRaises(ContractError): validate_graph(value)

    def test_cross_investigation_and_cross_run(self):
        for key,prefix in (("investigation_id","inv"),("run_id","run")):
            value=fixture("graph"); value["evidence"][2][key]=id_(prefix,2)
            with self.assertRaisesRegex(ContractError,"CROSS_SCOPE"): validate_graph(value)

    def test_locator_original_and_character_ranges(self):
        value=fixture("graph"); parent=value["objects"][0]
        value["edges"][0]["transformation"]["source_locator"]={"type":"original_bytes","representation_id":parent["id"],"start":0,"end":parent["byte_length"]}
        validate_graph(value)
        value["edges"][0]["transformation"]["source_locator"]["end"]+=1
        with self.assertRaisesRegex(ContractError,"LOCATOR_RANGE"): validate_graph(value)
        value=fixture("graph"); parent=value["objects"][4]
        value["edges"][4]["transformation"]["source_locator"]={"type":"derived_text","representation_id":parent["id"],"start":0,"end":1,"decoder_version":"1.0.0"}
        validate_graph(value)
        value["edges"][4]["transformation"]["source_locator"]["representation_id"]=id_("obj",999)
        with self.assertRaises(ContractError): validate_graph(value)

    def test_hash_length_and_swapped_objects(self):
        material=fixture("graph")["objects"][0]
        raw=bytes.fromhex(fixture("object-bytes-hex")[material["id"]])
        verify_object(material,raw)
        for bad in (raw+b"x",b"x"*len(raw)):
            with self.assertRaises(ContractError): verify_object(material,bad)
        objects={key:bytes.fromhex(value) for key,value in fixture("object-bytes-hex").items()}
        keys=list(objects); objects[keys[0]],objects[keys[1]]=objects[keys[1]],objects[keys[0]]
        with self.assertRaises(ContractError): validate_graph(fixture("graph"),objects)

    def test_hash_does_not_upgrade_trust(self):
        value=fixture("graph"); value["evidence"][1]["trust"]="application_verified_bytes"
        with self.assertRaisesRegex(ContractError,"UNVERIFIED_SEMANTICS"): validate_graph(value)


class ReportTests(unittest.TestCase):
    def test_human_report_source_and_section_bindings(self):
        view=fixture("human-report"); validate_human_report(view,fixture("report"))
        view["snapshot_id"]=id_("snap",2)
        with self.assertRaises(ContractError): validate_human_report(view,fixture("report"))
        view=fixture("human-report"); view["sections"][0]["evidence_ids"].append(id_("ev",2))
        with self.assertRaises(ContractError): validate_human_report(view,fixture("report"))
    def test_completed_partial_interrupted_examples(self):
        for name in ("report","partial-report","interrupted-report"): validate_report(fixture(name))

    def test_all_coverage_outcomes(self):
        for outcome in ("completed","partial","unsupported","encrypted","failed","skipped","limit_exceeded"):
            report=fixture("report"); item=report["coverage"][0]; item["outcome"]=outcome
            if outcome=="failed": item["diagnostic_id"]=id_("diag")
            if outcome=="limit_exceeded": item["limits"]=[{"name":"pixels","maximum":10,"observed":11,"unit":"pixels"}]
            if outcome!="completed": report["run_state"]="partial"; report["assessment"]["completeness"]="partial"
            validate_report(seal(report))

    def test_unknown_finding_reference_and_invented_coverage(self):
        for mutate in (lambda r:r["findings"][0].update(evidence_ids=[id_("ev",999)]),
                       lambda r:r["coverage"][0].update(target_id=id_("ev",999)),
                       lambda r:r["coverage"].pop()):
            value=fixture("report"); mutate(value)
            with self.assertRaises(ContractError): validate_report(seal(value))

    def test_false_completeness_and_probability_fields(self):
        value=fixture("partial-report"); value["assessment"]["completeness"]="complete"
        with self.assertRaises(ContractError): validate_report(seal(value))
        value=fixture("report"); value["assessment"]["probability"]=90
        with self.assertRaises(ContractError): validate_report(seal(value))

    def test_report_trust_sections_and_safety_notice(self):
        value=fixture("report"); value["sections"]["observed_facts"].append(value["graph"]["evidence"][1]["id"])
        with self.assertRaisesRegex(ContractError,"REPORT_TRUST"): validate_report(seal(value))
        value=fixture("report"); value["safety_notice"]="This email is safe."
        with self.assertRaises(ContractError): validate_report(seal(value))

    def test_snapshot_mutation_and_reanalysis(self):
        ledger=SnapshotLedger(); original=fixture("report"); frozen=ledger.add(original)
        self.assertEqual(ledger.add(original),frozen)
        original["assessment"]["rationale"]="changed"
        with self.assertRaises(ContractError): ledger.add(original)
        seal(original)
        with self.assertRaisesRegex(ContractError,"IMMUTABLE_SNAPSHOT"): ledger.add(original)
        new=fixture("report"); new["run_id"]=id_("run",2); new["graph"]["run_id"]=new["run_id"]
        for item in new["graph"]["objects"]+new["graph"]["evidence"]+new["findings"]: item["run_id"]=new["run_id"]
        new["id"]=id_("snap",2); ledger.add(seal(new))
        self.assertEqual(ledger.add(fixture("report")),frozen)

    def test_backup_validation_not_a_restore_engine(self):
        material=fixture("graph")["objects"][0]; material["retention"]="preserved_original"
        raw=bytes.fromhex(fixture("object-bytes-hex")[material["id"]]); database=b"synthetic database byte fixture"
        manifest={"schema_version":"1.0.0","created_at":"2026-11-29T00:00:00Z","database_sha256":hashlib.sha256(database).hexdigest(),
                  "database_schema_version":"1.0.0","objects":[material],"encrypted_destination":True,"automatic_external_backup":False}
        manifest["manifest_sha256"]=digest(manifest)
        self.assertTrue(validate_backup_bytes(manifest,database,{material["id"]:raw}))
        with self.assertRaises(ContractError): validate_backup_bytes(manifest,database,{})
        with self.assertRaises(ContractError): validate_backup_bytes(manifest,b"corrupt",{material["id"]:raw})
