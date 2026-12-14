import copy
import json
import unittest
from jsonschema import Draft202012Validator
from phishkeen_contracts.validation import (BUNDLE, ROUTES, ContractError, load_json, public_error, validate,
    validate_api_request, validate_api_response, validate_manifest, validate_run)
from support import fixture, id_


class SchemaTests(unittest.TestCase):
    def test_draft202012_meta_schema_and_local_refs(self):
        Draft202012Validator.check_schema(BUNDLE)
        def walk(value):
            if isinstance(value, dict):
                if "$ref" in value: self.assertTrue(value["$ref"].startswith("#/$defs/"))
                for child in value.values(): walk(child)
            elif isinstance(value, list):
                for child in value: walk(child)
        walk(BUNDLE)

    def test_unknown_fields_at_nested_levels(self):
        for value in ({"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": False, "profile_id": "mvp", "path": "../private"},
                      {"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": False}):
            with self.assertRaises(ContractError): validate("CreateRequest", value)

    def test_identifiers(self):
        for value in ("../secret", "inv_1", id_("run"), id_("inv").upper(), "inv_00000000-0000-1000-8000-000000000001"):
            with self.subTest(value=value), self.assertRaises(ContractError): validate("InvestigationId", value)
        validate("InvestigationId", id_("inv"))

    def test_utc_timestamps(self):
        for value in ("2026-02-30T00:00:00Z", "2026-01-01", "2026-01-01T00:00:00+08:00", "2026-01-01T25:00:00Z"):
            with self.subTest(value=value), self.assertRaises(ContractError): validate("Timestamp", value)
        validate("Timestamp", "2026-11-29T00:00:00.123Z")

    def test_duplicate_keys_nonintegers_and_unicode(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1.2}', b'{"x":"\\ud800"}', b'\xff', b'{'):
            with self.subTest(raw=raw), self.assertRaises(ContractError): load_json(raw)

    def test_depth_collections_and_payload_bounds(self):
        for raw in (b'['*18+b'0'+b']'*18, json.dumps(list(range(257))).encode(), b'"'+b'x'*8193+b'"'):
            with self.assertRaises(ContractError): load_json(raw, ipc=True)
        with self.assertRaises(ContractError): load_json(b'{}', maximum=1)

    def test_version_rejection(self):
        value = fixture("manifest"); value["schema_version"] = "1.1.0"
        with self.assertRaises(ContractError): validate("VersionManifest", value)

    def test_capability_requires_qualification_and_known_analyzer(self):
        validate_manifest(fixture("manifest"))
        for change in (lambda m: m["capabilities"][0].update(qualification_id=None),
                       lambda m: m.update(qualified_profiles=[]),
                       lambda m: m["capabilities"][0]["analyzer"].update(id="installed-only")):
            value = fixture("manifest"); change(value)
            with self.assertRaises(ContractError): validate_manifest(value)

    def test_run_time_and_assignment_invariants(self):
        value = fixture("run"); validate_run(value)
        value["state"] = "running"
        with self.assertRaises(ContractError): validate_run(value)
        value["started_at"] = value["created_at"]; value["worker_generation"] = id_("gen")
        validate_run(value)
        value.update(state="completed", ended_at="2025-01-01T00:00:00Z", assessment_id=id_("snap"))
        with self.assertRaises(ContractError): validate_run(value)


class APITests(unittest.TestCase):
    def request_for(self, schema):
        return {None: None, "raw_eml": None, "Empty": {},
            "CreateRequest": {"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": False, "profile_id": "synthetic-contract-only"},
            "ReanalyzeRequest": {"schema_version": "1.0.0", "profile_id": "synthetic-contract-only"},
            "SaveRequest": {"schema_version": "1.0.0", "save_report": True},
            "SettingsPatch": {"schema_version": "1.0.0", "expected_revision": 1, "saved_report_retention_days": 30}}[schema]

    def response_for(self, schema):
        settings = {"schema_version": "1.0.0", "revision": 1, "saved_report_retention_days": 30,
            "preserved_evidence_retention_days": None, "default_preserve_evidence": False, "external_enrichment": False}
        data = {"InvestigationResponse": fixture("investigation"), "RunResponse": fixture("run"),
            "ReportResponse": fixture("report"), "EvidenceResponse": fixture("graph")["evidence"][0],
            "CapabilitiesResponse": fixture("manifest"), "SettingsResponse": settings,
            "SaveResponse": {"snapshot_id": id_("snap"), "saved_at": "2026-11-29T00:00:00Z", "expires_at": "2026-12-29T00:00:00Z"},
            "DeleteResponse": {"deletion_id": id_("del"), "investigation_id": id_("inv"), "state": "pending_delete"},
            "HistoryResponse": {"items": [fixture("investigation")], "next_cursor": None}}[schema]
        return {"schema_version": "1.0.0", "diagnostic_id": id_("diag"), "data": data}

    def test_all_14_routes_valid_requests_and_responses(self):
        self.assertEqual(len(ROUTES["routes"]), 14)
        for route in ROUTES["routes"]:
            with self.subTest(method=route["method"], route=route["path"]):
                params = {name: id_({"RunId":"run", "InvestigationId":"inv", "EvidenceId":"ev"}[schema]) for name,schema in route["path_parameters"].items()}
                validate_api_request(route["method"], route["path"], params,
                    {"limit": 25, "cursor": None} if route["query"] else {}, self.request_for(route["request"]),
                    authorized=True, csrf=True, origin=True, content_type="application/octet-stream")
                response = self.response_for(route["response"])
                if "response_states" in route:
                    key = "state" if route["response"] == "RunResponse" else "status"
                    response["data"][key] = route["response_states"][0]
                validate_api_response(route["method"], route["path"], route["success_status"], response)

    def test_route_specific_success_state(self):
        with self.assertRaisesRegex(ContractError,"API_RESPONSE_STATE"):
            validate_api_response("PUT","/api/v1/investigations/{id}/input",202,self.response_for("RunResponse"))

    def test_unauthorized_before_identifier_disclosure(self):
        with self.assertRaisesRegex(ContractError, "UNAUTHORIZED"):
            validate_api_request("GET", "/api/v1/runs/{id}", {"id":"bad"}, {}, None, authorized=False, csrf=False, origin=False)

    def test_csrf_and_origin_required(self):
        for csrf, origin in ((False, True), (True, False)):
            with self.assertRaisesRegex(ContractError, "CSRF_FAILED"):
                validate_api_request("POST", "/api/v1/runs/{id}/cancel", {"id":id_("run")}, {}, {}, authorized=True, csrf=csrf, origin=origin)

    def test_invalid_path_query_and_input_kind(self):
        with self.assertRaisesRegex(ContractError, "INVALID_IDENTIFIER"):
            validate_api_request("GET", "/api/v1/runs/{id}", {"id":"../x"}, {}, None, authorized=True, csrf=True, origin=True)
        with self.assertRaises(ContractError): validate("PageQuery", {"limit":101, "cursor":None})
        body = self.request_for("CreateRequest"); body["input_kind"] = "pasted_text"
        with self.assertRaises(ContractError): validate("CreateRequest", body)

    def test_public_error_catalog_status_and_safe_factory(self):
        for code, status in ROUTES["error_status"].items():
            error = public_error(code)
            validate_api_response("GET", "/api/v1/runs/{id}", status, error)
            self.assertNotIn("Traceback", json.dumps(error))
        with self.assertRaisesRegex(ContractError, "ERROR_STATUS"):
            validate_api_response("GET", "/api/v1/runs/{id}", 500, public_error("NOT_FOUND"))

    def test_invalid_response_unknown_field(self):
        response = self.response_for("RunResponse"); response["data"]["path"] = "/etc/private"
        with self.assertRaises(ContractError): validate_api_response("GET", "/api/v1/runs/{id}", 200, response)

    def test_settings_cannot_enable_enrichment_or_implicit_preservation(self):
        value = self.response_for("SettingsResponse")["data"]
        for key in ("external_enrichment", "default_preserve_evidence"):
            changed = copy.deepcopy(value); changed[key] = True
            with self.assertRaises(ContractError): validate("Settings", changed)
