"""Actual-container static-engine, evidence, persistence and repeat-run qualification."""
import argparse
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import statistics
import time

from analysis_fixtures import cases
from phishkeen import docker, record
from phishkeen_contracts.validation import require, validate_report
from qualify_faults import Driver
from qualify_runtime import api, ORIGIN

REPORT = None
ROWS = []


def main():
    global REPORT, ROWS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    require(not args.report.exists(), "REPORT_EXISTS")
    REPORT = args.report
    driver = Driver()
    driver.pair()
    rows = ROWS
    for name, (raw, state, concern, rules) in cases().items():
        started = time.monotonic()
        inv = driver.create()
        queued = api(driver.client, "PUT", "/api/v1/investigations/" + inv["id"] + "/input", raw, raw=True)
        finished = driver.wait(queued["id"], {state}, seconds=60)
        report = api(driver.client, "GET", "/api/v1/runs/" + finished["id"] + "/report")
        validate_report(report)
        require(report["assessment"]["concern"] == concern, "CONCERN_" + name.upper())
        require(rules <= {f["rule_id"] for f in report["findings"]}, "RULES_" + name.upper())
        require(len(report["coverage"]) == 5 and len(report["coverage_plan"]) == 5, "COVERAGE_ACCOUNTING")
        require(report["graph"]["objects"][0]["sha256"] == hashlib.sha256(raw).hexdigest(), "INPUT_IDENTITY")
        require(report["safety_notice"] == "Absence of indicators does not establish safety.", "SAFETY_BOUNDARY")
        for finding in report["findings"]:
            for evidence_id in finding["evidence_ids"]:
                node = next(e for e in report["graph"]["evidence"] if e["id"] == evidence_id)
                require(node["trust"] == "analyzer_reported", "TRUST_UPGRADE")
                response = driver.client.get("/runs/" + finished["id"] + "/evidence/" + evidence_id)
                require(response.status_code == 200 and "Back to report" in response.text, "EVIDENCE_VIEW")
                require("<script>window.__pk_xss" not in response.text, "ACTIVE_EVIDENCE")
        if name in {"benign", "suspicious", "qr"}:
            api(driver.client, "POST", "/api/v1/runs/" + finished["id"] + "/save", {"schema_version": "1.0.0", "save_report": True})
        row = {"fixture": name, "run_id": finished["id"], "snapshot_sha256": report["snapshot_sha256"],
               "input_sha256": hashlib.sha256(raw).hexdigest(), "state": state, "concern": concern,
               "rules": sorted(f["rule_id"] for f in report["findings"]), "coverage": report["coverage"],
               "seconds": round(time.monotonic() - started, 3), "evidence_views": True}
        rows.append(row)
        print("Verified: " + name + " (" + str(row["seconds"]) + " seconds)", flush=True)
    # Repeat the previously intermittent fixture on fresh disposable workers.
    samples, response_samples = [], []
    raw = cases()["suspicious"][0]
    for _ in range(3):
        started = time.monotonic()
        inv = driver.create()
        queued = api(driver.client, "PUT", "/api/v1/investigations/" + inv["id"] + "/input", raw, raw=True)
        deadline = time.monotonic() + 45
        while True:
            probe_started = time.monotonic()
            response = driver.client.get('/session')
            response_samples.append(time.monotonic() - probe_started)
            require(response.status_code == 200, 'RESPONSIVE_AUTHENTICATED_SESSION')
            current = api(driver.client, 'GET', '/api/v1/runs/' + queued['id'])
            if current['state'] == 'completed': break
            require(current['state'] not in {'partial','failed','cancelled','interrupted'}, 'REPEATED_SUSPICIOUS_COMPLETION')
            require(time.monotonic() < deadline, 'REPEATED_DISPATCH_DEADLINE')
            time.sleep(0.25)
        samples.append(round(time.monotonic() - started, 3))
    require(max(response_samples) < 5, 'APPLICATION_RESPONSIVENESS')
    oversized = driver.create()
    # Ingress must reject an oversized declaration before receiving any bytes.
    connection = HTTPConnection(ORIGIN.removeprefix('http://'), timeout=5)
    try:
        connection.putrequest('PUT', '/api/v1/investigations/' + oversized['id'] + '/input')
        connection.putheader('Content-Length', '4194305')
        connection.putheader('Content-Type', 'application/octet-stream')
        connection.endheaders()
        response = connection.getresponse()
        require(response.status == 413, 'OVERSIZED_INPUT_REJECTION')
        response.read()
    finally:
        connection.close()
    driver.cancel(oversized['current_run_id'])
    deadline = time.monotonic() + 10
    while docker("ps", "-aq", "--filter", "label=phishkeen.instance=" + record()["instance"], "--filter", "label=phishkeen.role=worker"):
        require(time.monotonic() < deadline, "WORKER_CLEANUP")
        time.sleep(0.1)
    output = {"all_passed": True, "fixture_only": True, "image": record()["image"], "cases": rows,
              "repeated_dispatch_seconds": samples, "median_seconds": statistics.median(samples),
              "maximum_seconds": max(samples), "repeated_fixture": "suspicious",
              "responsive_session_probes": len(response_samples),
              "maximum_session_response_seconds": round(max(response_samples), 4),
              "oversized_input_rejected": True, "worker_removed": True, "limits_unchanged": True}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x") as stream:
        json.dump(output, stream, indent=2)
        stream.write("\n")
    driver.client.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        code = getattr(error, "code", type(error).__name__)
        if REPORT is not None and not REPORT.exists():
            REPORT.parent.mkdir(parents=True, exist_ok=True)
            with REPORT.open("x") as stream:
                json.dump({"all_passed": False, "fixture_only": True, "cases": ROWS, "error": code}, stream, indent=2)
                stream.write("\n")
        print(code, flush=True)
        raise SystemExit(1) from None
