"""Real restart/reanalysis and maximum-input qualification; preserves old state."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import time

from phishkeen import docker, record
from phishkeen_app.config import POLICY, PROFILE
from phishkeen_contracts.validation import require, validate_report
from qualify_faults import Driver
from qualify_runtime import api, ORIGIN

REPORT = None
PROGRESS = {}


def checked_report(driver, run):
    report = api(driver.client, "GET", "/api/v1/runs/" + run["id"] + "/report")
    validate_report(report)
    require(len(report["coverage"]) == len(report["coverage_plan"]) == 5, "COVERAGE_ACCOUNTING")
    return report


def main():
    global REPORT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    require(not args.report.exists(), "REPORT_EXISTS")
    REPORT = args.report
    driver = Driver()
    driver.pair()
    image = record()["image"]
    settings = api(driver.client, "GET", "/api/v1/settings")
    duration = settings["preserved_evidence_retention_days"]
    if duration is None:
        api(driver.client, "PATCH", "/api/v1/settings", {"schema_version": "1.0.0", "expected_revision": settings["revision"], "preserved_evidence_retention_days": 1})
    try:
        raw = b"From: fixture@example.test\r\nSubject: Synthetic repeated reanalysis\r\n\r\nMeeting notes: https://example.test/notes\r\n"
        inv = api(driver.client, "POST", "/api/v1/investigations", {"schema_version": "1.0.0", "input_kind": "eml", "profile_id": PROFILE, "preserve_evidence": True})
        queued = api(driver.client, "PUT", "/api/v1/investigations/" + inv["id"] + "/input", raw, raw=True)
        first = driver.wait(queued["id"], {"completed"})
        frozen = checked_report(driver, first)
        api(driver.client, "POST", "/api/v1/runs/" + first["id"] + "/save", {"schema_version": "1.0.0", "save_report": True})
        cycles = []
        for index in range(3):
            started = time.monotonic()
            driver.restart()
            require(record()["image"] == image, "IMAGE_CHANGED")
            require(checked_report(driver, first)["snapshot_sha256"] == frozen["snapshot_sha256"], "HISTORICAL_SNAPSHOT_CHANGED")
            queued = api(driver.client, "POST", "/api/v1/investigations/" + inv["id"] + "/reanalyze", {"schema_version": "1.0.0", "profile_id": PROFILE})
            finished = driver.wait(queued["id"], {"completed"})
            report = checked_report(driver, finished)
            require(report["assessment"]["concern"] == "none_detected", "REANALYSIS_CONCERN")
            require(report["graph"]["objects"][0]["sha256"] == hashlib.sha256(raw).hexdigest(), "REANALYSIS_INPUT_IDENTITY")
            require(checked_report(driver, first)["snapshot_sha256"] == frozen["snapshot_sha256"], "REANALYSIS_MUTATED_SNAPSHOT")
            cycles.append({"cycle": index + 1, "run_id": finished["id"], "snapshot_sha256": report["snapshot_sha256"], "seconds": round(time.monotonic() - started, 3)})
            PROGRESS["restart_reanalysis_cycles"] = cycles
            print("Verified restart/reanalysis cycle " + str(index + 1), flush=True)
        header = b"From: fixture@example.test\r\nSubject: Synthetic maximum input\r\n\r\n"
        maximum = header + b"x" * (POLICY.raw_input_bytes - len(header))
        inv = driver.create()
        queued = api(driver.client, "PUT", "/api/v1/investigations/" + inv["id"] + "/input", maximum, raw=True)
        partial = driver.wait(queued["id"], {"partial"}, seconds=60)
        report = checked_report(driver, partial)
        require(report["graph"]["objects"][0]["byte_length"] == POLICY.raw_input_bytes
                and report["graph"]["objects"][0]["sha256"] == hashlib.sha256(maximum).hexdigest(), "MAXIMUM_INPUT_IDENTITY")
        require(report["assessment"]["concern"] == "undetermined", "MAXIMUM_INPUT_ASSESSMENT")
        require(any(c["reason_code"] == "encoded_part_limit" or (c["outcome"] == "limit_exceeded"
                    and any(l["name"] == "analysis_ms" and l["maximum"] == 15000 for l in c["limits"])) for c in report["coverage"]), "MAXIMUM_INPUT_LIMIT_REASON")
        require(sum(o["byte_length"] for o in report["graph"]["objects"][1:]) <= POLICY.retained_bytes, "DERIVED_BYTES_LIMIT")
        PROGRESS["maximum_input_truthful_partial"] = True
        print("Verified exact maximum-size input with explicit partial coverage", flush=True)
        # Send only headers: oversize must be rejected before waiting for bytes.
        inv = driver.create()
        request = ("PUT /api/v1/investigations/" + inv["id"] + "/input HTTP/1.1\r\nHost: 127.0.0.1:18766\r\nOrigin: " + ORIGIN
            + "\r\nContent-Type: application/octet-stream\r\nContent-Length: " + str(POLICY.raw_input_bytes + 1)
            + "\r\nX-CSRF-Token: " + driver.client.headers["X-CSRF-Token"] + "\r\nCookie: pk_session="
            + driver.client.cookies.get("pk_session") + "\r\nConnection: close\r\n\r\n").encode()
        with socket.create_connection(("127.0.0.1", 18766), timeout=10) as sock:
            sock.sendall(request)
            response = bytearray()
            while b"\r\n\r\n" not in response and len(response) < 8192:
                block = sock.recv(1024)
                if not block:
                    break
                response.extend(block)
        require(response.startswith(b"HTTP/1.1 413 "), "OVERSIZED_HEADERS_NOT_REJECTED")
        require(api(driver.client, "GET", "/api/v1/runs/" + inv["current_run_id"])["started_at"] is None, "OVERSIZED_INPUT_DISPATCHED")
        driver.cancel(inv["current_run_id"])
        PROGRESS["oversized_headers_rejected_before_body"] = True
        deadline = time.monotonic() + 10
        while docker("ps", "-aq", "--filter", "label=phishkeen.instance=" + record()["instance"], "--filter", "label=phishkeen.role=worker"):
            require(time.monotonic() < deadline, "WORKER_CLEANUP")
            time.sleep(0.1)
        PROGRESS["worker_removed"] = True
    finally:
        current = api(driver.client, "GET", "/api/v1/settings")
        if current["preserved_evidence_retention_days"] != duration:
            api(driver.client, "PATCH", "/api/v1/settings", {"schema_version": "1.0.0", "expected_revision": current["revision"], "preserved_evidence_retention_days": duration})
        driver.client.close()
    output = {"all_passed": True, "fixture_only": True, "image": image, "checks": PROGRESS,
              "limits_unchanged": True, "original_settings_restored": True, "physical_power_loss_tested": False}
    with args.report.open("x") as stream:
        json.dump(output, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        code = getattr(error, "code", type(error).__name__)
        if REPORT is not None and not REPORT.exists():
            with REPORT.open("x") as stream:
                json.dump({"all_passed": False, "fixture_only": True, "checks": PROGRESS, "error": code}, stream, indent=2)
                stream.write("\n")
        print(code, flush=True)
        raise SystemExit(1) from None
