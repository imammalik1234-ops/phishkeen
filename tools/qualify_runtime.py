"""Explicit synthetic integration qualification against the local development installation."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import httpx
from phishkeen_contracts.validation import identifier, require, validate_report
from phishkeen_runtime.controller import Docker, Policy
from phishkeen import docker, get_pairing_code, inspect, record

ORIGIN = "http://127.0.0.1:18766"
FIXTURE = (b"From: fixture@example.test\r\nTo: analyst@example.test\r\n"
           b"Subject: inert <script>window.__pk_xss=1</script> fixture\r\n"
           b"Subject: repeated header\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=fixture\r\n\r\n"
           b"--fixture\r\nContent-Type: text/plain\r\n\r\nInert body.\r\n"
           b"--fixture\r\nContent-Type: text/html\r\n\r\n<img src=https://example.invalid/remote>\r\n--fixture--\r\n")

PROBE = r'''
import errno,json,os,socket
result={"uid":os.getuid(),"network":{}}
for name,family,kind in [("ipv4_tcp",socket.AF_INET,socket.SOCK_STREAM),("ipv4_udp",socket.AF_INET,socket.SOCK_DGRAM),("ipv6_tcp",socket.AF_INET6,socket.SOCK_STREAM),("ipv6_udp",socket.AF_INET6,socket.SOCK_DGRAM)]:
    try:
        value=socket.socket(family,kind);value.close();result["network"][name]="allowed"
    except OSError as error:result["network"][name]=error.errno
try:
    value=socket.socket(socket.AF_UNIX);value.close();result["unix_socket"]=True
except OSError:result["unix_socket"]=False
for line in open("/proc/self/status"):
    if line.startswith(("CapEff:","NoNewPrivs:","Seccomp:")):
        key,value=line.split(":",1);result[key]=value.strip()
result["docker_socket_present"]=any(os.path.exists(p) for p in ("/var/run/docker.sock","/run/docker.sock","/run/user/1000/docker.sock"))
result["state_present"]=os.path.exists("/state")
result["http_present"]=os.path.exists("/http")
result["control_present"]=os.path.exists("/control")
result["cgroups"]={name:open("/sys/fs/cgroup/"+name).read().strip() if os.path.exists("/sys/fs/cgroup/"+name) else "unavailable" for name in ("memory.max","memory.swap.max","pids.max","cpu.max","io.max")}
try:
    fd=os.open("/qualification-root-write",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd);os.unlink("/qualification-root-write");result["root_write"]="allowed"
except OSError as error:result["root_write"]=error.errno
print(json.dumps(result))
'''


def probe(container):
    command = subprocess.run(["docker","--context","rootless","exec","-i",container,"python","-B","-"],
        input=PROBE.encode(),capture_output=True,timeout=15)
    if command.returncode:
        # This fixed probe reads controls only; no mail or credential material.
        print(command.stderr.decode()[:2000],file=sys.stderr)
        raise RuntimeError("CONTROL_PROBE_FAILED")
    result = json.loads(command.stdout)
    require(all(value == 1 for value in result["network"].values()) and result["unix_socket"], "NO_IP_PROBE")
    require(result["CapEff"] == "0000000000000000" and result["NoNewPrivs"] == "1" and result["Seccomp"] == "2", "PROCESS_CONTROLS")
    require(not result["docker_socket_present"] and result["root_write"] == 30, "FILESYSTEM_CONTROLS")
    return result


def api(client, method, path, body=None, *, raw=False):
    headers = {"Origin": ORIGIN}
    if method != "GET": headers["X-CSRF-Token"] = client.headers["X-CSRF-Token"]
    if raw: headers["Content-Type"] = "application/octet-stream"
    response = client.request(method, path, headers=headers, content=body if raw else None, json=None if raw else body)
    require(response.is_success, "HTTP_" + str(response.status_code))
    return response.json()["data"]


def run(client, raw, *, concern="none_detected"):
    started = time.monotonic()
    inv = api(client, "POST", "/api/v1/investigations", {"schema_version":"1.0.0", "input_kind":"eml", "preserve_evidence":False, "profile_id":"static-threat-v1"})
    queued = api(client, "PUT", "/api/v1/investigations/"+inv["id"]+"/input", raw, raw=True)
    deadline = time.monotonic() + 40
    while True:
        value = api(client, "GET", "/api/v1/runs/"+queued["id"])
        if value["state"] in {"completed","partial","failed","cancelled","interrupted"}: break
        require(time.monotonic() < deadline, "WORKFLOW_DEADLINE")
        time.sleep(0.05)
    report = api(client, "GET", "/api/v1/runs/"+queued["id"]+"/report")
    validate_report(report)
    require(report["graph"]["objects"][0]["sha256"] == hashlib.sha256(raw).hexdigest(), "INPUT_IDENTITY")
    require(report["assessment"]["concern"] == concern and len(report["coverage"]) == 5, "ASSESSMENT_BOUNDARY")
    require(report["safety_notice"] == "Absence of indicators does not establish safety.", "SAFETY_BOUNDARY")
    return inv, value, report, round(time.monotonic()-started, 3)


def browser_workflow(client, code):
    from playwright.sync_api import sync_playwright
    external = []
    with sync_playwright() as playwright:
        try: browser = playwright.chromium.launch(headless=True, chromium_sandbox=True)
        except Exception as error:
            # Launch occurs before pairing; these diagnostics contain no session/code.
            print(str(error)[:4000],file=sys.stderr)
            raise
        context = browser.new_context(viewport={"width":1440,"height":1000})
        page = context.new_page()
        page.on("request",lambda request: external.append("external") if not request.url.startswith(ORIGIN + "/") else None)
        page.goto(ORIGIN + "/pair")
        page.get_by_label("Pairing code").fill(code)
        page.get_by_role("button",name="Connect browser").click()
        page.wait_for_url(ORIGIN+"/")
        page.locator("nav").get_by_role("link",name="New investigation").click()
        page.locator("#email-file").set_input_files({"name":"synthetic.eml","mimeType":"message/rfc822","buffer":FIXTURE})
        started=time.monotonic()
        page.get_by_role("button",name="Start investigation").click()
        page.wait_for_url(re.compile(r"/runs/run_[a-f0-9-]+/report$"),timeout=45000)
        seconds=round(time.monotonic()-started,3)
        page.get_by_role("button",name="Save report",exact=True).click()
        page.locator("#feedback").filter(has_text="Saved until").wait_for(timeout=10000)
        page.screenshot(path=str(ROOT/".runtime/browser-report.png"),full_page=True)
        page.get_by_role("link",name=re.compile(r"^mime_part · ")).first.click()
        require("<script>window.__pk_xss=1</script>" in page.locator("pre").last.text_content(),"BROWSER_INERT_TEXT")
        require(page.evaluate("typeof window.__pk_xss") == "undefined" and not external,"BROWSER_NO_ACTIVE_EMAIL")
        for cookie in context.cookies():
            if cookie["name"] == "pk_session":client.cookies.set(cookie["name"],cookie["value"],domain="127.0.0.1",path="/")
        result={"browser":browser.version,"pairing":True,"upload_to_saved_report":True,"email_inert":True,
                "external_requests":len(external),"seconds":seconds,"screenshot_local_only":True}
        browser.close()
        return result


def settled_cleanup(application, *, timeout=10, clock=time.monotonic, pause=time.sleep):
    """Worker removal precedes fallback report commit/reconcile; await both barriers.

    The expected count is still exactly zero. Residue or failed database integrity
    never becomes a pass; the convergence deadline is independently bounded.
    """
    start, probes, initial = clock(), 0, None
    while True:
        metadata = json.loads(docker("exec", application, "python", "-B", "-c",
            "import json,sqlite3; c=sqlite3.connect('file:/state/phishkeen.sqlite3?mode=ro',uri=True); print(json.dumps({'temporary_available':c.execute(\"SELECT count(*) FROM objects WHERE state='available' AND json_extract(manifest,'$.retention') IN ('temporary_input','temporary_result')\").fetchone()[0],'integrity':c.execute('PRAGMA integrity_check').fetchone()[0]}))"))
        probes += 1
        if initial is None: initial = metadata['temporary_available']
        elapsed = clock() - start
        require(metadata['integrity'] == 'ok' and elapsed <= timeout, 'DURABLE_CLEANUP')
        if metadata['temporary_available'] == 0:
            return metadata, {'first_probe_temporary_available': initial, 'probes': probes,
                              'settled_seconds': round(elapsed, 3), 'deadline_seconds': timeout}
        pause(0.1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--browser",action="store_true")
    parser.add_argument("--previous-report",type=Path)
    args = parser.parse_args()
    require(not args.report.exists(), "REPORT_EXISTS")
    value = record()
    application = inspect(value["application"])
    ingress = inspect(value["ingress"])
    require(application["HostConfig"]["NetworkMode"] == "none" and not application["HostConfig"]["PortBindings"], "APP_NETWORK")
    require(ingress["HostConfig"]["PortBindings"] == {"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"18766"}]}, "LOOPBACK_PUBLICATION")
    policy = Policy(value["image"], value["volumes"]["ipc"], str(ROOT/"poc/day1-architecture-validation/seccomp/no-ip.json"), value["instance"])
    runtime = Docker(policy)
    generation = identifier("generation")
    container = runtime.create(generation)
    waiting = None
    try:
        # Keep the private provisioning pipe open without sending any key/job.
        # This is a disposable control probe, never an analysis result.
        waiting = subprocess.Popen(["docker","--context","rootless","start","-ai",container],
            stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline = time.monotonic()+5
        while not inspect(container)["State"]["Running"]:
            require(time.monotonic()<deadline,"PROBE_WORKER_STARTUP");time.sleep(0.05)
        worker_controls = probe(container)
        require(not worker_controls["state_present"] and not worker_controls["http_present"] and not worker_controls["control_present"], "WORKER_MOUNT_BOUNDARY")
    finally:
        runtime.remove(container)
        if waiting is not None:
            waiting.stdin.close()
            waiting.wait(timeout=10)
    app_controls = probe(value["application"])
    code = get_pairing_code()["code"]
    with httpx.Client(base_url=ORIGIN, trust_env=False, timeout=60) as client:
        browser_result = None
        if args.browser:browser_result=browser_workflow(client,code)
        else:
            page = client.get("/pair")
            token = re.search(r'<meta name="csrf" content="([^"]+)"', page.text)[1]
            response = client.post("/pair", json={"code":code,"csrf":token}, headers={"Origin":ORIGIN})
            require(response.status_code == 200, "PAIRING")
        del code
        client.headers["X-CSRF-Token"] = client.get("/session").json()["csrf"]
        if args.previous_report:
            previous=json.loads(args.previous_report.read_text())
            old=api(client,"GET","/api/v1/runs/"+previous["run_id"]+"/report")
            require(old["snapshot_sha256"]==previous["snapshot_sha256"],"RESTART_SNAPSHOT_IDENTITY")
        inv, run_value, report, seconds = run(client, FIXTURE)
        require(report["run_state"] == "completed" and run_value["worker_generation"] is not None, "INTEGRATED_WORKFLOW")
        receipt = api(client,"POST","/api/v1/runs/"+run_value["id"]+"/save",{"schema_version":"1.0.0","save_report":True})
        inv2, run2, partial, partial_seconds = run(client, b"Content-Type: multipart/mixed; boundary=absent\r\n\r\ninert", concern="undetermined")
        require(partial["run_state"] == "partial", "PARTIAL_INSPECTION")
        deadline=time.monotonic()+10
        while docker("ps","-aq","--filter","label=phishkeen.instance="+value["instance"],"--filter","label=phishkeen.role=worker"):
            require(time.monotonic()<deadline,"WORKER_CLEANUP");time.sleep(0.1)
        # Read only counts/integrity metadata, never retained content or credentials.
        metadata, cleanup = settled_cleanup(value['application'])
        require(metadata["temporary_available"] == 0 and metadata["integrity"] == "ok", "DURABLE_CLEANUP")
        evidence = next(e for e in report["graph"]["evidence"] if e["representation"] == "mime_part")
        page = client.get("/runs/"+run_value["id"]+"/evidence/"+evidence["id"])
        require(page.status_code == 200 and "&lt;script&gt;" in page.text and "<script>window.__pk_xss" not in page.text, "INERT_CONTENT")
        output = {"image":value["image"],"python_host":sys.version,"app_controls":app_controls,"worker_controls":worker_controls,
            "loopback_publication":True,"complete_workflow_seconds":seconds,"partial_workflow_seconds":partial_seconds,
            "snapshot_sha256":report["snapshot_sha256"],"run_id":run_value["id"],"investigation_id":inv["id"],
            "save_receipt":receipt,"part_count":len(report["graph"]["evidence"])-2,"worker_removed":True,"temporary_input_removed":True,
            "sqlite_integrity":metadata["integrity"],"email_content_inert":True,"browser_automation":browser_result,
            "saved_report_after_restart":args.previous_report is not None,"cleanup_convergence":cleanup}
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open("x") as stream:json.dump(output,stream,indent=2);stream.write("\n")
    print(json.dumps({"passed":True,"complete_seconds":seconds,"partial_seconds":partial_seconds,"report":str(args.report)},indent=2))


if __name__ == "__main__":
    try: main()
    except Exception as error:
        code = getattr(error,"code",type(error).__name__)
        if type(error) is RuntimeError and str(error).startswith("DOCKER_OPERATION_FAILED:"): code = str(error)
        print(code,file=sys.stderr)
        raise SystemExit(1) from None
