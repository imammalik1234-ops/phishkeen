"""Explicit fault injection into synthetic local development investigations only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import time

import httpx
from phishkeen import LOCAL, ROOT, SECCOMP, docker, inspect, record, start, start_controller, stop
from phishkeen_contracts.validation import identifier, require
from phishkeen_runtime.controller import Docker, Policy
from qualify_runtime import FIXTURE, ORIGIN, api

PROGRESS={}
REPORT=None


class Checks(dict):
    def __setitem__(self,key,value):
        super().__setitem__(key,value)
        PROGRESS[key]=value
        print("Verified: "+key,flush=True)
    def update(self,**values):
        for key,value in values.items():self[key]=value


class Driver:
    def __init__(self):
        self.value=record()
        self.client=httpx.Client(base_url=ORIGIN,trust_env=False,timeout=60)
        self.client.headers["Origin"]=ORIGIN

    def pair(self):
        self.value=record()
        code=docker("exec",self.value["application"],"cat","/state/pairing.code")
        page=self.client.get("/pair")
        token=re.search(r'<meta name="csrf" content="([^"]+)"',page.text)[1]
        response=self.client.post("/pair",json={"code":code,"csrf":token})
        require(response.status_code==200,"FAULT_PAIRING")
        self.client.headers["X-CSRF-Token"]=self.client.get("/session").json()["csrf"]

    def create(self):
        return api(self.client,"POST","/api/v1/investigations",{"schema_version":"1.0.0","input_kind":"eml","preserve_evidence":False,"profile_id":"static-mime-v1"})

    def queue(self,inv):
        return api(self.client,"PUT","/api/v1/investigations/"+inv["id"]+"/input",FIXTURE,raw=True)

    def wait(self,run_id,states,seconds=45):
        deadline=time.monotonic()+seconds
        while True:
            value=api(self.client,"GET","/api/v1/runs/"+run_id)
            if value["state"] in states:return value
            require(value["state"] not in {"completed","partial","failed","cancelled","interrupted"},"UNEXPECTED_TERMINAL_"+value["state"].upper())
            require(time.monotonic()<deadline,"FAULT_DEADLINE")
            time.sleep(0.05)

    def worker(self,run):return "pk-worker-"+run["worker_generation"][4:]

    def cancel(self,run_id):return api(self.client,"POST","/api/v1/runs/"+run_id+"/cancel",{})

    def restart(self):
        stop(self.value)
        start((LOCAL/"image.id").read_text().strip())
        self.value=record()
        require(self.client.get("/api/v1/capabilities").status_code==401,"RESTART_SESSION_INVALIDATION")
        self.client.cookies.clear()
        self.pair()


def main():
    global REPORT
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--start",action="store_true")
    parser.add_argument("--restart",action="store_true")
    args=parser.parse_args()
    require(not args.report.exists(),"REPORT_EXISTS")
    REPORT=args.report
    if args.restart:stop(record())
    if args.start or args.restart:start((LOCAL/"image.id").read_text().strip())
    driver=Driver();driver.pair();client=driver.client
    passed=Checks()
    # One active run plus one queued/admitting run; a third upload must be rejected.
    first,second,third=driver.create(),driver.create(),driver.create()
    driver.queue(first);driver.queue(second)
    response=client.put("/api/v1/investigations/"+third["id"]+"/input",content=FIXTURE,headers={"Content-Type":"application/octet-stream"})
    require(response.status_code==409 and response.json()["error"]["code"]=="QUEUE_BUSY","BOUNDED_QUEUE")
    driver.cancel(second["current_run_id"])
    running=driver.wait(first["current_run_id"],{"running"})
    driver.cancel(running["id"])
    driver.wait(running["id"],{"cancelled"})
    driver.wait(second["current_run_id"],{"cancelled"})
    driver.cancel(third["current_run_id"])
    passed.update(bounded_concurrency=True,cancel_queued=True,cancel_analysis=True)
    # Cancellation while the proxy/application are actually receiving bytes.
    inv=driver.create();length=1048576
    def chunks():
        for _ in range(length//32768):
            yield b"A"*32768
            time.sleep(0.05)
    def upload():
        try:return client.put("/api/v1/investigations/"+inv["id"]+"/input",content=chunks(),headers={"Content-Type":"application/octet-stream","Content-Length":str(length)}).status_code
        except httpx.HTTPError:return None
    with ThreadPoolExecutor(max_workers=1) as pool:
        receiving=pool.submit(upload)
        driver.wait(inv["current_run_id"],{"receiving"})
        driver.cancel(inv["current_run_id"])
        driver.wait(inv["current_run_id"],{"cancelled"})
        receiving.result(timeout=20)
    passed["cancel_upload"]=True
    # Real incomplete HTTP framing must not finalize or queue an input.
    inv=driver.create()
    with socket.create_connection(("127.0.0.1",18766),timeout=15) as sock:
        headers=("PUT /api/v1/investigations/"+inv["id"]+"/input HTTP/1.1\r\nHost: 127.0.0.1:18766\r\nOrigin: "+ORIGIN+"\r\nContent-Type: application/octet-stream\r\nContent-Length: 65536\r\nX-CSRF-Token: "+client.headers["X-CSRF-Token"]+"\r\nCookie: pk_session="+client.cookies.get("pk_session")+"\r\nConnection: close\r\n\r\n").encode()
        sock.sendall(headers+b"Subject: incomplete\r\n\r\ninert");sock.shutdown(socket.SHUT_WR)
        while sock.recv(8192):pass
    incomplete=driver.wait(inv["current_run_id"],{"failed"})
    require(incomplete["assessment_id"] is None,"INCOMPLETE_INPUT_COMMITTED")
    passed["incomplete_http_rejected"]=True
    # Kill a real running worker; it must never become a completed inspection.
    inv=driver.create();driver.queue(inv);running=driver.wait(inv["current_run_id"],{"running"})
    docker("kill","--signal","KILL",driver.worker(running))
    interrupted=driver.wait(running["id"],{"interrupted"})
    require(interrupted["assessment_id"] is not None,"WORKER_LOSS_REPORT")
    passed["worker_crash_interrupted"]=True
    # Stop only the parser child. The broker must continue heartbeating, so this
    # tests the frozen analysis budget rather than the shorter IPC idle deadline.
    inv=driver.create();driver.queue(inv);running=driver.wait(inv["current_run_id"],{"running"})
    deadline=time.monotonic()+5
    while True:
        stopped=docker("exec",driver.worker(running),"python","-B","-c",
            "import os,signal; found=False\nfor name in os.listdir('/proc'):\n if name.isdecimal():\n  try: command=open('/proc/'+name+'/cmdline','rb').read().split(bytes([0]))\n  except OSError: continue\n  if b'phishkeen_parser.worker' in command:\n   os.kill(int(name),signal.SIGSTOP);found=True\nprint(found)")
        if stopped=="True":break
        require(time.monotonic()<deadline,"PARSER_CHILD_NOT_FOUND");time.sleep(0.05)
    limited=driver.wait(running["id"],{"partial"},seconds=45)
    report=api(client,"GET","/api/v1/runs/"+limited["id"]+"/report")
    require(report["coverage"][0]["outcome"]=="limit_exceeded" and report["coverage"][0]["limits"][0]["name"]=="analysis_ms","ANALYSIS_LIMIT")
    passed["absolute_analysis_deadline"]=True
    # A real app SIGKILL leaves an unfinished run; restart must interrupt it.
    inv=driver.create();driver.queue(inv);running=driver.wait(inv["current_run_id"],{"running"})
    docker("pause",driver.worker(running));docker("kill","--signal","KILL",driver.value["application"])
    stop(driver.value)
    policy=Policy(driver.value["image"],driver.value["volumes"]["ipc"],str(SECCOMP),driver.value["instance"])
    engine=Docker(policy);orphan=engine.create(identifier("generation"))
    waiting=subprocess.Popen(["docker","--context","rootless","start","-ai",orphan],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        start((LOCAL/"image.id").read_text().strip())
        require(not docker("ps","-aq","--filter","id="+orphan),"CONTROLLER_ORPHAN_CLEANUP")
    finally:
        waiting.stdin.close();waiting.wait(timeout=10)
    require(client.get("/api/v1/capabilities").status_code==401,"OLD_SESSION_REUSED")
    client.cookies.clear();driver.pair()
    require(api(client,"GET","/api/v1/runs/"+running["id"])["state"]=="interrupted","APP_CRASH_RECOVERY")
    passed.update(application_sigkill_recovery=True,controller_restart_orphan_cleanup=True,old_session_invalidated=True)
    # Preserve the previously saved snapshot across these real process restarts.
    old=json.loads((ROOT/"reports/batch2/container-workflow.json").read_text())
    saved=api(client,"GET","/api/v1/runs/"+old["run_id"]+"/report")
    require(saved["snapshot_sha256"]==old["snapshot_sha256"],"SAVED_REPORT_MUTATED")
    passed["saved_snapshot_survives_faults"]=True
    output={"image":record()["image"],"scenarios":passed,"all_passed":True,"fixture_only":True,
            "note":"Real containers/processes/HTTP; no mocked isolation evidence."}
    with args.report.open("x") as stream:json.dump(output,stream,indent=2);stream.write("\n")
    print(json.dumps({"passed":True,"scenarios":len(passed),"report":str(args.report)},indent=2))
    client.close()


if __name__=="__main__":
    try:main()
    except Exception as error:
        code=getattr(error,"code",type(error).__name__)
        if REPORT is not None and not REPORT.exists():
            with REPORT.open("x") as stream:json.dump({"all_passed":False,"scenarios":PROGRESS,"error":code,"fixture_only":True},stream,indent=2);stream.write("\n")
        print(code,flush=True)
        raise SystemExit(1) from None
