"""Bounded benign resource and termination exercises."""
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

mode = sys.argv[1]
if mode == "tree":
    child = subprocess.Popen([sys.executable, "-u", __file__, "leaf"])
    detached = subprocess.Popen([sys.executable, "-u", __file__, "leaf"], start_new_session=True)
    Path("/scratch/marker").write_text("synthetic only")
    print(json.dumps({"parent": os.getpid(), "child": child.pid, "detached": detached.pid}), flush=True)
    def cancel(*_):
        for process in (child, detached):
            process.terminate()
        for process in (child, detached):
            process.wait(timeout=2)
        sys.exit(0)
    signal.signal(signal.SIGTERM, cancel)
    time.sleep(60)
elif mode == "leaf":
    time.sleep(60)
elif mode == "stubborn":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    subprocess.Popen([sys.executable, "-u", __file__, "leaf"], start_new_session=True)
    print("ready", flush=True)
    time.sleep(60)
elif mode == "memory":
    chunks = []
    for _ in range(128):
        chunks.append(bytearray(1024 * 1024))
    time.sleep(1)
elif mode == "pids":
    children = []
    try:
        for _ in range(24):
            children.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"]))
    except OSError as error:
        print(json.dumps({"errno": error.errno, "spawned": len(children)}), flush=True)
    finally:
        for child in children:
            child.terminate()
        for child in children:
            child.wait(timeout=2)
elif mode == "cpu":
    start, cpu = time.monotonic(), time.process_time()
    while time.monotonic() - start < 2:
        sum(range(1000))
    print(json.dumps({"wall": time.monotonic() - start, "cpu": time.process_time() - cpu,
                      "cpu_stat": Path("/sys/fs/cgroup/cpu.stat").read_text(),
                      "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text()}))
elif mode == "idle":
    print("ready", flush=True)
    time.sleep(60)
elif mode == "fail":
    sys.exit(17)
elif mode == "restart-series":
    path = Path("/tmp/restart-series.json")
    records = json.loads(path.read_text()) if path.exists() else []
    index = len(records)
    records.append({"start": time.monotonic()})
    path.write_text(json.dumps(records))
    time.sleep(10.2 if index == 2 else (30 if index >= 4 else 0.05))
    records[-1]["end"] = time.monotonic()
    path.write_text(json.dumps(records))
