import json
import time
from ipc import connect
from network_probe import probe
from protocol import receive, send

print(json.dumps({"startup_network": probe()}), flush=True)
for attempt in range(40):
    try:
        sock, generation = connect()
        break
    except OSError:
        time.sleep(0.1)
else:
    raise RuntimeError("application unavailable")
with sock:
    send(sock, {"generation": generation, "job": "w" + str(time.time_ns()), "seq": 1})
    stages = [receive(sock)["stage"] for _ in range(3)]
    assert stages == ["received", "accepted", "committed"], stages
print("ready", flush=True)
time.sleep(120)
