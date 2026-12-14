"""Application-owned listener and synthetic commit marker, not an evidence store."""
import json
import os
import socket
import threading
import time
from pathlib import Path
from protocol import DEADLINE, OwnedEndpoint, receive, send


class IPC:
    def __init__(self, path, state):
        self.endpoint = OwnedEndpoint(path, 20002)
        self.generation = os.urandom(16).hex()
        self.state = Path(state)
        self.state.mkdir(exist_ok=True)
        # Interrupted staging is never promoted to a completed marker.
        for partial in self.state.glob("*.partial"):
            partial.unlink()
        self.lock = threading.Lock()
        self.committed = set(p.stem for p in self.state.glob("*.committed"))
        self.slots = threading.BoundedSemaphore(4)

    def handle(self, sock):
        try:
            sock.settimeout(DEADLINE)
            send(sock, {"generation": self.generation})
            message = receive(sock)
            send(sock, {"stage": "received"})
            if (set(message) != {"generation", "job", "seq"}
                    or message["generation"] != self.generation
                    or message["seq"] != 1
                    or not isinstance(message["job"], str)
                    or not message["job"].isalnum() or len(message["job"]) > 32):
                send(sock, {"stage": "rejected"})
                return
            job = message["job"]
            with self.lock:
                if job in self.committed:
                    send(sock, {"stage": "duplicate"})
                    return
                send(sock, {"stage": "accepted"})
                partial = self.state / (job + ".partial")
                with partial.open("w") as output:
                    output.write(json.dumps({"job": job, "generation": self.generation}))
                    output.flush()
                    os.fsync(output.fileno())
                # Deterministic test-only gate: no interrupted job can commit
                # unless explicitly released. Bounded even if host test fails.
                if job == "interrupted":
                    for _ in range(100):
                        if (self.state / "release-interrupted").exists():
                            break
                        time.sleep(0.05)
                    else:
                        raise TimeoutError("synthetic commit gate not released")
                else:
                    time.sleep(0.3)
                partial.replace(self.state / (job + ".committed"))
                directory = os.open(self.state, os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                self.committed.add(job)
                send(sock, {"stage": "committed", "job": job})
        except (OSError, ValueError, EOFError):
            pass
        finally:
            sock.close()
            self.slots.release()

    def serve(self):
        while True:
            sock, _ = self.endpoint.socket.accept()
            if not self.slots.acquire(blocking=False):
                sock.close()
                continue
            threading.Thread(target=self.handle, args=(sock,), daemon=True).start()


def connect(path="/ipc/worker.sock"):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(2)
    sock.connect(path)
    generation = receive(sock)["generation"]
    sock.settimeout(2)
    return sock, generation
