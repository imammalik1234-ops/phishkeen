"""Trusted host-only, fixed-policy rootless Docker lifecycle controller."""
import argparse
from dataclasses import dataclass
import fcntl
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import threading
import time

from phishkeen_contracts.validation import canonical, identifier, require, validate
from .channel import Channel
from .controller_protocol import mac, receive, send


@dataclass(frozen=True)
class Policy:
    image: str
    ipc_volume: str
    seccomp: str
    instance: str

    def __post_init__(self):
        require(bool(re.fullmatch(r"sha256:[a-f0-9]{64}", self.image)), "IMAGE_IDENTITY")
        require(bool(re.fullmatch(r"pkapp-[a-f0-9]{12}-ipc", self.ipc_volume)), "VOLUME_IDENTITY")
        require(bool(re.fullmatch(r"[a-f0-9]{12}", self.instance)), "CONTROL_INSTANCE")
        require(Path(self.seccomp).is_absolute() and Path(self.seccomp).is_file(), "SECCOMP_POLICY")


class Docker:
    def __init__(self, policy):
        self.policy = policy
        security = json.loads(self.run("info", "--format", "{{json .SecurityOptions}}"))
        require("name=rootless" in security, "ROOTLESS_REQUIRED")
        require(self.inspect(policy.image, kind="image")["Id"] == policy.image, "IMAGE_IDENTITY")

    def run(self, *args, timeout=20):
        result = subprocess.run(["docker", "--context", "rootless", *args], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, timeout=timeout)
        require(result.returncode == 0, "DOCKER_OPERATION")
        return result.stdout.strip()

    def inspect(self, name, *, kind="container"):
        return json.loads(self.run(kind, "inspect", name))[0]

    def worker_args(self, generation):
        validate("GenerationId", generation)
        return ["create", "-i", "--name", "pk-worker-" + generation[4:],
                "--label", "phishkeen.instance=" + self.policy.instance, "--label", "phishkeen.role=worker",
                "--label", "phishkeen.generation=" + generation,
                "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--security-opt", "seccomp=" + self.policy.seccomp,
                "--memory", "512m", "--memory-swap", "512m", "--cpus", "0.5", "--pids-limit", "32",
                "--ulimit", "core=0:0", "--ulimit", "nofile=64:64", "--user", "10002:20002",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=10002,gid=20002",
                "--mount", "type=volume,src=" + self.policy.ipc_volume + ",dst=/ipc,readonly",
                "--stop-timeout", "1", "--log-driver", "none", self.policy.image,
                "python", "-B", "-m", "phishkeen_runtime.worker"]

    def create(self, generation):
        container = self.run(*self.worker_args(generation))
        try:
            value = self.inspect(container)
            host = value["HostConfig"]
            require(value["Image"] == self.policy.image and value["Config"]["User"] == "10002:20002", "IMAGE_IDENTITY")
            require(host["NetworkMode"] == "none" and host["ReadonlyRootfs"] and host["PidsLimit"] == 32
                    and host["Memory"] == 536870912 and host["MemorySwap"] == 536870912
                    and host["NanoCpus"] == 500000000 and host["CapDrop"] == ["ALL"]
                    and not host["Privileged"] and not host["Binds"]
                    and "no-new-privileges:true" in host["SecurityOpt"], "EFFECTIVE_CONTROLS")
            mounts = value["Mounts"]
            require(len(mounts) == 1 and mounts[0]["Destination"] == "/ipc" and not mounts[0]["RW"]
                    and mounts[0]["Name"] == self.policy.ipc_volume, "EFFECTIVE_MOUNTS")
            return container
        except BaseException:
            self.remove(container)
            raise

    def provision(self, container, provision):
        process = subprocess.Popen(["docker", "--context", "rootless", "start", "-ai", container],
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raw = canonical(provision)
        try:
            require(len(raw) <= 4096, "PROVISION_LIMIT")
            process.stdin.write(struct.pack("!I", len(raw)) + raw)
            process.stdin.close()
            return process
        except BaseException:
            process.kill(); process.wait(timeout=10)
            raise

    def remove(self, container):
        self.run("rm", "-f", container)

    def orphans(self):
        raw = self.run("ps", "-aq", "--filter", "label=phishkeen.instance=" + self.policy.instance,
                       "--filter", "label=phishkeen.role=worker")
        return raw.splitlines() if raw else []


class Controller:
    def __init__(self, policy, key, expected_uid, docker):
        require(len(key) == 32 and expected_uid >= 0, "CONTROL_CONFIGURATION")
        self.policy, self.key, self.expected_uid, self.docker = policy, key, expected_uid, docker
        self.active = None
        self.seen = set()
        self.removed = set()
        self.lock = threading.RLock()
        self.shutdown = threading.Event()

    def stop(self):
        with self.lock:
            if self.active is not None:
                job = self.active
                self.docker.remove(job["container"])
                try: job["process"].wait(timeout=10)
                except subprocess.TimeoutExpired:
                    job["process"].kill(); job["process"].wait(timeout=10)
                self.removed.add((job["scope"], job["generation"]))
                self.active = None

    def authorize(self, request, challenge):
        expected = {"version", "nonce", "instance", "operation", "application_epoch", "investigation_id", "run_id", "generation", "auth"}
        require(set(request) == expected and all(request[k] == v for k,v in challenge.items()), "CONTROL_REPLAY")
        require(isinstance(request["auth"], str) and hmac.compare_digest(mac({k:v for k,v in request.items() if k != "auth"}, self.key), request["auth"]), "CONTROL_AUTHENTICATION")
        validate("EpochId", request["application_epoch"])
        require(request["operation"] in {"create", "stop", "status"}, "CONTROL_OPERATION")
        if request["operation"] == "status":
            require(all(request[k] is None for k in ("investigation_id", "run_id", "generation")), "CONTROL_SCOPE")
        else:
            validate("InvestigationId", request["investigation_id"])
            validate("RunId", request["run_id"])
            if request["operation"] == "stop": validate("GenerationId", request["generation"])
            else: require(request["generation"] is None, "CONTROL_SCOPE")

    def execute(self, request):
        with self.lock:
            operation = request["operation"]
            if operation == "status":
                return {"ready": not self.shutdown.is_set(), "active_workers": int(self.active is not None), "image": self.policy.image}
            scope = (request["application_epoch"], request["investigation_id"], request["run_id"])
            if operation == "stop":
                if (scope, request["generation"]) in self.removed:
                    return {"removed": True}
                require(self.active is not None and self.active["scope"] == scope and self.active["generation"] == request["generation"], "CONTROL_SCOPE")
                self.stop()
                return {"removed": True}
            require(self.active is None and scope not in self.seen and len(self.seen) < 4096, "STATE_CONFLICT")
            generation, lease, key_id, worker_key = identifier("generation"), identifier("lease"), "key-" + secrets.token_hex(16), secrets.token_bytes(32)
            container = self.docker.create(generation)
            provision = {"application_epoch": scope[0], "investigation_id": scope[1], "run_id": scope[2],
                         "worker_generation": generation, "lease_id": lease, "image_digest": self.policy.image,
                         "key_id": key_id, "key": worker_key.hex()}
            try:
                process = self.docker.provision(container, provision)
            except BaseException:
                self.docker.remove(container)
                raise
            self.active = {"scope": scope, "generation": generation, "container": container,
                           "process": process, "deadline": time.monotonic() + 35}
            self.seen.add(scope)
            return provision

    def serve(self, path):
        path = Path(path)
        lockfd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Reconcile only after acquiring exclusive controller ownership.
        for container in self.docker.orphans():
            self.docker.remove(container)
        def watchdog():
            while not self.shutdown.wait(0.1):
                with self.lock:
                    if self.active and (time.monotonic() > self.active["deadline"] or self.active["process"].poll() is not None):
                        try: self.stop()
                        except Exception: self.shutdown.set()
        monitor = threading.Thread(target=watchdog, name="phishkeen-lifetime", daemon=False)
        if path.exists() or path.is_symlink():
            require(stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == os.getuid(), "CONTROL_ENDPOINT")
            path.unlink()
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            # The shared volume crosses user namespaces. Key auth + exact SO_PEERCRED
            # checks restrict lifecycle operations; no Docker socket is shared.
            os.chmod(path, 0o666)
            listener.listen(4)
            listener.settimeout(0.2)
            monitor.start()
            try:
                while not self.shutdown.is_set():
                    with self.lock:
                        if self.active and (time.monotonic() > self.active["deadline"] or self.active["process"].poll() is not None):
                            self.stop()
                    try: sock, _ = listener.accept()
                    except socket.timeout: continue
                    with sock:
                        try:
                            peer = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                            require(peer[1] == self.expected_uid, "CONTROL_PEER")
                            channel = Channel(sock)
                            challenge = {"version": 1, "nonce": secrets.token_hex(32), "instance": self.policy.instance}
                            send(channel, challenge)
                            request = receive(channel)
                            self.authorize(request, challenge)
                            try: data, ok = self.execute(request), True
                            except Exception: data, ok = {"code": "WORKER_UNAVAILABLE"}, False
                            reply = {"nonce": challenge["nonce"], "instance": challenge["instance"], "ok": ok, "data": data}
                            send(channel, reply | {"auth": mac(reply, self.key)})
                        except Exception:
                            pass  # Never log requests, provisioning material or exception strings.
            finally:
                self.shutdown.set()
                monitor.join(timeout=25)
                self.stop()
                path.unlink(missing_ok=True)
                os.close(lockfd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    policy = Policy(**config["policy"])
    key_path = Path(config["key_path"])
    require(not key_path.is_symlink() and key_path.stat().st_mode & 0o077 == 0, "CONTROL_KEY_PERMISSIONS")
    controller = Controller(policy, key_path.read_bytes(), config["expected_uid"], Docker(policy))
    for event in (signal.SIGTERM, signal.SIGINT):
        signal.signal(event, lambda *_: controller.shutdown.set())
    controller.serve(config["socket"])


if __name__ == "__main__":
    main()
