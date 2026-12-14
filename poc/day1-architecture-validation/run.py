"""Finite disposable test driver; NOT a production lifecycle controller."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from prepare import snapshot


class Run:
    def __init__(self):
        self.prefix = "pkday1-" + uuid.uuid4().hex[:10]
        self.image = self.prefix + ":poc"
        self.results = ROOT / "results" / self.prefix
        self.results.mkdir(parents=True)
        self.records = []
        self.commands = []
        self.containers = []
        self.volumes = []
        self.networks = []
        self.env = os.environ | {"POC_PROJECT": self.prefix, "POC_IMAGE": self.image}

    def command(self, args, timeout=45, check=True):
        start = time.monotonic()
        result = subprocess.run(args, cwd=ROOT, env=self.env, capture_output=True,
                                text=True, timeout=timeout)
        self.commands.append({"argv": args, "returncode": result.returncode,
            "seconds": round(time.monotonic() - start, 4),
            "stdout": result.stdout[-20000:], "stderr": result.stderr[-10000:]})
        if check and result.returncode:
            raise RuntimeError(f"{args[:5]}: {result.stderr[-2000:]} {result.stdout[-1000:]}")
        return result

    def docker(self, *args, **kwargs):
        return self.command(["docker", "--context", "rootless", *map(str, args)], **kwargs)

    def compose(self, *args, **kwargs):
        return self.docker("compose", "--project-name", self.prefix, *args, **kwargs)

    def record(self, name, function):
        start = time.monotonic()
        try:
            detail = function()
            item = {"test": name, "status": "PASS", "detail": detail}
        except Exception as error:
            item = {"test": name, "status": "FAIL", "error": str(error), "traceback": traceback.format_exc()}
        item["seconds"] = round(time.monotonic() - start, 4)
        self.records.append(item)
        print(json.dumps(item), flush=True)
        self.save()
        return item["status"] == "PASS"

    def save(self):
        (self.results / "tests.json").write_text(json.dumps(self.records, indent=2) + "\n")
        (self.results / "commands.json").write_text(json.dumps(self.commands, indent=2) + "\n")

    def preflight(self):
        assert self.command(["docker", "context", "show"]).stdout.strip() == "rootless"
        info = json.loads(self.docker("info", "--format", "{{json .}}").stdout)
        assert "name=rootless" in info["SecurityOptions"]
        assert self.command(["systemctl", "--user", "is-active", "docker"]).stdout.strip() == "active"
        rootful = self.command(["systemctl", "is-active", "docker.service", "docker.socket"], check=False)
        assert rootful.stdout.strip().splitlines() == ["inactive", "inactive"]
        endpoint = self.docker("context", "inspect", "rootless", "--format", "{{.Endpoints.docker.Host}}").stdout.strip()
        assert endpoint.startswith("unix:///run/user/")
        selected = {k: info[k] for k in ("ServerVersion", "Driver", "CgroupDriver", "CgroupVersion",
            "KernelVersion", "OperatingSystem", "Architecture", "SecurityOptions", "Warnings",
            "MemoryLimit", "PidsLimit", "CpuCfsQuota", "MemTotal", "NCPU")}
        selected.update({"context": "rootless", "endpoint": endpoint,
            "compose": self.docker("compose", "version").stdout.strip(),
            "python_host": sys.version, "rootful": rootful.stdout.strip()})
        (self.results / "environment.json").write_text(json.dumps(selected, indent=2) + "\n")
        # Keep broad Docker info out of saved output (proxy/config fields not needed).
        self.commands = [item for item in self.commands if item["argv"][-1] != "{{json .}}"]
        return selected

    def build(self):
        source_hashes = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                        for name in ("src", "tests", "seccomp") for path in (ROOT / name).rglob("*")
                        if path.is_file() and "__pycache__" not in path.parts}
        for name in ("run.py", "Dockerfile", "compose.yaml", "compose.internal.yaml"):
            source_hashes[name] = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        (self.results / "source-sha256.json").write_text(json.dumps(source_hashes, indent=2) + "\n")
        base = json.loads(self.docker("image", "inspect", "python:3.13-slim-bookworm").stdout)[0]
        digest = base["RepoDigests"][0]
        self.commands.pop()  # retain the digest, not image environment metadata
        self.docker("build", "--network", "none", "--build-arg", "BASE_IMAGE=" + digest,
                    "--label", "phishkeen.day1=" + self.prefix, "-t", self.image, ".", timeout=180)
        self.docker("compose", "config", "--quiet")
        return {"base": digest, "image": self.image}

    def unit(self):
        result = self.command([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"])
        return {"output": result.stderr}

    def existing(self):
        env = self.env | {"PYTHONPATH": str(ROOT.parent.parent), "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s",
                                str(ROOT.parent.parent / "tests"), "-v"],
                                cwd=ROOT.parent.parent, env=env, capture_output=True, text=True, timeout=45)
        assert result.returncode == 0, result.stderr
        return {"output": result.stderr}

    def initialize(self):
        for suffix in ("http", "ipc", "state"):
            name = self.prefix + "-" + suffix
            self.docker("volume", "create", "--label", "phishkeen.day1=" + self.prefix, name)
            self.volumes.append(name)
        self.docker("run", "--rm", "--name", self.prefix + "-init", "--label", "phishkeen.day1=" + self.prefix,
            "--network", "none", "--user", "0", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "FOWNER",
            "-v", self.volumes[0] + ":/http", "-v", self.volumes[1] + ":/ipc", "-v", self.volumes[2] + ":/state",
            self.image, "init_volumes.py")
        self.compose("up", "-d", timeout=60)
        self.wait_http()
        for _ in range(60):
            logs = self.compose("logs", "--no-color", "worker").stdout
            if "ready" in logs:
                return {"worker_ready": True}
            time.sleep(0.1)
        raise AssertionError(logs)

    def cid(self, service):
        return self.compose("ps", "-aq", service).stdout.strip()

    def execute(self, service, *args, user=None, check=True):
        command = ["exec"] + (["--user", user] if user else [])
        return self.docker(*command, self.cid(service), "python", "-u", *args, check=check)

    def container(self, suffix, command, extra=(), strict=True, detach=False, readonly=True):
        name = self.prefix + "-" + suffix
        self.containers.append(name)
        args = ["run", "--name", name, "--label", "phishkeen.day1=" + self.prefix,
            "--network", "none", "--user", "10002:20002", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--memory", "96m", "--pids-limit", "16", "--cpus", "0.25"]
        if readonly: args += ["--read-only"]
        if strict: args += ["--security-opt", "seccomp=" + str(ROOT / "seccomp/no-ip.json")]
        args += ["--tmpfs", "/scratch:rw,size=4m,uid=10002,gid=20002,mode=0700"]
        if detach: args += ["-d"]
        return self.docker(*args, *extra, self.image, *command)

    def request(self, method="GET", path="/", headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", 18765, timeout=3)
        try:
            connection.request(method, path, body=body, headers={"Host": "localhost:18765"} | (headers or {}))
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read().decode()
        finally:
            connection.close()

    def wait_http(self):
        last = None
        for _ in range(100):
            try:
                last = self.request()
                if last[0] == 200: return
            except (OSError, http.client.HTTPException) as error: last = str(error)
            time.sleep(0.1)
        logs = self.compose("logs", "--no-color", check=False).stdout
        raise AssertionError("HTTP readiness timeout: " + str(last) + "\n" + logs[-12000:])

    def boundaries(self):
        config = {}
        for service in ("application", "worker", "ingress"):
            entry = json.loads(self.docker("inspect", self.cid(service)).stdout)[0]
            self.commands.pop()
            host = entry["HostConfig"]
            assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"]
            assert not host.get("CapAdd")
            assert any("no-new-privileges" in value for value in host["SecurityOpt"])
            destinations = [mount["Destination"] for mount in entry["Mounts"]]
            assert not any("docker.sock" in value for value in destinations)
            if service != "ingress":
                assert host["NetworkMode"] == "none" and not host["PortBindings"]
                assert any("seccomp" in value for value in host["SecurityOpt"])
            else:
                assert host["PortBindings"] == {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18765"}]}
            config[service] = {"user": entry["Config"]["User"], "mounts": entry["Mounts"],
                "network": host["NetworkMode"], "ports": host["PortBindings"],
                "readonly": host["ReadonlyRootfs"], "cap_drop": host["CapDrop"]}
            status_code = "import json; from pathlib import Path; keys={'Uid','Gid','Groups','CapEff','NoNewPrivs','Seccomp'}; print(json.dumps({k:v.strip() for line in Path('/proc/1/status').read_text().splitlines() if ':' in line for k,v in [line.split(':',1)] if k in keys}))"
            process = json.loads(self.execute(service, "-c", status_code).stdout)
            assert process["CapEff"] == "0000000000000000" and process["NoNewPrivs"] == "1"
            assert process["Seccomp"] == "2"
            config[service]["process_security"] = process
        return config

    def ipc(self):
        out = {}
        for mode in ("permissions", "frames"):
            out[mode] = json.loads(self.execute("worker", "exercise.py", mode).stdout)
        out["unauthorized_worker"] = json.loads(self.execute("worker", "exercise.py", "unauthorized", user="10999:20999").stdout)
        out["ingress"] = json.loads(self.execute("ingress", "exercise.py", "ingress-boundary").stdout)
        out["duplicate_owner"] = json.loads(self.execute("application", "exercise.py", "duplicate-owner").stdout)
        # Client has a mounted HTTP socket, but no directory traversal permission.
        denied = self.execute("ingress", "-c", "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/http/app.sock')",
                              user="10999:20999", check=False)
        assert denied.returncode != 0 and "PermissionError" in denied.stderr
        out["unauthorized_http_client"] = "PermissionError"
        return out

    def network(self):
        baseline = json.loads(self.container("baseline", ["network_probe.py", "--baseline"], strict=False).stdout)
        assert baseline["parent"]["creation"]["ipv4_tcp"] == "created"
        result = {"none_only_baseline": baseline}
        for service in ("application", "worker"):
            result[service] = json.loads(self.execute(service, "network_probe.py").stdout)
        logs = self.docker("logs", self.cid("application")).stdout.splitlines()
        startup = next(json.loads(line)["inherited_at_startup"] for line in logs if "inherited_at_startup" in line)
        assert not startup, startup
        result["application_startup_inherited_sockets"] = startup
        return result

    def browser(self):
        observations = []
        def expect(method, path, status, headers=None, body=None):
            code, response_headers, value = self.request(method, path, headers, body)
            assert code == status, (method, path, code, status)
            assert "Access-Control-Allow-Origin" not in response_headers
            observations.append({"method": method, "path": path, "expected": status, "actual": code})
            return response_headers, value
        headers, body = expect("GET", "/", 200)
        assert "<img" not in body and "&lt;img" in body and "hxxps://example[.]test" in body
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["X-Frame-Options"] == "DENY"
        expect("GET", "/", 403, {"Host": "evil.test"})
        expect("GET", "/", 403, {"Host": "localhost:18765.evil.test"})
        expect("GET", "/", 403, {"Forwarded": "host=localhost:18765"})
        expect("GET", "/", 403, {"X-Forwarded-Host": "localhost:18765"})
        for origin in (None, "null", "http://evil.test", "http://localhost:9999"):
            expect("POST", "/pair", 403, {} if origin is None else {"Origin": origin}, "synthetic-poc-code")
        expect("OPTIONS", "/mutate", 405, {"Origin": "http://evil.test"})
        expect("CONNECT", "example.test:443", 405)
        expect("GET", "http://example.test/", 400)
        expect("GET", "//example.test/", 400)
        expect("GET", "/", 400, {"Upgrade": "websocket", "Connection": "Upgrade"})
        expect("GET", "/mutate", 405)
        origin = {"Origin": "http://localhost:18765"}
        headers, csrf = expect("POST", "/pair", 200, origin, "synthetic-poc-code")
        cookie = headers["Set-Cookie"]
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Domain=" not in cookie
        authenticated = origin | {"Cookie": cookie.split(";")[0], "X-CSRF-Token": csrf}
        expect("POST", "/pair", 403, origin, "synthetic-poc-code")
        expect("POST", "/mutate", 401, origin)
        expect("POST", "/mutate", 403, authenticated | {"X-CSRF-Token": "wrong"})
        expect("POST", "/mutate", 403, authenticated | {"Origin": "http://evil.test"})
        expect("POST", "/mutate", 200, authenticated)
        expect("POST", "/logout", 200, authenticated)
        expect("POST", "/mutate", 401, authenticated)
        # Inspect actual rootless host listener as well as Docker port configuration.
        listeners = self.command(["ss", "-ltn"]).stdout
        relevant = [line for line in listeners.splitlines() if ":18765" in line]
        assert relevant and all("127.0.0.1:18765" in line for line in relevant), relevant
        return {"http_client_cases": observations, "listeners": relevant,
                "manual_browsers": "NOT_TESTED", "separate_lan_device": "NOT_TESTED",
                "http_cookie_secure_attribute": "NOT_SET; HTTPS/Secure-cookie qualification OPEN"}

    def internal_publication(self):
        name = self.prefix + "-internal"
        self.networks.append(name)
        self.docker("network", "create", "--internal", "--label", "phishkeen.day1=" + self.prefix, name)
        container = self.prefix + "-internal-ingress"
        self.containers.append(container)
        self.docker("run", "-d", "--name", container, "--label", "phishkeen.day1=" + self.prefix,
            "--network", name, "--read-only", "--user", "10000:20001", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--memory", "64m", "--pids-limit", "16",
            "--cpus", "0.25", "-p", "127.0.0.1:18766:8080", "-v", self.volumes[0] + ":/http:ro",
            self.image, "ingress.py")
        for _ in range(60):
            if "ready" in self.docker("logs", container).stdout: break
            time.sleep(0.05)
        assert "ready" in self.docker("logs", container).stdout
        connection = http.client.HTTPConnection("127.0.0.1", 18766, timeout=1)
        try:
            connection.request("GET", "/", headers={"Host": "localhost:18765"})
            response = connection.getresponse(); response.read()
            observation = {"http_status": response.status}
        except OSError as error:
            observation = {"connection_errno": error.errno, "error": str(error)}
        finally:
            connection.close()
        return {"internal_ingress_ready": True, "host_observation": observation,
                "regular_bridge_http": self.request()[0],
                "note": "Comparison result, not a claim that internal port publication passed"}

    def restart_policy(self):
        cid = self.container("restart-series", ["workload.py", "restart-series"],
                             extra=["--restart", "always"], detach=True, readonly=False).stdout.strip()
        records = []
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            result = self.docker("exec", cid, "python", "-c", "from pathlib import Path; print(Path('/tmp/restart-series.json').read_text())", check=False)
            if result.returncode == 0:
                records = json.loads(result.stdout)
                if len(records) >= 5: break
            time.sleep(0.1)
        assert len(records) >= 5, records
        gaps = [records[i+1]["start"] - records[i]["end"] for i in range(4)]
        count = self.docker("inspect", "--format", "{{.RestartCount}}", cid).stdout.strip()
        self.docker("stop", "--time", "1", cid)
        time.sleep(0.3)
        assert self.docker("inspect", "--format", "{{.State.Running}}", cid).stdout.strip() == "false"
        return {"container_id": cid, "same_container_all_runs": True, "records": records,
                "exit_to_next_process_start_seconds": gaps, "restart_count": count,
                "manual_stop_suppressed_restart": True,
                "note": "Intervals include runtime overhead; not a backoff implementation proof"}

    def resources(self):
        cpu = json.loads(self.container("cpu", ["workload.py", "cpu"]).stdout)
        assert cpu["cpu_max"] == "25000 100000\n", cpu
        assert cpu["cpu"] / cpu["wall"] < 0.45 and "nr_throttled 0\n" not in cpu["cpu_stat"], cpu
        pids = json.loads(self.container("pids", ["workload.py", "pids"]).stdout)
        assert pids["errno"] == 11 and pids["spawned"] < 24, pids
        self.container("oom", ["workload.py", "memory"], extra=["--memory", "40m", "--memory-swap", "40m"], detach=True)
        oom_name = self.prefix + "-oom"
        self.docker("wait", oom_name, timeout=20)
        state = json.loads(self.docker("inspect", "--format", "{{json .State}}", oom_name).stdout)
        assert state["OOMKilled"] and state["ExitCode"] == 137, state
        code = "from pathlib import Path; import json; p=Path('/scratch/test'); p.write_text('marker'); result={'scratch':p.read_text()};\ntry:\n Path('/forbidden').write_text('x')\nexcept OSError as e:\n result['root_errno']=e.errno\nprint(json.dumps(result))"
        filesystem = json.loads(self.container("filesystem", ["-c", code]).stdout)
        assert filesystem == {"scratch": "marker", "root_errno": 30}, filesystem
        return {"cpu": cpu, "pids": pids, "oom": state, "filesystem": filesystem,
                "io_max": "UNAVAILABLE: runtime warning; no throttling claim"}

    def lifecycle(self):
        measurements = {}
        start = time.monotonic()
        cid = self.container("tree", ["workload.py", "tree"], detach=True).stdout.strip()
        measurements["create_start_seconds"] = time.monotonic() - start
        name = self.prefix + "-tree"
        for _ in range(100):
            logs = self.docker("logs", name).stdout.strip()
            if logs: break
            time.sleep(0.05)
        identities = json.loads(logs)
        measurements["ready_seconds"] = time.monotonic() - start
        before = self.docker("top", name, "-eo", "pid,ppid,lstart,args").stdout
        witness = {}
        for line in before.splitlines()[1:]:
            pid = int(line.split()[0])
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            assert "python" in Path(f"/proc/{pid}/comm").read_text(), "PID namespace mismatch"
            witness[pid] = fields[19]
        assert len(witness) >= 3
        # Runtime top PIDs are in the rootless daemon namespace. Check there using
        # a separate disposable witness in that PID namespace, never host mounts.
        start = time.monotonic()
        self.docker("stop", "--time", "2", name)
        measurements["cooperative_stop_seconds"] = time.monotonic() - start
        assert self.docker("inspect", "--format", "{{.State.Running}}", name).stdout.strip() == "false"
        assert self.docker("top", name, check=False).returncode != 0
        for pid, birth in witness.items():
            stat = Path(f"/proc/{pid}/stat")
            assert not stat.exists() or stat.read_text().rsplit(")", 1)[1].split()[19] != birth, pid
        self.docker("start", name)
        after_cid = self.docker("inspect", "--format", "{{.Id}}", name).stdout.strip()
        assert cid == after_cid
        self.docker("kill", name)
        self.docker("wait", name)
        self.docker("rm", name)
        start = time.monotonic()
        replacement = self.container("replacement", ["workload.py", "idle"], detach=True).stdout.strip()
        measurements["replacement_create_start_seconds"] = time.monotonic() - start
        assert replacement != cid
        clean = self.docker("exec", replacement, "python", "-c", "from pathlib import Path; assert not Path('/scratch/marker').exists(); print('empty')").stdout
        # Positive persistence control: a deliberately writable disposable layer.
        persistent = self.container("persistence", ["workload.py", "idle"], detach=True, readonly=False).stdout.strip()
        self.docker("exec", persistent, "python", "-c", "from pathlib import Path; Path('/tmp/restart-marker').write_text('synthetic')")
        self.docker("exec", persistent, "python", "-c", "from pathlib import Path; Path('/scratch/restart-marker').write_text('synthetic')")
        self.docker("stop", "--time", "1", persistent)
        self.docker("start", persistent)
        assert self.docker("exec", persistent, "python", "-c", "from pathlib import Path; print(Path('/tmp/restart-marker').read_text())").stdout.strip() == "synthetic"
        self.docker("exec", persistent, "python", "-c", "from pathlib import Path; assert not Path('/scratch/restart-marker').exists()")
        # Refusing SIGTERM must trigger whole-container force termination.
        stubborn = self.container("stubborn", ["workload.py", "stubborn"], detach=True).stdout.strip()
        for _ in range(60):
            if "ready" in self.docker("logs", stubborn).stdout: break
            time.sleep(0.05)
        assert "ready" in self.docker("logs", stubborn).stdout, "stubborn tree readiness"
        stubborn_top = self.docker("top", stubborn, "-eo", "pid,args").stdout
        forced_witness = {}
        for line in stubborn_top.splitlines()[1:]:
            pid = int(line.split()[0])
            forced_witness[pid] = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        assert len(forced_witness) >= 2
        start = time.monotonic()
        self.docker("stop", "--time", "1", stubborn)
        measurements["forced_stop_seconds"] = time.monotonic() - start
        assert self.docker("inspect", "--format", "{{.State.ExitCode}}", stubborn).stdout.strip() == "137"
        assert self.docker("top", stubborn, check=False).returncode != 0
        for pid, birth in forced_witness.items():
            stat = Path(f"/proc/{pid}/stat")
            assert not stat.exists() or stat.read_text().rsplit(")", 1)[1].split()[19] != birth, pid
        return {"measurements": measurements, "namespace_processes": identities,
                "top_before_stop": before, "initial_container": cid, "restart_container": after_cid,
                "replacement_container": replacement, "replacement_scratch": clean.strip(),
                "writable_layer_survives_restart": True,
                "host_proc_witness": witness,
                "forced_stop_host_proc_witness": forced_witness,
                "descendants_after_stop": "all original PID/starttime identities absent",
                "tmpfs_survives_restart": False}

    def crash(self):
        before = json.loads(self.execute("worker", "exercise.py", "generation").stdout)["generation"]
        self.execute("application", "-c", "from pathlib import Path; Path('/state/application-owned').write_text('keep'); Path('/state/incomplete.partial').write_text('synthetic')")
        worker_id = self.cid("worker")
        self.docker("kill", worker_id)
        assert self.docker("inspect", "--format", "{{.State.Running}}", worker_id).stdout.strip() == "false"
        # Exercise a process exit distinct from a runtime kill.
        failed = self.container("process-failure", ["workload.py", "fail"], detach=True).stdout.strip()
        assert self.docker("wait", failed).stdout.strip() == "17"
        self.docker("kill", self.cid("application"))
        self.compose("start", "application")
        self.wait_http()
        check = self.execute("application", "-c", "from pathlib import Path; assert Path('/state/application-owned').read_text() == 'keep'; assert not list(Path('/state').glob('*.partial')); print('preserved-and-clean')").stdout.strip()
        # Worker replaced using disposable commands only, no installed controller.
        self.compose("up", "-d", "--force-recreate", "--no-deps", "worker")
        for _ in range(60):
            if "ready" in self.compose("logs", "--no-color", "worker").stdout: break
            time.sleep(0.1)
        fresh = self.cid("worker")
        assert fresh != worker_id
        stale = json.loads(self.execute("worker", "exercise.py", "stale", before).stdout)
        return {"application_state": check, "worker_replaced": True, "generation": stale,
                "application_kill_creates_stale_sockets": "restart succeeded with owner-only stale cleanup"}

    def interrupted_commit(self):
        # Application-side local test client is killed together with the app.
        self.execute("application", "-c", "from pathlib import Path; Path('/state/interrupted.committed').unlink(missing_ok=True)")
        worker_id = self.cid("worker")
        process = subprocess.Popen(["docker", "--context", "rootless", "exec", worker_id,
                                    "python", "-u", "exercise.py", "pending"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            import selectors
            selector = selectors.DefaultSelector(); selector.register(process.stdout, selectors.EVENT_READ)
            assert selector.select(timeout=5), "pending client readiness timeout"
            assert process.stdout.readline().strip() == "accepted"
            self.docker("kill", self.cid("application"))
            output, error = process.communicate(timeout=5)
            assert process.returncode == 0 and "incomplete_not_successful" in output, (output, error)
        finally:
            if process.poll() is None: process.kill(); process.wait(timeout=3)
        self.compose("start", "application")
        self.wait_http()
        self.execute("application", "-c", "from pathlib import Path; assert not Path('/state/interrupted.committed').exists(); assert not Path('/state/interrupted.partial').exists(); print('not-successful')")
        return {"interrupted_before_commit": "no successful acknowledgement or promoted object"}

    def preserve(self):
        baseline = json.loads((ROOT / "results/repository-baseline.json").read_text())
        current = snapshot()
        assert current == baseline["sha256"], {"changed": [p for p in current if current[p] != baseline["sha256"].get(p)]}
        return {"existing_files_unchanged": len(current)}

    def cleanup(self):
        self.compose("down", "--volumes", "--remove-orphans", check=False)
        for name in self.containers:
            self.docker("rm", "-f", name, check=False)
        for name in self.networks:
            self.docker("network", "rm", name)
        for name in self.volumes:
            self.docker("volume", "rm", name)
        self.docker("image", "rm", self.image, check=False)
        remaining = {}
        for kind in ("container", "volume", "network"):
            remaining[kind] = self.docker(kind, "ls", "-q", "--filter", "label=phishkeen.day1=" + self.prefix).stdout.strip()
        remaining["compose_containers"] = self.docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + self.prefix).stdout.strip()
        remaining["compose_networks"] = self.docker("network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + self.prefix).stdout.strip()
        assert not any(remaining.values()), remaining
        return remaining


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", help="comma-separated runtime groups; omitted runs the complete suite")
    options = parser.parse_args()
    selected = set(options.cases.split(",")) if options.cases else None
    cases = (("effective_boundaries", "boundaries"), ("ipc", "ipc"),
        ("network_isolation", "network"), ("browser_http_ingress", "browser"),
        ("resource_limits", "resources"), ("lifecycle", "lifecycle"),
        ("crash_recovery", "crash"), ("interrupted_commit", "interrupted_commit"),
        ("internal_publication_comparison", "internal_publication"),
        ("restart_policy_observation", "restart_policy"))
    if selected and selected - {name for name, _ in cases}:
        parser.error("unknown runtime group")
    run = Run()
    try:
        if not run.record("environment", run.preflight): raise RuntimeError("wrong runtime; abort")
        run.record("unit", run.unit)
        run.record("existing_repository_tests", run.existing)
        if not run.record("build", run.build): raise RuntimeError("build failed")
        run.record("deployment", run.initialize)
        for name, method in cases:
            if selected is None or name in selected:
                run.record(name, getattr(run, method))
    finally:
        run.record("cleanup", run.cleanup)
        run.record("repository_preservation", run.preserve)
        print("Results:", run.results, flush=True)
    sys.exit(any(item["status"] == "FAIL" for item in run.records))
