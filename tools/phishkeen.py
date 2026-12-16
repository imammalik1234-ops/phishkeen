"""WSL/rootless Docker operator commands. Never prints keys or session cookies."""
import argparse
import fcntl
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phishkeen_contracts.validation import canonical, require, validate

LOCAL = ROOT / ".runtime"
RECORD = LOCAL / "installation.json"
SECCOMP = ROOT / "poc/day1-architecture-validation/seccomp/no-ip.json"
BASE = "python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3"


class PairingCommandError(Exception):
    pass


def get_pairing_code():
    """Ask the running authority; never read a credential snapshot from disk."""
    value = record()
    before = inspect(value["application"])
    if (not before["State"]["Running"] or before["Image"] != value["image"]
            or not (LOCAL/"image.id").exists() or (LOCAL/"image.id").read_text().strip() != value["image"]):
        raise PairingCommandError("The verified application is not running. Start or restart PhishKeen, then run pair-code again.")
    started = time.monotonic()
    try:
        reply = json.loads(docker("exec", value["application"], "python", "-B", "-m", "phishkeen_app.operator", "code", timeout=15))
    except Exception:
        raise PairingCommandError("The live pairing authority is unavailable. Build and restart PhishKeen, then run pair-code again; no code was returned.") from None
    after = inspect(value["application"])
    if (record()["application"] != value["application"] or not after["State"]["Running"]
            or before["State"]["Pid"] != after["State"]["Pid"]
            or before["State"]["StartedAt"] != after["State"]["StartedAt"]):
        raise PairingCommandError("PhishKeen restarted while obtaining the code. Run pair-code again.")
    require(type(reply) is dict and type(reply.get("ok")) is bool and type(reply.get("version")) is int and reply["version"] == 1, "PAIRING_OPERATOR_REPLY")
    if not reply["ok"]:
        messages = {"RATE_LIMITED":"Too many pairing attempts. Wait one minute, then run pair-code again.",
                    "SESSION_CAPACITY":"Too many browsers are connected. Sign out of an existing browser or restart PhishKeen before requesting a new code."}
        raise PairingCommandError(messages.get(reply.get("reason"), "The live pairing authority refused the request; no code was returned."))
    require(set(reply) == {"version","ok","epoch","image","data"} and reply["image"] == after["Image"], "PAIRING_OPERATOR_REPLY")
    validate("EpochId", reply["epoch"])
    data = reply["data"]
    require(type(data) is dict and set(data) == {"code","expires_in_seconds","issued","expires_at"}, "PAIRING_OPERATOR_REPLY")
    require(isinstance(data["code"],str) and re.fullmatch(r"[A-Za-z0-9_-]{32}",data["code"])
            and type(data["expires_in_seconds"]) is int and 1 <= data["expires_in_seconds"] <= 600
            and type(data["issued"]) is bool, "PAIRING_OPERATOR_REPLY")
    validate("Timestamp", data["expires_at"])
    remaining = data["expires_in_seconds"] - (time.monotonic() - started)
    if remaining < 30:
        raise PairingCommandError("The code is too close to expiration to display reliably. Run pair-code again.")
    return data | {"expires_in_seconds":int(remaining)}


def docker(*args, data=None, timeout=60):
    result = subprocess.run(["docker", "--context", "rootless", *args], input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        # Docker diagnostics cannot contain stdin, but keep errors content-free anyway.
        raise RuntimeError("DOCKER_OPERATION_FAILED: " + args[0])
    return result.stdout.decode().strip()


def inspect(name, kind="container"):
    return json.loads(docker(kind, "inspect", name))[0]


def record():
    require(RECORD.exists(), "INSTALLATION_NOT_STARTED")
    value = json.loads(RECORD.read_text())
    require(set(value["instance"]) <= set("0123456789abcdef") and len(value["instance"]) == 12, "INSTALLATION_RECORD")
    return value


def save(value):
    LOCAL.mkdir(exist_ok=True)
    temporary = LOCAL / ("installation-" + secrets.token_hex(8) + ".json")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    os.replace(temporary, RECORD)


def build():
    security = json.loads(docker("info", "--format", "{{json .SecurityOptions}}"))
    require("name=rootless" in security, "ROOTLESS_REQUIRED")
    base = inspect(BASE, "image")
    require(base["Architecture"] == "amd64" and base["Os"] == "linux", "SUPPORTED_PLATFORM")
    digest = BASE
    LOCAL.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pk-build-",dir="/tmp") as directory:
        context=Path(directory)
        for name in ("Dockerfile",".dockerignore","requirements-app.lock"):
            shutil.copyfile(ROOT/name,context/name);(context/name).chmod(0o644)
        for package in ("phishkeen_app","phishkeen_runtime","phishkeen_contracts","phishkeen_input","phishkeen_parser","phishkeen_analysis"):
            for source in (ROOT/package).rglob("*"):
                if not source.is_file() or source.suffix not in {".py",".css",".js",".svg"}:continue
                require(not source.is_symlink(),"BUILD_CONTEXT_SYMLINK")
                target=context/source.relative_to(ROOT)
                target.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(source,target);target.chmod(0o644)
        destination=context/"docs/contracts/v1"
        destination.mkdir(parents=True)
        for source in (ROOT/"docs/contracts/v1").glob("*.json"):
            require(not source.is_symlink(),"BUILD_CONTEXT_SYMLINK")
            shutil.copyfile(source,destination/source.name);(destination/source.name).chmod(0o644)
        result = subprocess.run(["docker", "--context", "rootless", "build", "--build-arg", "BASE_IMAGE=" + digest,
            "--iidfile", str(LOCAL / "image.id"), "--tag", "phishkeen:development", str(context)], timeout=600)
    require(result.returncode == 0, "IMAGE_BUILD_FAILED")
    image = (LOCAL / "image.id").read_text().strip()
    require(inspect(image, "image")["Id"] == image, "IMAGE_IDENTITY")
    return image


def stop_controller(value):
    host = Path(value["host_directory"])
    pidfile = host / "controller.pid"
    if not pidfile.exists(): return
    data = json.loads(pidfile.read_text())
    path = Path("/proc") / str(data["pid"])
    if path.exists():
        command = (path / "cmdline").read_bytes().split(b"\0")
        if (b"phishkeen_runtime.controller" not in command or str(host / "config.json").encode() not in command
                or (path / "stat").read_text().split()[21] != data["start_time"]
                or data.get("boot_id", Path('/proc/sys/kernel/random/boot_id').read_text()) != Path('/proc/sys/kernel/random/boot_id').read_text()):
            pidfile.unlink(missing_ok=True)
            return  # Stale metadata must never authorize signalling a reused PID.
        os.kill(data["pid"], signal.SIGTERM)
        deadline = time.monotonic() + 30
        while path.exists() and time.monotonic() < deadline:
            if (path / "stat").read_text().split()[2] == "Z": break
            time.sleep(0.1)
        require(not path.exists() or (path / "stat").read_text().split()[2] == "Z", "CONTROLLER_SHUTDOWN")
    pidfile.unlink(missing_ok=True)


def start_controller(value, expected_uid):
    host = Path(value["host_directory"])
    config = {"policy": {"image": value["image"], "ipc_volume": value["volumes"]["ipc"],
              "seccomp": str(SECCOMP), "instance": value["instance"]},
              "expected_uid": expected_uid, "key_path": str(host / "control.key"),
              "socket": str(Path(value["control_directory"]) / "controller.sock")}
    config_path = host / "config.json"
    config_path.write_bytes(canonical(config)); config_path.chmod(0o600)
    environment = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    process = subprocess.Popen([sys.executable, "-B", "-m", "phishkeen_runtime.controller", "--config", str(config_path)],
        cwd=ROOT, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True)
    started = Path("/proc") / str(process.pid) / "stat"
    (host / "controller.pid").write_text(json.dumps({"pid": process.pid, "start_time": started.read_text().split()[21],
        "boot_id":Path('/proc/sys/kernel/random/boot_id').read_text()}))
    (host / "controller.pid").chmod(0o600)
    deadline = time.monotonic() + 15
    while not Path(config["socket"]).exists():
        require(process.poll() is None and time.monotonic() < deadline, "CONTROLLER_STARTUP")
        time.sleep(0.1)


def containers(value):
    raw = docker("ps", "-aq", "--filter", "label=phishkeen.instance=" + value["instance"])
    return [inspect(x) for x in raw.splitlines()] if raw else []


def stop(value):
    for role in ("ingress", "application"):
        for container in containers(value):
            if container["Config"]["Labels"].get("phishkeen.role") == role:
                docker("stop", "--time", "50", container["Id"], timeout=65)
                docker("rm", container["Id"])
    stop_controller(value)
    # Controller startup will reconcile any generation left by abrupt host loss.
    return {"stopped": True, "state_retained": True}


def start(image):
    value = record() if RECORD.exists() else {"instance": secrets.token_hex(6)}
    existing = containers(value)
    require(not any(c["State"]["Running"] and c["Config"]["Labels"].get("phishkeen.role") in {"ingress","application"} for c in existing), "INSTALLATION_ALREADY_RUNNING")
    for container in existing:
        if container["Config"]["Labels"].get("phishkeen.role") in {"ingress","application"}: docker("rm",container["Id"])
    if value.get("host_directory"): stop_controller(value)
    prefix = "pkapp-" + value["instance"]
    value["image"] = image
    value["volumes"] = {name: prefix + "-" + name for name in ("http", "ipc", "state", "control", "credentials", "host")}
    for volume in value["volumes"].values(): docker("volume", "create", volume)
    host = Path(inspect(value["volumes"]["host"], "volume")["Mountpoint"])
    value["host_directory"] = str(host)
    value["control_directory"] = inspect(value["volumes"]["control"], "volume")["Mountpoint"]
    key_path = host / "control.key"
    key = key_path.read_bytes() if key_path.exists() else secrets.token_bytes(32)
    args = ["run", "--rm", "-i", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add", "CHOWN",
            "--security-opt", "no-new-privileges:true", "--user", "0:0", "--log-driver", "none"]
    for name, volume in value["volumes"].items(): args += ["--mount", "type=volume,src=" + volume + ",dst=/" + name]
    raw = canonical({"key": key.hex()})
    docker(*args, image, "python", "-B", "-m", "phishkeen_runtime.initialize", data=struct.pack("!I", len(raw)) + raw)
    del key
    save(value)
    common = ["--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
              "--pids-limit", "32", "--cpus", "0.5", "--memory", "512m", "--memory-swap", "512m", "--log-driver", "none",
              "--security-opt", "seccomp=" + str(SECCOMP), "--label", "phishkeen.instance=" + value["instance"]]
    args = ["create", "--name", prefix + "-application", *common, "--label", "phishkeen.role=application",
            "--user", "10001:20002", "--group-add", "20001", "--env", "PHISHKEEN_IMAGE=" + image,
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=10001,gid=20002"]
    for name in ("http", "ipc", "state", "control", "credentials"):
        args += ["--mount", "type=volume,src=" + value["volumes"][name] + ",dst=/" + name + (",readonly" if name in {"control", "credentials"} else "")]
    app_id = docker(*args, image, "python", "-B", "-m", "phishkeen_app")
    docker("start", app_id)
    value["application"] = app_id
    save(value)
    pid = inspect(app_id)["State"]["Pid"]
    uid = int(next(x for x in (Path("/proc") / str(pid) / "status").read_text().splitlines() if x.startswith("Uid:")).split()[1])
    start_controller(value, uid)
    ingress = docker("create", "--name", prefix + "-ingress", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--user", "10000:20001", "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.25", "--pids-limit", "32",
        "--publish", "127.0.0.1:18766:8080", "--log-driver", "none", "--label", "phishkeen.instance=" + value["instance"],
        "--label", "phishkeen.role=ingress", "--mount", "type=volume,src=" + value["volumes"]["http"] + ",dst=/http,readonly",
        image, "python", "-B", "-m", "phishkeen_runtime.ingress")
    docker("start", ingress)
    value["ingress"] = ingress
    save(value)
    deadline = time.monotonic() + 30
    while True:
        try:
            connection = http.client.HTTPConnection("127.0.0.1", 18766, timeout=2)
            connection.request("GET", "/health", headers={"Host": "127.0.0.1:18766"})
            response = connection.getresponse(); response.read(); connection.close()
            if response.status == 200: break
        except OSError: pass
        require(time.monotonic() < deadline, "APPLICATION_STARTUP")
        time.sleep(0.2)
    return {"url": "http://127.0.0.1:18766/pair", "image": image, "instance": value["instance"]}


def maintenance(value, operation, archive, password):
    require(operation in {"backup","restore"} and isinstance(password,bytes) and 12 <= len(password) <= 1024, "BACKUP_PASSPHRASE")
    require(not any(c["State"]["Running"] and c["Config"]["Labels"].get("phishkeen.role") == "application" for c in containers(value)), "STOP_APPLICATION_FIRST")
    archive = Path(archive)
    require(archive.is_absolute(), "INVALID_REQUEST")
    if operation == "backup":
        require(not archive.exists() and archive.parent.stat().st_mode & 0o077 == 0, "STATE_PERMISSIONS")
    else: require(archive.is_file() and not archive.is_symlink(), "INVALID_REQUEST")
    suffix = secrets.token_hex(6)
    exchange = "pkapp-"+value["instance"]+"-exchange-"+suffix
    restored = "pkapp-"+value["instance"]+"-restore-"+suffix if operation == "restore" else None
    docker("volume","create",exchange)
    if restored: docker("volume","create",restored)
    common = ["--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true",
              "--memory","1g","--memory-swap","1g","--pids-limit","32","--cpus","0.5","--log-driver","none",
              "--security-opt","seccomp="+str(SECCOMP),"--label","phishkeen.instance="+value["instance"],
              "--label","phishkeen.role=maintenance","--mount","type=volume,src="+exchange+",dst=/exchange"]
    if restored: common += ["--mount","type=volume,src="+restored+",dst=/restore"]
    helper = None
    try:
        docker("run","--rm",*common,"--cap-add","CHOWN","--user","0:0",value["image"],
               "python","-B","-m","phishkeen_runtime.maintenance","init")
        helper = docker("create","-i",*common,"--user","10001:20002",
               "--mount","type=volume,src="+value["volumes"]["state"]+",dst=/state",
               "--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=256m,mode=0700,uid=10001,gid=20002",value["image"],
               "python","-B","-m","phishkeen_runtime.maintenance",operation)
        if operation == "restore":
            docker("cp",str(archive),helper+":/exchange/import.enc")
            docker("run","--rm",*common,"--cap-add","CHOWN","--user","0:0",value["image"],
                   "python","-B","-m","phishkeen_runtime.maintenance","init")
        result = json.loads(docker("start","-ai",helper,data=struct.pack("!I",len(password))+password,timeout=180))
        if operation == "backup":
            with tempfile.TemporaryDirectory(prefix=".encrypted-export-",dir=archive.parent) as directory:
                copied = Path(directory)/"export.enc"
                docker("cp",helper+":/exchange/export.enc",str(copied))
                copied.chmod(0o600)
                with copied.open("rb") as stream: os.fsync(stream.fileno())
                os.link(copied,archive,follow_symlinks=False)
                directoryfd=os.open(archive.parent,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(directoryfd)
                finally:os.close(directoryfd)
        else: result.update(restored_volume=restored, state_subdirectory="state", activated=False)
        return result
    finally:
        if helper: docker("rm","-f",helper)
        docker("volume","rm",exchange)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "start", "stop", "status", "pair-code", "backup", "restore"])
    parser.add_argument("--archive",type=Path)
    args = parser.parse_args()
    if args.command == "build": result = {"image": build()}
    elif args.command == "start":
        image = (LOCAL / "image.id").read_text().strip() if (LOCAL / "image.id").exists() else build()
        result = start(image)
    elif args.command == "stop": result = stop(record())
    elif args.command == "status":
        value = record()
        result = {"instance": value["instance"], "containers": [{"role": c["Config"]["Labels"]["phishkeen.role"], "status": c["State"]["Status"]} for c in containers(value)]}
    elif args.command in {"backup","restore"}:
        require(args.archive is not None,"INVALID_REQUEST")
        password=getpass.getpass("Backup passphrase (at least 12 characters): ").encode()
        result=maintenance(record(),args.command,args.archive,password)
    else:
        data = get_pairing_code()
        # Only this explicit operator action prints a credential. Automated
        # qualification captures stdout in memory and never records it.
        print("Current one-use code; expires at " + data["expires_at"] + " (about " + str(data["expires_in_seconds"]) + " seconds). Paste only the code into http://127.0.0.1:18766/pair. Pre-restart codes are invalid.", file=sys.stderr)
        print(data["code"])
        return
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try: main()
    except Exception as error:
        code = getattr(error, "code", "OPERATION_FAILED")
        if isinstance(error, OSError): code = "OPERATION_OSERROR_" + str(error.errno)
        if type(error) is RuntimeError and str(error).startswith("DOCKER_OPERATION_FAILED:"): code = str(error)
        if isinstance(error,PairingCommandError): code = str(error)
        print(code, file=sys.stderr)
        raise SystemExit(1) from None
