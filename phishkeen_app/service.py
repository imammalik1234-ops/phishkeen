"""Bounded upload admission and single-consumer investigation orchestration."""
import asyncio
import copy
from datetime import datetime, timezone
import io
import os
from pathlib import Path
import queue
import socket
import stat
import threading
import time
from types import SimpleNamespace

from phishkeen_contracts.ipc import Registration
from phishkeen_contracts.lifecycle import TERMINAL
from phishkeen_contracts.validation import ContractError, identifier, require
from phishkeen_input import InputLimits, InputRejected, InputStore
from phishkeen_parser.integration import _result
from phishkeen_runtime.controller_protocol import ControllerClient
from phishkeen_runtime.session import Session
from .config import POLICY, manifest, utc
from .reports import build


class UploadStream:
    def __init__(self, cancelled, idle_ms, duration_ms):
        self.items = queue.Queue(maxsize=2)
        self.cancelled, self.idle = cancelled, idle_ms / 1000
        self.deadline = time.monotonic() + duration_ms / 1000
        self.last = time.monotonic()

    def read(self, size):
        while True:
            if self.cancelled.is_set(): raise InputRejected("INTERRUPTED")
            now = time.monotonic()
            if now >= self.deadline or now - self.last >= self.idle: raise InputRejected("UPLOAD_TIMEOUT")
            try: value = self.items.get(timeout=0.02)
            except queue.Empty: continue
            self.last = time.monotonic()
            if value is None: return b""
            require(len(value) <= size, "INVALID_REQUEST")
            return value

    def feed(self, value):
        while True:
            if self.cancelled.is_set(): raise InputRejected("INTERRUPTED")
            if time.monotonic() >= self.deadline: raise InputRejected("UPLOAD_TIMEOUT")
            try:
                self.items.put(value, timeout=0.02)
                return
            except queue.Full: continue


class Manager:
    def __init__(self, config, store):
        self.config, self.store = config, store
        self.epoch, self.manifest = identifier("epoch"), manifest(config.image)
        key_path = config.control_key
        require(not key_path.is_symlink() and key_path.stat().st_mode & 0o077 == 0, "CONTROL_KEY_PERMISSIONS")
        self.controller = ControllerClient(config.control_socket, key_path.read_bytes(), self.epoch)
        self.jobs = queue.Queue(maxsize=config.queue_size)
        self.slots, self.uploads = threading.BoundedSemaphore(2), threading.BoundedSemaphore(1)
        self.cancel_events, self.lock = {}, threading.RLock()
        self.inflight = set()
        self.stopping = threading.Event()
        self.healthy = True
        path = Path(config.worker_socket)
        if path.exists() or path.is_symlink():
            require(stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == os.getuid(), "IPC_ENDPOINT")
            path.unlink()
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(path))
        os.chmod(path, 0o660)
        self.listener.listen(4)
        self.listener.settimeout(10)
        self.thread = threading.Thread(target=self.work, name="phishkeen-investigations", daemon=False)

    def start(self):
        self.store.reconcile()
        self.thread.start()

    def close(self):
        self.stopping.set()
        with self.lock:
            for event in self.cancel_events.values(): event.set()
        self.thread.join(timeout=45)
        require(not self.thread.is_alive(), "SHUTDOWN_TIMEOUT")
        self.listener.close()
        Path(self.config.worker_socket).unlink(missing_ok=True)

    def event(self, run_id):
        with self.lock:
            return self.cancel_events.setdefault(run_id, threading.Event())

    def cancel(self, run_id):
        with self.lock:
            run = self.store.run(run_id)
            if run["state"] in TERMINAL:
                require(run["state"] == "cancelled", "CANCEL_CONFLICT")
                return run
            if run["state"] == "cancelling": return run
            run = self.store.update(run_id, "cancel_requested")
            self.event(run_id).set()
            if run_id not in self.inflight:
                run = self.store.update(run_id, "cancel_confirmed")
                self.cancel_events.pop(run_id,None)
            return run

    def admitted(self, stream, inv, expected):
        run_id, object_id = inv["current_run_id"], None
        limits = InputLimits(POLICY.raw_input_bytes, 65536, self.config.upload_idle_ms, self.config.upload_ms, 1, POLICY.raw_input_bytes)
        try:
            with InputStore(limits, parent="/tmp") as inputs:
                with inputs.receive(stream, investigation_id=inv["id"], run_id=run_id, expected_bytes=expected,
                                    cancelled=self.event(run_id).is_set) as admitted:
                    original, evidence = admitted.manifest, admitted.evidence
                    object_id = original["id"]
                    chunks = (admitted.read_at(offset, 65536) for offset in range(0, original["byte_length"], 65536))
                    self.store.put(object_id, chunks)
                    self.store.track_object(original)
                    require(not self.event(run_id).is_set(), "INTERRUPTED")
                    return SimpleNamespace(manifest=original, evidence=evidence)
        except BaseException:
            if object_id is not None: self.store.cleanup_object(object_id)
            raise

    async def upload(self, request, inv_id):
        require(self.healthy and not self.stopping.is_set(), "WORKER_UNAVAILABLE")
        require(self.uploads.acquire(blocking=False), "QUEUE_BUSY")
        reserved, run_id, task, stream = False, None, None, None
        try:
            require(self.slots.acquire(blocking=False), "QUEUE_BUSY")
            reserved = True
            inv = self.store.investigation(inv_id)
            run_id = inv["current_run_id"]
            require(self.store.run(run_id)["state"] == "awaiting_input", "STATE_CONFLICT")
            length = request.headers.get("content-length", "")
            require(length.isascii() and length.isdecimal() and len(length) <= 10, "INVALID_REQUEST")
            expected = int(length)
            require(0 < expected <= POLICY.raw_input_bytes, "UPLOAD_TOO_LARGE" if expected > POLICY.raw_input_bytes else "UPLOAD_INCOMPLETE")
            with self.lock:
                self.receiving = getattr(self, "receiving", set()) | {run_id}
                self.inflight.add(run_id)
                self.store.update(run_id, "input_started")
            event = self.event(run_id)
            stream = UploadStream(event, self.config.upload_idle_ms, self.config.upload_ms)
            task = asyncio.create_task(asyncio.to_thread(self.admitted, stream, inv, expected))
            actual = 0
            async with asyncio.timeout(self.config.upload_ms / 1000):
                iterator = request.stream().__aiter__()
                while True:
                    try: block = await asyncio.wait_for(anext(iterator), self.config.upload_idle_ms / 1000)
                    except StopAsyncIteration: break
                    actual += len(block)
                    require(actual <= expected and actual <= POLICY.raw_input_bytes, "UPLOAD_TOO_LARGE")
                    for offset in range(0, len(block), 65536):
                        await asyncio.to_thread(stream.feed, block[offset:offset+65536])
                require(actual == expected, "UPLOAD_INCOMPLETE")
                await asyncio.to_thread(stream.feed, None)
                admitted = await asyncio.shield(task)
            with self.lock:
                require(not event.is_set(), "INTERRUPTED")
                queued = self.store.update(run_id, "input_finalized")
                self.jobs.put_nowait(admitted)
                reserved = False  # The consumer now owns this slot.
            return queued
        except BaseException as error:
            if run_id is not None and task is not None:
                self.event(run_id).set()
                try: await asyncio.shield(task)
                except Exception: pass
            if run_id is not None:
                run = self.store.run(run_id)
                if run["state"] == "cancelling": self.store.update(run_id, "cancel_confirmed")
                elif run["state"] == "receiving": self.store.update(run_id, "upload_aborted")
                elif run["state"] == "queued" and reserved: self.store.update(run_id,"fatal")
            if isinstance(error,queue.Full):raise ContractError("QUEUE_BUSY") from None
            if isinstance(error, TimeoutError): raise ContractError("UPLOAD_TIMEOUT") from None
            if type(error).__name__ == "ClientDisconnect": raise ContractError("UPLOAD_INCOMPLETE") from None
            raise
        finally:
            if run_id is not None:
                with self.lock:
                    self.receiving = getattr(self, "receiving", set()) - {run_id}
                    if reserved:
                        self.inflight.discard(run_id)
                        self.cancel_events.pop(run_id,None)
            if reserved: self.slots.release()
            self.uploads.release()

    def commit(self, admitted, result, reason):
        run_id = admitted.manifest["run_id"]
        with self.lock:
            run = self.store.run(run_id)
            if run["state"] == "cancelling": reason = "cancelled"
            elif run["state"] == "running" and reason != "interrupted": run = self.store.update(run_id, "worker_terminal")
            deadline=self.store.preservation_deadline(run["investigation_id"])
            run = dict(run, preserve_evidence=self.store.investigation(run["investigation_id"])["preserve_evidence"]
                       and deadline is not None and deadline > utc())
            report = build(run, result, reason=reason)
            for obj in report["graph"]["objects"][1:]:
                self.store.put(obj["id"], [result.read_descriptor(obj["id"])])
                self.store.track_object(obj | {"storage_state": "finalized_unreferenced"})
            return self.store.commit_report(run_id, report)

    def execute(self, admitted):
        run_id, inv_id = admitted.manifest["run_id"], admitted.manifest["investigation_id"]
        provision, snapshot, removal, session, analysis_limit, worker_lost = None, None, False, None, False, False
        try:
            run = self.store.run(run_id)
            if run["state"] == "cancelled": return
            require(not self.event(run_id).is_set() and not self.stopping.is_set(), "INTERRUPTED")
            provision = self.controller.request("create", investigation_id=inv_id, run_id=run_id)
            require(provision["application_epoch"] == self.epoch and provision["investigation_id"] == inv_id
                    and provision["run_id"] == run_id and provision["image_digest"] == self.config.image, "IMAGE_IDENTITY")
            registration = Registration(self.epoch, provision["worker_generation"], self.config.image,
                                        provision["key_id"], bytes.fromhex(provision["key"]))
            sock, _ = self.listener.accept()
            with sock:
                session = Session(sock, registration, self.manifest, admitted, provision["lease_id"], cancelled=self.event(run_id).is_set)
                raw = self.store.read_object(admitted.manifest)
                def assigned():
                    self.store.update(run_id, "dispatch", started_at=utc(), worker_generation=registration.worker_generation)
                snapshot = session.run((raw[i:i+65536] for i in range(0, len(raw), 65536)), assigned=assigned,
                                       commit=lambda result,reason: self.commit(admitted, result, reason))
        except Exception as error:
            analysis_limit = (session is not None and session.admission.analysis_deadline is not None
                              and time.monotonic() >= session.admission.analysis_deadline)
            worker_lost = session is not None and session.admission.scope is not None and isinstance(error, (EOFError, OSError))
            if not self.event(run_id).is_set():
                self.store.diagnostic("WORKER_ANALYSIS_LIMIT" if analysis_limit else "WORKER_LOST" if worker_lost else "WORKER_EXECUTION_FAILED")
                # ContractError carries a stable category, never an input value
                # or exception string. Preserve it for local failure diagnosis.
                if isinstance(error,ContractError): self.store.diagnostic(error.code)
                elif isinstance(error,TimeoutError): self.store.diagnostic("WORKER_IO_TIMEOUT")
        finally:
            if provision is not None:
                try:
                    reply = self.controller.request("stop", investigation_id=inv_id, run_id=run_id, generation=provision["worker_generation"])
                    removal = reply["removed"] is True
                except Exception:
                    self.healthy = False
                    self.store.diagnostic("WORKER_REMOVAL_UNVERIFIED")
            else: removal = True
            run = self.store.run(run_id)
            if snapshot is None and run["state"] not in TERMINAL:
                cancelled = self.event(run_id).is_set() and removal
                if cancelled and run["state"] != "cancelling": self.store.update(run_id, "cancel_requested")
                failure = _result(admitted, failure="PARSER_CANCELLED" if cancelled else "PARSER_TIMEOUT" if analysis_limit else "PARSER_FAILURE", policy=POLICY)
                try: self.commit(admitted, failure, "cancelled" if cancelled else "finished" if analysis_limit else "interrupted" if worker_lost else "failed")
                finally: failure.close()
            self.store.reconcile(startup=False)

    def work(self):
        last_cleanup = time.monotonic()
        while not self.stopping.is_set() or not self.jobs.empty():
            try: admitted = self.jobs.get(timeout=0.2)
            except queue.Empty:
                if time.monotonic() - last_cleanup > 60:
                    self.store.reconcile(startup=False)
                    last_cleanup = time.monotonic()
                continue
            try:
                if self.healthy: self.execute(admitted)
                else:
                    self.event(admitted.manifest["run_id"]).set()
                    self.execute(admitted)
            except Exception:
                self.healthy = False
                self.store.diagnostic("ORCHESTRATOR_FAILED")
            finally:
                with self.lock:
                    self.cancel_events.pop(admitted.manifest["run_id"], None)
                    self.inflight.discard(admitted.manifest["run_id"])
                self.slots.release()
                self.jobs.task_done()
