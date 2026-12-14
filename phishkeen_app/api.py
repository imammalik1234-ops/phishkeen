"""HTTP handlers for the existing closed v1 route catalog."""
import asyncio
import base64
import hashlib
import hmac
import json
import re
import time

from starlette.responses import JSONResponse
from phishkeen_contracts.lifecycle import TERMINAL
from phishkeen_contracts.validation import (ContractError, ROUTES, canonical, identifier, load_json, require,
                                          validate_api_request, validate_api_response)


async def json_body(request, maximum=8192):
    require(request.headers.get("content-type", "").split(";")[0] == "application/json", "INVALID_REQUEST")
    raw = bytearray()
    async with asyncio.timeout(10):
        async for chunk in request.stream():
            require(len(raw) + len(chunk) <= maximum, "INVALID_REQUEST")
            raw.extend(chunk)
    return load_json(bytes(raw), maximum=maximum)


def encode_cursor(key, value):
    raw = canonical(value)
    return base64.urlsafe_b64encode(raw + hmac.new(key, raw, hashlib.sha256).digest()).decode().rstrip("=")


def decode_cursor(key, value):
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        require(len(raw) > 32 and hmac.compare_digest(hmac.new(key, raw[:-32], hashlib.sha256).digest(), raw[-32:]), "INVALID_REQUEST")
        value = load_json(raw[:-32], maximum=512)
        require(value["expires"] > int(time.time()) and value["saved_only"] is True, "INVALID_REQUEST")
        return value
    except Exception:
        raise ContractError("INVALID_REQUEST") from None


class API:
    def __init__(self, manager, sessions):
        self.manager, self.store, self.sessions = manager, manager.store, sessions
        self.routes = []
        for route in ROUTES["routes"]:
            pattern = re.escape(route["path"])
            for field in route["path_parameters"]:
                pattern = pattern.replace(re.escape("{" + field + "}"), "(?P<" + field + ">[^/]+)")
            self.routes.append((route, re.compile(pattern)))

    async def dispatch(self, request):
        selected = [(r, pattern.fullmatch(request.url.path)) for r, pattern in self.routes if r["method"] == request.method]
        selected = [(r, match) for r, match in selected if match is not None]
        require(len(selected) == 1, "NOT_FOUND")
        route, match = selected[0]
        path, method, params = route["path"], request.method, match.groupdict()
        require(len(request.query_params.multi_items()) == len(request.query_params), "INVALID_REQUEST")
        query = dict(request.query_params)
        if route["query"]:
            require(set(query) <= {"limit", "cursor"}, "INVALID_REQUEST")
            try: query = {"limit": int(query.get("limit", "25")), "cursor": query.get("cursor")}
            except ValueError: raise ContractError("INVALID_REQUEST") from None
        body = None if route["request"] in {None, "raw_eml"} else await json_body(request)
        if body is None and route["request"] != "raw_eml":
            require(request.headers.get("content-length", "0") == "0", "INVALID_REQUEST")
        validate_api_request(method, path, params, query, body, authorized=True, csrf=True, origin=True,
                             content_type=request.headers.get("content-type"), content_encoding=request.headers.get("content-encoding", "identity"))
        key = (method, path)
        store, manager = self.store, self.manager
        if key == ("POST", "/api/v1/investigations"):
            require(len(store.history()) < 1000, "QUEUE_BUSY")
            data = store.create(body, manager.manifest, manager.epoch)
        elif key == ("PUT", "/api/v1/investigations/{id}/input"):
            data = await manager.upload(request, params["id"])
        elif key == ("GET", "/api/v1/investigations/{id}"): data = store.investigation(params["id"])
        elif key == ("GET", "/api/v1/runs/{id}"): data = store.run(params["id"])
        elif key == ("POST", "/api/v1/runs/{id}/cancel"): data = manager.cancel(params["id"])
        elif key == ("GET", "/api/v1/runs/{id}/report"): data = store.report(params["id"])
        elif key == ("GET", "/api/v1/runs/{id}/evidence/{evidence_id}"):
            data = next((e for e in store.report(params["id"])["graph"]["evidence"] if e["id"] == params["evidence_id"]), None)
            require(data is not None, "EVIDENCE_MISSING")
        elif key == ("POST", "/api/v1/runs/{id}/save"): data = store.save(params["id"])
        elif key == ("POST", "/api/v1/investigations/{id}/reanalyze"):
            inv = store.investigation(params["id"])
            require(body["profile_id"] == manager.manifest["profile_id"], "INVALID_REQUEST")
            require(inv["preserve_evidence"], "INPUT_UNAVAILABLE")
            with store.lock:
                objects = [json.loads(r[0]) for r in store.db.execute("SELECT o.manifest FROM objects o JOIN runs r ON r.id=o.run_id WHERE r.investigation_id=? AND o.state='available'", (inv["id"],))]
            original = next((o for o in objects if o["retention"] == "preserved_original"), None)
            require(original is not None, "INPUT_UNAVAILABLE")
            raw = store.read_object(store.live_object(original["id"]))
            require(manager.slots.acquire(blocking=False), "QUEUE_BUSY")
            manager.slots.release()
            require(manager.uploads.acquire(blocking=False), "QUEUE_BUSY")
            manager.uploads.release()
            store.reanalyze(inv["id"], manager.manifest, manager.epoch)
            class Reuse:
                headers = {"content-length": str(len(raw))}
                async def stream(self):
                    for offset in range(0, len(raw), 65536): yield raw[offset:offset+65536]
            data = await manager.upload(Reuse(), inv["id"])
        elif key == ("GET", "/api/v1/history"):
            items = store.history(saved_only=True)
            if query["cursor"]:
                cursor = decode_cursor(self.sessions.key, query["cursor"])
                items = [x for x in items if (x["created_at"], x["id"]) < (cursor["created_at"], cursor["id"])]
            selected = items[:query["limit"]]
            cursor = None
            if len(items) > len(selected):
                last = selected[-1]
                cursor = encode_cursor(self.sessions.key, {"created_at": last["created_at"], "id": last["id"], "saved_only": True, "expires": int(time.time()) + 3600})
            data = {"items": selected, "next_cursor": cursor}
        elif key == ("DELETE", "/api/v1/investigations/{id}"):
            try: inv = store.investigation(params["id"])
            except ContractError as error:
                require(error.code == "NOT_FOUND", error.code)
                inv = None
            if inv is not None:
                run = store.run(inv["current_run_id"])
                if run["state"] not in TERMINAL:
                    manager.cancel(run["id"])
                deadline = time.monotonic() + 45
                while run["id"] in manager.inflight or store.run(run["id"])["state"] not in TERMINAL:
                    require(time.monotonic() < deadline, "WORKER_UNAVAILABLE")
                    await asyncio.sleep(0.05)
            data = store.delete(params["id"])
        elif key == ("GET", "/api/v1/capabilities"): data = manager.manifest
        elif key == ("GET", "/api/v1/settings"): data = store.settings()
        elif key == ("PATCH", "/api/v1/settings"): data = store.patch_settings(body)
        else: raise ContractError("NOT_FOUND")
        envelope = {"schema_version": "1.0.0", "data": data, "diagnostic_id": identifier("diagnostic")}
        validate_api_response(method, path, route["success_status"], envelope)
        return JSONResponse(envelope, status_code=route["success_status"])
