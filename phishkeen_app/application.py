"""Integrated FastAPI application factory and safe browser endpoints."""
from contextlib import asynccontextmanager
import asyncio
from pathlib import Path

from fastapi import FastAPI, Request
from starlette.exceptions import HTTPException
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from phishkeen_contracts.validation import ContractError, ROUTES, canonical, public_error, require, validate
from phishkeen_input import InputRejected
from .api import API, json_body
from .security import PAIRING_MESSAGES, SecurityMiddleware, Sessions
from .operator import Operator
from .service import Manager
from .storage import Store
from .ui import UI, document


def create_app(config):
    store = Store(config.state)
    try:
        sessions = Sessions(config.state)
        manager = Manager(config, store)
    except BaseException:
        store.close()
        raise
    api, ui = API(manager, sessions), UI(manager)
    operator = Operator(config.state / "pairing.sock", sessions, manager.epoch, config.image)

    @asynccontextmanager
    async def lifespan(app):
        try:
            manager.start()
            await operator.start()
            yield
        finally:
            try:
                try:
                    if hasattr(operator,"server"): await operator.close()
                finally: manager.close()
            finally: store.close()

    app = FastAPI(title="PhishKeen", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.manager, app.state.sessions = manager, sessions
    app.add_middleware(SecurityMiddleware, config=config, sessions=sessions, diagnostic=store.diagnostic)

    async def error(request, exception):
        code = getattr(exception, "code", "INTERNAL_ERROR")
        if isinstance(exception, HTTPException): code = "NOT_FOUND"
        if code not in ROUTES["error_status"]:
            code = "INVALID_REQUEST" if isinstance(exception, (ContractError, InputRejected)) else "INTERNAL_ERROR"
        envelope = public_error(code)
        if code == "INTERNAL_ERROR":
            envelope["error"]["diagnostic_id"] = store.diagnostic(code)
        elif request.url.path == "/pair":
            reason = getattr(exception,"reason",None)
            envelope["error"]["diagnostic_id"] = sessions.pairing_diagnostic(code, "FORM", store.diagnostic, reason)
            if reason: envelope["error"]["message"] = PAIRING_MESSAGES[reason]
        if request.method == 'GET' and 'text/html' in request.headers.get('accept', '') and not request.url.path.startswith('/api/') and request.url.path not in {'/pair', '/health'}:
            # Use only the closed public error vocabulary; never echo a URL or
            # exception detail that may contain evidence or credentials.
            from .ui import escape
            body = '<section class="card"><h2>This view is unavailable</h2><p>' + escape(envelope['error']['message']) + '</p><p>Return to Overview to find retained investigations. If the application restarted, reconnect this browser.</p><p class="mono">Diagnostic ' + escape(envelope['error']['diagnostic_id']) + '</p><a class="button" href="/">Return to Overview</a> <a href="/pair">Reconnect browser</a></section>'
            return HTMLResponse(document('Unable to open view', body, getattr(request.state, 'session', {}).get('csrf', '')), status_code=ROUTES['error_status'][code])
        return JSONResponse(envelope, status_code=ROUTES["error_status"][code])

    for exception in (ContractError, InputRejected, HTTPException, Exception):
        app.add_exception_handler(exception, error)

    @app.get("/health")
    async def health():
        ready = manager.healthy and manager.thread.is_alive()
        if ready:
            try: ready = (await asyncio.to_thread(manager.controller.request, "status"))["ready"]
            except Exception: ready = False
        return JSONResponse({"status": "ready" if ready else "unavailable"}, status_code=200 if ready else 503)

    @app.get("/pair")
    async def pair_page(request: Request):
        try:
            sessions.session(request.state.cookies.get("pk_session"))
            return RedirectResponse("/", status_code=303)
        except ContractError:
            pass
        cookie, token = sessions.bootstrap(request.state.cookies.get("pk_bootstrap"))
        body = '<section class="card"><h2>Connect this browser</h2><p>In a WSL terminal in the project folder, run:</p><pre>.venv/app/bin/python -B tools/phishkeen.py pair-code</pre><p>Paste only the code from the latest output. The command obtains a current one-use code when you need it; no application restart is required. Codes expire ten minutes after issuance.</p><p>If this page has been open for five minutes, or PhishKeen restarted, <a href="/pair">reload the pairing page</a> before entering a code.</p><form id="pair-form"><label>Pairing code<input name="code" type="password" autocomplete="off" required></label><button type="submit">Connect browser</button></form></section>'
        response = HTMLResponse(document("Connect browser", body, token, pairing=True))
        response.set_cookie("pk_bootstrap", cookie, httponly=True, samesite="strict", secure=False, max_age=300, path="/")
        return response

    @app.post("/pair")
    async def pair(request: Request):
        body = await json_body(request, 4096)
        require(isinstance(body, dict) and set(body) == {"code", "csrf"}, "INVALID_REQUEST")
        cookie = sessions.pair(request.state.cookies.get("pk_bootstrap"), body["csrf"], body["code"])
        response = JSONResponse({"connected": True})
        response.set_cookie("pk_session", cookie, httponly=True, samesite="strict", secure=False, max_age=28800, path="/")
        response.delete_cookie("pk_bootstrap", path="/", samesite="strict", httponly=True)
        return response

    @app.get("/session")
    async def session(request: Request):
        return JSONResponse({"csrf": request.state.session["csrf"]})

    @app.post("/logout")
    async def logout(request: Request):
        with sessions.lock: sessions.records.pop(request.state.cookies.get("pk_session"), None)
        response = JSONResponse({"disconnected": True})
        response.delete_cookie("pk_session", path="/", httponly=True, samesite="strict")
        return response

    @app.get("/assets/{name}")
    async def asset(name: str):
        require(name in {"app.js", "app.css", "mark.svg", "experience.js", "experience.css"}, "NOT_FOUND")
        return Response((Path(__file__).parent / "assets" / name).read_bytes(),
                        media_type="image/svg+xml" if name == 'mark.svg' else "text/javascript" if name.endswith('.js') else "text/css")

    @app.api_route("/api/v1/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def api_route(request: Request):
        return await api.dispatch(request)

    @app.get("/runs/{run_id}/export")
    async def export(run_id: str):
        validate("RunId", run_id)
        report = store.report(run_id)
        return Response(canonical(report), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="' + run_id + '.json"'})

    @app.get("/{path:path}")
    async def browser(request: Request, path: str):
        return HTMLResponse(ui.render(request, "/" + path))

    return app
