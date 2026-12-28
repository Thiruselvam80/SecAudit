import asyncio
import hmac
import sqlite3
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .store import AuditError

WEB = Path(__file__).parent / "web"


class Approval(BaseModel):
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


async def schedule(audit, seconds):
    while True:
        await asyncio.sleep(seconds)
        try:
            await asyncio.to_thread(audit.scan, "Scheduled")
        except (AuditError, OSError, sqlite3.Error) as exc:
            with suppress(sqlite3.Error):
                with audit.connect() as conn:
                    audit.event(conn, f"Scheduled scan failed · {exc}")


def create_app(audit, token):
    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(schedule(audit, audit.interval)) if audit.interval else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(title="SecAudit", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
            "Referrer-Policy": "no-referrer",
        })
        return response

    @app.exception_handler(AuditError)
    async def failed(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    def auth(authorization: str = Header("")):
        if not hmac.compare_digest(authorization.encode(), ("Bearer " + token).encode()):
            raise HTTPException(401, "Enter the access token from your SecAudit terminal.")

    api = APIRouter(prefix="/api", dependencies=[Depends(auth)])

    @api.get("/overview")
    def overview():
        return audit.summary()

    @api.get("/scans/{scan_id}")
    def report(scan_id: int):
        return JSONResponse(audit.report(scan_id),
                            headers={"Content-Disposition": f'attachment; filename="secaudit-{scan_id}.json"'})

    @api.post("/scans")
    def scan():
        return audit.scan()

    @api.post("/findings/{item}/review")
    def review(item: int):
        audit.review(item)
        return {"reviewed": True}

    @api.get("/baselines/preview")
    def preview():
        return audit.preview()

    @api.post("/baselines")
    def approve(body: Approval):
        if audit.demo:
            raise AuditError("Demo baseline is fixed.")
        version = audit.approve(body.digest, "Dashboard")
        audit.scan("Approval")
        return {"version": version}

    @api.post("/demo/{action}")
    def demo(action: str):
        if action not in ("change", "restore"):
            raise HTTPException(404)
        return audit.simulate(action == "change")

    app.include_router(api)

    @app.get("/")
    def index():
        return FileResponse(WEB / "index.html")

    @app.get("/{name}")
    def assets(name: str):
        if name not in ("app.js", "style.css", "mark.svg"):
            raise HTTPException(404)
        return FileResponse(WEB / name)

    return app
