"""Launch this Black Star tool on the loopback interface only."""
from pathlib import Path
import os

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware

os.chdir(Path(__file__).resolve().parent)
from core.db import init_db
init_db()
from api import router

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.include_router(router)
app.mount("/static", StaticFiles(directory="static"))

@app.middleware("http")
async def local(request: Request, call_next):
    headers = request.headers
    if headers.get("sec-fetch-site") in {"cross-site", "same-site"} or (
        "origin" in headers and headers["origin"] != "http://" + headers["host"]
    ):
        return PlainTextResponse("Only same-origin requests are accepted.", 403)
    result = await call_next(request)
    result.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https://tile.openstreetmap.org; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'; object-src 'none'"
    )
    result.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    result.headers["X-Content-Type-Options"] = "nosniff"
    result.headers["Cache-Control"] = "no-store"
    return result

@app.get("/")
def root():
    return RedirectResponse("/tools/company")

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8090, access_log=False, proxy_headers=False)
