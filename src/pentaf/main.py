"""FastAPI application entrypoint.

Run with:  uvicorn pentaf.main:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from .core.db import init_db
from .web.routes import router

app = FastAPI(title="PentAF", description="Pentest Automation Framework")
app.include_router(router)

_STATIC = Path(__file__).parent / "web" / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")


@app.on_event("startup")
def _startup() -> None:
    init_db()
