from __future__ import annotations

import asyncio
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api import (
    alerts,
    assets,
    auth,
    changes,
    dashboard,
    domains,
    health,
    ingest,
    scans,
    users,
    vulnerabilities,
)
from app.core.config import settings
from app.core.errors import AppError, app_error_handler
from app.core.logging import configure_logging
from app.db.init_db import initialize_database
from app.db.session import dispose_engine
from app.worker import worker_loop

VERSION = "0.1.0"


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    if settings.auto_create_tables:
        await initialize_database()
    stop_event = asyncio.Event()
    task: asyncio.Task | None = None
    if settings.worker_enabled:
        task = asyncio.create_task(worker_loop(stop_event))
    yield
    if task is not None:
        stop_event.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    await dispose_engine()


app = FastAPI(
    title=settings.app_name,
    version=VERSION,
    description=(
        "Attack surface management API for ingesting AegisASM scanner reports, "
        "tracking assets and vulnerabilities, and monitoring changes over time."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID"],
)


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


@app.exception_handler(AppError)
async def handle_app_error(request: Request, exc: AppError):
    return await app_error_handler(request, exc)


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, exc: RequestValidationError):
    errors = [
        {
            "pointer": "/" + "/".join(str(part) for part in error.get("loc", ())),
            "code": "validation",
            "message": str(error.get("msg", "invalid value")),
        }
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        media_type="application/problem+json",
        content={
            "type": "https://aegisasm.local/errors/validation",
            "title": "Validation Error",
            "status": 422,
            "detail": "request validation failed",
            "instance": request.url.path,
            "errors": errors,
        },
    )


@app.exception_handler(StarletteHTTPException)
async def handle_http_error(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        media_type="application/problem+json",
        content={
            "type": "https://aegisasm.local/errors/http",
            "title": "HTTP Error",
            "status": exc.status_code,
            "detail": str(exc.detail),
            "instance": request.url.path,
        },
    )


@app.exception_handler(IntegrityError)
async def handle_integrity_error(request: Request, exc: IntegrityError):
    return JSONResponse(
        status_code=409,
        media_type="application/problem+json",
        content={
            "type": "https://aegisasm.local/errors/conflict",
            "title": "Conflict",
            "status": 409,
            "detail": "the request conflicts with existing data",
            "instance": request.url.path,
        },
    )


@app.get("/", include_in_schema=False)
async def root():
    return {
        "name": settings.app_name,
        "version": VERSION,
        "docs": "/docs",
        "api": settings.api_prefix,
    }


app.include_router(health.router)
app.include_router(health.router, prefix=settings.api_prefix)
app.include_router(auth.router, prefix=settings.api_prefix)
app.include_router(users.router, prefix=settings.api_prefix)
app.include_router(domains.router, prefix=settings.api_prefix)
app.include_router(assets.router, prefix=settings.api_prefix)
app.include_router(scans.router, prefix=settings.api_prefix)
app.include_router(vulnerabilities.router, prefix=settings.api_prefix)
app.include_router(changes.router, prefix=settings.api_prefix)
app.include_router(alerts.router, prefix=settings.api_prefix)
app.include_router(dashboard.router, prefix=settings.api_prefix)
app.include_router(ingest.router, prefix=settings.api_prefix)
