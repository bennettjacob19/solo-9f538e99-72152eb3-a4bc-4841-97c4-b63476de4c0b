"""FastAPI application for the offline edge-HTTPS chain planner."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .health import get_health_monitor
from .schemas import PlanRequest, PlanResponse
from .service import APIError, debug_traceback, plan_chain

logger = logging.getLogger("chain_planner")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Start the single background readiness probe at process boot so the first
    # real OpenSSL sample round is already in flight by the time Compose runs
    # its first health check.  The probe is independent of planning requests.
    monitor = get_health_monitor()
    monitor.start()
    logger.info("health probe started (ttl=%ss, timeout=%ss, binary=%s)",
                monitor.ttl, monitor.probe_timeout, monitor.binary)
    try:
        yield
    finally:
        monitor.stop()


app = FastAPI(
    title="Edge HTTPS Chain Planner",
    version=__version__,
    description=(
        "Offline API for rotating an edge HTTPS gateway root certificate. "
        "Given the domain, activation instant, leaf certificate, up to 12 "
        "candidate intermediate/cross certificates, each terminal group's "
        "trust roots and a whole-chain DER byte cap, the service returns the "
        "minimum-DER ordered PEM chain that OpenSSL verifies for every group "
        "(validity at activation time, TLS server purpose, hostname). If no "
        "common chain exists it reports per-group standalone feasibility. "
        "The /healthz endpoint runs the same OpenSSL verification path against "
        "a built-in sample chain and only returns 200 after that probe passes."
    ),
    # /docs is served below with vendored Swagger UI assets so the page works
    # on an air-gapped operator network (no CDN dependency).
    docs_url=None,
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/docs", include_in_schema=False, summary="Offline Swagger UI")
def docs_page():
    return get_swagger_ui_html(
        openapi_url="/openapi.json",
        title=f"{app.title} {__version__} - /docs",
        swagger_js_url="/static/swagger/swagger-ui-bundle.js",
        swagger_css_url="/static/swagger/swagger-ui.css",
        swagger_favicon_url="/static/swagger/favicon-32x32.png",
    )


@app.exception_handler(APIError)
async def api_error_handler(_request, exc: APIError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "details": exc.details,
            }
        },
    )


@app.exception_handler(Exception)
async def unhandled_error_handler(_request, exc: Exception) -> JSONResponse:
    logger.error("unhandled error: %s\n%s", exc, debug_traceback(exc))
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "internal planning error; see server logs",
            }
        },
    )


@app.get(
    "/healthz",
    tags=["meta"],
    summary="Readiness probe (real OpenSSL sample-chain verification)",
    responses={
        200: {"description": "The built-in sample chain was verified with the "
                              "configured OpenSSL and a temporary directory within "
                              "the result TTL."},
        503: {"description": "No usable fresh result yet: first probe running, "
                            "result stale and re-checking, or the latest probe failed "
                            "(reason and OpenSSL output included)."},
    },
)
def healthz() -> JSONResponse:
    """Docker Compose healthcheck target.

    The response is produced from the single background probe round and never
    waits for a full round beyond ``HEALTH_HTTP_WAIT`` (default 2s), so it
    always answers inside the Compose 5s health-check deadline.  Concurrent
    probes share the one in-flight round.
    """
    status_code, payload = get_health_monitor().evaluate()
    return JSONResponse(status_code=status_code, content=payload)


@app.get("/", tags=["meta"], summary="Service pointer")
def root() -> dict:
    return {
        "service": "edge-chain-planner",
        "version": __version__,
        "docs": "/docs",
        "openapi": "/openapi.json",
        "healthz": "/healthz",
        "endpoint": "POST /api/v1/chain/plan",
    }


@app.post(
    "/api/v1/chain/plan",
    response_model=PlanResponse,
    tags=["chain planning"],
    summary="Plan the minimum-byte common PEM chain",
)
def plan(request: PlanRequest) -> PlanResponse:
    result = plan_chain(request)
    return PlanResponse.model_validate(result)
