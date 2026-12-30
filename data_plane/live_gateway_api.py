"""Single-worker gateway for live IoTGoat telemetry."""
from contextlib import asynccontextmanager
import hmac
import os
from pathlib import Path
import threading
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Response

from shared.contract import ContainmentDecision, EnforceResponse, PublishedDecision, TelemetryBundle
from .collector import GatewayCollector, MAX_AGE
from .response import respond

collector = GatewayCollector()


def authorize(authorization: str = Header(default="")):
    token = os.getenv("API_TOKEN", "")
    if len(token) < 32 or not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
        raise HTTPException(401, "Valid bearer token required", headers={"WWW-Authenticate": "Bearer"})


def archive(sample):
    root = Path("runs")
    root.mkdir(mode=0o700, exist_ok=True)
    name = root / time.strftime("telemetry-%Y%m%d.jsonl", time.gmtime())
    with open(name, "a", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(sample.model_dump_json() + "\n")


@asynccontextmanager
async def lifespan(_app):
    if len(os.getenv("API_TOKEN", "")) < 32:
        raise RuntimeError("Set a unique API_TOKEN with at least 32 characters")
    stop = threading.Event()
    on_sample = archive if os.getenv("ARCHIVE_TELEMETRY") == "1" else None
    worker = threading.Thread(target=collector.poll_loop, args=(stop, on_sample), daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=3)


app = FastAPI(
    title="IoTGoat • Laptop A",
    version="2.0",
    lifespan=lifespan,
    dependencies=[Depends(authorize)],
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.state.latest_decision = None


@app.get("/health")
def health():
    bundle = collector.current()
    return dict(
        ready=bundle is not None,
        max_age_s=MAX_AGE,
        last_error=collector.last_error,
        dry_run=os.getenv("ALLOW_LIVE_CHANGES") != "1",
        sample_age_s=round(time.time() - bundle.timestamp, 2) if bundle else None,
        sources=bundle.source_status if bundle else {},
    )


@app.get("/telemetry", response_model=TelemetryBundle)
def get_telemetry() -> TelemetryBundle:
    bundle = collector.current()
    if bundle is None:
        raise HTTPException(503, "Gateway sample missing, stale or unavailable")
    return bundle


@app.post("/decision", status_code=204)
def record_decision(decision: ContainmentDecision) -> None:
    app.state.latest_decision = PublishedDecision(**decision.model_dump(), timestamp=time.time())


@app.get("/decision")
def get_decision(response: Response) -> PublishedDecision | None:
    response.headers["Cache-Control"] = "no-store"
    return app.state.latest_decision


@app.post("/enforce", response_model=EnforceResponse)
def enforce(decision: ContainmentDecision) -> EnforceResponse:
    return respond(decision, collector.current)
