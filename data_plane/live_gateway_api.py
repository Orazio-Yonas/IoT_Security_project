"""Single-worker gateway for live IoTGoat telemetry."""
from contextlib import asynccontextmanager
import hmac
import logging
import os
from pathlib import Path
import threading
import time
from uuid import UUID
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from shared.contract import TelemetryBundle, ContainmentDecision, EnforceResponse
from . import audit
from .collector import GatewayCollector, LAN_IP, MAX_AGE
from .response import respond
from .review import analyze, policy_file
from .scapy_dns import Monitor, CLIENT

collector = GatewayCollector()
dns_monitor = Monitor()


def authorize(authorization: str = Header(default="")):
    token = os.getenv("API_TOKEN", "")
    if len(token) < 32 or not hmac.compare_digest(authorization.encode(), ("Bearer "+token).encode()):
        raise HTTPException(401, "Valid bearer token required", headers={"WWW-Authenticate":"Bearer"})


def archive(sample):
    root = Path("runs")
    root.mkdir(mode=0o700, exist_ok=True)
    name = root / time.strftime("telemetry-%Y%m%d.jsonl", time.gmtime())
    with open(name, "a", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(sample.model_dump_json()+"\n")


@asynccontextmanager
async def lifespan(app):
    if len(os.getenv("API_TOKEN", "")) < 32:
        raise RuntimeError("Set a unique API_TOKEN with at least 32 characters")
    policy = policy_file(os.getenv("IOTGOAT_POLICY", "config/lab.json"))
    if policy["gateway_ip"] != LAN_IP or policy["client_ip"] != CLIENT:
        raise RuntimeError("Policy and configured IP addresses disagree")
    app.state.policy = policy
    stop = threading.Event()
    on_sample = archive if os.getenv("ARCHIVE_TELEMETRY") == "1" else None
    with dns_monitor.running(os.getenv("IOTGOAT_DNS_IFACE")):
        worker = threading.Thread(
            target=collector.poll_loop, args=(stop, dns_monitor, on_sample), kwargs={"policy": policy}, daemon=True,
        )
        worker.start()
        try:
            yield
        finally:
            stop.set()
            worker.join(timeout=3)


app = FastAPI(title="IoTGoat • Laptop A", version="2.0", lifespan=lifespan,
              dependencies=[Depends(authorize)], docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
def health():
    bundle = collector.current()
    return dict(ready=bundle is not None, max_age_s=MAX_AGE, last_error=collector.last_error,
                dry_run=os.getenv("ALLOW_LIVE_CHANGES") != "1",
                sample_age_s=round(time.time()-bundle.timestamp, 2) if bundle else None,
                sources=bundle.source_status if bundle else {},
                dns_observed=bool(bundle and bundle.dns_window is not None))


@app.get("/telemetry", response_model=TelemetryBundle)
def get_telemetry() -> TelemetryBundle:
    bundle = collector.current()
    if bundle is None:
        raise HTTPException(503, "Gateway sample missing, stale or unavailable")
    return bundle


@app.get("/analysis")
def get_analysis():
    return analyze(get_telemetry(), app.state.policy)


@app.post("/enforce", response_model=EnforceResponse)
def enforce_policy(decision: ContainmentDecision) -> EnforceResponse:
    return respond(decision, collector.current, app.state.policy)


@app.put("/audit/events/{event_id}")
async def put_audit_event(event_id: UUID, request: Request) -> Response:
    """Validate and store the controller's original audit bytes."""
    body = await request.body()
    try:
        await run_in_threadpool(audit.save_record, event_id, body)
    except audit.AuditConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, "Invalid audit record") from exc
    except OSError as exc:
        logging.warning("Gateway audit unavailable (%s)", type(exc).__name__)
        raise HTTPException(503, "Gateway audit unavailable") from exc
    return Response(status_code=200)
