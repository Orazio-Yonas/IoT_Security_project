"""Read-only local dashboard. The gateway credential stays on the server."""
from http.client import HTTPException as HTTPClientError
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import TypeAdapter
from starlette.middleware.trustedhost import TrustedHostMiddleware

from shared.contract import PublishedDecision

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
report = TypeAdapter(PublishedDecision | None)


@app.middleware("http")
async def local_headers(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"
    )
    return response


@app.get("/api/decision")
def latest_decision() -> PublishedDecision | None:
    token = os.getenv("API_TOKEN", "")
    if not token:
        raise HTTPException(503, "Set API_TOKEN on the dashboard server.")
    gateway = os.getenv("GATEWAY_URL", "http://127.0.0.1:8000").strip().rstrip("/")
    try:
        request = Request(gateway + "/decision")
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        with urlopen(request, timeout=3) as response:
            return report.validate_json(response.read())
    except HTTPError as error:
        if error.code == 401:
            raise HTTPException(502, "Check the dashboard server’s API_TOKEN.") from None
        if error.code == 404:
            raise HTTPException(502, "Restart the updated gateway API to enable /decision.") from None
        raise HTTPException(502, "The gateway could not return a decision.") from None
    except (OSError, HTTPClientError, ValueError):
        raise HTTPException(502, "Check that the gateway API is running and GATEWAY_URL is correct.") from None


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True))
