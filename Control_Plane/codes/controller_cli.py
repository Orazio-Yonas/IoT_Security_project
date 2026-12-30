"""Poll a configured gateway sequentially with the existing Ollama controller."""

import argparse
import json
import math
import os
import sys
from http.client import HTTPException
from time import sleep
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from pydantic import ValidationError

from shared.contract import ContainmentDecision, TelemetryBundle
from .check_ollama_model import decide
from .qwen_agent import ControllerSession, DuplicateSnapshot, run_cycle


class InferenceUnavailable(Exception):
    """Ollama did not provide a usable decision for this poll."""


class InferenceRejected(Exception):
    """Ollama rejected the request with a non-transient HTTP status."""


def decide_for_poll(telemetry: TelemetryBundle) -> ContainmentDecision:
    """Distinguish Ollama failures from gateway failures in the polling loop."""
    try:
        return decide(telemetry)
    except HTTPError as error:
        if error.code in (408, 429) or 500 <= error.code < 600:
            raise InferenceUnavailable from None
        raise InferenceRejected(error.code) from None
    except (OSError, HTTPException, ValidationError, json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError):
        raise InferenceUnavailable from None


def publish_decision(gateway_url: str, token: str, decision: ContainmentDecision) -> None:
    """Best-effort reporting, independent of the enforcement result."""
    request = Request(
        gateway_url.rstrip("/") + "/decision",
        data=decision.model_dump_json().encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with urlopen(request, timeout=3):
            pass
    except HTTPError as error:
        error.close()
        print(f"Could not publish the AI decision to the dashboard (HTTP {error.code}).", file=sys.stderr)
    except (OSError, HTTPException, ValueError):
        print("Could not publish the AI decision to the dashboard.", file=sys.stderr)


def run_poll(gateway_url: str, token: str, session: ControllerSession):
    decision = None

    def capture(telemetry: TelemetryBundle) -> ContainmentDecision:
        nonlocal decision
        decision = decide_for_poll(telemetry)
        return decision

    try:
        return run_cycle(gateway_url, capture, session=session, bearer_token=token)
    finally:
        # Reporting must never delay an enforcement request or trigger a retry.
        if decision is not None:
            publish_decision(gateway_url, token, decision)


def read_configuration() -> tuple[str, str, float]:
    """Read and validate the polling settings without displaying their values."""
    gateway_url = os.getenv("GATEWAY_URL", "").strip()
    url_error = "GATEWAY_URL must be an HTTP(S) gateway URL without credentials, a query, or a fragment."
    try:
        url = urlsplit(gateway_url)
        port = url.port
    except ValueError:
        raise ValueError(url_error) from None
    if (
        url.scheme not in ("http", "https")
        or not url.hostname
        or port == 0
        or url.username is not None
        or url.query
        or url.fragment
    ):
        raise ValueError(url_error)

    token = os.getenv("API_TOKEN", "")
    if not token or not token.isascii() or not token.isprintable() or " " in token:
        raise ValueError("API_TOKEN must contain a bearer token without whitespace.")

    interval_error = "POLL_INTERVAL_SEC must be a positive, finite number."
    try:
        interval = float(os.getenv("POLL_INTERVAL_SEC", "5"))
    except ValueError:
        raise ValueError(interval_error) from None
    if not math.isfinite(interval) or interval <= 0:
        raise ValueError(interval_error)
    return gateway_url, token, interval


def main(argv: list[str] | None = None) -> int:
    """Run one controller session until interrupted or a permanent error occurs."""
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Set GATEWAY_URL, API_TOKEN, and optionally POLL_INTERVAL_SEC (default: 5).",
    )
    parser.parse_args(argv)
    try:
        gateway_url, token, interval = read_configuration()
    except ValueError as error:
        parser.error(str(error))

    session = ControllerSession()
    try:
        while True:
            try:
                result = run_poll(gateway_url, token, session)
            except HTTPError as error:
                if error.code == 401:
                    print("Gateway authentication failed (HTTP 401). Check API_TOKEN.", file=sys.stderr)
                    return 1
                if error.code != 503:
                    print(f"Gateway request failed (HTTP {error.code}).", file=sys.stderr)
                    return 1
                print("Gateway unavailable (HTTP 503). Waiting for the next poll.", file=sys.stderr)
            except InferenceRejected as error:
                print(f"Ollama rejected the inference request (HTTP {error}).", file=sys.stderr)
                return 1
            except InferenceUnavailable:
                print("Ollama did not return a usable decision. Waiting for the next poll.", file=sys.stderr)
            except (OSError, HTTPException):
                print("Gateway communication failed or timed out. Waiting for the next poll.", file=sys.stderr)
            except ValidationError:
                print("Gateway returned an invalid response.", file=sys.stderr)
                return 1
            else:
                if isinstance(result, DuplicateSnapshot):
                    print("Duplicate snapshot skipped.", flush=True)
                else:
                    print(f"Cycle finished (applied={result.applied}, dry_run={result.dry_run}).", flush=True)
            sleep(interval)
    except KeyboardInterrupt:
        print("Polling stopped.", flush=True)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
