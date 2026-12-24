from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock
from urllib.request import Request, urlopen

from contract import ContainmentDecision, EnforceResponse, TelemetryBundle


REQUEST_TIMEOUT_SECONDS = 5

CorrectionCallback = Callable[
    [TelemetryBundle, ContainmentDecision, EnforceResponse],
    ContainmentDecision | None,
]


@dataclass(frozen=True)
class DuplicateSnapshot:
    gateway_ip: str
    timestamp: float


class ControllerSession:
    """Track snapshot identities for a series of controller polls."""

    def __init__(self) -> None:
        self._handled_snapshots: set[tuple[str, float]] = set()
        self._lock = Lock()

    def claim_snapshot(self, gateway_ip: str, timestamp: float) -> bool:
        identity = (gateway_ip, timestamp)
        with self._lock:
            if identity in self._handled_snapshots:
                return False
            self._handled_snapshots.add(identity)
            return True


def run_cycle(
    gateway_url: str,
    decide: Callable[[TelemetryBundle], ContainmentDecision],
    correct: CorrectionCallback | None = None,
    *,
    session: ControllerSession | None = None,
) -> EnforceResponse | DuplicateSnapshot:
    """Run one cycle. Reuse a session across polls to skip duplicate snapshots."""
    gateway_url = gateway_url.rstrip("/")
    with urlopen(f"{gateway_url}/telemetry", timeout=REQUEST_TIMEOUT_SECONDS) as response:
        telemetry = TelemetryBundle.model_validate_json(response.read(), strict=True)

    if session is not None and not session.claim_snapshot(telemetry.gateway_ip, telemetry.timestamp):
        return DuplicateSnapshot(telemetry.gateway_ip, telemetry.timestamp)

    decision = _validate_decision(decide(telemetry))
    if not _requires_enforcement(decision):
        return EnforceResponse(applied=False, rejected_reason="no_action_needed")

    response = _enforce(gateway_url, decision)
    if (
        correct is None
        or response.applied
        or response.rolled_back
        or not decision.target_ip
        or response.rejected_reason != f"protected_ip:{decision.target_ip}"
    ):
        return response

    replacement = correct(telemetry, decision, response)
    if replacement is None:
        return response
    try:
        replacement = _validate_decision(replacement)
    except (TypeError, ValueError):
        return response
    if not _requires_enforcement(replacement):
        return response

    return _enforce(gateway_url, replacement)


def _validate_decision(decision: ContainmentDecision) -> ContainmentDecision:
    if not isinstance(decision, ContainmentDecision):
        raise TypeError("decide must return a ContainmentDecision")
    decision = ContainmentDecision.model_validate(dict(decision), strict=True)
    validate_enforcement_target(decision.action, decision.target_ip)
    return decision


def validate_enforcement_target(action: str, target_ip: str | None) -> None:
    if action in ("DROP_IP", "RATE_LIMIT_IP") and not (target_ip or "").strip():
        raise ValueError(f"{action} requires a non-empty target_ip")


def _requires_enforcement(decision: ContainmentDecision) -> bool:
    return decision.action != "NO_ACTION" or decision.restart_dnsmasq


def _enforce(gateway_url: str, decision: ContainmentDecision) -> EnforceResponse:
    request = Request(
        f"{gateway_url}/enforce",
        data=decision.model_dump_json().encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return EnforceResponse.model_validate_json(response.read(), strict=True)
