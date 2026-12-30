from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
import json
from threading import Lock
from urllib.request import Request, urlopen
from uuid import uuid4

from contract import ContainmentDecision, EnforceResponse, TelemetryBundle
from controller_audit import ControllerAudit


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
    """Track active polls and a bounded history of finished snapshot identities."""

    def __init__(self, *, max_completed_snapshots: int = 256) -> None:
        if max_completed_snapshots < 1:
            raise ValueError("max_completed_snapshots must be positive")
        self._max_completed_snapshots = max_completed_snapshots
        self._in_progress: set[tuple[str, float]] = set()
        self._completed_snapshots: OrderedDict[tuple[str, float], None] = OrderedDict()
        self._lock = Lock()

    def claim_snapshot(self, gateway_ip: str, timestamp: float) -> bool:
        identity = (gateway_ip, timestamp)
        with self._lock:
            if identity in self._in_progress or identity in self._completed_snapshots:
                return False
            self._in_progress.add(identity)
            return True

    def release_snapshot(self, gateway_ip: str, timestamp: float) -> None:
        """Release a failed claim before an enforcement request was attempted."""
        with self._lock:
            self._in_progress.discard((gateway_ip, timestamp))

    def complete_snapshot(self, gateway_ip: str, timestamp: float) -> None:
        """Keep a finished claim and evict the oldest completed record at capacity."""
        identity = (gateway_ip, timestamp)
        with self._lock:
            self._in_progress.remove(identity)
            self._completed_snapshots[identity] = None
            if len(self._completed_snapshots) > self._max_completed_snapshots:
                self._completed_snapshots.popitem(last=False)


def run_cycle(
    gateway_url: str,
    decide: Callable[[TelemetryBundle], ContainmentDecision],
    correct: CorrectionCallback | None = None,
    *,
    session: ControllerSession | None = None,
    bearer_token: str | None = None,
    audit: ControllerAudit | None = None,
) -> EnforceResponse | DuplicateSnapshot:
    """Run one cycle with optional gateway authentication and snapshot deduplication."""
    gateway_url = gateway_url.rstrip("/")
    request = Request(f"{gateway_url}/telemetry")
    if bearer_token is not None:
        request.add_unredirected_header("Authorization", f"Bearer {bearer_token}")
    with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        telemetry = TelemetryBundle.model_validate_json(response.read(), strict=True)

    snapshot_identity = (telemetry.gateway_ip, telemetry.timestamp)
    if session is not None and not session.claim_snapshot(*snapshot_identity):
        return DuplicateSnapshot(*snapshot_identity)

    sample_id = telemetry.sample_id
    audit_records = []
    audit_fields = {
        "schema_version": 2, "decision_cycle_id": str(uuid4()), "sample_id": sample_id,
        "telemetry": telemetry.model_dump(mode="json"),
    } if audit is not None else {}

    def enforce(request: Request, attempt: int) -> EnforceResponse:
        if audit is None:
            return _enforce(request)
        outcome = None
        try:
            outcome = _enforce(request)
            return outcome
        finally:
            audit_records.append(dict(
                audit_fields, audit_event_id=str(uuid4()), attempt=attempt, decision=json.loads(request.data),
                client_outcome="response_received" if outcome is not None else "response_unknown",
                enforce_response=outcome.model_dump(mode="json") if outcome is not None else None,
            ))

    retain_snapshot = False
    try:
        decision = _validate_decision(decide(telemetry))
        if not _requires_enforcement(decision):
            response = EnforceResponse(applied=False, rejected_reason="no_action_needed")
            retain_snapshot = True
            if audit is not None:
                audit_records.append(dict(
                    audit_fields, audit_event_id=str(uuid4()), attempt=None,
                    client_outcome="no_enforcement", enforce_response=None,
                    decision=dict(decision.model_dump(mode="json"), sample_id=sample_id),
                ))
            return response
        enforcement_request = _enforcement_request(
            gateway_url, decision, sample_id=sample_id, bearer_token=bearer_token,
        )

        # A POST error may leave the enforcement outcome unknown.
        retain_snapshot = True
        response = enforce(enforcement_request, 1)
        if (
            correct is None
            or response.applied
            or response.rolled_back
            or not decision.target_ip
            or response.rejected_reason != "protected_ip"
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

        return enforce(_enforcement_request(
            gateway_url, replacement, sample_id=sample_id, bearer_token=bearer_token,
        ), 2)
    finally:
        if session is not None:
            if retain_snapshot:
                session.complete_snapshot(*snapshot_identity)
            else:
                session.release_snapshot(*snapshot_identity)
        # Audit uploads run after the cycle so they cannot delay a protected-IP correction.
        if audit is not None:
            for record in audit_records:
                audit.save_and_mirror(record, timeout=REQUEST_TIMEOUT_SECONDS)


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


def _enforcement_request(
    gateway_url: str, decision: ContainmentDecision, *, sample_id: str | None,
    bearer_token: str | None = None,
) -> Request:
    """Bind the outgoing decision to the sample originally read for this cycle."""
    bound_decision = ContainmentDecision.model_validate(dict(decision, sample_id=sample_id), strict=True)
    request = Request(
        f"{gateway_url}/enforce",
        data=bound_decision.model_dump_json().encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    if bearer_token is not None:
        request.add_unredirected_header("Authorization", f"Bearer {bearer_token}")
    return request


def _enforce(request: Request) -> EnforceResponse:
    with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return EnforceResponse.model_validate_json(response.read(), strict=True)
