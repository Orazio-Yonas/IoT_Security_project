"""Validate complete audit records and persist the original request bytes."""

import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, model_validator

from shared.contract import ContainmentDecision, EnforceResponse, TelemetryBundle


ROOT = Path("runs/audit")


class AuditConflict(ValueError):
    """An event ID already has a file with different bytes."""


class AuditRecord(BaseModel):
    """The complete event authored by the controller."""

    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal[2]
    audit_event_id: UUID
    decision_cycle_id: UUID
    attempt: Literal[1, 2] | None
    sample_id: str | None
    telemetry: TelemetryBundle
    decision: ContainmentDecision
    client_outcome: Literal["no_enforcement", "response_received", "response_unknown"]
    enforce_response: EnforceResponse | None

    @model_validator(mode="after")
    def consistent(self):
        """Check that sample IDs, attempt number, and response agree."""
        no_enforcement = self.decision.action == "NO_ACTION" and not self.decision.restart_dnsmasq
        if no_enforcement != (self.client_outcome == "no_enforcement") or no_enforcement != (self.attempt is None):
            raise ValueError("Invalid audit outcome or attempt for the decision")
        if (self.enforce_response is not None) != (self.client_outcome == "response_received"):
            raise ValueError("Invalid audit response for the outcome")
        if self.sample_id != self.telemetry.sample_id or self.sample_id != self.decision.sample_id:
            raise ValueError("Audit sample IDs do not match")
        return self


def save_record(event_id: UUID, body: bytes) -> None:
    """Publish the validated file once and accept replays with identical bytes."""
    path = ROOT / "data-plane" / f"{event_id}.json"
    if not path.exists():
        record = AuditRecord.model_validate_json(body)
        if record.audit_event_id != event_id:
            raise ValueError("Audit body event ID does not match the URL")
        fields = json.loads(body)
        if fields != record.model_dump(mode="json"):
            raise ValueError("Audit record must contain exactly the serialized model fields")
        text = json.dumps(fields, ensure_ascii=False)
        for name in ("API_TOKEN", "IOTGOAT_SSH_PASSWORD", "IOTGOAT_SSH_KEY"):
            secret = os.getenv(name)
            if secret and json.dumps(secret, ensure_ascii=False)[1:-1] in text:
                raise ValueError("Audit record contains a configured credential")

        ROOT.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        with NamedTemporaryFile(dir=path.parent) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(stream.name, path)
            except FileExistsError:
                # Another request may have published this event while it was being validated.
                pass

    if path.read_bytes() != body:
        raise AuditConflict("Audit event ID already has different content")
