"""Save finalized audit records locally and mirror their exact bytes."""

import json
import logging
import os
from http.client import HTTPException
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID


ROOT = Path("runs/audit")


class ControllerAudit:
    """Store one immutable JSON file per event and send it through the audit endpoint."""

    def __init__(self, gateway_url: str, bearer_token: str, *, root: Path | None = None) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.bearer_token = bearer_token
        self.root = ROOT if root is None else root
        self.directory = self.root / "control-plane"

    def save_and_mirror(self, record: dict, *, timeout: float) -> None:
        """Commit the file locally before attempting the audit PUT."""
        event_id = record["audit_event_id"]
        try:
            text = json.dumps(record, ensure_ascii=False, allow_nan=False, indent=2) + "\n"
            for secret in (self.bearer_token, os.getenv("IOTGOAT_SSH_PASSWORD"), os.getenv("IOTGOAT_SSH_KEY")):
                if secret and json.dumps(secret, ensure_ascii=False)[1:-1] in text:
                    raise ValueError("Audit record contains a configured credential")
            self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            self.directory.mkdir(mode=0o700, exist_ok=True)
            with NamedTemporaryFile(dir=self.directory) as stream:
                stream.write(text.encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
                os.link(stream.name, self.directory / f"{event_id}.json")
        except (OSError, ValueError) as exc:
            logging.warning("Could not save controller audit event %s (%s)", event_id, type(exc).__name__)
            return
        self.mirror(event_id, timeout=timeout)

    def mirror(self, event_id: str, *, timeout: float) -> bool:
        """Send a saved file, including on an explicit resend of the same event."""
        event_id = str(UUID(event_id))
        try:
            data = (self.directory / f"{event_id}.json").read_bytes()
            request = Request(
                f"{self.gateway_url}/audit/events/{event_id}", data=data,
                headers={"Content-Type": "application/json"}, method="PUT",
            )
            request.add_unredirected_header("Authorization", f"Bearer {self.bearer_token}")
            with urlopen(request, timeout=timeout) as response:
                if response.status == 200:
                    return True
                logging.warning("Audit event %s saved locally (mirror HTTP %s)", event_id, response.status)
        except HTTPError as exc:
            logging.warning("Audit event %s saved locally (mirror HTTP %s)", event_id, exc.code)
            exc.close()
        except (OSError, HTTPException) as exc:
            logging.warning("Could not mirror audit event %s (%s)", event_id, type(exc).__name__)
        return False
