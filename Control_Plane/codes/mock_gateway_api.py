import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from pydantic import ValidationError

from contract import ContainmentDecision, EnforceResponse, TelemetryBundle


FIXTURE_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "control_plane"
PROTECTED_IPS = {"192.168.1.100"}


class MockGatewayHandler(BaseHTTPRequestHandler):
    telemetry: TelemetryBundle

    def send_json(self, payload: str) -> None:
        body = payload.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/telemetry":
            self.send_error(404)
            return

        self.send_json(self.telemetry.model_dump_json())

    def do_POST(self) -> None:
        if self.path != "/enforce":
            self.send_error(404)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return
        if length <= 0:
            self.send_error(400, "A request body is required")
            return

        try:
            decision = ContainmentDecision.model_validate_json(
                self.rfile.read(length), strict=True
            )
        except ValidationError:
            self.send_error(422, "Invalid containment decision")
            return

        if decision.action == "NO_ACTION" and not decision.restart_dnsmasq:
            response = EnforceResponse(applied=False, rejected_reason="no_action_needed")
        elif decision.target_ip in PROTECTED_IPS:
            response = EnforceResponse(
                applied=False,
                rolled_back=False,
                rejected_reason=f"protected_ip:{decision.target_ip}",
            )
        else:
            response = EnforceResponse(applied=True, rolled_back=False)
        self.send_json(response.model_dump_json())


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the mock gateway on localhost.")
    parser.add_argument("--fixture", choices=("benign_normal", "dns_dos"), required=True)
    args = parser.parse_args()

    fixture = json.loads((FIXTURE_DIR / f"{args.fixture}.json").read_text(encoding="utf-8"))
    MockGatewayHandler.telemetry = TelemetryBundle.model_validate(
        fixture["telemetry"], strict=True
    )

    with HTTPServer(("127.0.0.1", 8000), MockGatewayHandler) as server:
        print(f"Serving {args.fixture} at http://127.0.0.1:8000", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
