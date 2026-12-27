"""Exercise the controller against the Data Plane API without startup."""

import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from secrets import token_hex
from threading import Event
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from fastapi.testclient import TestClient

from check_ollama_model import decide
from contract import ContainmentDecision, EnforceResponse, TelemetryBundle
from data_plane.live_gateway_api import app, collector, respond
from qwen_agent import ControllerSession, DuplicateSnapshot, run_cycle
from shared.contract import TelemetryBundle as GatewayTelemetryBundle


SNAPSHOT_PATH = Path(__file__).resolve().parents[1] / "snapshots" / "benign_normal.json"
HELD_OUT_DIR = Path(__file__).resolve().parent / "fixtures" / "held_out"
GATEWAY_URL = "http://testserver"


class DataPlaneTelemetryTests(unittest.TestCase):
    def setUp(self):
        snapshot = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
        snapshot["telemetry"].update(
            sample_id="offline-benign-snapshot",
            source_status={"arp": "ok", "conntrack": "ok", "logs": "truncated"},
        )
        self.snapshot = GatewayTelemetryBundle.model_validate(snapshot["telemetry"], strict=True)
        decision = ContainmentDecision.model_validate(snapshot["expected_decision"], strict=True)
        self.decide = Mock(return_value=decision)

        self.token = token_hex(16)
        patches = ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(patch.dict(os.environ, {"API_TOKEN": self.token}))
        self.current = patches.enter_context(patch.object(collector, "current", return_value=self.snapshot))

        # Entering TestClient as a context manager would run the live app's lifespan.
        self.client = TestClient(app, base_url=GATEWAY_URL, follow_redirects=False)
        self.addCleanup(self.client.close)
        self.requests = []
        self.post_bodies = []
        patches.enter_context(patch("qwen_agent.urlopen", side_effect=self.open_request))

    def open_request(self, request, *, timeout):
        """Bridge urllib to the in-process app and preserve HTTP failure semantics."""
        if request.get_method() == "POST":
            self.post_bodies.append(json.loads(request.data))
        response = self.client.request(
            request.get_method(), request.full_url, headers=dict(request.header_items()),
            content=request.data,
        )
        self.requests.append((request.get_method(), response.request.url.path, response.status_code))
        body = BytesIO(response.content)
        if response.status_code >= 400:
            raise HTTPError(request.full_url, response.status_code, response.reason_phrase, response.headers, body)
        return body

    def test_authenticated_snapshot_reaches_decision_callback(self):
        result = run_cycle(GATEWAY_URL, self.decide, bearer_token=self.token)

        expected = TelemetryBundle.model_validate(self.snapshot.model_dump(), strict=True)
        self.decide.assert_called_once_with(expected)
        self.current.assert_called_once_with()
        self.assertEqual(result, EnforceResponse(applied=False, rejected_reason="no_action_needed"))
        self.assertEqual(self.requests, [("GET", "/telemetry", 200)])

    def test_missing_token_stops_cycle(self):
        with self.assertRaises(HTTPError) as error:
            run_cycle(GATEWAY_URL, self.decide)

        self.assertEqual(error.exception.code, 401)
        self.current.assert_not_called()
        self.decide.assert_not_called()
        self.assertEqual(self.requests, [("GET", "/telemetry", 401)])

    def test_unavailable_snapshot_stops_cycle(self):
        self.current.return_value = None
        with self.assertRaises(HTTPError) as error:
            run_cycle(GATEWAY_URL, self.decide, bearer_token=self.token)

        self.assertEqual(error.exception.code, 503)
        self.current.assert_called_once_with()
        self.decide.assert_not_called()
        self.assertEqual(self.requests, [("GET", "/telemetry", 503)])

    def test_decision_timeout_allows_same_snapshot_retry(self):
        fixture = json.loads((HELD_OUT_DIR / "dns_dos.json").read_text(encoding="utf-8"))
        self.current.return_value = GatewayTelemetryBundle.model_validate(fixture["telemetry"], strict=True)
        restart = ContainmentDecision.model_validate(fixture["expected_decision"], strict=True)
        self.decide.side_effect = [TimeoutError("Decision timed out"), restart]
        session = ControllerSession()

        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0"}),
            patch.object(app.state, "policy", {}, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
        ):
            with self.assertRaisesRegex(TimeoutError, "Decision timed out"):
                run_cycle(GATEWAY_URL, self.decide, session=session, bearer_token=self.token)
            self.assertEqual(self.requests, [("GET", "/telemetry", 200)])

            result = run_cycle(GATEWAY_URL, self.decide, session=session, bearer_token=self.token)

        self.assertEqual(self.decide.call_count, 2)
        self.assertEqual(self.requests, [("GET", "/telemetry", 200), ("GET", "/telemetry", 200), ("POST", "/enforce", 200)])
        self.assertIsInstance(result, EnforceResponse)
        self.assertFalse(result.applied)
        self.assertTrue(result.dry_run)
        self.assertEqual(result.rejected_reason, "dry_run")
        ssh.assert_not_called()

    def test_completed_no_action_snapshot_is_skipped(self):
        session = ControllerSession()
        result = run_cycle(GATEWAY_URL, self.decide, session=session, bearer_token=self.token)
        second = run_cycle(GATEWAY_URL, self.decide, session=session, bearer_token=self.token)

        self.assertEqual(result, EnforceResponse(applied=False, rejected_reason="no_action_needed"))
        self.assertEqual(second, DuplicateSnapshot(self.snapshot.gateway_ip, self.snapshot.timestamp))
        self.assertEqual(self.decide.call_count, 1)
        self.assertEqual(self.requests, [("GET", "/telemetry", 200)] * 2)

    def test_completed_history_evicts_in_completion_order(self):
        fixture = json.loads((HELD_OUT_DIR / "dns_dos.json").read_text(encoding="utf-8"))
        first = GatewayTelemetryBundle.model_validate(fixture["telemetry"], strict=True)
        second = first.model_copy(update={"timestamp": first.timestamp - 1})
        third = first.model_copy(update={"timestamp": first.timestamp + 1})
        self.decide.return_value = ContainmentDecision.model_validate(fixture["expected_decision"], strict=True)
        session = ControllerSession(max_completed_snapshots=2)

        def poll(snapshot):
            self.current.return_value = snapshot
            return run_cycle(GATEWAY_URL, self.decide, session=session, bearer_token=self.token)

        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0"}),
            patch.object(app.state, "policy", {}, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
        ):
            self.assertEqual(poll(first).rejected_reason, "dry_run")
            self.assertEqual(poll(second).rejected_reason, "dry_run")
            self.assertEqual(poll(first), DuplicateSnapshot(first.gateway_ip, first.timestamp))
            self.assertEqual(poll(third).rejected_reason, "dry_run")
            for retained in (second, third):
                self.assertEqual(poll(retained), DuplicateSnapshot(retained.gateway_ip, retained.timestamp))
            self.assertEqual(poll(first).rejected_reason, "dry_run")

        self.assertEqual(self.decide.call_count, 4)
        get = ("GET", "/telemetry", 200)
        post = ("POST", "/enforce", 200)
        self.assertEqual(self.requests, [get, post, get, post, get, get, post, get, get, get, post])
        ssh.assert_not_called()

    def test_snapshot_in_progress_is_skipped_during_eviction(self):
        session = ControllerSession(max_completed_snapshots=1)
        deciding = Event()
        finish_decision = Event()

        def wait_for_second_poll(telemetry):
            if telemetry.timestamp == self.snapshot.timestamp:
                deciding.set()
                if not finish_decision.wait(timeout=5):
                    raise TimeoutError("Test did not release the decision callback")
            return self.decide.return_value

        self.decide.side_effect = wait_for_second_poll
        with ThreadPoolExecutor(max_workers=1) as executor:
            first = executor.submit(run_cycle, GATEWAY_URL, self.decide, session=session, bearer_token=self.token)
            try:
                self.assertTrue(deciding.wait(timeout=5))
                for offset in (1, 2):
                    self.current.return_value = self.snapshot.model_copy(update={"timestamp": self.snapshot.timestamp + offset})
                    result = run_cycle(GATEWAY_URL, self.decide, session=session, bearer_token=self.token)
                    self.assertEqual(result, EnforceResponse(applied=False, rejected_reason="no_action_needed"))
                self.current.return_value = self.snapshot
                second = run_cycle(GATEWAY_URL, self.decide, session=session, bearer_token=self.token)
                self.assertEqual(second, DuplicateSnapshot(self.snapshot.gateway_ip, self.snapshot.timestamp))
            finally:
                finish_decision.set()
            self.assertEqual(first.result(), EnforceResponse(applied=False, rejected_reason="no_action_needed"))

        self.assertEqual(self.decide.call_count, 3)
        self.assertEqual(self.requests, [("GET", "/telemetry", 200)] * 4)

    def test_in_scope_rate_limit_returns_dry_run(self):
        self.assert_rate_limit_response("10.77.4.73", "dry_run")

    def test_post_preserves_null_when_telemetry_has_no_sample_id(self):
        self.snapshot = self.snapshot.model_copy(update={"sample_id": None})
        self.current.return_value = self.snapshot
        self.assert_rate_limit_response("10.77.4.73", "dry_run", model_sample_id="model-sample")

    def test_post_overrides_conflicting_model_sample_id(self):
        self.assert_rate_limit_response("10.77.4.73", "dry_run", model_sample_id="model-sample")

    def test_protected_ip_retries_once_with_in_scope_target(self):
        self.assert_rate_limit_response("10.77.4.17", "dry_run", expect_correction=True)

    def test_outside_scope_returns_rejection_in_dry_run(self):
        self.assert_rate_limit_response("10.77.5.73", "outside_test_scope")

    def test_dns_restart_reason_uses_saved_counts(self):
        legacy_path = SNAPSHOT_PATH.with_name("dns_dos.json")
        for path, count in ((HELD_OUT_DIR / "dns_dos.json", 74), (legacy_path, 60)):
            with self.subTest(path=path):
                telemetry = json.loads(path.read_text(encoding="utf-8"))["telemetry"]
                self.assert_dns_restart_reason(
                    telemetry,
                    f"Request a standalone dnsmasq restart. Telemetry reports dnsmasq is down. "
                    f"The flagged source has {count} tracked UDP/53 entries in the snapshot.",
                )

    def test_dns_restart_reason_omits_unsupported_counts(self):
        fixture_path = HELD_OUT_DIR / "dns_dos.json"
        telemetry = json.loads(fixture_path.read_text(encoding="utf-8"))["telemetry"]
        flows = telemetry["conntrack_summary"]
        triggers = telemetry["anomaly_triggers"]
        cases = {
            "missing count": {"conntrack_summary": [
                {key: value for key, value in flows[0].items() if key != "count"}, *flows[1:],
            ]},
            "nonnumeric count": {"conntrack_summary": [{**flows[0], "count": "unknown"}, *flows[1:]]},
            "missing source attribution": {"anomaly_triggers": ["dnsmasq_down"]},
            "multiple flagged sources": {"anomaly_triggers": [*triggers, "dns_flow_count:10.77.4.17"]},
            "multiple matching rows": {"conntrack_summary": [*flows, {**flows[0], "count": "75"}]},
            "truncated conntrack": {"source_status": {**telemetry["source_status"], "conntrack": "truncated"}},
        }
        for case, updates in cases.items():
            with self.subTest(case=case):
                self.assert_dns_restart_reason(
                    {**telemetry, **updates},
                    "Request a standalone dnsmasq restart. Telemetry reports dnsmasq is down.",
                )

    def test_benign_dns_burst_sends_no_post(self):
        fixture = json.loads((HELD_OUT_DIR / "benign_dns_burst.json").read_text(encoding="utf-8"))
        self.current.return_value = GatewayTelemetryBundle.model_validate(fixture["telemetry"], strict=True)
        model_decision = ContainmentDecision.model_validate(fixture["expected_decision"], strict=True)
        response = BytesIO(json.dumps({"message": {"content": model_decision.model_dump_json()}}).encode())
        with patch("check_ollama_model.urlopen", return_value=response) as chat:
            result = run_cycle(GATEWAY_URL, decide, bearer_token=self.token)

        chat.assert_called_once()
        self.assertEqual(self.requests, [("GET", "/telemetry", 200)])
        self.assertEqual(result, EnforceResponse(applied=False, rejected_reason="no_action_needed"))

    def assert_dns_restart_reason(self, telemetry: dict, expected_reason: str) -> None:
        self.current.return_value = GatewayTelemetryBundle.model_validate(telemetry, strict=True)
        self.requests.clear()
        model_decision = ContainmentDecision(
            attack_class="DNS_DOS", action="NO_ACTION", restart_dnsmasq=True,
            reason="Qwen reports 10 tracked entries.",
        )
        response = BytesIO(json.dumps({"message": {"content": model_decision.model_dump_json()}}).encode())
        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0"}),
            patch.object(app.state, "policy", {}, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
            patch("data_plane.live_gateway_api.respond", wraps=respond) as enforce,
            patch("check_ollama_model.urlopen", return_value=response) as chat,
        ):
            result = run_cycle(GATEWAY_URL, decide, bearer_token=self.token)

        self.assertEqual(self.requests, [("GET", "/telemetry", 200), ("POST", "/enforce", 200)])
        chat.assert_called_once()
        model_request = json.loads(chat.call_args.args[0].data)
        self.assertEqual(json.loads(model_request["messages"][-1]["content"]), self.current.return_value.model_dump())
        enforce.assert_called_once()
        submitted_decision = enforce.call_args.args[0]
        self.assertEqual(submitted_decision.model_dump(exclude={"reason"}), model_decision.model_dump(exclude={"reason"}))
        self.assertEqual(submitted_decision.reason, expected_reason)
        ssh.assert_not_called()
        self.assertFalse(result.applied)
        self.assertTrue(result.dry_run)
        self.assertEqual(result.rejected_reason, "dry_run")

    def assert_rate_limit_response(
        self, target_ip: str, reason: str, *, expect_correction: bool = False,
        model_sample_id: str | None = None,
    ) -> None:
        policy = {"lan": "10.77.4.0/24", "gateway_ip": "10.77.4.1", "client_ip": "10.77.4.17"}
        decision = ContainmentDecision(
            attack_class="PORT_SCAN", action="RATE_LIMIT_IP", target_ip=target_ip,
            protocol="tcp", reason="Offline rate-limit decision.", sample_id=model_sample_id,
        )
        self.decide.return_value = decision
        correction_target = "10.77.4.73"
        correct = Mock(return_value=decision.model_copy(update={
            "target_ip": correction_target, "sample_id": "correction-sample",
        }))
        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0", "TEST_VM_IP": correction_target}),
            patch.object(app.state, "policy", policy, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
            patch("data_plane.live_gateway_api.respond", wraps=respond) as enforce,
        ):
            result = run_cycle(GATEWAY_URL, self.decide, correct, bearer_token=self.token)

        expected_targets = [target_ip]
        expected = TelemetryBundle.model_validate(self.snapshot.model_dump(), strict=True)
        self.decide.assert_called_once_with(expected)
        if expect_correction:
            correct.assert_called_once()
            snapshot, first_decision, rejection = correct.call_args.args
            self.assertEqual(snapshot, expected)
            self.assertEqual(first_decision, decision)
            self.assertEqual(rejection.rejected_reason, "protected_ip")
            self.assertFalse(rejection.applied)
            self.assertTrue(rejection.dry_run)
            expected_targets.append(correction_target)
        else:
            correct.assert_not_called()
        expected_requests = [("GET", "/telemetry", 200)] + [("POST", "/enforce", 200)] * len(expected_targets)
        self.assertEqual(self.requests, expected_requests)
        self.assertEqual([call.args[0].target_ip for call in enforce.call_args_list], expected_targets)
        self.assertEqual(
            [body["sample_id"] for body in self.post_bodies],
            [self.snapshot.sample_id] * len(expected_targets),
        )
        ssh.assert_not_called()
        self.assertFalse(result.applied)
        self.assertTrue(result.dry_run)
        self.assertEqual(result.rejected_reason, reason)
