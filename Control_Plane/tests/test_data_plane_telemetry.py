"""Exercise the controller against the Data Plane API without startup."""

import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from uuid import uuid4

from fastapi.testclient import TestClient

from check_ollama_model import decide
from contract import ContainmentDecision, EnforceResponse, TelemetryBundle
from controller_audit import ControllerAudit
from data_plane import audit, client_probe
from data_plane.collector import COMMANDS, GatewayCollector
from data_plane.review import policy_file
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
        audit_directory = patches.enter_context(TemporaryDirectory())
        self.audit_root = Path(audit_directory)
        patches.enter_context(patch.object(audit, "ROOT", self.audit_root))

        # Entering TestClient as a context manager would run the live app's lifespan.
        self.client = TestClient(app, base_url=GATEWAY_URL, follow_redirects=False)
        self.addCleanup(self.client.close)
        self.requests = []
        self.post_bodies = []
        patches.enter_context(patch("qwen_agent.urlopen", side_effect=self.open_request))
        patches.enter_context(patch("controller_audit.urlopen", side_effect=self.open_request))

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
        body.status = response.status_code
        if response.status_code >= 400:
            raise HTTPError(request.full_url, response.status_code, response.reason_phrase, response.headers, body)
        return body

    def controller_audit(self):
        return ControllerAudit(GATEWAY_URL, self.token, root=self.audit_root / "controller")

    def mirrored_records(self, mirror, *, expected_posts):
        local = {path.name: path.read_bytes() for path in mirror.directory.glob("*.json")}
        remote = {
            path.name: path.read_bytes() for path in (self.audit_root / "data-plane").glob("*.json")
        }
        self.assertEqual(local, remote)
        self.assertEqual(len(self.post_bodies), expected_posts)
        return sorted((json.loads(body) for body in local.values()), key=lambda record: record["attempt"] or 0)

    def test_controller_mirrors_no_action_and_accepts_identical_resend(self):
        mirror = self.controller_audit()
        with patch("data_plane.live_gateway_api.respond") as enforce:
            result = run_cycle(GATEWAY_URL, self.decide, bearer_token=self.token, audit=mirror)
            saved, = mirror.directory.glob("*.json")
            self.assertTrue(mirror.mirror(saved.stem, timeout=1))
        enforce.assert_not_called()
        self.assertEqual(result.rejected_reason, "no_action_needed")
        record, = self.mirrored_records(mirror, expected_posts=0)
        self.assertEqual(record["client_outcome"], "no_enforcement")
        self.assertIsNone(record["attempt"])
        self.assertIsNone(record["enforce_response"])
        self.assertEqual([method for method, _, _ in self.requests], ["GET", "PUT", "PUT"])

    def test_controller_mirrors_dry_run_using_the_original_snapshot(self):
        mirror = self.controller_audit()
        decision = ContainmentDecision(
            attack_class="DNS_DOS", action="NO_ACTION", restart_dnsmasq=True, reason="Offline DNS test.",
        )

        def decide_before_rollover(telemetry):
            self.current.return_value = telemetry.model_copy(update={"sample_id": "newer-sample"})
            return decision

        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0"}),
            patch.object(app.state, "policy", {}, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
        ):
            result = run_cycle(GATEWAY_URL, decide_before_rollover, bearer_token=self.token, audit=mirror)
        ssh.assert_not_called()
        record, = self.mirrored_records(mirror, expected_posts=1)
        self.assertEqual(record["telemetry"], self.snapshot.model_dump(mode="json"))
        self.assertEqual(record["decision"], self.post_bodies[0])
        self.assertEqual(record["enforce_response"], result.model_dump(mode="json"))
        self.assertEqual(result.rejected_reason, "dry_run")

    def test_controller_mirrors_both_corrected_attempts_in_one_cycle(self):
        mirror = self.controller_audit()
        policy = {"lan": "10.77.4.0/24", "gateway_ip": "10.77.4.1", "client_ip": "10.77.4.17"}
        first = ContainmentDecision(
            attack_class="PORT_SCAN", action="RATE_LIMIT_IP", target_ip="10.77.4.17", reason="Offline rate limit.",
        )
        correction = Mock(return_value=first.model_copy(update={"target_ip": "10.77.4.73"}))
        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0", "TEST_VM_IP": "10.77.4.73"}),
            patch.object(app.state, "policy", policy, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
        ):
            run_cycle(GATEWAY_URL, lambda _: first, correction, bearer_token=self.token, audit=mirror)
        ssh.assert_not_called()
        correction.assert_called_once()
        first_record, second_record = self.mirrored_records(mirror, expected_posts=2)
        self.assertNotEqual(first_record["audit_event_id"], second_record["audit_event_id"])
        self.assertEqual(first_record["decision_cycle_id"], second_record["decision_cycle_id"])
        self.assertEqual([first_record["attempt"], second_record["attempt"]], [1, 2])
        self.assertEqual([first_record["decision"], second_record["decision"]], self.post_bodies)
        self.assertEqual([first_record["telemetry"], second_record["telemetry"]], [self.snapshot.model_dump()] * 2)
        self.assertEqual(first_record["enforce_response"]["rejected_reason"], "protected_ip")
        self.assertEqual(second_record["enforce_response"]["rejected_reason"], "dry_run")
        self.assertEqual([method for method, _, _ in self.requests], ["GET", "POST", "POST", "PUT", "PUT"])

    def test_controller_mirrors_unknown_response_even_when_gateway_finishes_late(self):
        mirror = self.controller_audit()
        self.decide.return_value = ContainmentDecision(
            attack_class="DNS_DOS", action="NO_ACTION", restart_dnsmasq=True, reason="Offline DNS test.",
        )
        started = Event()
        release = Event()
        requests = []

        def hold_enforcement(*args):
            started.set()
            self.assertTrue(release.wait(5))
            return respond(*args)

        with (
            ThreadPoolExecutor(max_workers=1) as executor,
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0"}),
            patch.object(app.state, "policy", {}, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
            patch("data_plane.live_gateway_api.respond", side_effect=hold_enforcement) as enforce,
        ):
            def timeout_while_post_is_running(request, *, timeout):
                if request.get_method() == "POST":
                    requests.append(executor.submit(self.open_request, request, timeout=timeout))
                    self.assertTrue(started.wait(5))
                    raise TimeoutError("offline timeout")
                return self.open_request(request, timeout=timeout)

            try:
                with patch("qwen_agent.urlopen", side_effect=timeout_while_post_is_running):
                    with self.assertRaises(TimeoutError):
                        run_cycle(GATEWAY_URL, self.decide, bearer_token=self.token, audit=mirror)
                record, = self.mirrored_records(mirror, expected_posts=1)
                self.assertEqual(record["client_outcome"], "response_unknown")
                self.assertIsNone(record["enforce_response"])
            finally:
                release.set()
            gateway_response = json.load(requests[0].result(timeout=5))
            self.assertEqual(gateway_response["rejected_reason"], "dry_run")
            self.assertTrue(mirror.mirror(record["audit_event_id"], timeout=1))
        enforce.assert_called_once()
        ssh.assert_not_called()
        self.assertEqual(self.mirrored_records(mirror, expected_posts=1), [record])
        self.assertEqual([status for method, _, status in self.requests if method == "PUT"], [200, 200])

    def test_authenticated_snapshot_reaches_decision_callback(self):
        result = run_cycle(GATEWAY_URL, self.decide, bearer_token=self.token)

        expected = TelemetryBundle.model_validate(self.snapshot.model_dump(), strict=True)
        self.decide.assert_called_once_with(expected)
        self.current.assert_called_once_with()
        self.assertEqual(result, EnforceResponse(applied=False, rejected_reason="no_action_needed"))
        self.assertEqual(self.requests, [("GET", "/telemetry", 200)])

    def test_arp_context_contract_accepts_legacy_telemetry(self):
        telemetry = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))["telemetry"]
        self.assertNotIn("arp_context", telemetry)
        for contract in (GatewayTelemetryBundle, TelemetryBundle):
            with self.subTest(contract=contract.__module__):
                self.assertIsNone(contract.model_validate(telemetry, strict=True).arp_context)

    def test_arp_context_contract_round_trips_through_telemetry(self):
        arp_context = {
            "client_ip": "192.168.1.100",
            "gateway_cache_for_client": {
                "status": "match",
                "expected_mac": "00:0c:29:f9:56:bc",
                "observed_macs": ["00:0c:29:f9:56:bc"],
            },
            "client_cache_for_gateway": {
                "status": "mismatch",
                "expected_mac": "00:0c:29:8e:17:f3",
                "observed_macs": ["00:0c:29:e0:8c:66"],
                "observed_at": self.snapshot.timestamp,
            },
        }
        gateway_sample = GatewayTelemetryBundle.model_validate(
            {**self.snapshot.model_dump(), "arp_context": arp_context}, strict=True,
        )
        self.current.return_value = gateway_sample

        run_cycle(GATEWAY_URL, self.decide, bearer_token=self.token)

        self.decide.assert_called_once()
        received_sample = self.decide.call_args.args[0]
        self.assertEqual(received_sample.arp_context.model_dump(exclude_none=True), arp_context)
        self.assertEqual(
            GatewayTelemetryBundle.model_validate_json(received_sample.model_dump_json(), strict=True),
            gateway_sample,
        )
        self.assertEqual(self.requests, [("GET", "/telemetry", 200)])

    def test_arp_context_collection_keeps_cache_results_independent(self):
        stamp = self.snapshot.timestamp
        gateway_ip, client_ip = "192.168.1.1", "192.168.1.100"
        gateway_mac, client_mac, other_mac = "00:0c:29:8e:17:f3", "00:0c:29:f9:56:bc", "00:0c:29:e0:8c:66"
        policy_path = self.audit_root / "policy.json"
        policy_path.write_text(json.dumps({
            "gateway_ip": gateway_ip, "client_ip": client_ip, "lan": "192.168.1.0/24",
            "client_mac": client_mac, "gateway_mac": gateway_mac, "dns_rules": [],
            "approved_rows": [], "min_queries": 4, "reply_floor": 0.75,
        }), encoding="utf-8")
        policy = policy_file(policy_path)
        cases = (
            ("normal", client_mac, gateway_mac, 0, ("match", "match")),
            ("gateway mismatch", other_mac, gateway_mac, 0, ("mismatch", "match")),
            ("client mismatch", client_mac, other_mac, 0, ("match", "mismatch")),
            ("both mismatch", other_mac, other_mac, 0, ("mismatch", "mismatch")),
            ("client file missing", other_mac, None, 0, ("mismatch", "unknown")),
            ("client observation stale", client_mac, other_mac, -9, ("match", "unknown")),
            ("client observation in future", client_mac, other_mac, 3, ("match", "unknown")),
            ("only gateway usable", other_mac, other_mac, -9, ("mismatch", "unknown")),
            ("only client usable", None, other_mac, 0, ("unknown", "mismatch")),
        )
        headers = {"Authorization": f"Bearer {self.token}"}
        for index, (name, gateway_saw, client_saw, offset, expected) in enumerate(cases):
            with self.subTest(case=name):
                path = self.audit_root / f"client-{index}.json"
                if client_saw is not None:
                    client_probe.publish(path, {
                        "gateway_ip": gateway_ip, "timestamp": stamp - 10,
                        "dns_ok": False, "http_ok": False,
                        "gateway_arp_mac": client_saw, "arp_observed_at": stamp + offset,
                    })
                arp_header = "IP address HW type Flags HW address Mask Device"
                arp = (0, f"{arp_header}\n{client_ip} 0x1 0x2 {gateway_saw} * br-lan")
                readings = {
                    COMMANDS["arp"]: arp if gateway_saw else (1, ""),
                    COMMANDS["conntrack"]: (0, ""),
                    COMMANDS["upnp"]: (0, "Chain MINIUPNPD\ntarget proto opt"),
                    COMMANDS["dnsmasq"]: (0, "123"),
                    COMMANDS["logs"]: (0, ""),
                }

                with (
                    patch.dict(os.environ, {"CLIENT_HEALTH_FILE": str(path)}),
                    patch("data_plane.collector.connection"),
                    patch("data_plane.collector.time.time", return_value=stamp),
                    patch("data_plane.collector.execute", side_effect=lambda _, command: readings[command]),
                ):
                    sample = GatewayCollector().collect_once(policy=policy)

                self.current.return_value = sample
                with patch.object(app.state, "policy", policy, create=True):
                    telemetry = self.client.get("/telemetry", headers=headers)
                    analysis = self.client.get("/analysis", headers=headers)
                self.assertEqual(telemetry.status_code, 200)
                self.assertEqual(analysis.status_code, 200)
                self.assertEqual(analysis.json()["sample_id"], sample.sample_id)
                self.assertEqual(telemetry.json()["anomaly_triggers"], [])
                context = TelemetryBundle.model_validate_json(telemetry.content, strict=True).arp_context
                checks = (context.gateway_cache_for_client, context.client_cache_for_gateway)
                self.assertEqual(tuple(check.status for check in checks), expected)
                if expected[1] == "unknown":
                    self.assertEqual(checks[1].observed_macs, [])
                expected_flags = sorted(
                    flag for status, flag in zip(expected, ("client_mac_mismatch", "gateway_mac_mismatch"))
                    if status == "mismatch"
                )
                self.assertEqual(analysis.json()["flags"], expected_flags)

    def test_arp_context_client_probe_reads_completed_gateway_entry(self):
        arp_table = (
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.1.1 0x1 0x0 00:00:00:00:00 * eth0\n"
            "192.168.1.1 0x1 invalid 00:0c:29:e0:8c:66 * eth0\n"
            "192.168.1.1 0x1 0x2 00:0c:29:8e:17:f3 * eth0\n"
            "192.168.1.100 0x1 0x2 00:0c:29:f9:56:bc * eth0\n"
        )
        with (
            patch("data_plane.client_probe.Path.read_text", return_value=arp_table),
            patch("data_plane.client_probe.socket.getaddrinfo", side_effect=OSError),
            patch("data_plane.client_probe.http.client.HTTPConnection") as http,
            patch("data_plane.client_probe.time.time", side_effect=[1000.0, 1002.0]),
        ):
            http.return_value.request.side_effect = OSError
            sample = client_probe.measure("lab.test", "192.168.1.1", "192.168.1.1")

        self.assertEqual(sample["timestamp"], 1000.0)
        self.assertEqual(sample["arp_observed_at"], 1002.0)
        self.assertEqual(sample["gateway_arp_mac"], "00:0c:29:8e:17:f3")
        self.assertFalse(sample["dns_ok"])
        self.assertFalse(sample["http_ok"])

    def test_gateway_audit_authentication_exact_replay_and_conflict(self):
        body = self.no_action_audit_record()
        route = f"/audit/events/{body['audit_event_id']}"
        payload = json.dumps(body, indent=2).encode()
        legacy = self.audit_root / "data-plane.jsonl"
        legacy.write_bytes(b'{"historical": true}\n')
        with patch("data_plane.live_gateway_api.respond") as enforce:
            self.assertEqual(self.client.put(route, content=payload).status_code, 401)
            first = self.client.put(route, content=payload, headers=self.audit_headers())
            repeated = self.client.put(route, content=payload, headers=self.audit_headers())
            conflicting = self.client.put(route, content=payload + b"\n", headers=self.audit_headers())
        self.assertEqual(first.status_code, 200)
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(conflicting.status_code, 409)
        saved, = (self.audit_root / "data-plane").glob("*.json")
        self.assertEqual(saved.read_bytes(), payload)
        self.assertEqual(legacy.read_bytes(), b'{"historical": true}\n')
        enforce.assert_not_called()
        self.current.assert_not_called()

    def test_gateway_rejects_an_invalid_audit_record_without_saving_it(self):
        body = self.no_action_audit_record()
        route = f"/audit/events/{body['audit_event_id']}"
        wrong_id = self.client.put(route, json=dict(body, audit_event_id=str(uuid4())), headers=self.audit_headers())
        wrong_outcome = self.client.put(route, json=dict(body, client_outcome="response_unknown"),
                                        headers=self.audit_headers())
        self.assertEqual(wrong_id.status_code, 422)
        self.assertEqual(wrong_outcome.status_code, 422)
        self.assertEqual(list(self.audit_root.iterdir()), [])

    def test_gateway_audit_rejects_credential_in_telemetry(self):
        body = self.no_action_audit_record()
        body["telemetry"]["recent_logs"] = [f"Test credential {self.token}"]
        response = self.client.put(f"/audit/events/{body['audit_event_id']}", json=body, headers=self.audit_headers())
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(self.token, response.text)
        self.assertEqual(list(self.audit_root.iterdir()), [])

    def test_failed_mirror_keeps_local_record_and_resends_only_the_audit_put(self):
        mirror = self.controller_audit()
        self.decide.return_value = ContainmentDecision(
            attack_class="DNS_DOS", action="NO_ACTION", restart_dnsmasq=True, reason="Offline DNS test.",
        )

        def fail_mirror_write(event_id, payload):
            self.assertEqual((mirror.directory / f"{event_id}.json").read_bytes(), payload)
            raise OSError("test write failure")

        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0"}),
            patch.object(app.state, "policy", {}, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")) as ssh,
            patch("data_plane.live_gateway_api.respond", wraps=respond) as enforce,
        ):
            with patch.object(audit, "save_record", side_effect=fail_mirror_write), self.assertLogs() as messages:
                result = run_cycle(GATEWAY_URL, self.decide, bearer_token=self.token, audit=mirror)
            saved, = mirror.directory.glob("*.json")
            self.assertIn(saved.stem, " ".join(messages.output))
            self.assertFalse((self.audit_root / "data-plane").exists())
            self.assertTrue(mirror.mirror(saved.stem, timeout=1))
        enforce.assert_called_once()
        ssh.assert_not_called()
        record, = self.mirrored_records(mirror, expected_posts=1)
        self.assertEqual(record["enforce_response"], result.model_dump(mode="json"))
        self.assertEqual([status for method, _, status in self.requests if method == "PUT"], [503, 200])

    def audit_headers(self):
        return {"Authorization": f"Bearer {self.token}"}

    def no_action_audit_record(self):
        decision = ContainmentDecision(
            attack_class="BENIGN", action="NO_ACTION", reason="Offline audit test.", sample_id=self.snapshot.sample_id,
        )
        return {
            "schema_version": 2,
            "audit_event_id": str(uuid4()),
            "decision_cycle_id": str(uuid4()),
            "attempt": None,
            "sample_id": self.snapshot.sample_id,
            "telemetry": self.snapshot.model_dump(mode="json"),
            "decision": decision.model_dump(mode="json"),
            "client_outcome": "no_enforcement",
            "enforce_response": None,
        }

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

    def test_qwen_arp_observations_do_not_request_enforcement(self):
        benign = ContainmentDecision(attack_class="BENIGN", action="NO_ACTION", reason="Normal traffic.")
        arp = ContainmentDecision(attack_class="ARP_MITM", action="NO_ACTION", reason="Model ARP claim.")
        restart = ContainmentDecision(
            attack_class="DNS_DOS", action="NO_ACTION", restart_dnsmasq=True, reason="Unsupported restart.",
        )
        rate_limit = ContainmentDecision(
            attack_class="PORT_SCAN", action="RATE_LIMIT_IP", target_ip="192.168.1.200",
            protocol="tcp", reason="Unsupported port-scan action.",
        )
        cases = (
            ("normal", ("match", "match"), benign, "BENIGN", ()),
            ("gateway mismatch", ("mismatch", "match"), benign, "ARP_MITM", ("gateway cache",)),
            ("client mismatch", ("match", "mismatch"), benign, "ARP_MITM", ("client cache",)),
            ("both mismatch", ("mismatch", "mismatch"), benign, "ARP_MITM", ("gateway cache", "client cache")),
            ("client unavailable", ("match", "unknown"), arp, "BENIGN", ()),
            ("unsupported restart", ("match", "mismatch"), restart, "ARP_MITM", ("client cache",)),
            ("unsupported firewall action", ("mismatch", "unknown"), rate_limit, "ARP_MITM", ("gateway cache",)),
        )
        for name, statuses, model_decision, expected_class, caches in cases:
            with self.subTest(case=name):
                self.current.return_value = self.with_arp_context(self.snapshot.model_dump(), *statuses)
                decision, result = self.run_qwen_replay(model_decision)

                self.assertEqual(self.requests, [("GET", "/telemetry", 200)])
                self.assertEqual(result.rejected_reason, "no_action_needed")
                self.assertEqual(decision["attack_class"], expected_class)
                self.assertEqual(decision["action"], "NO_ACTION")
                self.assertIsNone(decision["target_ip"])
                self.assertFalse(decision["restart_dnsmasq"])
                for cache in caches:
                    self.assertIn(cache, decision["reason"].lower())
                if caches:
                    self.assertIn("suspected arp poisoning", decision["reason"].lower())

    def test_qwen_arp_legacy_shared_mac_is_reported_as_an_anomaly(self):
        self.current.return_value = GatewayTelemetryBundle.model_validate({
            **self.snapshot.model_dump(),
            "arp_table": [
                {"ip": "192.168.1.100", "mac": "00:0c:29:f9:56:bc"},
                {"ip": "192.168.1.200", "mac": "00:0c:29:f9:56:bc"},
            ],
        }, strict=True)
        proposal = ContainmentDecision(attack_class="ARP_MITM", action="NO_ACTION", reason="Confirmed poisoning.")
        decision, result = self.run_qwen_replay(proposal)

        self.assertEqual(self.requests, [("GET", "/telemetry", 200)])
        self.assertEqual(result.rejected_reason, "no_action_needed")
        self.assertEqual(decision["attack_class"], "ARP_MITM")
        self.assertIn("anomaly", decision["reason"])
        self.assertNotIn("Confirmed", decision["reason"])

    def test_qwen_arp_independent_dns_restart_and_firewall_action_take_priority(self):
        dns_rate_limit = {
            "action": "RATE_LIMIT_IP", "restart_dnsmasq": False, "target_ip": "10.77.4.118",
            "protocol": "udp", "port": 53,
        }
        cases = (
            ("dns_dos", {}, True),
            ("dns_dos", dns_rate_limit, True),
            ("dns_dos", {**dns_rate_limit, "port": 443}, False),
            ("port_scan", {}, True),
            ("port_scan", {"protocol": "udp"}, False),
            ("port_scan", {"target_ip": "10.77.4.17"}, False),
        )
        for fixture_name, updates, expect_post in cases:
            with self.subTest(fixture=fixture_name, decision_updates=updates):
                fixture = json.loads((HELD_OUT_DIR / f"{fixture_name}.json").read_text(encoding="utf-8"))
                self.current.return_value = self.with_arp_context(fixture["telemetry"], "match", "mismatch")
                proposed = ContainmentDecision.model_validate({**fixture["expected_decision"], **updates}, strict=True)
                test_vm_ip = "10.77.4.118" if fixture_name == "dns_dos" else "10.77.4.73"
                decision, result = self.run_qwen_replay(proposed, test_vm_ip=test_vm_ip)

                expected_requests = [("GET", "/telemetry", 200)]
                if not expect_post:
                    self.assertEqual(decision["attack_class"], "ARP_MITM")
                    self.assertEqual(result.rejected_reason, "no_action_needed")
                else:
                    expected_requests.append(("POST", "/enforce", 200))
                    self.assertEqual(decision["attack_class"], proposed.attack_class)
                    self.assertEqual(decision["action"], proposed.action)
                    self.assertEqual(decision["restart_dnsmasq"], proposed.restart_dnsmasq)
                    self.assertEqual(decision["target_ip"], proposed.target_ip)
                    self.assertEqual(result.rejected_reason, "dry_run")
                self.assertEqual(self.requests, expected_requests)

    def with_arp_context(self, telemetry: dict, gateway_status: str, client_status: str) -> GatewayTelemetryBundle:
        """Attach cache results without changing the existing traffic or service evidence."""
        checks = {}
        for direction, status, expected in (
            ("gateway_cache_for_client", gateway_status, "00:0c:29:f9:56:bc"),
            ("client_cache_for_gateway", client_status, "00:0c:29:8e:17:f3"),
        ):
            observed = {"match": [expected], "mismatch": ["00:0c:29:e0:8c:66"], "unknown": []}
            checks[direction] = {
                "status": status, "expected_mac": expected, "observed_macs": observed[status],
            }
        context = {"client_ip": "10.77.4.17" if telemetry["gateway_ip"] == "10.77.4.1" else "192.168.1.100", **checks}
        return GatewayTelemetryBundle.model_validate({**telemetry, "arp_context": context}, strict=True)

    def run_qwen_replay(self, proposed: ContainmentDecision, *,
                        test_vm_ip: str = "10.77.4.73") -> tuple[dict, EnforceResponse]:
        """Run a stubbed model reply through the real dry-run API and controller."""
        self.requests.clear()
        audit_sink = Mock()
        response = BytesIO(json.dumps({"message": {"content": proposed.model_dump_json()}}).encode())
        policy = {"lan": "10.77.4.0/24", "gateway_ip": "10.77.4.1", "client_ip": "10.77.4.17"}
        with (
            patch.dict(os.environ, {"ALLOW_LIVE_CHANGES": "0", "TEST_VM_IP": test_vm_ip}),
            patch.object(app.state, "policy", policy, create=True),
            patch("data_plane.response.connection", side_effect=AssertionError("Unexpected SSH connection")),
            patch("check_ollama_model.urlopen", return_value=response) as chat,
        ):
            result = run_cycle(GATEWAY_URL, decide, bearer_token=self.token, audit=audit_sink)

        chat.assert_called_once()
        audit_sink.save_and_mirror.assert_called_once()
        record = audit_sink.save_and_mirror.call_args.args[0]
        self.assertEqual(record["telemetry"]["arp_context"],
                         self.current.return_value.model_dump(mode="json")["arp_context"])
        self.assertEqual(record["client_outcome"],
                         "no_enforcement" if result.rejected_reason == "no_action_needed" else "response_received")
        return record["decision"], result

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
