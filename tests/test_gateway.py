"""No sockets, SSH sessions, real events or firewall changes."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from fastapi import HTTPException
from pydantic import ValidationError

from shared.contract import TelemetryBundle, ContainmentDecision, DNSWindow
from data_plane import live_gateway_api as api, response as guard
from data_plane.collector import GatewayCollector, connection, parse, COMMANDS
from data_plane.review import policy_file

FIXTURES = Path(__file__).resolve().parent / "fixtures"
POLICY = policy_file(FIXTURES / "policy.json")
DECISION = dict(attack_class="PORT_SCAN", action="RATE_LIMIT_IP", target_ip="192.168.1.200",
                sample_id="one", action_id="trial",reason="Synthetic policy check")
READS = dict(arp=(0, "IP address       HW type     Flags\n192.168.1.100 0x1 0x2 02:00:00:00:01:00 * eth0"),
             upnp=(0, "Chain MINIUPNPD (0 references)\ntarget prot opt source destination\n"),
             dnsmasq=(0,"34"), logs=(0,""), conntrack=(0,""))


class CollectorTests(unittest.TestCase):
    def test_ssh_credential_selection(self):
        for key, password, expected_password, discover_keys in (
            ("/tmp/iotgoat-key", "test-password", None, False),
            ("", "test-password", "test-password", False),
            ("", "", None, True),
        ):
            with self.subTest(key=bool(key), password=bool(password)):
                settings = {"IOTGOAT_SSH_KEY": key, "IOTGOAT_SSH_PASSWORD": password}
                with patch.dict(os.environ, settings), patch("data_plane.collector.paramiko.SSHClient"):
                    with connection() as client:
                        options = client.connect.call_args.kwargs
                    self.assertEqual(options["key_filename"], key or None)
                    self.assertEqual(options["password"], expected_password)
                    self.assertEqual(options["allow_agent"], discover_keys)
                    self.assertEqual(options["look_for_keys"], discover_keys)

    def test_empty_vs_failed(self):
        valid = parse(READS,100)
        bad = parse({**READS,"upnp":(1,""),"dnsmasq":(127,"")},100)
        self.assertEqual(valid.source_status["upnp"],"ok")
        self.assertEqual(bad.source_status["upnp"],"error")
        self.assertIsNone(bad.dnsmasq_alive)
        self.assertNotIn("dnsmasq_down",bad.anomaly_triggers)
        self.assertIn("dnsmasq_down",parse({**READS,"dnsmasq":(1,"")},100).anomaly_triggers)

    def test_truncation(self):
        rows = READS["upnp"][1] + "display row\n"*11
        s = parse({**READS,"upnp":(0,rows)},100)
        self.assertEqual(len(s.miniupnpd_forwards),10)
        self.assertEqual(s.source_status["upnp"],"truncated")
        self.assertNotIn("unauthorized_upnp_forward",s.anomaly_triggers)

    def test_conntrack_summary(self):
        rows = ("ipv4 2 udp 17 src=192.168.1.100 dst=192.168.1.1 dport=53 src=192.168.1.1 dport=4000\n"*50)
        s = parse({**READS,"conntrack":(0,rows)},100)
        self.assertEqual(s.conntrack_summary[0]["count"],"50")
        self.assertIn("dns_flow_count:192.168.1.100",s.anomaly_triggers)

    def test_prevent_stale_reuse(self):
        collector = GatewayCollector()
        collector.latest_bundle = parse(READS,1)
        self.assertIsNone(collector.current())
        collector.latest_bundle = parse(READS,time.time())
        self.assertIsNotNone(collector.current())
        collector.last_error = "TimeoutError"
        self.assertIsNone(collector.current())

    def test_sample_and_dns(self):
        c = GatewayCollector()
        win = json.loads((FIXTURES / "telemetry.jsonl").read_text().splitlines()[0])["dns_window"]
        monitor = Mock()
        monitor.snapshot.return_value = win

        def connect():
            monitor.snapshot.assert_called_once_with()
            return nullcontext(None)

        with patch("data_plane.collector.connection", side_effect=connect), \
             patch("data_plane.collector.execute",side_effect=[READS[k] for k in COMMANDS]):
            sample = c.collect_once(monitor)
        self.assertEqual(sample.dns_window.queries,4)
        self.assertEqual(sample.source_status["conntrack"],"ok")
        self.assertEqual(sample.sample_id,c.current().sample_id)

    def test_archive_appends_private_jsonl(self):
        sample = parse(READS, time.time())
        with tempfile.TemporaryDirectory() as td, patch.object(api, "Path", return_value=Path(td) / "runs"):
            api.archive(sample)
            api.archive(sample)
            path, = (Path(td) / "runs").glob("telemetry-*.jsonl")
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            rows = path.read_text().splitlines()
            self.assertEqual([TelemetryBundle.model_validate_json(row) for row in rows], [sample, sample])

    def test_contract_compatibility(self):
        self.assertIsNone(TelemetryBundle(timestamp=1).dns_window)
        self.assertIsNone(TelemetryBundle(timestamp=1).dnsmasq_alive)
        with self.assertRaises(ValidationError):
            DNSWindow(start_unix=0,seconds=5,queries=1,responses=0,client_queries=2,client_responses=0,servfail=0)

    def test_service_unavailable(self):
        with patch.object(api.collector,"current",return_value=None):
            with self.assertRaises(HTTPException) as ctx:
                api.get_telemetry()
            self.assertEqual(ctx.exception.status_code,503)

    def test_token_check(self):
        with patch.dict(os.environ, {"API_TOKEN":"a"*32}):
            api.authorize("Bearer "+"a"*32)
            with self.assertRaises(HTTPException):
                api.authorize("Bearer invalid")

    def test_routes(self):
        self.assertEqual({r.path for r in api.app.routes},{"/health","/telemetry","/analysis","/enforce"})

    def test_invalid_decisions(self):
        for changes in ({"port":123},{"port":65536,"protocol":"udp"},{"target_ip":None},
                        {"attack_class":"BENIGN"},{"attack_class":"ARP_MITM"},
                        {"action_id":"../x"},{"target_ip":"invalid"},{"restart_dnsmasq":True}):
            with self.subTest(changes), self.assertRaises(ValidationError):
                ContainmentDecision(**{**DECISION, **changes})


class ResponseTests(unittest.TestCase):
    def setUp(self):
        self.d = ContainmentDecision(**DECISION)
        self.s = parse(READS,time.time()).model_copy(update={"sample_id":"one"})

    def test_no_action(self):
        d = ContainmentDecision.model_validate_json((FIXTURES / "no_action.json").read_text())
        self.assertEqual(guard.respond(d,None,POLICY).rejected_reason,"no_action_needed")

    def test_dry_run(self):
        with patch.dict(os.environ, {"ALLOW_LIVE_CHANGES":"0"}), patch.object(guard,"connection") as conn:
            result = guard.respond(self.d,None,POLICY)
            conn.assert_not_called()
            self.assertTrue(result.dry_run)
            self.assertFalse(result.applied)

    def test_protected(self):
        for target in ("192.168.1.1","192.168.1.100","192.168.56.10","127.0.0.1","192.168.1.201"):
            self.assertTrue(guard.scope(self.d.model_copy(update={"target_ip":target}), POLICY))

    def test_freshness_required(self):
        with patch.dict(os.environ, {"ALLOW_LIVE_CHANGES":"1"}):
            self.assertIn("sample_not_current",guard.respond(self.d,lambda:None,POLICY).rejected_reason)

    def test_idempotent_approval(self):
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ,{"ALLOW_LIVE_CHANGES":"1"}), \
             patch.object(guard,"APPROVAL",Path(td)/"permit.json"),patch.object(guard,"LEDGER",Path(td)/"ledger"), \
             patch.object(guard,"client_health",return_value=True), \
             patch.object(guard,"connection", return_value=nullcontext(None)), \
             patch.object(guard,"apply",return_value={"applied":True}) as mock_apply:
            permit = self.d.model_dump(exclude={"sample_id","reason"})
            for expiry in (-10,600):
                guard.APPROVAL.write_text(json.dumps({**permit,"expires_unix":time.time()+expiry}))
                self.assertFalse(guard.approved(self.d))
            guard.APPROVAL.write_text(json.dumps({**permit,"expires_unix":time.time()+60}))
            self.assertTrue(guard.respond(self.d,lambda:self.s,POLICY).applied)
            self.assertEqual(guard.respond(self.d,lambda:self.s,POLICY).rejected_reason,"duplicate_action")
            mock_apply.assert_called_once()

    def test_scoped_rollback(self):
        rules = {"unrelated"}
        def simulate(cmd):
            self.assertNotIn(" -F ", cmd)
            if "AGENT_GUARD -s" not in cmd:
                return 0
            spec = cmd.split("AGENT_GUARD ")[1]
            if " -C " in cmd:
                return int(spec not in rules)
            if " -A " in cmd:
                rules.add(spec)
            if " -D " in cmd:
                rules.remove(spec)
            return 0
        with patch.object(guard,"client_health",side_effect=[False,True]):
            outcome = guard.apply(self.d,simulate)
        self.assertTrue(outcome["rolled_back"])
        self.assertEqual(rules, {"unrelated"})

    def test_preexisting_rule(self):
        calls = []
        out = guard.apply(self.d,lambda cmd:calls.append(cmd) or 0)
        self.assertFalse(out["applied"])
        self.assertFalse(any(" -A " in c or " -D " in c for c in calls))

    def test_invalid_health(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"health.json"
            with patch.dict(os.environ,{"CLIENT_HEALTH_FILE":str(path)}):
                for age, expected in ((2,True),(30,False)):
                    path.write_text(json.dumps(dict(gateway_ip="192.168.1.1",dns_ok=True,http_ok=True,
                                                    timestamp=time.time()-age)))
                    self.assertEqual(guard.client_health(), expected)


class InProcessAPI(unittest.IsolatedAsyncioTestCase):
    async def request(self, path, method="GET", body=None, token=True):
        messages = []
        async def receive():
            return dict(type="http.request", body=json.dumps(body).encode() if body else b"", more_body=False)
        async def send(message):
            messages.append(message)
        headers = [(b"content-type",b"application/json")]
        if token:
            headers.append((b"authorization", b"Bearer "+b"z"*32))
        scope = {"type":"http","asgi":{"version":"3.0"},"http_version":"1.1",
                 "method":method,"scheme":"http","path":path,"raw_path":path.encode(),
                 "query_string":b"","headers":headers,"client":("127.0.0.1",1),
                 "server":("127.0.0.1",8000),"root_path":""}
        await api.app(scope, receive, send)
        return messages[0]["status"], json.loads(b"".join(m.get("body", b"") for m in messages[1:]))

    async def test_roundtrip(self):
        sample = TelemetryBundle.model_validate_json((FIXTURES / "telemetry.jsonl").read_text().splitlines()[2])
        with patch.dict(os.environ, {"API_TOKEN":"z"*32,"ALLOW_LIVE_CHANGES":"0"}), \
             patch.object(api.collector,"current",return_value=sample), \
             patch.object(api.app.state,"policy", POLICY, create=True):
            self.assertEqual((await self.request("/analysis", token=False))[0],401)
            self.assertEqual((await self.request("/analysis"))[1]["status"], "REVIEW")
            self.assertEqual((await self.request("/telemetry"))[1]["dns_window"]["servfail"],1)
            self.assertTrue((await self.request("/health"))[1]["dry_run"])
            self.assertEqual((await self.request("/enforce","POST",DECISION))[1]["rejected_reason"],"dry_run")
            self.assertEqual((await self.request("/enforce","POST",{"bad":True}))[0],422)
            self.assertEqual((await self.request("/reset","POST"))[0],404)
