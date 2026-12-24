import json
from pathlib import Path
import unittest

from data_plane import arp_dns_review, upnp_review
from data_plane.review import analyze, policy_file
from data_plane.scapy_dns import Monitor

FIXTURES = Path(__file__).resolve().parent / "fixtures"
POLICY = policy_file(FIXTURES / "policy.json")
DATA = [json.loads(row) for row in (FIXTURES / "telemetry.jsonl").read_text().splitlines()]


class LiveReviewTests(unittest.TestCase):
    def test_monitor_disabled(self):
        m = Monitor()
        with m.running(None):
            self.assertIsNone(m.snapshot())

    def test_window_guard(self):
        with self.assertRaises(ValueError):
            analyze({**DATA[0], "dns_window": {**DATA[0]["dns_window"], "servfail": 10}}, POLICY)

    def test_skew(self):
        record = analyze({**DATA[0], "timestamp":1}, POLICY)
        self.assertIsNone(record["dns_window"])
        self.assertEqual(record["status"],"INCOMPLETE")

    def test_review_statuses_and_flags(self):
        records = [analyze(row,POLICY) for row in DATA]
        self.assertEqual([x["status"] for x in records], ["NO_FINDING"]*2+["REVIEW"]*5+["INCOMPLETE"])
        for i, flag in enumerate(["dns_service_and_packet_evidence", "shared_mac","upnp_review",
                                  "port_diversity","dns_answer_mismatch"], 2):
            self.assertIn(flag, records[i]["flags"])

    def test_approved_mapping_ignores_whitespace(self):
        row = DATA[4]["miniupnpd_forwards"][0]
        self.assertEqual(analyze(DATA[4],{**POLICY, "approved_rows":[row.replace(" ","   ")]})["status"],
                         "NO_FINDING")

    def test_legacy_empty_is_ambiguous(self):
        legacy = dict(DATA[0])
        del legacy["source_status"]
        self.assertEqual(upnp_review.review(legacy, {"gateway_ip":"192.168.1.1","approved_rows":[]})["status"],
                         "INCOMPLETE")
        self.assertEqual(analyze(legacy,POLICY)["status"],"INCOMPLETE")

    def test_gateway_mismatch(self):
        with self.assertRaises(ValueError):
            analyze({**DATA[0], "gateway_ip":"192.168.1.2"},POLICY)

    def test_client_inventory_and_dns_answers(self):
        client = "192.168.1.100"
        good_mac = "02:00:00:00:01:00"
        other_mac = "02:00:00:00:02:00"
        rules = ["mqtt.example.com=192.0.2.10", "mqtt.example.com=192.0.2.11"]
        for mac, shared, answer, expected in (
            (good_mac, False, "192.0.2.11", "NO_FINDING"),
            (good_mac, True, "192.0.2.10", "REVIEW"),
            (other_mac, False, "192.0.2.10", "REVIEW"),
            (good_mac, False, "203.0.113.50", "REVIEW"),
            (good_mac, False, None, "INCOMPLETE"),
        ):
            with self.subTest(mac=mac, shared=shared, answer=answer):
                rows = [{"ip": client, "mac": mac}]
                if shared:
                    rows.append({"ip": "192.168.1.101", "mac": mac})
                logs = [f"dnsmasq[41]: reply mqtt.example.com is {answer}"] if answer else []
                bundle = dict(timestamp=1.0, gateway_ip="192.168.1.1", arp_table=rows, recent_logs=logs)
                result = arp_dns_review.review(bundle, client_ip=client, client_mac=good_mac, dns_rules=rules)
                self.assertEqual(result["status"], expected)
