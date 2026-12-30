import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch
from urllib.error import HTTPError

import controller_cli
from contract import ContainmentDecision, TelemetryBundle


class ControllerCliTests(unittest.TestCase):
    def setUp(self):
        self.gateway_url = "http://testserver"
        self.token = "offline-test-token"
        environment = patch.dict(os.environ, {
            "GATEWAY_URL": self.gateway_url,
            "API_TOKEN": self.token,
            "POLL_INTERVAL_SEC": "0.5",
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.telemetry = TelemetryBundle(timestamp=1)
        self.benign = ContainmentDecision(
            attack_class="BENIGN", action="NO_ACTION", reason="Normal test telemetry.",
        )
        self.stdout = StringIO()
        self.stderr = StringIO()
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = patch("controller_audit.ROOT", Path(directory.name))
        root.start()
        self.addCleanup(root.stop)

        def accepted_audit(request, *, timeout):
            self.assertEqual(request.get_method(), "PUT")
            self.assertEqual(request.get_header("Authorization"), f"Bearer {self.token}")
            response = BytesIO()
            response.status = 200
            return response

        transport = patch("controller_audit.urlopen", side_effect=accepted_audit)
        self.audit_requests = transport.start()
        self.addCleanup(transport.stop)

    def run_cli(self):
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            return controller_cli.main([])

    def http_error(self, status):
        # A server error can contain arbitrary text. It must not be copied to logs.
        return HTTPError(self.gateway_url, status, self.token, {}, None)

    def test_invalid_configuration_stops_before_poll(self):
        for key, value in (("GATEWAY_URL", ""), ("API_TOKEN", ""), ("POLL_INTERVAL_SEC", "nan")):
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                with patch("controller_cli.run_cycle") as poll, self.assertRaises(SystemExit) as error:
                    self.run_cli()
                self.assertEqual(error.exception.code, 2)
                self.assertIn(key, self.stderr.getvalue())
                poll.assert_not_called()
        self.assertNotIn(self.token, self.stderr.getvalue())

    def test_gateway_401_exits_before_waiting(self):
        with (
            patch("qwen_agent.urlopen", side_effect=self.http_error(401)) as gateway,
            patch("controller_cli.decide") as decide,
            patch("controller_cli.sleep") as wait,
        ):
            self.assertEqual(self.run_cli(), 1)

        self.assertIn("Gateway authentication failed (HTTP 401)", self.stderr.getvalue())
        self.assertNotIn(self.token, self.stderr.getvalue())
        gateway.assert_called_once()
        decide.assert_not_called()
        wait.assert_not_called()

    def test_503_and_inference_timeout_wait_for_next_poll(self):
        telemetry_body = self.telemetry.model_dump_json().encode()
        with (
            patch("qwen_agent.urlopen") as gateway,
            patch("controller_cli.decide", side_effect=[TimeoutError(self.token), self.benign]) as decide,
            patch("controller_cli.sleep", side_effect=[None, None, KeyboardInterrupt]) as wait,
        ):
            gateway.side_effect = [
                self.http_error(503),
                BytesIO(telemetry_body),
                BytesIO(telemetry_body),
            ]
            self.assertEqual(self.run_cli(), 0)

        self.assertEqual(decide.call_args_list, [call(self.telemetry)] * 2)
        self.assertEqual(wait.call_args_list, [call(0.5)] * 3)
        self.assertIn("HTTP 503", self.stderr.getvalue())
        self.assertIn("Ollama did not return a usable decision", self.stderr.getvalue())
        self.assertIn("Polling stopped.", self.stdout.getvalue())
        self.assertNotIn(self.token, self.stderr.getvalue() + self.stdout.getvalue())

    def test_ollama_401_is_not_reported_as_gateway_authentication(self):
        with (
            patch("qwen_agent.urlopen", return_value=BytesIO(self.telemetry.model_dump_json().encode())),
            patch("controller_cli.decide", side_effect=self.http_error(401)),
            patch("controller_cli.sleep") as wait,
        ):
            self.assertEqual(self.run_cli(), 1)

        self.assertIn("Ollama rejected the inference request (HTTP 401)", self.stderr.getvalue())
        self.assertNotIn("Gateway authentication", self.stderr.getvalue())
        self.assertNotIn(self.token, self.stderr.getvalue())
        wait.assert_not_called()

    def test_post_timeout_does_not_repeat_enforcement_on_next_poll(self):
        decision = ContainmentDecision(
            attack_class="DNS_DOS", action="NO_ACTION", restart_dnsmasq=True, reason="Offline DNS test.",
        )
        methods = []

        def gateway_response(request, *, timeout):
            methods.append(request.get_method())
            self.assertEqual(request.get_header("Authorization"), f"Bearer {self.token}")
            if request.get_method() == "POST":
                raise TimeoutError(self.token)
            return BytesIO(self.telemetry.model_dump_json().encode())

        with (
            patch("qwen_agent.urlopen", side_effect=gateway_response),
            patch("controller_cli.decide", return_value=decision) as decide,
            patch("controller_cli.sleep", side_effect=[None, KeyboardInterrupt]) as wait,
        ):
            self.assertEqual(self.run_cli(), 0)

        self.assertEqual(methods, ["GET", "POST", "GET"])
        self.audit_requests.assert_called_once()
        decide.assert_called_once_with(self.telemetry)
        self.assertEqual(wait.call_args_list, [call(0.5)] * 2)
        self.assertIn("Duplicate snapshot skipped.", self.stdout.getvalue())
        self.assertNotIn(self.token, self.stderr.getvalue() + self.stdout.getvalue())
