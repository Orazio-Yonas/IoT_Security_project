import json
from pathlib import Path
from time import perf_counter
from urllib.request import Request, urlopen

from pydantic import ValidationError

from contract import ContainmentDecision, TelemetryBundle
from qwen_agent import validate_enforcement_target


MODEL = "qwen3.5:4b"
CHAT_URL = "http://127.0.0.1:11434/api/chat"
FIXTURE_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "control_plane"
SYSTEM_PROMPT = (
    "You are a defensive IoT security controller. Classify the supplied telemetry "
    "and recommend a proportionate containment decision. Base the decision on the "
    "observations in the telemetry. Use NO_ACTION for benign traffic. Fill in all "
    "decision fields and give a concise reason. For DROP_IP and RATE_LIMIT_IP, "
    "set target_ip to the source IP that the telemetry identifies as responsible "
    "for the incident. If attribution is ambiguous, keep the incident classification, "
    "choose NO_ACTION, leave target_ip null, and briefly explain the uncertainty."
)


def decision_generation_schema() -> dict:
    """Build the Ollama-only schema with a required target for IP actions."""
    schema = ContainmentDecision.model_json_schema()
    properties = schema["properties"]
    ip_action = {
        **schema,
        "properties": {
            **properties,
            "action": {"enum": ["DROP_IP", "RATE_LIMIT_IP"]},
            "target_ip": {
                "type": "string",
                # Limit generated targets to plain IPv4 or IPv6 address characters.
                "pattern": r"^[0-9A-Fa-f:.]+$",
            },
        },
        "required": [*schema["required"], "target_ip"],
    }
    no_action = {
        **schema,
        "properties": {**properties, "action": {"const": "NO_ACTION"}},
    }
    return {"anyOf": [ip_action, no_action]}


def decide(telemetry: TelemetryBundle) -> ContainmentDecision:
    payload = {
        "model": MODEL,
        "stream": False,
        "think": False,
        "format": decision_generation_schema(),
        "options": {"temperature": 0},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": telemetry.model_dump_json()},
        ],
    }
    request = Request(
        CHAT_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=300) as response:
        message = json.load(response)["message"]
    return ContainmentDecision.model_validate_json(message["content"], strict=True)


def score_action(telemetry, incident_class, fields):
    action = fields.get("action")
    if action is None:
        return "unknown"

    if incident_class in ("BENIGN", "ARP_MITM", "UPNP_ABUSE"):
        if action != "NO_ACTION" or fields.get("restart_dnsmasq") or fields.get("target_ip"):
            return "no"
        if "restart_dnsmasq" not in fields or "target_ip" not in fields:
            return "unknown"
        return "yes"

    if incident_class == "PORT_SCAN":
        allowed_actions = ("DROP_IP", "RATE_LIMIT_IP")
        trigger = "port_scan_burst"
    else:
        allowed_actions = ("DROP_IP",)
        trigger = "udp_53_spike"

    if action not in allowed_actions:
        return "no"
    if "target_ip" not in fields:
        return "unknown"
    target = fields["target_ip"]
    if not target:
        return "no"
    prefix = f"{trigger}:"
    sources = {value[len(prefix):] for value in telemetry.anomaly_triggers if value.startswith(prefix)}
    sources.discard("")
    if len(sources) != 1:
        return "unknown"
    return "yes" if target in sources else "no"


def evaluate_decision(telemetry, expected, fields, *, schema_valid):
    """Score only recorded fields. An omitted field is unknown, while null is observed."""
    expected_fields = expected.model_dump(exclude={"reason"})
    mismatches = {
        field: {"expected": value, "actual": fields[field]}
        for field, value in expected_fields.items()
        if field in fields and fields[field] != value
    }
    unknown_fields = sorted(expected_fields.keys() - fields.keys())
    classification = "unknown"
    if "attack_class" in fields:
        classification = "no" if "attack_class" in mismatches else "yes"

    controller = "unknown"
    if schema_valid is False:
        controller = "no (schema invalid)"
    elif schema_valid is True and "action" in fields and "target_ip" in fields:
        try:
            validate_enforcement_target(fields["action"], fields["target_ip"])
        except ValueError as error:
            controller = f"no ({error})"
        else:
            controller = "yes"

    return {
        "classification_match": classification,
        "controller_accepts": controller,
        "action_supported": score_action(telemetry, expected.attack_class, fields),
        "exact_fixture_match": "no" if mismatches else "unknown" if unknown_fields else "yes",
        "fixture_mismatches": mismatches,
        "unknown_fixture_fields": unknown_fields,
        "protocol_scope_mismatches": {
            field: mismatches[field] for field in ("protocol", "port") if field in mismatches
        },
    }


def main() -> int:
    exit_code = 0
    for fixture_path in sorted(FIXTURE_DIR.glob("*.json")):
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        telemetry = TelemetryBundle.model_validate(fixture["telemetry"], strict=True)
        expected = ContainmentDecision.model_validate(fixture["expected_decision"], strict=True)

        print(f"Running {MODEL} on {fixture_path.name}", flush=True)
        start = perf_counter()
        try:
            decision = decide(telemetry)
        except ValidationError as error:
            print(f"  Schema invalid after {perf_counter() - start:.2f} s")
            print(f"  {error.errors(include_input=False, include_url=False)}")
            evaluation = evaluate_decision(telemetry, expected, {}, schema_valid=False)
            print(f"  Evaluation: {json.dumps(evaluation)}")
            exit_code = 1
            continue
        except (OSError, KeyError, TypeError, json.JSONDecodeError) as error:
            print(f"  No decision after {perf_counter() - start:.2f} s: {error}")
            evaluation = evaluate_decision(telemetry, expected, {}, schema_valid=None)
            print(f"  Evaluation: {json.dumps(evaluation)}")
            exit_code = 1
            continue
        elapsed = perf_counter() - start

        actual_fields = decision.model_dump(exclude={"reason"})
        evaluation = evaluate_decision(telemetry, expected, actual_fields, schema_valid=True)
        print(f"  Schema valid, elapsed {elapsed:.2f} s")
        print(f"  Decision: {decision.model_dump_json()}")
        defaulted_fields = sorted(ContainmentDecision.model_fields.keys() - decision.model_fields_set)
        if defaulted_fields:
            print(f"  Fields omitted by model (shown with contract defaults): {', '.join(defaulted_fields)}")
        print(f"  Evaluation: {json.dumps(evaluation, sort_keys=True)}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
