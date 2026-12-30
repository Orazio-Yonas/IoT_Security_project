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
    "observations in the telemetry. Distinguish UPnP forwarding from ARP bindings. "
    "An unauthorized-forward trigger supported by a rule in miniupnpd_forwards "
    "indicates UPNP_ABUSE. Read the two computed arp_context checks independently. "
    "A mismatch is suspected ARP poisoning. Name the gateway cache for "
    "gateway_cache_for_client and the client cache for client_cache_for_gateway. "
    "Use both names when both checks mismatch. Only a mismatch is positive evidence "
    "from those checks. A shared MAC across distinct IPs or a duplicate_mac_detected "
    "trigger is an ARP anomaly with an unresolved cause. "
    "For UPNP_ABUSE, containment requires evidence identifying who created the "
    "forward. A matching traffic flow alone leaves the creator unknown. In that "
    "case, return UPNP_ABUSE with NO_ACTION. "
    "This creator requirement applies only to UPNP_ABUSE. For PORT_SCAN, use "
    "the flows across distinct destination ports to identify the scanning source "
    "and protocol. When the source is clear, target it with RATE_LIMIT_IP or DROP_IP "
    "using the protocol observed in those flows. "
    "Use NO_ACTION for benign traffic. Fill in all "
    "decision fields and give a concise reason. For DROP_IP and RATE_LIMIT_IP, "
    "set target_ip to the source IP that the telemetry identifies as responsible "
    "for the incident. If attribution is ambiguous, keep the incident classification, "
    "choose NO_ACTION, leave target_ip null, and briefly explain the uncertainty. "
    "For ARP_MITM, use NO_ACTION, target_ip null, and restart_dnsmasq false. "
    "Choose an independently supported firewall action or DNS restart ahead of an ARP "
    "observation. A stopped dnsmasq supports a standalone restart. A restart decision uses "
    "DNS_DOS with NO_ACTION and restart_dnsmasq true. ARP evidence alone supports observation. "
    "A firewall rule with a port must use TCP or UDP. Leave sample_id and action_id null."
)


def decision_generation_schema() -> dict:
    """Guide Ollama toward the action combinations allowed by the contract."""
    schema = ContainmentDecision.model_json_schema()
    schema["required"] = [*schema["required"], "restart_dnsmasq"]
    properties = schema["properties"]
    ip_action = {
        **schema,
        "properties": {
            **properties,
            "attack_class": {"enum": ["DNS_DOS", "UPNP_ABUSE", "PORT_SCAN"]},
            "action": {"enum": ["DROP_IP", "RATE_LIMIT_IP"]},
            # The shared model checks the full IPv4 address after generation.
            "target_ip": {"type": "string", "pattern": r"^[0-9.]+$"},
            "restart_dnsmasq": {"const": False},
        },
        "required": [*schema["required"], "target_ip", "protocol"],
    }
    no_action_properties = {
        **properties,
        "action": {"const": "NO_ACTION"},
        "target_ip": {"type": "null"},
        "protocol": {"const": "all"},
        "port": {"type": "null"},
    }
    no_action = {
        **schema,
        "properties": {**no_action_properties, "restart_dnsmasq": {"const": False}},
    }
    dns_restart = {
        **schema,
        "properties": {
            **no_action_properties,
            "attack_class": {"const": "DNS_DOS"},
            "restart_dnsmasq": {"const": True},
        },
    }
    return {"anyOf": [ip_action, no_action, dns_restart]}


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
    decision = ContainmentDecision.model_validate_json(message["content"], strict=True)

    arp_reason = arp_observation_reason(telemetry)
    if arp_reason is not None:
        if not independent_action_supported(telemetry, decision):
            return ContainmentDecision(attack_class="ARP_MITM", action="NO_ACTION", reason=arp_reason)
    elif decision.attack_class == "ARP_MITM":
        return ContainmentDecision(
            attack_class="BENIGN", action="NO_ACTION",
            reason="This snapshot supplies no evidence of an ARP mismatch or shared MAC anomaly.",
        )

    if decision.attack_class == "UPNP_ABUSE" and not telemetry.miniupnpd_forwards:
        upnp_status = telemetry.source_status.get("upnp", "unknown")
        if upnp_status == "ok":
            return ContainmentDecision(
                attack_class="BENIGN", action="NO_ACTION",
                reason="The collected UPnP forwarding table is empty.",
            )
        return ContainmentDecision(
            attack_class="UPNP_ABUSE", action="NO_ACTION",
            reason=f"The UPnP read reports {upnp_status}. The forwarding evidence is inconclusive.",
        )

    if decision.restart_dnsmasq:
        # Contract validation permits this flag only for a standalone DNS restart.
        return decision.model_copy(update={"reason": dns_restart_reason(telemetry)})
    return decision


def arp_observation_reason(telemetry: TelemetryBundle) -> str | None:
    """Describe the ARP evidence using only the supplied snapshot."""
    context = telemetry.arp_context
    if context is not None:
        caches = []
        if context.gateway_cache_for_client.status == "mismatch":
            caches.append("gateway cache")
        if context.client_cache_for_gateway.status == "mismatch":
            caches.append("client cache")
        if caches:
            return f"ARP mismatch in the {' and '.join(caches)}. Suspected ARP poisoning."

    shared_mac_reason = "A shared MAC across distinct IPs is an ARP anomaly with an unresolved cause."
    if any(trigger.startswith("duplicate_mac_detected:") for trigger in telemetry.anomaly_triggers):
        return shared_mac_reason

    first_ip_by_mac: dict[str, str] = {}
    for entry in telemetry.arp_table:
        ip, mac = entry.get("ip"), entry.get("mac", "").lower()
        if ip and mac and first_ip_by_mac.setdefault(mac, ip) != ip:
            return shared_mac_reason
    return None


def independent_action_supported(telemetry: TelemetryBundle, decision: ContainmentDecision) -> bool:
    """Check whether the model's proposal has evidence independent of ARP."""
    if decision.restart_dnsmasq:
        return telemetry.dnsmasq_alive is False and telemetry.source_status.get("dnsmasq") in (None, "ok")
    if (decision.action == "NO_ACTION" or decision.protocol not in ("tcp", "udp")
            or telemetry.source_status.get("conntrack") == "error"):
        return False

    target = decision.target_ip
    if decision.attack_class == "DNS_DOS":
        if decision.protocol != "udp" or decision.port not in (None, 53):
            return False
        triggers = (f"dns_flow_count:{target}", f"udp_53_spike:{target}")
        port = "53"
    elif decision.attack_class == "PORT_SCAN":
        triggers = (f"port_diversity:{target}", f"port_scan_burst:{target}")
        port = str(decision.port) if decision.port is not None else None
    else:
        return False

    return any(trigger in telemetry.anomaly_triggers for trigger in triggers) and any(
        flow.get("src") == target
        and flow.get("proto") == decision.protocol
        and (port is None or flow.get("dport") == port)
        for flow in telemetry.conntrack_summary
    )


def dns_restart_reason(telemetry: TelemetryBundle) -> str:
    """Explain a restart using only observations from the decision snapshot."""
    reason = "Request a standalone dnsmasq restart."
    if telemetry.dnsmasq_alive is False:
        reason += " Telemetry reports dnsmasq is down."
    if telemetry.source_status.get("conntrack") in ("truncated", "error"):
        return reason

    # Saved snapshots can use the older UDP/53 trigger name.
    sources = {
        trigger.partition(":")[2]
        for trigger in telemetry.anomaly_triggers
        if trigger.startswith(("dns_flow_count:", "udp_53_spike:"))
    }
    if len(sources) != 1 or "" in sources:
        return reason

    counts = [
        flow.get("count", "")
        for flow in telemetry.conntrack_summary
        if flow.get("src") in sources and flow.get("proto") == "udp" and flow.get("dport") == "53"
    ]
    if len(counts) != 1 or not (counts[0].isascii() and counts[0].isdecimal()):
        return reason

    with_count = f"{reason} The flagged source has {counts[0]} tracked UDP/53 entries in the snapshot."
    # The shared decision contract limits the reason to 200 characters.
    return with_count if len(with_count) <= 200 else reason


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

    if incident_class == "DNS_DOS" and action == "NO_ACTION":
        restart = fields.get("restart_dnsmasq")
        if restart is None or telemetry.dnsmasq_alive is None:
            return "unknown"
        return "yes" if restart and not telemetry.dnsmasq_alive else "no"

    if incident_class == "PORT_SCAN":
        allowed_actions = ("DROP_IP", "RATE_LIMIT_IP")
        prefixes = ("port_diversity:", "port_scan_burst:")
    else:
        allowed_actions = ("DROP_IP",)
        prefixes = ("udp_53_spike:",)

    if action not in allowed_actions:
        return "no"
    if "target_ip" not in fields:
        return "unknown"
    target = fields["target_ip"]
    if not target:
        return "no"
    sources = {
        value.split(":", 1)[1]
        for value in telemetry.anomaly_triggers
        if value.startswith(prefixes)
    }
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
