"""Compare LAN address mappings and logged DNS answers against inventory."""
from collections import defaultdict
from ipaddress import IPv4Address, IPv4Network, ip_address
import json
import math
import os
from pathlib import Path
import re

from shared.contract import ARPCheck, ARPContext, TelemetryBundle

# Only use explicit answer lines. An active dnsmasq process is not evidence
# of correct DNS answers. Older log entries may be missing from recent_logs.
ANSWER = re.compile(r"\bdnsmasq(?:\[\d+\])?:\s+(?:\d+\s+\S+\s+)?"
                    r"(?:reply|cached)\s+(\S+)\s+is\s+(\S+)\s*$", re.I)
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
CLIENT_ARP_MAX_AGE = 8
CLIENT_ARP_CLOCK_SKEW = 2


def mac_address(value):
    value = str(value).strip().lower().replace("-", ":")
    if (not MAC.fullmatch(value) or value == "00:00:00:00:00:00"
            or int(value[:2], 16) & 1):
        raise ValueError("Expected a complete unicast MAC address")
    return value


def arp_bindings(rows: list[dict[str, str]], network: IPv4Network) -> tuple[dict[IPv4Address, set[str]], list[str]]:
    """Index valid bindings on the lab LAN, including rows without an interface."""
    by_ip = defaultdict(set)
    gaps = []
    for row in rows:
        try:
            ip = IPv4Address(row["ip"])
            if ip not in network or ip in (network.network_address, network.broadcast_address):
                continue
            mac = mac_address(row["mac"])
        except (ValueError, KeyError, TypeError):
            gaps.append("Skipped invalid or incomplete ARP entry.")
            continue
        by_ip[ip].add(mac)
    return by_ip, gaps


def compare_binding(expected_mac: str | None, observed_macs: list[str],
                    observed_at: float | None = None) -> ARPCheck:
    """Compare usable observations with one trusted address."""
    expected = mac_address(expected_mac) if expected_mac is not None else None
    status = "unknown"
    if expected is not None and observed_macs:
        status = "match" if observed_macs == [expected] else "mismatch"
    return ARPCheck(status=status, expected_mac=expected, observed_macs=observed_macs, observed_at=observed_at)


def gateway_arp_check(bundle: TelemetryBundle, client_ip: str, lan: str, expected_mac: str | None) -> ARPCheck:
    """Compare the gateway's client binding when the ARP read succeeded."""
    observed = []
    if bundle.source_status.get("arp") == "ok":
        by_ip, _ = arp_bindings(bundle.arp_table, IPv4Network(lan))
        observed = sorted(by_ip.get(IPv4Address(client_ip), ()))
    return compare_binding(expected_mac, observed)


def client_arp_check(path: str | None, gateway_ip: str, expected_mac: str | None, timestamp: float) -> ARPCheck:
    """Use only the configured client's fresh observation of this gateway."""
    if path:
        try:
            health = json.loads(Path(path).read_text(encoding="utf-8"))
            if isinstance(health, dict) and health.get("gateway_ip") == gateway_ip:
                stamp = health.get("arp_observed_at")
                if (type(stamp) in (int, float)
                        and max(0, timestamp - CLIENT_ARP_MAX_AGE) <= stamp <= timestamp + CLIENT_ARP_CLOCK_SKEW):
                    return compare_binding(expected_mac, [mac_address(health["gateway_arp_mac"])], stamp)
        except (OSError, KeyError, ValueError):
            pass
    return compare_binding(expected_mac, [])


def review(bundle, *, client_mac=None, client_ip=None, lan="192.168.1.0/24",
           dns_rules=()):
    """Accept a TelemetryBundle or its JSON dictionary. No state is modified."""
    if hasattr(bundle, "model_dump"):
        bundle = bundle.model_dump()
    if not isinstance(bundle, dict):
        raise ValueError("Provide one TelemetryBundle JSON object")
    stamp = float(bundle["timestamp"])
    if not math.isfinite(stamp):
        raise ValueError("Invalid timestamp")
    network = IPv4Network(lan)
    client = IPv4Address(client_ip or os.getenv("BENIGN_CLIENT_IP", "192.168.1.100"))
    gateway = IPv4Address(bundle["gateway_ip"])
    if client not in network or gateway not in network or client == gateway:
        raise ValueError("Check the configured LAN and client IP against the gateway field")
    rows, logs = bundle["arp_table"], bundle.get("recent_logs", [])
    if not isinstance(rows, list) or not isinstance(logs, list):
        raise ValueError("arp_table and recent_logs must be lists")
    findings = []
    by_ip, gaps = arp_bindings(rows, network)
    by_mac = defaultdict(set)
    for ip, macs in by_ip.items():
        for mac in macs:
            by_mac[mac].add(str(ip))
    for mac, ips in sorted(by_mac.items()):
        if len(ips) > 1:
            findings.append(dict(kind="shared_mac", mac=mac, addresses=sorted(ips)))
    if client not in by_ip:
        gaps.append("Benign client absent from this gateway ARP snapshot.")

    context = bundle.get("arp_context")
    if context is not None:
        context = ARPContext.model_validate(context)
        gateway_check = context.gateway_cache_for_client
        client_check = context.client_cache_for_gateway
        if client_check.status == "mismatch":
            findings.append(dict(kind="gateway_mac_mismatch", gateway=str(gateway),
                                 expected=client_check.expected_mac, observed=client_check.observed_macs))
        elif client_check.expected_mac is None:
            gaps.append("No verified gateway MAC supplied.")
        elif client_check.status == "unknown":
            gaps.append("No fresh usable client ARP observation for the gateway.")
    else:
        gateway_check = compare_binding(client_mac, sorted(by_ip.get(client, ())))
    if gateway_check.status == "mismatch":
        findings.append(dict(kind="client_mac_mismatch", client=str(client),
                             expected=gateway_check.expected_mac, observed=gateway_check.observed_macs))
    elif gateway_check.expected_mac is None:
        gaps.append("No verified client MAC supplied.")

    # Optional DNS evidence, independent of ARP. Evaluate each name and IP family
    # separately so an unconfigured IPv6 address is not judged by an IPv4 list.
    approved, observed = defaultdict(set), defaultdict(set)
    for rule in dns_rules:
        name, sep, addr = rule.partition("=")
        name = name.strip().rstrip(".").lower()
        if not name or not sep:
            raise ValueError("Expected a DNS rule in NAME=ADDRESS format")
        addr = ip_address(addr.strip())
        approved[name, addr.version].add(str(addr))
    for line in logs:
        if not isinstance(line, str):
            raise ValueError("Expected log lines to be strings")
        match = ANSWER.search(line)
        if not match:
            continue
        try:
            addr = ip_address(match[2])
        except ValueError:
            continue
        key = (match[1].lower().rstrip("."), addr.version)
        if key in approved:
            observed[key].add(str(addr))
    for key, allowed in sorted(approved.items()):
        name, version = key
        if not observed[key]:
            gaps.append(f"No matching IPv{version} answer for {name} in recent logs.")
        elif observed[key] - allowed:
            findings.append(dict(kind="dns_answer_mismatch", name=name,
                                 expected=sorted(allowed), unexpected=sorted(observed[key] - allowed)))
    return {
        "timestamp": stamp,
        "status": "REVIEW" if findings else ("INCOMPLETE" if gaps else "NO_FINDING"),
        "client_ip": str(client),
        "dns_checks_configured": len(approved),
        "findings": findings,
        "coverage_gaps": sorted(set(gaps)),
        "action": "NO_ACTION",
    }
