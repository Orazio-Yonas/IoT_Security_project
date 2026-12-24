"""Compare LAN address mappings and logged DNS answers against inventory."""
from collections import defaultdict
from ipaddress import IPv4Address, IPv4Network, ip_address
import math
import os
import re

# Only use explicit answer lines. An active dnsmasq process is not evidence
# of correct DNS answers. Older log entries may be missing from recent_logs.
ANSWER = re.compile(r"\bdnsmasq(?:\[\d+\])?:\s+(?:\d+\s+\S+\s+)?"
                    r"(?:reply|cached)\s+(\S+)\s+is\s+(\S+)\s*$", re.I)
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def mac_address(value):
    value = str(value).strip().lower().replace("-", ":")
    if (not MAC.fullmatch(value) or value == "00:00:00:00:00:00"
            or int(value[:2], 16) & 1):
        raise ValueError("Expected a complete unicast MAC address")
    return value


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
    findings, gaps = [], []

    # Use the data-plane subnet only. Legacy exports may omit interface names.
    by_mac, by_ip = defaultdict(set), defaultdict(set)
    for row in rows:
        try:
            ip = IPv4Address(row["ip"])
            if ip not in network or ip in (network.network_address, network.broadcast_address):
                continue
            mac = mac_address(row["mac"])
        except (ValueError, KeyError, TypeError):
            gaps.append("Skipped invalid or incomplete ARP entry.")
            continue
        by_mac[mac].add(str(ip))
        by_ip[ip].add(mac)
    for mac, ips in sorted(by_mac.items()):
        if len(ips) > 1:
            findings.append(dict(kind="shared_mac", mac=mac, addresses=sorted(ips)))
    if client not in by_ip:
        gaps.append("Benign client absent from this gateway ARP snapshot.")
    if client_mac:
        expected = mac_address(client_mac)
        if client in by_ip and by_ip[client] != {expected}:
            findings.append(dict(kind="client_mac_mismatch", client=str(client),
                                 expected=expected, observed=sorted(by_ip[client])))
    else:
        gaps.append("No verified client MAC supplied. Only shared MACs were checked for ARP.")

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
