"""Run on the benign VM. Publish a local operator health file via an optional shared folder."""
import argparse
import http.client
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import socket
import tempfile
import time


ARP_COMPLETE = 0x2


def observed_gateway_mac(gateway: str) -> str | None:
    """Return the MAC this Linux client associates with the gateway IP."""
    try:
        table = Path("/proc/net/arp").read_text(encoding="utf-8")
    except OSError:
        return None

    observed_macs: set[str] = set()
    for row in table.splitlines()[1:]:  # Skip the column headings.
        columns = row.split()
        if len(columns) < 6:
            continue
        # Keep hardware_type visible to show the column layout. It is unused in this lookup.
        neighbor_ip, hardware_type, flags_hex, mac_address = columns[:4]
        if neighbor_ip != gateway:
            continue

        try:
            flags = int(flags_hex, 16)
        except ValueError:
            continue
        # The completion bit means Linux has resolved a MAC for this IP.
        if flags & ARP_COMPLETE:
            observed_macs.add(mac_address.lower())

    # Missing entries and conflicting MACs both leave the observation unknown.
    if len(observed_macs) != 1:
        return None
    return observed_macs.pop()


def measure(name, expected, gateway):
    stamp = time.time()
    try:
        answers = {x[4][0] for x in socket.getaddrinfo(name, None, family=socket.AF_INET)}
        dns_ok = answers == {expected}
    except OSError:
        dns_ok = False
    connection = http.client.HTTPConnection(gateway, 80, timeout=3)
    try:
        connection.request("GET", "/")
        status = connection.getresponse().status
        http_ok = 200 <= status < 400
    except (OSError, http.client.HTTPException):
        http_ok = False
    finally:
        connection.close()
    arp_observed_at = time.time()
    return dict(timestamp=stamp, gateway_ip=gateway, dns_ok=dns_ok, http_ok=http_ok,
                gateway_arp_mac=observed_gateway_mac(gateway), arp_observed_at=arp_observed_at)


def publish(path, result):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as temp:
        json.dump(result, temp)
    os.replace(temp.name, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True, help="Known local lab record served by IoTGoat")
    parser.add_argument("--expected", required=True, type=IPv4Address)
    parser.add_argument("--gateway", type=IPv4Address, default="192.168.1.1")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--loop", action="store_true")
    args = parser.parse_args()
    if not args.gateway.is_private or args.gateway.is_loopback:
        parser.error("Use the lab gateway")
    while True:
        result = measure(args.name, str(args.expected), str(args.gateway))
        print(json.dumps(result), flush=True)
        if args.out:
            publish(args.out, result)
        if not args.loop:
            break
        time.sleep(2)
