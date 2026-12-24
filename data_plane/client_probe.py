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
    return dict(timestamp=stamp, gateway_ip=gateway, dns_ok=dns_ok, http_ok=http_ok)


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
