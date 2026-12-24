"""Count passive DNS observations from the live lab interface."""
import argparse
from collections import Counter
from contextlib import contextmanager
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time

SECONDS = 5
GATEWAY = str(ipaddress.IPv4Address(os.getenv("IOTGOAT_LAN_IP", "192.168.1.1")))
CLIENT = str(ipaddress.IPv4Address(os.getenv("BENIGN_CLIENT_IP", "192.168.1.100")))
FIELDS = ("queries", "responses", "servfail", "client_queries", "client_responses")


def events(stream):
    """Read IPv4 UDP DNS counters from the live capture stream."""
    from scapy.utils import PcapReader
    from scapy.layers.l2 import Ether  # register Ethernet bindings
    from scapy.layers.inet import IP, UDP
    from scapy.layers.dns import DNS

    with PcapReader(stream) as packets:
        for packet in packets:
            ip = packet.getlayer(IP)
            if ip is None or ip.frag or ip.flags.MF or not isinstance(ip.payload, UDP):
                continue
            udp = ip.payload
            dns = udp.payload
            if not isinstance(dns, DNS) or dns.opcode != 0:
                continue
            if ip.dst == GATEWAY and udp.dport == 53 and dns.qr == 0:
                counts = Counter(queries=1, client_queries=int(ip.src == CLIENT))
            elif ip.src == GATEWAY and udp.sport == 53 and dns.qr == 1:
                counts = Counter(responses=1, client_responses=int(ip.dst == CLIENT),
                                 servfail=int(dns.rcode == 2))
            else:
                continue
            yield int(packet.time), counts


def summary(start, counts):
    return {"start_unix": start, "seconds": SECONDS,
            **{name: counts[name] for name in FIELDS}}


class Monitor:
    """Optional lab-only reader. No packets are sent and no raw data is saved."""

    def __init__(self):
        self.lock = threading.Lock()
        self.buckets = {}
        self.ready_at = None
        self.proc = None
        self.thread = None

    def _read(self, stream):
        try:
            for second, counts in events(stream):
                now = int(time.time())
                if now - SECONDS <= second <= now:
                    with self.lock:
                        self.buckets.setdefault(second, Counter()).update(counts)
                        for old in list(self.buckets):
                            if old < now - SECONDS:
                                del self.buckets[old]
        except Exception as exc:
            print(f"DNS capture unavailable ({type(exc).__name__}).", file=sys.stderr)

    def snapshot(self):
        """Read the previous five complete clock seconds without blocking the API."""
        end = int(time.time())
        if (self.proc is None or self.proc.poll() is not None or
                not self.thread.is_alive() or end < self.ready_at):
            return None
        counts = Counter()
        with self.lock:
            for sec in range(end - SECONDS, end):
                counts.update(self.buckets.get(sec, {}))
        return summary(end - SECONDS, counts)

    @contextmanager
    def running(self, iface):
        """Use a local Wireshark dumpcap with existing capture permissions."""
        if not iface:
            yield
            return
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", iface) or iface == "any":
            raise ValueError("Select one local IoT lab interface.")
        bpf = f"ip and udp and ((dst host {GATEWAY} and dst port 53) or (src host {GATEWAY} and src port 53))"
        try:
            # -P requests classic pcap on Ubuntu 24.04's dumpcap.
            proc = subprocess.Popen(
                ["dumpcap", "-q", "-i", iface, "-f", bpf, "-P", "-w", "-"],
                stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
            )
        except OSError as exc:
            print(f"DNS capture unavailable: {exc}", file=sys.stderr)
            yield
            return
        self.buckets.clear()
        self.ready_at = int(time.time()) + SECONDS + 1
        self.thread = threading.Thread(target=self._read, args=(proc.stdout,), daemon=True)
        self.thread.start()
        self.proc = proc
        try:
            yield
        finally:
            self.proc = None
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            self.thread.join(timeout=2)
            proc.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iface", required=True, help="Local interface that sees both directions of lab DNS")
    args = parser.parse_args()
    monitor = Monitor()
    with monitor.running(args.iface):
        while monitor.proc is not None and monitor.proc.poll() is None and monitor.thread.is_alive():
            row = monitor.snapshot()
            if row is not None:
                print(json.dumps(row), flush=True)
            time.sleep(SECONDS if row is not None else 0.25)
        raise SystemExit("Capture stopped. Check dumpcap permissions and the lab interface.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
