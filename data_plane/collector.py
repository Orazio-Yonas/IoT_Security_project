"""One fixed set of read-only SSH queries per IoTGoat snapshot."""
from collections import Counter, defaultdict
from contextlib import contextmanager
import ipaddress
import logging
import math
import os
from pathlib import Path
import threading
import time
import uuid

import paramiko
from data_plane.arp_dns_review import client_arp_check, gateway_arp_check
from shared.contract import ARPContext, TelemetryBundle

MGMT_IP = str(ipaddress.IPv4Address(os.getenv("IOTGOAT_MGMT_IP", "192.168.56.10")))
LAN_IP = str(ipaddress.IPv4Address(os.getenv("IOTGOAT_LAN_IP", "192.168.1.1")))
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL_SEC", "5"))
MAX_AGE = float(os.getenv("MAX_SAMPLE_AGE_SEC", "20"))
if not (math.isfinite(POLL_INTERVAL) and math.isfinite(MAX_AGE) and 1 <= POLL_INTERVAL < MAX_AGE):
    raise ValueError("Require 1 <= POLL_INTERVAL_SEC < MAX_SAMPLE_AGE_SEC")
COMMANDS = {
    "arp": "head -n 258 /proc/net/arp",
    "conntrack": "head -n 201 /proc/net/nf_conntrack",
    "upnp": "iptables -t nat -L MINIUPNPD -n",
    "dnsmasq": "pidof dnsmasq",
    "logs": "logread",
}


@contextmanager
def connection():
    client = paramiko.SSHClient()
    try:
        hosts = Path(os.getenv("IOTGOAT_KNOWN_HOSTS", "~/.ssh/known_hosts")).expanduser()
        client.load_host_keys(str(hosts))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        key = os.getenv("IOTGOAT_SSH_KEY")
        password = None if key else os.getenv("IOTGOAT_SSH_PASSWORD") or None
        discover_keys = not (key or password)
        client.connect(hostname=MGMT_IP, username=os.getenv("IOTGOAT_SSH_USER", "root"),
                       key_filename=os.path.expanduser(key) if key else None,
                       password=password, allow_agent=discover_keys, look_for_keys=discover_keys, timeout=5,
                       banner_timeout=5, auth_timeout=5)
        yield client
    finally:
        client.close()


def execute(client, command):
    """Fixed commands only. Bound output and runtime, discard diagnostic text."""
    channel = client.get_transport().open_session(timeout=5)
    try:
        channel.settimeout(5)
        channel.exec_command(command)
        buf = bytearray()
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            if channel.recv_ready():
                buf.extend(channel.recv(32768))
                if len(buf) > 512*1024:
                    raise ValueError("SSH output exceeds limit")
            elif channel.recv_stderr_ready():
                channel.recv_stderr(32768)
            elif channel.exit_status_ready():
                return channel.recv_exit_status(), buf.decode("utf-8", errors="replace")
            else:
                time.sleep(0.01)
        raise TimeoutError("Timed out reading IoTGoat")
    finally:
        channel.close()


def parse(readings, stamp, gateway_ip=LAN_IP):
    """Values are (exit_status, stdout). Preserve absence, read errors and truncation."""
    status = {}
    rows = {}
    for key in COMMANDS:
        code, raw = readings.get(key, (-1,""))
        status[key] = "ok" if code == 0 else "error"
        rows[key] = [s.strip() for s in raw.splitlines() if s.strip()] if code == 0 else []
    flags = set()
    arp = []
    macs = defaultdict(set)
    if not rows["arp"] or not rows["arp"][0].startswith("IP address"):
        status["arp"] = "error"
    elif len(rows["arp"]) > 257:
        status["arp"] = "truncated"
    for line in rows["arp"][1:257]:
        parts = line.split()
        if len(parts) < 6:
            status["arp"] = "error"
            continue
        if parts[2] == "0x0":
            continue
        ip, mac = parts[0], parts[3].lower()
        arp.append(dict(ip=ip, mac=mac, interface=parts[5]))
        macs[mac].add(ip)
    for mac, ips in macs.items():
        if len(ips) > 1:
            flags.add("duplicate_mac_detected:" + mac)

    code, pid = readings.get("dnsmasq", (-1, ""))
    alive = None
    if code == 0 and pid.split() and all(v.isdigit() for v in pid.split()):
        alive = True
    elif code == 1 and not pid.strip():
        alive = False
        flags.add("dnsmasq_down")
    status["dnsmasq"] = "ok" if alive is not None else "error"

    forwards = []
    table = rows["upnp"]
    if len(table) >= 2 and table[0].startswith("Chain MINIUPNPD ") and table[1].startswith("target "):
        forwards = table[2:12]
        if len(table) > 12:
            status["upnp"] = "truncated"
    else:
        status["upnp"] = "error"

    counts, ports = Counter(), defaultdict(set)
    if len(rows["conntrack"]) > 200:
        status["conntrack"] = "truncated"
    for line in rows["conntrack"][:200]:
        tokens = line.split()
        proto = tokens[2] if len(tokens) > 2 else ""
        src = next((v[4:] for v in tokens if v.startswith("src=")), "")
        dport = next((v[6:] for v in tokens if v.startswith("dport=")), "")
        if not (src and proto):
            status["conntrack"] = "error"
            continue
        counts[src, proto, dport] += 1
        if dport.isdigit():
            ports[src].add(dport)
    if len(counts) > 15 and status["conntrack"] == "ok":
        status["conntrack"] = "truncated"
    for (src, proto, port), n in counts.items():
        if proto == "udp" and port == "53" and n >= 50:
            flags.add("dns_flow_count:" + src)
    for src, unique in ports.items():
        if len(unique) > 10:
            flags.add("port_diversity:" + src)
    flows = [dict(src=src, proto=proto, dport=port, count=str(n))
             for (src, proto, port), n in counts.most_common(15)]
    logs = rows["logs"][-10:]
    if any(len(s)>512 for s in logs):
        status["logs"] = "truncated"
    return TelemetryBundle(timestamp=stamp, gateway_ip=gateway_ip, sample_id=uuid.uuid4().hex,
                           source_status=status, arp_table=arp, conntrack_summary=flows,
                           miniupnpd_forwards=forwards, dnsmasq_alive=alive,
                           recent_logs=[s[:512] for s in logs], anomaly_triggers=sorted(flags))


class GatewayCollector:
    def __init__(self):
        self.lock = threading.Lock()
        self.latest_bundle = None
        self.last_error = None

    def collect_once(self, monitor=None, *, policy=None):
        started = time.time()
        dns_window = monitor.snapshot() if monitor is not None else None
        if policy is not None:
            client_arp = client_arp_check(
                os.getenv("CLIENT_HEALTH_FILE"), LAN_IP, policy.get("gateway_mac"), started,
            )
        with connection() as client:
            readings = {k: execute(client, command) for k,command in COMMANDS.items()}
        bundle = parse(readings, started)
        if all(v == "error" for v in bundle.source_status.values()):
            raise RuntimeError("All telemetry reads failed")
        if dns_window is not None:
            bundle = TelemetryBundle.model_validate({**bundle.model_dump(), "dns_window": dns_window})
        if policy is not None:
            bundle.arp_context = ARPContext(
                client_ip=policy["client_ip"],
                gateway_cache_for_client=gateway_arp_check(
                    bundle, policy["client_ip"], policy["lan"], policy["client_mac"],
                ),
                client_cache_for_gateway=client_arp,
            )
        with self.lock:
            self.latest_bundle, self.last_error = bundle, None
        return bundle

    def current(self):
        with self.lock:
            bundle = self.latest_bundle
            if (self.last_error or bundle is None or
                    not -2 <= time.time()-bundle.timestamp <= MAX_AGE):
                return None
            return bundle

    def poll_loop(self, stop, monitor, on_sample=None, *, policy=None):
        while not stop.is_set():
            start = time.monotonic()
            try:
                bundle = self.collect_once(monitor, policy=policy)
            except Exception as exc:
                with self.lock:
                    self.last_error = type(exc).__name__
                missing_path = exc.filename if isinstance(exc, FileNotFoundError) else None
                detail = f": {missing_path}" if missing_path else ""
                logging.warning("No current gateway sample (%s)%s", type(exc).__name__, detail)
            else:
                if on_sample:
                    try:
                        on_sample(bundle)
                    except Exception as exc:
                        logging.warning("Sample archive unavailable (%s)", type(exc).__name__)
            stop.wait(max(0.1, POLL_INTERVAL - (time.monotonic()-start)))


if __name__ == "__main__":
    print(GatewayCollector().collect_once().model_dump_json(indent=2))
