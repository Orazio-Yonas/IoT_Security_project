"""Correlate the live gateway sample against the configured lab policy."""
from ipaddress import IPv4Address, IPv4Network
import json
import math
from pathlib import Path
from . import arp_dns_review, upnp_review


def policy_file(path):
    conf = json.loads(Path(path).read_text(encoding="utf-8"))
    fields = {"gateway_ip", "client_ip", "client_mac", "lan", "dns_rules",
              "approved_rows", "min_queries", "reply_floor"}
    if not isinstance(conf, dict) or set(conf) - {"gateway_mac"} != fields:
        raise ValueError("Check policy fields against config/lab.json")
    lan = IPv4Network(conf["lan"])
    gw, client = (IPv4Address(conf[k]) for k in ("gateway_ip", "client_ip"))
    if gw == client or any(ip not in lan or ip in (lan.network_address, lan.broadcast_address)
                           for ip in (gw, client)):
        raise ValueError("Gateway and client must be distinct LAN hosts")
    for key in ("client_mac", "gateway_mac"):
        if conf.get(key) is not None:
            arp_dns_review.mac_address(conf[key])
    if not isinstance(conf["dns_rules"], list) or not all(isinstance(r, str) for r in conf["dns_rules"]):
        raise ValueError("DNS rules must be a list of name=address strings")
    if type(conf["min_queries"]) is not int or conf["min_queries"] <= 0:
        raise ValueError("min_queries must be positive")
    if type(conf["reply_floor"]) not in (int, float) or not 0 < conf["reply_floor"] <= 1:
        raise ValueError("reply_floor must be in (0,1]")
    # Validate inventory rules at startup, before a gateway sample is available.
    sample = dict(timestamp=0, gateway_ip=str(gw), arp_table=[], miniupnpd_forwards=[])
    inventory(sample, conf)
    return conf


def inventory(bundle, conf):
    watch = arp_dns_review.review(bundle, client_mac=conf["client_mac"], client_ip=conf["client_ip"],
                                  lan=conf["lan"], dns_rules=conf["dns_rules"])
    approvals = None if conf["approved_rows"] is None else {
        "gateway_ip": conf["gateway_ip"], "approved_rows": conf["approved_rows"]}
    return watch, upnp_review.review(bundle, approvals)


def dns_evidence(win, conf):
    keys = ("start_unix", "seconds", "queries", "responses", "servfail",
            "client_queries", "client_responses")
    if not isinstance(win, dict) or any(type(win.get(k)) is not int or win[k] < 0 for k in keys):
        raise ValueError("Malformed DNS window")
    w = {k:win[k] for k in keys}
    q, r, sf = w["queries"], w["responses"], w["servfail"]
    if (not 0 < w["seconds"] <= 3600 or sf > r or w["client_queries"] > q
            or w["client_responses"] > r):
        raise ValueError("Inconsistent DNS totals or duration")
    flags, gaps = [], []
    if sf:
        flags.append("dns_servfail")
    for prefix in ("", "client_"):
        total, replies = w[prefix+"queries"], w[prefix+"responses"]
        if total >= conf["min_queries"] and replies < total * conf["reply_floor"]:
            flags.append(prefix+"low_reply_ratio")
    if not q:
        gaps.append("No gateway queries visible in this interval.")
    if not w["client_queries"]:
        gaps.append("No benign-client query visible.")
    if r > q or w["client_responses"] > w["client_queries"]:
        gaps.append("Extra replies may span windows or reflect asymmetric visibility.")
    return w, flags, gaps


def finish(rec):
    rec["flags"] = sorted(set(rec["flags"]))
    rec["gaps"] = sorted(set(rec["gaps"]))
    rec["status"] = "REVIEW" if rec["flags"] else ("INCOMPLETE" if rec["gaps"] else "NO_FINDING")
    return rec


def analyze(bundle, conf):
    if hasattr(bundle, "model_dump"):
        bundle = bundle.model_dump()
    if not isinstance(bundle, dict) or bundle.get("gateway_ip") != conf["gateway_ip"]:
        raise ValueError("Telemetry gateway does not match policy")
    t = bundle.get("timestamp")
    if type(t) not in (int, float) or not math.isfinite(t) or not 0 <= t < 253402300800:
        raise ValueError("Invalid snapshot time")
    watch, upnp = inventory(bundle, conf)
    flags = [x["kind"] for x in watch["findings"]]
    if upnp["findings"]:
        flags.append("upnp_review")
    gaps = watch["coverage_gaps"] + upnp["coverage_gaps"]
    sources = bundle.get("source_status", {})
    if not isinstance(sources, dict):
        raise ValueError("source_status must be a dictionary")
    for src in ("arp", "conntrack", "upnp", "dnsmasq", "logs"):
        if sources.get(src) != "ok":
            state = sources.get(src)
            gaps.append(f"{src} coverage: " + (state if state in ("truncated", "error") else "unknown"))
    if not conf["dns_rules"]:
        gaps.append("DNS answer policy disabled.")
    if bundle.get("dnsmasq_alive") is False:
        flags.append("dnsmasq_down")
    elif bundle.get("dnsmasq_alive") is not True:
        gaps.append("DNS process state unavailable.")
    # Retain hints without promoting a legacy UPnP presence label to a verdict.
    for trig in bundle.get("anomaly_triggers", []):
        name = trig.split(":", 1)[0]
        if name in {"port_scan_burst", "port_diversity"}:
            flags.append("port_diversity")
        if name in {"udp_53_spike", "dns_flow_count"}:
            flags.append("dns_flow_count")
    win = bundle.get("dns_window")
    if win is not None:
        win, dns_flags, dns_gaps = dns_evidence(win, conf)
        if abs(t - (win["start_unix"] + win["seconds"])) > max(10, win["seconds"]):
            gaps.append("DNS window too far from gateway sample. Excluded.")
            win = None
        else:
            flags.extend(dns_flags)
            gaps.extend(dns_gaps)
    else:
        gaps.append("No packet-level DNS window.")
    if "dnsmasq_down" in flags and set(flags) & {"dns_servfail", "client_low_reply_ratio"}:
        flags.append("dns_service_and_packet_evidence")
    return finish(dict(timestamp=t, sample_id=bundle.get("sample_id"), dns_window=win, flags=flags,
                       gaps=gaps, details=watch["findings"] + upnp["findings"], origin="gateway"))
