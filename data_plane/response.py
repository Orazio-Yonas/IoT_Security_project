"""Approved, narrowly scoped responses for the live lab gateway."""
import ipaddress
import json
import math
import os
from pathlib import Path
import threading
import time
from .collector import connection, execute, LAN_IP, MGMT_IP, MAX_AGE
from shared.contract import EnforceResponse

LOCK = threading.Lock()
APPROVAL = Path("config/local_approval.json")
LEDGER = Path("runs/actions")


def scope(decision, policy):
    if decision.target_ip is None:
        return None
    target = ipaddress.IPv4Address(decision.target_ip)
    subnet = ipaddress.IPv4Network(policy["lan"])
    protected = {LAN_IP, policy["gateway_ip"], policy["client_ip"], MGMT_IP, "127.0.0.1",
                 os.getenv("BENIGN_CLIENT_IP", "192.168.1.100"),
                 os.getenv("HOST_MGMT_IP", "192.168.56.1")}
    if str(target) in protected:
        return "protected_ip"
    if (str(target) != os.getenv("TEST_VM_IP", "192.168.1.200") or target not in subnet
            or not target.is_private or target.is_loopback or target.is_multicast
            or target in (subnet.network_address, subnet.broadcast_address)):
        return "outside_test_scope"
    return None


def approved(d):
    try:
        record = json.loads(APPROVAL.read_text(encoding="utf-8"))
        expires = record.pop("expires_unix")
        allowed = d.model_dump(exclude={"sample_id","reason"})
        return (type(expires) in (float,int) and math.isfinite(expires)
                and 0 < expires - time.time() <= 300
                and json.dumps(record, sort_keys=True) == json.dumps(allowed, sort_keys=True))
    except (OSError, KeyError, ValueError, TypeError, AttributeError):
        return False


def client_health(after=None):
    """Use only the operator-configured path. This file must come from the benign client."""
    path = os.getenv("CLIENT_HEALTH_FILE")
    if not path:
        return False
    until = time.monotonic() + (8 if after is not None else 0)
    while True:
        try:
            result = json.loads(Path(path).read_text(encoding="utf-8"))
            stamp = result["timestamp"]
            if (result["gateway_ip"] == LAN_IP and 0 <= time.time()-stamp <= 8
                    and (after is None or stamp > after)
                    and result["http_ok"] is True and result["dns_ok"] is True):
                return True
        except (OSError, KeyError, ValueError, TypeError):
            pass
        if time.monotonic() >= until:
            return False
        time.sleep(0.25)


def rule_specs(d):
    # All fields below are validated by the strict shared model and scope check.
    match = "-s " + d.target_ip
    if d.protocol != "all":
        match += " -p " + d.protocol
    if d.port is not None:
        match += f" --dport {d.port}"
    specs = []
    if d.action == "RATE_LIMIT_IP":
        specs.append(match + " -m limit --limit 10/sec --limit-burst 20 -j RETURN")
    return specs + [match + " -j DROP"]


def apply(d, run):
    """run returns an exit code. Never remove rules that predated this request."""
    if d.restart_dnsmasq:
        if run("/etc/init.d/dnsmasq restart") != 0:
            return dict(applied=False, rejected_reason="restart_failed_check_device")
        ok = client_health(time.time())
        return dict(applied=True, rejected_reason=None if ok else "restart_applied_health_unverified")
    specs = rule_specs(d)
    for chain in ("INPUT", "FORWARD"):
        if run(f"iptables -C {chain} -i eth0 -j AGENT_GUARD") != 0:
            return dict(applied=False, rejected_reason="guard_hook_unconfirmed")
    if run("iptables -L AGENT_GUARD -n") != 0:
        return dict(applied=False, rejected_reason="guard_missing")
    for spec in specs:
        if run("iptables -C AGENT_GUARD " + spec) != 1:
            return dict(applied=False, rejected_reason="rule_exists_or_check_failed")
    added = []
    failure = None
    try:
        for spec in specs:
            if run("iptables -A AGENT_GUARD " + spec) != 0:
                failure = "rule_failed"
                break
            added.append(spec)
            if run("iptables -C AGENT_GUARD " + spec) != 0:
                failure = "rule_unconfirmed"
                break
        if not failure and not client_health(time.time()):
            failure = "health_check_failed"
    except Exception:
        failure = "unexpected_error_check_device"
    if not failure:
        return dict(applied=True)
    if not added:
        return dict(applied=False, rejected_reason=failure)
    verified = True
    for spec in reversed(added):
        try:
            removed = run("iptables -D AGENT_GUARD " + spec) == 0
            absent = run("iptables -C AGENT_GUARD " + spec) == 1
            verified = verified and removed and absent
        except Exception:
            verified = False
    if not verified:
        failure += "_rollback_unconfirmed"
    elif not client_health(time.time()):
        failure += "_client_recovery_unconfirmed"
    return dict(applied=False, rejected_reason=failure, rolled_back=verified, rollback_verified=verified)


def respond(d, current, policy):
    started = time.monotonic()
    dry = os.getenv("ALLOW_LIVE_CHANGES") != "1"

    def result(reason=None, **values):
        values.setdefault("applied", False)
        values.setdefault("rejected_reason", reason)
        return EnforceResponse(**values, action_id=d.action_id, dry_run=dry,
                               enforcement_latency_ms=round((time.monotonic()-started)*1000, 2))

    if d.action == "NO_ACTION" and not d.restart_dnsmasq:
        return result("no_action_needed")
    reason = scope(d, policy)
    if reason:
        return result(reason)
    if dry:
        return result("dry_run")
    with LOCK:
        bundle = current()
        if (not bundle or not d.sample_id or d.sample_id != bundle.sample_id or
                bundle.gateway_ip != LAN_IP or not bundle.source_status or
                any(v == "error" for v in bundle.source_status.values())):
            return result("sample_not_current_or_incomplete")
        if not d.action_id or not approved(d):
            return result("operator_approval_required")
        if not d.restart_dnsmasq and not client_health():
            return result("precheck_failed")
        LEDGER.mkdir(parents=True, mode=0o700, exist_ok=True)
        record = LEDGER / (d.action_id + ".jsonl")
        try:
            log = record.open("x", encoding="utf-8")
        except FileExistsError:
            return result("duplicate_action")
        with log:
            log.write(json.dumps(dict(timestamp=time.time(),decision=d.model_dump(exclude={"reason"})))+"\n")
            log.flush()
            os.fsync(log.fileno())
            try:
                with connection() as client:
                    if not approved(d) or not 0 <= time.time()-bundle.timestamp <= MAX_AGE:
                        outcome = result("approval_or_sample_expired")
                    else:
                        outcome = result(**apply(d, lambda cmd:execute(client,cmd)[0]))
            except Exception:
                outcome = result("outcome_unknown_check_device")
            log.write(outcome.model_dump_json()+"\n")
            return outcome
