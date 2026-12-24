"""Compare MiniUPnP forwarding rules against the approved inventory."""
from ipaddress import IPv4Address


def normalize(row):
    if not isinstance(row, str) or not row.strip() or "\n" in row or "\r" in row:
        raise ValueError("Each mapping must be a non-empty, single-line string")
    return " ".join(row.split())


def review(bundle, policy=None):
    """Review raw MINIUPNPD rows without acting on the original collector's label."""
    if hasattr(bundle, "model_dump"):
        bundle = bundle.model_dump()
    if not isinstance(bundle, dict):
        raise ValueError("Expected one TelemetryBundle JSON object")
    gateway = str(IPv4Address(bundle["gateway_ip"]))
    rows = bundle.get("miniupnpd_forwards")
    approved = set()
    gaps, findings = [], []
    if policy is None:
        gaps.append("No approval policy supplied. All observed rows require review.")
    else:
        if not isinstance(policy, dict) or set(policy) != {"gateway_ip", "approved_rows"}:
            raise ValueError("Policy must contain exactly gateway_ip and approved_rows")
        if str(IPv4Address(policy["gateway_ip"])) != gateway:
            raise ValueError("Policy belongs to another gateway")
        if not isinstance(policy["approved_rows"], list):
            raise ValueError("approved_rows must be a list of complete rule strings")
        approved = {normalize(row) for row in policy["approved_rows"]}

    if not isinstance(rows, list):
        gaps.append("Forwarding data missing or invalid.")
        rows = []
    elif (bundle.get("source_status") or {}).get("upnp") == "error":
        gaps.append("MiniUPnP lookup failed.")
    elif not rows and (bundle.get("source_status") or {}).get("upnp") != "ok":
        gaps.append("Empty list. The collector cannot distinguish no rules from a failed read.")
    quality = (bundle.get("source_status") or {}).get("upnp")
    if quality == "truncated" or (len(rows) >= 10 and quality != "ok"):
        gaps.append("Collector exports at most 10 rows. Snapshot may be incomplete.")

    matched = 0
    for number, row in enumerate(rows, start=1):
        try:
            value = normalize(row)
        except ValueError:
            gaps.append(f"Invalid rule in row {number}.")
            continue
        if value in approved:
            matched += 1
        else:
            findings.append({
                "row": number,
                "reason": "unverified" if policy is None else "outside_approved_list",
                "observed": value,
            })
    return {
        "status": "REVIEW" if findings else ("INCOMPLETE" if gaps else "NO_FINDING"),
        "gateway_ip": gateway,
        "timestamp": bundle.get("timestamp"),
        "matched_rows": matched,
        "findings": findings,
        "coverage_gaps": gaps,
        "action": "NO_ACTION",
    }
