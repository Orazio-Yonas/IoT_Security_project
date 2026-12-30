"""Wire models shared by Laptop A and Laptop B. Python 3.10+ and Pydantic v2."""
from ipaddress import IPv4Address
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


class DNSWindow(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    start_unix: int = Field(ge=0)
    seconds: int = Field(gt=0, le=3600)
    queries: int = Field(ge=0)
    responses: int = Field(ge=0)
    servfail: int = Field(ge=0)
    client_queries: int = Field(ge=0)
    client_responses: int = Field(ge=0)

    @model_validator(mode="after")
    def subsets(self):
        if (self.servfail > self.responses or self.client_queries > self.queries
                or self.client_responses > self.responses):
            raise ValueError("DNS subset exceeds observed total")
        return self


class ARPCheck(BaseModel):
    """Result of comparing one observed ARP cache entry with inventory."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    status: Literal["match", "mismatch", "unknown"]
    expected_mac: str | None
    observed_macs: list[str]
    observed_at: float | None = Field(default=None, ge=0)


class ARPContext(BaseModel):
    """Independent checks of the gateway and client ARP caches."""

    model_config = ConfigDict(extra="forbid", strict=True)
    client_ip: str
    gateway_cache_for_client: ARPCheck
    client_cache_for_gateway: ARPCheck


class TelemetryBundle(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    timestamp: float = Field(ge=0)
    gateway_ip: str = "192.168.1.1"
    sample_id: str | None = None
    source_status: dict[str, Literal["ok", "truncated", "error"]] = Field(default_factory=dict)
    arp_table: list[dict[str, str]] = Field(default_factory=list)
    arp_context: ARPContext | None = None
    conntrack_summary: list[dict[str, str]] = Field(default_factory=list)
    miniupnpd_forwards: list[str] = Field(default_factory=list)
    dnsmasq_alive: bool | None = None
    dns_window: DNSWindow | None = None
    recent_logs: list[str] = Field(default_factory=list)
    anomaly_triggers: list[str] = Field(default_factory=list)


class ContainmentDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    attack_class: Literal["ARP_MITM", "DNS_DOS", "UPNP_ABUSE", "PORT_SCAN", "BENIGN"]
    action: Literal["NO_ACTION", "DROP_IP", "RATE_LIMIT_IP"]
    target_ip: str | None = None
    protocol: Literal["all", "tcp", "udp", "icmp"] = "all"
    port: int | None = Field(default=None, ge=1, le=65535)
    restart_dnsmasq: bool = False
    reason: str = Field(min_length=1, max_length=200)
    sample_id: str | None = Field(default=None, max_length=64)
    action_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{1,64}$")

    @model_validator(mode="after")
    def consistent(self):
        if self.target_ip is not None:
            IPv4Address(self.target_ip)
        if (self.action == "NO_ACTION") != (self.target_ip is None):
            raise ValueError("Specify a target only for a firewall decision")
        if self.action == "NO_ACTION" and (self.port is not None or self.protocol != "all"):
            raise ValueError("Unexpected match fields")
        if self.port is not None and self.protocol not in ("tcp", "udp"):
            raise ValueError("A port requires TCP or UDP")
        if self.restart_dnsmasq and (self.action != "NO_ACTION" or self.attack_class != "DNS_DOS"):
            raise ValueError("Review a DNS restart separately")
        if self.attack_class in ("BENIGN", "ARP_MITM") and self.action != "NO_ACTION":
            raise ValueError("Observation only")
        return self


class EnforceResponse(BaseModel):
    applied: bool
    rejected_reason: str | None = None
    rolled_back: bool = False
    enforcement_latency_ms: float = 0.0
    dry_run: bool = True
    action_id: str | None = None
    rollback_verified: bool | None = None
