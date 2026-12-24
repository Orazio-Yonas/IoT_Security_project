# IoTGoat Data Plane

Laptop A collects telemetry from an IoTGoat gateway and checks it against a lab policy. Laptop B runs the controller and uses the API to read telemetry and request containment. Both hosts use the models in [shared/contract.py](shared/contract.py).

![Two-host architecture showing the isolated lab, collector and control plane](docs/architecture.png)

## Architecture Overview

Laptop A uses two VMware host-only networks to separate lab traffic from gateway management.

- **`vmnet2`** (`192.168.1.0/24`, DHCP **disabled**): Internal Layer-2 LAN connecting **OWASP IoTGoat**, the **Benign Client VM**, and the **Attacker VM**.
- **`vmnet1`** (`192.168.56.0/24`): Out-of-band management network connecting Laptop A's Ubuntu host directly to IoTGoat's second NIC (`eth1`) for SSH polling and firewall enforcement.
- **Tailscale WireGuard Mesh**: Connects **Laptop A** and **Laptop B** remotely (`100.x.y.z`) so Laptop B can query `GET /telemetry` and send `POST /enforce` without exposing port `8000` publicly.

| Node / VM | `vmnet2` (`192.168.1.0/24`) | `vmnet1` (`192.168.56.0/24`) | Role |
| :--- | :--- | :--- | :--- |
| **OWASP IoTGoat (OpenWrt)** | `192.168.1.1` (`eth0` / `br-lan`) | `192.168.56.10` (`eth1` / `mgmt`) | Edge gateway, telemetry source, `AGENT_GUARD` firewall |
| **Benign Client VM (Ubuntu/Alpine)** | `192.168.1.100` | — | Generates normal HTTP/DNS traffic and benign DNS bursts |
| **Attacker VM (Kali/Ubuntu)** | `192.168.1.200` | — | Runs ARP MitM, DNS DoS, MiniUPnP abuse, and port scan scripts |

## Setup and offline tests

Run these commands from the repository root with Python 3.10 or later.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests
```

The tests use synthetic data in `tests/fixtures/` and run without a gateway or credentials.

## Running the gateway API

1. Copy `.env.example` to `.env` if you do not already have one. Set a unique `API_TOKEN` of at least 32 characters. Leave `ALLOW_LIVE_CHANGES=0` for dry runs.
2. Verify the gateway SSH host key and add it to your known hosts file. Configure an SSH key in `.env` or use your SSH agent.
3. Check the addresses in [config/lab.json](config/lab.json). For a machine-specific policy, copy it to `config/local.json` and set `IOTGOAT_POLICY=config/local.json`.
4. Start one worker on the local host.

```bash
python -m uvicorn data_plane.live_gateway_api:app --env-file .env --host 127.0.0.1 --port 8000
```

For access from Laptop B, bind to Laptop A's Tailscale address instead of loopback. Every endpoint requires an `Authorization: Bearer <API_TOKEN>` header.

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | Check sample freshness, source status and dry-run mode. |
| `GET /telemetry` | Read the latest gateway snapshot. Missing or stale data returns HTTP 503. |
| `GET /analysis` | Review ARP, DNS and UPnP findings and gaps in coverage. |
| `POST /enforce` | Submit a containment decision. Live changes require local approval. |

Optional DNS monitoring uses Scapy and `dumpcap` with capture permissions on the interface named by `IOTGOAT_DNS_IFACE`. Leave it blank to disable capture. The benign VM can run `data_plane/client_probe.py` to publish client health checks.

Keep credentials, local policy overrides, approvals and telemetry archives out of Git. The local maintenance script `reset_lab.sh` clears the lab guard rules and restarts DNS when explicitly confirmed.
