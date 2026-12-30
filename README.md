# Autonomous Edge-Gateway Intrusion Triage and Firewall Containment 
# for IoT Networks Using a Lightweight Single-Agent LLM
![alt text](poster.png)
**The data plane, control plane, Ollama, and dashboard run on one Ubuntu host.** The data plane collects telemetry from the IoTGoat VM over SSH. The control plane reads it through the local gateway API, asks Qwen for a recommendation, and publishes the result for the dashboard.

**Dry-run mode leaves IoTGoat unchanged.** Live changes require local approval in `config/local_approval.json`. Firewall actions are limited to the designated test VM.

## Project structure

| Path | Purpose |
| --- | --- |
| [`data_plane/`](data_plane/) | `collector.py` reads telemetry, `live_gateway_api.py` serves the API, and `response.py` checks containment requests. |
| [`Control_Plane/codes/`](Control_Plane/codes/) | `controller_cli.py` polls the API, `check_ollama_model.py` queries Qwen, and `qwen_agent.py` submits containment requests. |
| [`shared/contract.py`](shared/contract.py) | Defines telemetry, decisions, and responses for both planes. |
| [`web_app/`](web_app/) | `server.py` serves the read-only interface in `static/`. |

## Local setup

Use Python 3.10+ and run Ollama with `qwen3.5:4b` at `127.0.0.1:11434`. The host services communicate over loopback. Two VMware host-only networks separate lab traffic from SSH management.

| Network | Default addresses |
| --- | --- |
| Lab LAN (`vmnet2`) | IoTGoat `192.168.1.1`, benign client `192.168.1.100`, test VM `192.168.1.200` |
| Management (`vmnet1`) | IoTGoat SSH `192.168.56.10` |

Verify the SSH host key and add it to `~/.ssh/known_hosts`. Use your SSH agent or set `IOTGOAT_SSH_KEY` to the private key path in `.env`.

From the repository root, install the dependencies and generate a token.

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Create a single `.env` in the repository root for all three Python services. Use a unique token of at least 32 characters and keep the file out of Git.

```dotenv
API_TOKEN=<generated-token>
GATEWAY_URL=http://127.0.0.1:8000
ALLOW_LIVE_CHANGES=0
```

## Run on the Ubuntu host

Start the IoTGoat VM and Ollama. Open three terminals in the repository root on the same host. Run `source venv/bin/activate` in each.

**1. Data plane — gateway API**

```bash
ALLOW_LIVE_CHANGES=0 python -m uvicorn data_plane.live_gateway_api:app --env-file .env --host 127.0.0.1 --port 8000
```

**2. Control plane — AI controller**

```bash
python -m dotenv run --no-override -- python -m Control_Plane.codes.controller_cli
```

**3. Dashboard**

```bash
python -m uvicorn web_app.server:app --env-file .env --host 127.0.0.1 --port 8765
```

Open [the dashboard](http://127.0.0.1:8765/) to see the latest recommendation. Check the controller terminal for the enforcement result.

## Gateway API

All requests require `Authorization: Bearer <API_TOKEN>`.

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | Check sample freshness and dry-run status. |
| `GET /telemetry` | Read the latest snapshot. Missing or stale data returns HTTP 503. |
| `POST /enforce` | Submit a containment request. |
| `POST /decision` · `GET /decision` | Publish or read the latest recommendation. Restarting the API clears it. |
