# Two-Stage MQTT Gateway Security on Raspberry Pi

Live intrusion filtering and post-quantum re-encryption for an MQTT IoT gateway, evaluated on a Raspberry Pi testbed. This repository holds the system, the experiment harness, the collected results, and the IEEE Internet of Things Journal manuscript (`paper/journal/main.tex`).

## System

```
Device Pi ──device hop──► MQTT :1883 ──► Stage 1 (NFQUEUE IPS) ──► Mosquitto ──► Stage 2 ──HTTPS──► Cloud receiver (PC)
```

| Component | Code | What it does |
|---|---|---|
| Device hop | `device_hop/`, `benign_clients/` | Each device message: fresh ML-KEM-768 encapsulation to the gateway, AES-256-GCM, signed with the device's own ML-DSA-65 key |
| Stage 1 | `firewall/mqtt_firewall.py` | Classifies broker-port flow segments inline with a 32-feature LightGBM model; client-share attribution (γ = 0.3); blocks a client tuple after 2 consecutive attack verdicts |
| Stage 2 | `gateway/gateway.py`, `gateway/benign_pipeline.py` | Opens the device hop, re-encrypts with ML-KEM-768 + AES-256-GCM, signs with ML-DSA-65 (optionally with a 27-byte admission context) |
| Uplink | `gateway/cloud_uplink.py` | Background HTTPS POST of each envelope when `GW_CLOUD_FORWARD=1` |
| Cloud receiver | `cloud/https_server.py` | Verifies, decapsulates, decrypts, rejects replays, quarantines hostile-context messages |
| Attack generators | `attack_clients/` | Publish/connect/SYN/UDP floods, malformed MQTT, scans, slow connections |

Two-level address escalation and the admission context (`shared/admission_context.py`) were evaluated by trace-driven replay and local tests, not in the live runs.

## Keys

Live-system keys are generated per party; private keys never leave their machine and are never committed.

```bash
python -m cloud.provision --role cloud --out keys/cloud         # on the PC: cloud ML-KEM key (system RNG)
python -m cloud.provision --role gateway --out keys/gateway     # on the gateway Pi: uplink ML-DSA key
python -m cloud.provision --tls --ip <PC_IP> --out keys/tls     # on the PC: TLS certificate
python -m device_hop.provision --role gateway                   # on the gateway Pi
python -m device_hop.provision --role device --device-id <id>   # on each device Pi
```

Only public keys and SHA-256 pins (`keys/trust.json`, `keys/device_hop/*_trust.json`) are tracked by git. `shared/key_manager.py` (HKDF from `MASTER_SECRET`) is used only by the legacy scheme-comparison benchmark.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp env_example.txt .env        # set GATEWAY_IP, GW_CLOUD_FORWARD, CLOUD_URL and key paths
```

Real post-quantum operations need liboqs and liboqs-python:

```bash
sudo apt install -y cmake ninja-build libssl-dev mosquitto
git clone --depth 1 https://github.com/open-quantum-safe/liboqs && cd liboqs
cmake -GNinja -DBUILD_SHARED_LIBS=ON . && ninja && sudo ninja install && sudo ldconfig && cd ..
pip install git+https://github.com/open-quantum-safe/liboqs-python.git
```

## Running the Evaluation

The testbed is a gateway Pi, two client Pis (A and B), and a PC receiver on one Wi-Fi network. `experiments/plan.py` defines the runs, attacks, and firewall settings.

| Run | Traffic | Mode |
|---|---|---|
| E1 | Both clients benign | IPS |
| E2 | Pi A benign, Pi B all attacks | IDS |
| E3 | As E2 | IPS |
| E4 | Attacks split across both clients | IDS |
| E5 | As E4 | IPS |

```bash
python -m cloud.https_server                                                   # PC
sudo .venv/bin/python experiments/gateway_agent.py                             # gateway Pi
sudo .venv/bin/python experiments/extra_client.py --tag pi2 --auto             # Pi B
sudo .venv/bin/python experiments/client_runner.py --runs E1,E2,E3,E4,E5 --reps 3 --first-rep <N>   # Pi A
```

Step-by-step instructions: `docs/phase4_runbook.md`, `docs/e2e_cloud.md`. The journal reports sessions E1–E5, reps 90–92. Starting a session overwrites its result folder, so new campaigns must use new rep numbers.

## Analysis

Results are written to `results/gateway/`, `results/client/`, and `results/cloud/`. Aggregates go to `results/analysis/` and figures to `paper/journal/figures/`:

```bash
python experiments/review_extras.py     # detection, blocking, prevention, delay
python experiments/novel_extras.py      # escalation and admission-context replay
python experiments/security_tests.py    # local security-property tests
python scripts/make_live_figs.py
python scripts/make_journal_figs.py     # offline classifier figures
```

## Legacy: PQC Scheme Benchmark

The repository began as a benchmark of classical and post-quantum schemes (`client/profile_*.py`, decrypted by `gateway/gateway.py`). It produced the paper's ten-configuration scheme comparison:

```bash
python scripts/pqc_client_related/run_client_benchmark_matrix.py
python scripts/pqc_client_related/analyze_pqc_benchmarks.py --help
```

## Repository Layout

```
attack_clients/   benign_clients/   device_hop/   firewall/   gateway/   cloud/   shared/
experiments/      ml/               scripts/      results/    models/    outputs/  paper/
client/  benchmarks/                 # legacy scheme benchmark
```

`CLAUDE.md` carries the detailed design notes used during development.
