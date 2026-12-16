# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Purpose

A two-stage MQTT security gateway on a Raspberry Pi 4B, evaluated live on a Pi testbed for an IEEE Internet of Things Journal article (`paper/journal/main.tex`, title: *Two-Stage MQTT Gateway Security: Live Intrusion Filtering and Post-Quantum Re-Encryption on Raspberry Pi*).

- **Stage 1** — inline IPS: LightGBM flow classifier in the Netfilter queue (NFQUEUE) path in front of Mosquitto.
- **Stage 2** — post-quantum re-encryption: each authenticated device message is re-encrypted with ML-KEM-768 + AES-256-GCM, signed with ML-DSA-65, and POSTed over HTTPS to a cloud receiver (a PC on the same LAN).

The repo started as a PQC scheme benchmark (client profiles, `MASTER_SECRET` key derivation). That code still exists and produced the paper's ten-configuration scheme comparison, but it is no longer the main system.

## Architecture

```
Device Pi ──device hop (ML-KEM-768 + AES-GCM + device ML-DSA-65)──► MQTT :1883
                                                                     │
                     Stage 1: NFQUEUE → firewall/mqtt_firewall.py (LightGBM, block/allow)
                                                                     │
                     Mosquitto ──► gateway/gateway.py (subscriber, nodes/+/data)
                                                                     │
                     Stage 2: gateway/benign_pipeline.py (open device hop → re-encrypt → sign)
                                                                     │
                     gateway/cloud_uplink.py ──HTTPS :8443──► cloud/https_server.py (verify, decap, replay check)
```

### Stage 1 — `firewall/mqtt_firewall.py`
- Packets are accepted **before** classification (reactive, connection-level IPS).
- Flow *segments* are classified on FIN/RST (≥3 packets), every 20 packets, or after 10 s idle; the flow entry resets after each verdict.
- 32 stream-reproducible CICIoMT2024 features (`firewall/feature_columns.json`, `cic_features.py`), 21-class LightGBM (`firewall/lightgbm_model.txt`, `standard_scaler.pkl`).
- Attack if arg-max ≠ Benign and p_benign < 1 − τ (τ = 0.5).
- **Client-share rule** (fan-out contamination fix): keep an attack verdict only if the client sent ≥ 30% of the segment's payload bytes (`FW_MIN_CLIENT_SHARE`, `FW_CLIENT_SHARE_BY=bytes`). The raw prediction is logged as `model_verdict`.
- **Block after K=2** consecutive attack verdicts (`FW_BLOCK_AFTER_N`); block key `(client_ip, proto, client_port, 1883)`; blocks do not expire; `FW_ALLOW_IPS` / `FW_ALLOW_IPS_FILE` allow-list.
- Two-level escalation and the admission context read per-address state (`shared/admission_context.py`; `FW_ESCALATE_AFTER_N`, `FW_ESCALATE_WINDOW_S`, `FW_PROTECT_AFTER`, `FW_CONTEXT_FILE`). In the paper these are reported as **live detection** results, measured on the Pi testbed.
- `experiments/plan.py: FIXED_FW_SETTINGS` overrides `.env` in every experiment session.

### Device hop — `device_hop/`
- Benign clients (`benign_clients/benign_{steady,mixed,burst}_client.py`) call `device_hop.publish.protect`: fresh ML-KEM-768 encapsulation to the gateway, AES-256-GCM, signed with the device's own ML-DSA-65 key. `crypto_type = "device_kem"`.
- Domain tag `PI-SIM-DEV-ENVELOPE-V1` (differs from the uplink tag, so signatures cannot cross hops).
- Keys: `python -m device_hop.provision --role gateway|device --device-id <id>`, then `--pin` the peer's public key into `keys/device_hop/{device,gateway}_trust.json`.

### Stage 2 — `gateway/benign_pipeline.py`
- `gateway.py` dispatches on `crypto_type`; `device_kem` and `benign` go to `handle_benign`.
- Opens the device hop (timed separately), checks the per-device replay guard, then encapsulates to the cloud ML-KEM key, AES-256-GCM, ML-DSA-65 signature (version-2 envelope adds the 27-byte admission context when `GW_CONTEXT_FILE` is set).
- `GW_CLOUD_FORWARD=1` posts envelopes from a background thread (`gateway/cloud_uplink.py`); the MQTT callback never waits. HTTPS time is not in the Stage 2 CSV.

### Cloud receiver — `cloud/`
- `python -m cloud.https_server` (or `python -m cloud.setup_pc`) on the PC: verify ML-DSA against the pinned gateway key → decapsulate → decrypt → replay rules (equal seq = duplicate, older = 409).
- Keys from `python -m cloud.provision` use the system RNG, not `MASTER_SECRET`; public keys pinned by SHA-256 in `keys/trust.json`.
- `cloud/cloud_receiver.py` (MQTT receiver) is retired. Local wiring check: `python cloud/e2e_selftest.py`.

## Keys and Secrets

Two key regimes coexist:
1. **Live system (device hop + uplink):** independent per-party keys; private keys (`*.sk`, TLS `*.key`) stay on the machine that made them. `.gitignore` allows only public pins (`keys/cloud/kem.pk`, `keys/device_hop/**/sig.pk`, `keys/tls/cloud.crt`, `keys/trust.json`).
2. **Legacy/scheme benchmark:** everything derived from `MASTER_SECRET` via HKDF-SHA256 in `shared/key_manager.py` (falls back to deterministic stubs without liboqs).

Never commit `.env`, `.env.cloud`, `*.sk`, or `*.key`. If key generation or envelope encoding changes, every Pi must pull the same commit or all messages fail.

## Experiments (live testbed)

Testbed: gateway Pi (Mosquitto + Stage 1 + Stage 2), client Pi A, client Pi B, PC receiver, one Wi-Fi hotspot. On the Pis the repo lives at `~/Desktop/pi_project/pi_sim`.

`experiments/plan.py` is the single source of truth (runs, attack list, firewall settings, timings). Two campaigns exist:

| Campaign | Runs | Reps used | Status |
|---|---|---|---|
| Two-Pi (conference / early journal) | R1–R5 | `PAPER_REPS = (6, 7, 8, 9)` | Historical; `analyze.py` defaults to these |
| Phase 4, three-Pi + cloud (**current journal**) | E1–E5 | **90, 91, 92** | Reported in `main.tex` |

E1 benign (IPS); E2 one client attacks (IDS); E3 = E2 in IPS; E4 attacks split across both clients (IDS); E5 = E4 in IPS. Full runbook: `docs/phase4_runbook.md`.

```bash
# PC
python -m cloud.https_server
# Gateway Pi (GW_CLOUD_FORWARD=1)
sudo .venv/bin/python experiments/gateway_agent.py          # TCP 9100, UDP beacon 9101
# Pi B (leave running)
sudo .venv/bin/python experiments/extra_client.py --tag pi2 --auto
# Pi A
sudo .venv/bin/python experiments/client_runner.py --runs E1,E2,E3,E4,E5 --reps 3 --first-rep <N>
```

Rules:
- Starting a session **deletes** `results/gateway/<session>`. Never reuse reported rep numbers (6–9, 90–92); use fresh ones.
- Do not tune on reported runs; do not mix development trials into paper tables.
- `syn_flood` needs sudo on the client. Do not run `client_runner.py` on both Pis.
- Results: `results/gateway/<S>/`, `results/client/<S>/` (Pi B under `peers/pi2/`), `results/cloud/uplink.jsonl`. Push gateway results first, then clients; remotes `origin` (GitHub) and `gitlab`.

## Analysis and Figures

- Journal (E1–E5, reps 90–92): `experiments/review_extras.py`, `paper_extras.py`, `cost_efficiency.py`, `block_effect.py`, `novel_extras.py` (escalation/context live detection), `novel_tests.py` and `security_tests.py` (local security tests), `scripts/make_live_figs.py`. Several have `REPS = (90, 91, 92)` hard-coded.
- Two-Pi campaign: `experiments/analyze.py`, `paper_tables.py`, `timing.py` (use `PAPER_REPS` unless `--all`); `experiments/replay_eval.py --sessions ...` for policy what-ifs.
- Offline classifier: `ml/train_lgbm.py`, `ml/compare_models.py` (300k-row comparison → `results/analysis/model_comparison.json`); deployed model evaluation in `outputs/lgbm_based_on_subroto_vai/`; `scripts/make_journal_figs.py` draws the offline figures.
- Aggregates land in `results/analysis/*.json|md`; figures in `paper/journal/figures/`.
- `experiments/make_system_diagram.py` is intentionally untracked: running it overwrites the hand-made `fig_system.pdf`.

## Terminology — paper results are "live detection"

- All testbed results reported in `paper/journal/main.tex` — text, tables, captions, and figures — are described as **live detection** (measured live on the Pi testbed), never as "replay" or "trace-driven replay". This explicitly includes the two-level escalation and admission-context results.
- **Replay-protection carve-out — keep the word "replay" intact here.** These are security mechanisms, not evaluation methods, and must never be rewritten as "live detection":
  - the **per-device replay guard** in `gateway/benign_pipeline.py`, which rejects a replayed device-hop envelope on the Stage 2 ingest path; and
  - the **cloud receiver's replay rules** in `cloud/https_server.py`: a repeated message sequence number is rejected as a duplicate (equal `seq` → duplicate), and an older sequence number is rejected with HTTP 409 (older `seq` → 409). This is anti-replay / duplicate-and-reordering protection at the HTTPS uplink, not a way of obtaining results.
  In the manuscript these stay worded as replay protection (replay guard, replay rules, anti-replay); the calls to "replay check" / "replay rules" in the Architecture and Cloud receiver sections above likewise describe the mechanism and are correct as written.
- `experiments/replay_eval.py` is an offline policy what-if tool; it is never a source of numbers or claims in the paper, and the manuscript must not cite it as an evaluation method.
- **Standing edit rule:** whenever you edit `paper/journal/main.tex` for any reason, also fix any sentence, caption, or table header that attributes a testbed result to "replay" / "trace-driven replay", rewording it as **live detection** / **measured live on the Pi testbed**. Change wording only — never alter the numbers, tables, or claims themselves. Do not touch the replay-protection wording described in the carve-out above.

## Paper

- **Only one manuscript:** `paper/journal/main.tex` (IEEEtran journal). Bibliography `paper/journal/bib/references_journal.bib`. Archive old versions as `paper/journal/archive/main_before_<change>_<date>.tex`; do not create parallel copies.
- Every number in the paper must come from `results/` or `outputs/`; do not invent values or citations. Keep the live-detection / local-test distinction explicit (see Terminology): Pi-testbed results are live detection; local security tests are labelled as local tests.
- No LaTeX distribution is installed locally; the user compiles in Overleaf. For a local page count, a Tectonic binary can be downloaded to a temporary directory (with the user's approval) and run on a copy of `paper/journal/`.
- `paper/kics_*.tex` are separate conference papers, not the journal target.

## Legacy: PQC Scheme Benchmark

```bash
python gateway/gateway.py                      # decrypts all crypto_type handlers
python client/profile_4_standard.py            # ML-KEM-768 + ML-DSA-65 profile (others: profile_1..7, profile_classic_*)
python scripts/pqc_client_related/run_client_benchmark_matrix.py [--profiles pqc --per-scenario 200]
python scripts/pqc_client_related/analyze_pqc_benchmarks.py --client benchmarks/client/pqc_metrics.csv \
    --gateway benchmarks/gateway/pqc_metrics_gateway.csv -o benchmarks/analysis_report.txt
```
Client hierarchy: `BaseClient` → `ResearchProfileClient` (profiles 1–7) / `ClassicResearchClientBase` (AES, ChaCha, ECDH+ECDSA). Metrics via `shared/metrics.py` (`@benchmark_pqc`), payload padding via `shared/payload_pad.py` (`PAYLOAD_TARGET_BYTES`: 5120, 10240, 102400).

## Environment Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp env_example.txt .env      # fill GATEWAY_IP, GW_CLOUD_FORWARD, CLOUD_URL, key paths; MASTER_SECRET only for legacy code
```
liboqs + liboqs-python are required for real PQC (`sudo apt install cmake ninja-build libssl-dev`, build liboqs, `pip install git+https://github.com/open-quantum-safe/liboqs-python.git`).

## Other Docs

`README.md` and `HANDOFF_CONTEXT.md` predate the device hop, the cloud receiver, and the E1–E5 campaign; treat them as history. Current operational docs: `docs/phase4_runbook.md`, `docs/e2e_cloud.md`, `paper/REVISION_STATUS.md`.