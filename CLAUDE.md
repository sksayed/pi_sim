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
- Two-level escalation and the admission context read per-address state (`shared/admission_context.py`; `FW_ESCALATE_AFTER_N`, `FW_ESCALATE_WINDOW_S`, `FW_PROTECT_AFTER`, `FW_CONTEXT_FILE`). Both were **off** in reps 90–92 and **on** in Phase 5 (reps 93–95); `main.tex` now reports the live Phase 5 escalation and context results (see Experiments and Terminology).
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

`experiments/plan.py` is the single source of truth (runs, attack list, firewall settings, timings, Phase 5 order). Three campaigns exist:

| Campaign | Runs | Reps used | Status |
|---|---|---|---|
| Two-Pi (conference / early journal) | R1–R5 | `PAPER_REPS = (6, 7, 8, 9)` | Historical; `analyze.py` defaults to these |
| Phase 4, three-Pi + cloud (**current journal**) | E1–E5 | **90, 91, 92** | Reported in `main.tex` |
| Phase 5, live validation (39 sessions) | I0, A0–A3, P1–P5, P5N, G0, G3 | **93, 94, 95**; dry runs 900+ | Done (2026-12-17); reported in `main.tex` as the "second campaign". **Runbook: `docs/phase5_runbook.md`** |
| Phase 5 block Q (12 sessions) | X3, X5 (P3/P5 without escalation), Q5, Q5N (P5/P5N + one benign reconnection) | **96, 97, 98**; dry run 901 | Done (2026-12-18); reported in `main.tex` as the "follow-up block". `--block Q`; `experiments/phase5q_analysis.py` → `results/analysis/phase5q.json`. Desktop apps left open on the gateway raised its CPU to 15–20% in this block (3–4% in P2–P5N, reps 93–95): cross-block comparisons are descriptive. Check with `phase5_check.py --reps 96 97 98` |

E1 benign (IPS); E2 one client attacks (IDS); E3 = E2 in IPS; E4 attacks split across both clients (IDS); E5 = E4 in IPS. Full runbook: `docs/phase4_runbook.md`.

Phase 5 replaces the paper's computed-from-logs results with live ones and adds a resource ablation; reps 90–92 stay the source for everything already live. I0 idle baseline; A0–A3 stage ablation (none / IPS / PQC / both) with CPU, RAM, queue and temperature logged by `experiments/resource_monitor.py`; P1–P5 = E1–E5 with the admission context on, escalation on in P3/P5, and P5N = P5 with escalation protection off; G0/G3 = E3 without allow-list at γ = 0 / 0.3. Energy is not measured (no power meter). On Pi A one command runs a whole block in the planned order, after a preflight (same code fingerprint on all Pis, Pi B polling, cloud reachable, `GW_DEVICE_IP_MAP` matches); rerunning it resumes:
```bash
sudo .venv/bin/python experiments/client_runner.py --block A|P|G [--dry-run]
python experiments/phase5_check.py --reps 93 94 95      # after each block, on the merged results
```
Gateway `.env` needs `GW_CLOUD_FORWARD=1` and `GW_DEVICE_IP_MAP=pi1=<Pi A IP>,pi2=<Pi B IP>`. Pull with `scripts/safe_pull.sh` on every machine. `experiments/phase5_analysis.py` writes `results/analysis/phase5.{json,md}`; `experiments/phase5_timing.py` writes the pooled, clock-binned timings (`results/analysis/phase5_timing.json`); `experiments/phase5_attack_resources.py` writes resource use in the P/G runs (`results/analysis/phase5_attack_resources.json`); `scripts/make_phase5_figs.py` draws `fig_context_live.png`. The paper renames two run groups to avoid clashing with adversaries A1–A4 and goals G1–G6: **A0–A3 → S0–S3** and **G0/G3 → C0/C3**.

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
- Starting a session moves an existing `results/gateway/<session>` (and Pi A's `results/client/<session>`) to `_aborted/`. Never reuse reported rep numbers (6–9, 90–92, 93–95, 96–98); use fresh ones.
- Do not tune on reported runs; do not mix development trials into paper tables.
- `syn_flood` needs sudo on the client. Do not run `client_runner.py` on both Pis.
- Results: `results/gateway/<S>/`, `results/client/<S>/` (Pi B under `peers/pi2/`), `results/cloud/uplink.jsonl`. Push gateway results first, then clients; remotes `origin` (GitHub) and `gitlab`.

## Analysis and Figures

- Effective-block accounting matches `iptables` drops to the rule's own protocol (`analyze._iptables_drops_by_proto`); `block_effect.py` also writes inbound-only effective blocks and the FIN/RST count.
- Journal (E1–E5, reps 90–92): `experiments/review_extras.py`, `paper_extras.py`, `cost_efficiency.py`, `block_effect.py`, `novel_extras.py` (escalation/context, computed from the 90–92 logs), `novel_tests.py` and `security_tests.py` (local security tests), `scripts/make_live_figs.py`. Several have `REPS = (90, 91, 92)` hard-coded.
- Two-Pi campaign: `experiments/analyze.py`, `paper_tables.py`, `timing.py` (use `PAPER_REPS` unless `--all`); `experiments/replay_eval.py --sessions ...` for policy what-ifs.
- Offline classifier: `ml/train_lgbm.py`, `ml/compare_models.py` (300k-row comparison → `results/analysis/model_comparison.json`); deployed model evaluation in `outputs/lgbm_based_on_subroto_vai/`; `scripts/make_journal_figs.py` draws the offline figures.
- Aggregates land in `results/analysis/*.json|md`; figures in `paper/journal/figures/`.
- `experiments/make_system_diagram.py` is intentionally untracked: running it overwrites the hand-made `fig_system.pdf`.

## Terminology — live vs. computed from logs

- **Live** means measured while the system ran with that setting on the Pi testbed: Phase 4 reps 90–92 for Stage 1/Stage 2 with the deployed settings, and Phase 5 reps 93–95 and block Q reps 96–98 for what those runs switch on. Only these results may be called live / "measured live on the Pi testbed".
- **Computed from logs** means policy outcomes calculated afterwards from logs captured live (the manuscript has called this "trace replay"): attribution off (γ = 0) and the τ/K sweep, two-level escalation, and the admission context in reps 90–92. **Never describe these as live, however they are worded.** Avoiding the word "replay" is fine if the wording stays accurate, e.g. "computed from logs captured live on the Pi testbed".
- Phase 5 (`docs/phase5_runbook.md`) re-measures escalation, the admission context and attribution off live. When its results exist, replace the computed-from-logs results in `main.tex` with the live ones and describe those as live. Results Phase 5 does not re-measure (τ/K sweep, escalation curve over N) are removed, or stay labelled as computed from logs.
- Local security tests stay labelled as local tests.
- **Replay-protection carve-out — keep the word "replay" intact here.** These are security mechanisms, not evaluation methods, and the terminology rules above do not apply to them:
  - the **per-device replay guard** in `gateway/benign_pipeline.py`, which rejects a replayed device-hop envelope on the Stage 2 ingest path; and
  - the **cloud receiver's replay rules** in `cloud/https_server.py`: a repeated message sequence number is rejected as a duplicate (equal `seq` → duplicate), and an older sequence number is rejected with HTTP 409 (older `seq` → 409). This is anti-replay / duplicate-and-reordering protection at the HTTPS uplink, not a way of obtaining results.
  In the manuscript these stay worded as replay protection (replay guard, replay rules, anti-replay); the calls to "replay check" / "replay rules" in the Architecture and Cloud receiver sections above likewise describe the mechanism and are correct as written.
- `experiments/replay_eval.py` is an offline policy what-if tool; it is never a source of numbers or claims in the paper, and the manuscript must not cite it as an evaluation method.
- **Standing edit rule:** whenever you edit `paper/journal/main.tex`, check that every result described as live was measured live (definition above), and that computed-from-logs results say so. Change wording only — never alter the numbers, tables, or claims themselves. Do not touch the replay-protection wording described in the carve-out above.

## Paper

- **Only one manuscript:** `paper/journal/main.tex` (IEEEtran journal). Bibliography `paper/journal/bib/references_journal.bib`. Archive old versions as `paper/journal/archive/main_before_<change>_<date>.tex`; do not create parallel copies.
- Every number in the paper must come from `results/` or `outputs/`; do not invent values or citations. Keep the live / computed-from-logs / local-test distinction explicit (see Terminology).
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

`README.md` and `HANDOFF_CONTEXT.md` predate the device hop, the cloud receiver, and the E1–E5 campaign; treat them as history. Current operational docs: `docs/phase5_runbook.md` (next campaign), `docs/phase4_runbook.md`, `docs/e2e_cloud.md`, `paper/REVISION_STATUS.md`.