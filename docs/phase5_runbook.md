# Phase 5 — Live validation campaign (plan)

**Goal.** Replace the replay-based results in `paper/journal/main.tex` with live measurements, and add one resource ablation table (CPU, RAM, queue, broker load). Nothing else.

- Reps **90–92 stay** the source for every result that is already live (prevention table, delivery, timing, fan-out rates in E2/E4). Do not rerun E1–E5.
- New reported reps: **93, 94, 95**. Dry runs: reps **900+** (never reported, never used for tuning reported numbers).
- Settings are fixed before the campaign. Any code change after the first reported session means a new campaign.

## 1. Runs (13 run types × 3 reps = 39 sessions)

| Run | Topology (as) | Stage 1 | Stage 2 | Extra settings | Replaces in paper |
|---|---|---|---|---|---|
| I0 | idle: Mosquitto only, no clients, 300 s | off | off | — | idle baseline for the ablation |
| A0 | E1 (Pi A + Pi B benign) | off | off | — | new ablation/resource table |
| A1 | E1 | IPS | off | — | ablation |
| A2 | E1 | off | on (cloud) | — | ablation |
| A3 | E1 | IPS | on (cloud) | — (E1 settings; see Section 2a) | ablation |
| P1 | E1 | IPS | on | context | context: benign-only addresses, no attack |
| P2 | E2 | IDS | on | context | context: benign-only address under attack |
| P3 | E3 | IPS | on | context + escalation | escalation (attack-only host), context |
| P4 | E4 | IDS | on | context | context: shared address, no blocks (91% watch) |
| P5 | E5 | IPS | on | context + escalation | escalation (shared host), context (52.7% hostile) |
| P5N | E5 | IPS | on | context + escalation, **protection off** | "without this safeguard" (91.4%) |
| G0 | E3, **no allow-list** | IPS, **γ = 0** | on | — | "six of nine" subscriber blocks; 12.3% |
| G3 | E3, **no allow-list** | IPS, γ = 0.3 | on | — | 0.39%; 2,081 → 2,048 attack blocks |

**Removed from the paper, not rerun:** the τ/K sweep (Fig. 5b) and the escalation curve over N (Fig. `fig:escalation`). Each point is its own configuration.

### Settings

| Setting | Value | Runs |
|---|---|---|
| `FW_CONTEXT_FILE`, `GW_CONTEXT_FILE` | `results/gateway/<session>/context.json` (same file) | P1–P5N |
| `GW_DEVICE_IP_MAP` | `pi1=<Pi A IP>,pi2=<Pi B IP>` (in `.env`) | P1–P5N |
| `CLOUD_QUARANTINE_AT` | `hostile` (default; label only, messages still accepted) | P1–P5N |
| `FW_ESCALATE_AFTER_N` / `FW_ESCALATE_WINDOW_S` | 5 / 60 | P3, P5, P5N |
| `FW_ESCALATE_PROTECT` / `FW_PROTECT_AFTER` | true / 3 (code defaults); **false** in P5N | P3, P5, P5N |
| `FW_MIN_CLIENT_SHARE` | 0 | G0 |
| allow-list | none (no loopback, no Pi A) | G0, G3 |
| everything else | `plan.FIXED_FW_SETTINGS` (τ = 0.5, γ = 0.3, K = 2) | all |

Escalation and context stay **off** in A and G runs, so each run tests one thing.

## 2. Measurements (all sessions)

**Gateway resource monitor** (`experiments/resource_monitor.py`, 1 Hz → `results/gateway/<session>/resources.csv`):
- system CPU per core, load average, RAM used/available;
- CPU % and RSS for `mosquitto`, `mqtt_firewall.py`, `gateway.py`, and the monitor itself;
- NFQUEUE backlog and drops from `/proc/net/netfilter/nfnetlink_queue`;
- broker load as Mosquitto CPU and RSS, plus packets through Stage 1 (NFQUEUE id sequence). The monitor does not subscribe to `$SYS`, so it adds no broker connection for Stage 1 to inspect;
- uplink queue depth (`gateway/cloud_uplink.py`);
- SoC temperature and throttling flags (`vcgencmd measure_temp`, `get_throttled`);
- CPU clock in MHz (`cpu_mhz`). The governor stays `ondemand` (600–1800 MHz), as in reps 90–92, so the clock rises with load.

**Energy: not measured.** The Pi 4B has no built-in power sensor and no external meter is available, so "energy consumption" stays in the paper's limitations sentence. Do not estimate energy from CPU load.

**Idle baseline:** run I0 opens every A rep automatically (Mosquitto only, no clients, 300 s), so CPU and RAM can be reported above idle.

**Cloud uploads, one log per session:** `results/gateway/<session>/cloud_uplink.jsonl` holds every message's HTTPS result (accepted, duplicate, rejected by the replay rules, or failed), end-to-end and round-trip times, and the cloud's `admission_risk` and `quarantined` verdict. The analysis uses this file, so no clock matching between the PC and the gateway is needed. The PC's own log (`results/cloud/uplink*.jsonl`) is the cross-check, matched by device id and sequence number.

**Already logged, no change:** firewall events `address_escalated`, `packet_dropped_escalated`; Stage 2 CSV timings.

## 2a. Comparability with reps 90–92 (state these in the paper)

Same as reps 90–92: classifier and scaler files, the 32 features, τ = 0.5, γ = 0.3 (except G0), K = 2, flow-segment triggers, the benign workloads, the attack generators and rates, the session timing, the three-Pi topology, the hotspot and the cloud receiver.

Different, by design or since the 90–92 commit (`cd44630`):
- **Device-hop replay guard on** (`GW_DEVICE_REPLAY_GUARD=1`, added after 90–92). It touches Stage 2 only; an MQTT redelivery with the same sequence number is now dropped at the gateway instead of being marked duplicate at the receiver.
- **Resource monitor running** in every Phase 5 session (its own CPU and RSS are logged, so they can be subtracted).
- **Uplink status file** written once a second by the uplink thread.
- **Admission context** (P runs): per-packet address tracking in Stage 1, a context file written once a second, and 27 B more per envelope (version-2 envelope).
- **Escalation** (P3, P5, P5N): new connections from an escalated address are dropped at the first packet.
- **Allow-list removed** (G0, G3), so the loopback subscriber and Pi A can be blocked.
- **Run order and 120 s cool-down** differ from 90–92; temperature is logged so thermal effects can be checked.

Compare P3/P5 with E3/E5 only on Stage 1 quantities (admitted attack packets, blocks). Do not compare ablation CPU with 90–92 (no resource data there).

## 3. How a block runs (one command on Pi A)

```bash
sudo .venv/bin/python experiments/client_runner.py --block A            # reps 93–95, planned order
sudo .venv/bin/python experiments/client_runner.py --block A --dry-run  # one rep, numbered 900
```

| Block | Rep 93 | Rep 94 | Rep 95 |
|---|---|---|---|
| A | I0, A2, A0, A3, A1 | I0, A1, A3, A0, A2 | I0, A0, A2, A1, A3 |
| P | P1, P5N, P3, P5, P2, P4 | P4, P2, P1, P5, P3, P5N | P5N, P5, P1, P4, P3, P2 |
| G | G3, G0 | G0, G3 | G3, G0 |

The order is fixed in `plan.PHASE5_ORDER`. Between sessions Pi A waits 120 s so the gateway cools down. Estimated time (Pi A prints its own estimate): A ≈ 3.0 h, P ≈ 3.9 h, G ≈ 1.7 h; a dry run takes about a third.

**Before the first session** Pi A asks the agent for a preflight and refuses to start if any check fails:

| Past problem | What the harness now does |
|---|---|
| Stale code on one Pi (Phase 4 had a stale Pi A) | Gateway, Pi A and Pi B compare a fingerprint of the experiment code; any difference stops the block. Diff two machines with `python experiments/plan.py --fingerprint -v`. |
| Pi B not running, or crashed | Pi B reports to the agent every 2 s; the block will not start without it. In `--auto`, Pi B now waits indefinitely between blocks (was 1 h). |
| Cloud receiver not started, PC asleep, or PC address changed | Before every run with Stage 2 the agent calls the receiver's `/health` over TLS with the pinned certificate, as the uplink does. A stale certificate (the PC got a new address and `setup_pc` issued a new one) stops the block here instead of failing every upload. |
| Cloud log too big for GitHub (`uplink.jsonl` is already 49 MB; the limit is 100 MB) | The receiver starts a new `results/cloud/uplink_<time>.jsonl` past 40 MB. The Phase 4 file stays unchanged. |
| Hotspot gave a Pi a new address | Context runs check `GW_DEVICE_IP_MAP` against the real addresses of Pi A and Pi B. |
| Session interrupted (Phase 4 rep 10) | Pi A marks a session `completed` only when it ends normally and the gateway has confirmed the stop (retried through short drops). Rerun the same command: finished sessions are skipped, the interrupted one is moved to `results/*/_aborted/` and run again. Pi B tells a rerun from the interrupted attempt by the gateway's session start time, moves its own earlier `peers/pi2` aside, and records the start time it joined; `phase5_check.py` fails a session whose Pi B log belongs to another attempt or whose attack lists differ from the plan. |
| Wi-Fi drop during a session | Pi B retries status calls for 30–80 s before it leaves a session, instead of stopping its attacks after one failed call. The checker fails a session that Pi B joined more than 30 s late or left before Pi A ended it. |
| Stage crashed mid-session (a zombie looks alive to the monitor) | The monitor treats a zombie as gone; the agent records any stage that exited before the stop (`exited_early` in meta) and the checker fails the session. |
| Ctrl-C during an attack | Pi A and Pi B kill the running attack process on exit, so it cannot run on into the rerun. |
| Session completed but fails the checker | The block command skips completed sessions. On Pi A, move `results/client/<session>` to `results/client/_aborted/<session>-redo-<time>` and rerun the block command; the gateway and Pi B move their copies aside themselves. The analysis counts only sessions that pass the checker. |
| Agent exited after each run list | Block mode no longer sends `finish`; the agent and Pi B stay up for the next block. |
| Values left in `.env` | The agent clears context and escalation unless the run asks for them, and pins the context window and protection count (`FW_ESCALATE_WINDOW_S`, `FW_PROTECT_AFTER`) in every session. |
| Monitor cost differs by run (dry run A: 4.9% of a core with both stages off, 0.5% with both on, from searching the process table for absent stages) | The monitor reads the PIDs the agent started, searches for an expected process every 10 s and for a stray one every 60 s; the analysis also reports system CPU without the monitor's own CPU. |
| Sticky throttle flags (bits 16–19 stay set after boot) | Checker and analysis report throttling during the session (bits 0–3) and new events since boot separately. |
| Disk full | The agent refuses with less than 2 GB free. |

The same checks run again at every session start, so a Pi that drops out mid-block stops the block instead of producing a session without it.

## 4. Commands

**Once, on every machine (gateway, Pi A, Pi B, PC):** `scripts/safe_pull.sh` (fixes results ownership, stashes result conflicts, pulls).

**Gateway `.env`:** `GW_CLOUD_FORWARD=1` and `GW_DEVICE_IP_MAP=pi1=<Pi A IP>,pi2=<Pi B IP>`. Do not set context or escalation variables there.

**Start, in this order:**
1. PC: `python -m cloud.https_server`. Set Windows sleep to **Never** while plugged in and pause Windows Update for the campaign; a sleeping PC fails every upload. If the PC's address changes, copy the new bundle to the gateway and run `python -m cloud.setup_gateway` there (preflight says so).
2. Gateway: `sudo .venv/bin/python experiments/gateway_agent.py`
3. Pi B: `sudo .venv/bin/python experiments/extra_client.py --tag pi2 --auto` (leave it running for all blocks)
4. Pi A: the block command (Section 3). `sudo` is needed for the SYN flood.

**Sequence:** dry runs of A, P, G (`--dry-run`) → `python experiments/phase5_check.py --reps 900` → write and test the analysis on the dry runs → blocks A, P, G (reps 93–95), checking after each.

**After each block:** push results from the gateway first, then Pi A, Pi B and the PC (`git add results && git commit && git push`, to `origin` and `gitlab`; on the PC this includes every `results/cloud/uplink*.jsonl`); pull everything on one machine and run
```bash
python experiments/phase5_check.py --reps 93 94 95
```
A failed session: fix the cause and rerun the block command. Never edit result files.

## 5. Code (done; tested locally with faked system calls and a simulated three-machine run, not yet on the Pis)

- `experiments/plan.py` — Phase 5 runs, `PHASE5_ORDER`, cooldown, `code_fingerprint()`.
- `experiments/gateway_agent.py` — stage switches, preflight, peer tracking, aborted sessions kept, resource monitor.
- `experiments/client_runner.py` — `--block`, `--dry-run`, preflight, resume, cooldown.
- `experiments/extra_client.py` — reports tag and code fingerprint; waits indefinitely with `--auto`.
- `experiments/resource_monitor.py` — new. `gateway/cloud_uplink.py` — queue status file; the cloud's context verdict is kept with each upload result.
- `cloud/https_server.py` — log rotation at 40 MB (`CLOUD_LOG_MAX_MB`).
- `experiments/phase5_check.py` — new. Checks settings, files, resource log, throttling, completion, code fingerprints, and cloud acceptance and context tags per session.
- `experiments/phase5_analysis.py` — written on the dry runs; reproduces the reps 90–92 prevention totals (2,754 / 2,734; 67.4% / 67.7% without UDP floods).

## 6. Prepare before the campaign (user)

- [ ] Fixed IPs for Pi A and Pi B (hotspot DHCP reservation); otherwise update `GW_DEVICE_IP_MAP` when preflight says so.
- [ ] Same physical setup as reps 90–92 (hotspot, positions, OS, SD card); no HDMI or extra USB devices on the gateway. Write down any difference.
- [ ] Keep every `results/cloud/uplink*.jsonl` on the PC; do not delete or edit them. Rotation is automatic.
- [ ] PC: sleep off, Windows Update paused, plugged in, same Wi-Fi as the Pis.
- [ ] Do not edit code once rep 93 has started. A change means a new campaign.

## 7. Analysis rules (`experiments/phase5_analysis.py`, written on the dry runs)

**Resource table** (per run type; mean over the three reps with the min–max across reps):

| Quantity | Statistic | When the component is off |
|---|---|---|
| CPU, system and per process | mean and P95 of the 1 Hz samples, above I0 of the same rep, reported with the mean CPU clock (CPU % at 600 MHz is less work than at 1800 MHz). System CPU is given without the monitor's own CPU (`monitor_cpu_pct` / 4 per sample), which is measurement cost | process absent → N/A |
| RAM | mean and peak RSS per process; system used above I0 | process absent → N/A |
| NFQUEUE backlog | peak of the 1 Hz samples (a sampled peak, not the true maximum) | Stage 1 off (I0, A0, A2) → N/A, not 0 |
| NFQUEUE drops | counter at the end minus counter at the start | Stage 1 off → N/A |
| Uplink queue | peak depth; queue-full drops | Stage 2 off (I0, A0, A1) → N/A, not 0 |
| Temperature | maximum; throttled during the session (bits 0–3) or a new throttle event since boot (yes/no) | always measured |

A blank in `resources.csv` means "not available" and must never be averaged as zero.

**Sessions counted:** only those Pi A completed, with Pi B's log present, that pass `phase5_check.py`. Others are listed as missing or incomplete.

**Enforcement and attribution:** admitted attack packets = client-to-broker packets seen by Stage 1 minus packets dropped for a blocked connection minus packets dropped for an escalated address, in total and without the UDP floods (as in the paper's prevention table). P3/P5/P5N are compared with P2/P4 and with E3/E5 (reps 90–92, per-connection blocking only). Blocked benign and subscriber connections are split into "during traffic" and "at teardown" (after Pi A stops its benign clients, the closing segments are classified too). Benign publishers keep one connection each, so a refused benign reconnect has no logged port; benign harm is measured as failed benign publishes (rc ≠ 0) and cloud delivery.

**Report as measured.** G0/G3, P3/P5/P5N and the context runs use new sessions and live enforcement, so their false-positive rates, subscriber blocks, escalation reductions and context shares are reported as measured, even if they differ a lot from the earlier log-computed values (12.3%, 0.39%, six of nine, 92.9%, 17.9%, 91.4%, 52.7%). Do not adjust settings to reproduce them.

## 8. Planned manuscript changes (after the analysis)

| Current content | Phase 5 version |
|---|---|
| Timed-processing table | Resource ablation table (keep the 1.43 ms and ~3 ms timing figures) |
| Policy sweep figure (Fig. 5b) | Live attribution comparison, G0 vs G3 |
| Escalation table (computed from logs) | Live escalation table: P3, P5, P5N |
| Admission-context figure (computed from logs) | Live admission-context figure: P1–P5 |
| Escalation curve over N | Remove |
| Limitations about replay, resources, queue backlog | Remove where resolved |
| Energy limitation | Keep |

## 9. Expected effects (do not tune on them)

- P3/P5: escalation drops later connections from the attacking address at the first packet, so later attacks in Pi B's schedule are refused. Report what is measured; it will differ from the replay estimates.
- G0: the gateway's own subscriber and Pi A's subscriber may be blocked during publish and malformed floods, and Stage 2 delivery may fall (the gateway reconnects on a new port after its keepalive expires). That is the result being measured.
- Context adds 27 B per envelope in P runs; A runs carry no context, so the ablation sizes match reps 90–92.
