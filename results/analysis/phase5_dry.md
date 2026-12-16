# Phase 5 results (dry run, not for the paper)

Plan `phase5-live-validation-v1`; reps [900]. Values: mean over reps (min–max across reps). N/A = not measured (component off).

## Resources (gateway; I0 idle, A0 none, A1 IPS, A2 PQC, A3 both)

System CPU % is the mean over the 4 cores without the resource monitor's own CPU; process CPU % has 100 = one core.

| Run | n | CPU % mean | CPU % P95 | above idle mean | above idle P95 | CPU % incl. monitor | CPU MHz | RAM MB | RAM above idle | Mosquitto CPU % | IPS CPU % | IPS RSS peak MB | PQC CPU % | PQC RSS peak MB | Monitor CPU % | NFQ backlog peak | NFQ drops | Uplink q peak | Uplink drops | Stage 2 ms | Max °C | Throttled |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| I0 | 1 | 0.07 | 1.23 | N/A | N/A | 1.29 | N/A | 378 | N/A | 0.0 | N/A | N/A | N/A | N/A | 4.9 | N/A | N/A | N/A | N/A | N/A | 57.9 | no |
| A0 | 1 | 0.12 | 1.43 | 0.05 | 0.20 | 1.24 | N/A | 376 | -2 | 0.1 | N/A | N/A | N/A | N/A | 4.5 | N/A | N/A | N/A | N/A | N/A | 58.9 | no |
| A1 | 1 | 1.18 | 3.30 | 1.11 | 2.07 | 1.91 | N/A | 490 | 112 | 0.2 | 4.0 | 166 | N/A | N/A | 2.9 | 17 | 0 | N/A | N/A | N/A | 57.9 | no |
| A2 | 1 | 1.37 | 3.50 | 1.30 | 2.27 | 2.11 | N/A | 398 | 20 | 0.2 | N/A | N/A | 4.2 | 40 | 3.0 | N/A | N/A | 1 | 0 | 1.22 | 58.9 | no |
| A3 | 1 | 3.20 | 7.96 | 3.13 | 6.73 | 3.32 | N/A | 511 | 133 | 0.2 | 6.0 | 166 | 5.1 | 40 | 0.5 | 14 | 0 | 1 | 0 | 2.12 | 57.5 | no |

## Attribution (G0 γ = 0 vs G3 γ = 0.3; E3 topology, no allow-list)

| Run | n | Benign flag rate % | Benign raw model attack % | Attack conns blocked | Benign conns blocked | Gateway-subscriber conns blocked | Cloud delivery % |
|---|---|---|---|---|---|---|---|
| G0 | 1 | 0.85 | 0.8 | 350 / 424 | 1.0 / 5 (0.0 at teardown) | 0.0 / 1 (0.0 at teardown) | 97.1 |
| G3 | 1 | 0.70 | 1.0 | 329 / 420 | 0.0 / 4 (0.0 at teardown) | 0.0 / 1 (0.0 at teardown) | 100.0 |

## Enforcement (escalation N = 5 blocks in 60 s; P5N without protection)

| Run | n | Attack pkts admitted | excl. UDP floods | Attack conns blocked | Refused by escalation | Escalated addresses | Non-attack conns refused | Benign conns blocked | Benign publishes failed | Cloud delivery % |
|---|---|---|---|---|---|---|---|---|---|---|
| P2 | 1 | 65576 | 7713 | 0 | 0 | 0.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |
| P3 | 1 | 198 | 198 | 16 | 138 | 1.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |
| P4 | 1 | 65533 | 7686 | 0 | 0 | 0.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |
| P5 | 1 | 2227 | 2027 | 295 | 73 | 1.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 2.0 (2.0 at teardown) | 0 | 100.0 |
| P5N | 1 | 256 | 256 | 26 | 138 | 2.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |

- P3_vs_P2: admitted 65576 (IDS) → 198 (IPS); reduction 99.7 %; excluding UDP floods 7713 → 198, reduction 97.4 %
- P5_vs_P4: admitted 65533 (IDS) → 2227 (IPS); reduction 96.6 %; excluding UDP floods 7686 → 2027, reduction 73.6 %
- P5N_vs_P4: admitted 65533 (IDS) → 256 (IPS); reduction 99.6 %; excluding UDP floods 7686 → 256, reduction 96.7 %
- P3_vs_E3_reps_90_92 (E3 reps 90-92, per-connection blocking only): admitted 2754 → 198, change -92.8 %; excluding UDP floods 2514 → 198, change -92.1 %
- P5_vs_E5_reps_90_92 (E5 reps 90-92, per-connection blocking only): admitted 2734 → 2227, change -18.5 %; excluding UDP floods 2494 → 2027, change -18.7 %
- P5N_vs_E5_reps_90_92 (E5 reps 90-92, per-connection blocking only): admitted 2734 → 256, change -90.6 %; excluding UDP floods 2494 → 256, change -89.7 %
- reps 90–92 E2_vs_E3 (per-connection only): 65395 → 2754; reduction 95.8 %; excluding UDP floods 7702 → 2514, reduction 67.4 %
- reps 90–92 E4_vs_E5 (per-connection only): 64655 → 2734; reduction 95.8 %; excluding UDP floods 7715 → 2494, reduction 67.7 %

Escalations (address role, seconds after session start):

- P3 rep 900: attack-only address at 255.8 s
- P5 rep 900: attack-only address at 89.0 s
- P5N rep 900: attack-only address at 97.3 s, shared address (benign + attack) at 183.5 s

## Admission context (messages accepted by the cloud)

| Run | Address role | n | clear % | watch % | hostile % | unknown % | quarantined % |
|---|---|---|---|---|---|---|---|
| P1 | benign-only address | 1797 | 78.4 | 21.6 | 0.0 | 0.0 | 0.0 |
| P2 | benign-only address | 1259 | 74.4 | 25.6 | 0.0 | 0.0 | 0.0 |
| P3 | benign-only address | 1250 | 63.3 | 36.7 | 0.0 | 0.0 | 0.0 |
| P4 | shared address (also attacks) | 699 | 6.2 | 93.8 | 0.0 | 0.0 | 0.0 |
| P5 | shared address (also attacks) | 677 | 13.6 | 32.2 | 54.2 | 0.0 | 54.2 |
| P5N | shared address (also attacks) | 686 | 54.8 | 19.8 | 25.4 | 0.0 | 25.4 |

Missing or incomplete sessions: none
