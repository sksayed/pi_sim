# Phase 5 results (reported reps)

Plan `phase5-live-validation-v1`; reps [93, 94, 95]. Values: mean over reps (min–max across reps). N/A = not measured (component off).

## Resources (gateway; I0 idle, A0 none, A1 IPS, A2 PQC, A3 both)

System CPU % is the mean over the 4 cores without the resource monitor's own CPU; process CPU % has 100 = one core.

| Run | n | CPU % mean | CPU % P95 | above idle mean | above idle P95 | CPU % incl. monitor | CPU MHz | RAM MB | RAM above idle | Mosquitto CPU % | IPS CPU % | IPS RSS peak MB | PQC CPU % | PQC RSS peak MB | Monitor CPU % | NFQ backlog peak | NFQ drops | Uplink q peak | Uplink drops | Stage 2 ms | Max °C | Throttled |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| I0 | 3 | 0.08 (0.05–0.15) | 0.61 (0.50–0.80) | N/A | N/A | 0.24 (0.21–0.31) | 686 (680–699) | 385 (384–387) | N/A | 0.0 (0.0–0.0) | N/A | N/A | N/A | N/A | 0.6 (0.6–0.6) | N/A | N/A | N/A | N/A | N/A | 51.4 (51.1–51.6) | no |
| A0 | 3 | 0.25 (0.20–0.29) | 0.92 (0.80–1.00) | 0.17 (0.12–0.24) | 0.31 (0.20–0.45) | 0.41 (0.36–0.45) | 673 (650–693) | 386 (385–388) | 1 (1–2) | 0.2 (0.2–0.2) | N/A | N/A | N/A | N/A | 0.6 (0.6–0.6) | N/A | N/A | N/A | N/A | N/A | 51.4 (50.6–52.1) | no |
| A1 | 3 | 1.61 (1.59–1.65) | 3.85 (3.80–3.95) | 1.53 (1.46–1.60) | 3.24 (3.00–3.45) | 1.76 (1.73–1.80) | 933 (911–957) | 499 (497–501) | 113 (113–114) | 0.2 (0.2–0.2) | 5.3 (5.2–5.4) | 166 (166–166) | N/A | N/A | 0.6 (0.6–0.6) | 14 (14–15) | 0 | N/A | N/A | N/A | 52.8 (52.1–53.6) | no |
| A2 | 3 | 1.89 (1.80–1.94) | 4.40 (4.25–4.50) | 1.81 (1.76–1.88) | 3.80 (3.70–3.96) | 2.06 (1.97–2.11) | 695 (681–703) | 407 (405–410) | 22 (21–23) | 0.2 (0.2–0.2) | N/A | N/A | 6.1 (6.0–6.2) | 40 (40–40) | 0.7 (0.7–0.7) | N/A | N/A | 1 | 0 | 2.32 (2.29–2.34) | 51.8 (51.1–52.6) | no |
| A3 | 3 | 3.25 (3.18–3.30) | 7.93 (7.81–8.12) | 3.17 (3.04–3.25) | 7.32 (7.01–7.62) | 3.40 (3.33–3.45) | 1089 (1056–1118) | 511 (494–520) | 126 (107–136) | 0.2 (0.2–0.2) | 6.1 (6.0–6.3) | 166 (166–166) | 5.3 (5.3–5.5) | 40 | 0.6 (0.6–0.6) | 14 (12–15) | 0 | 1 | 0 | 2.16 (2.11–2.19) | 56.0 (53.6–60.4) | no |

## Attribution (G0 γ = 0 vs G3 γ = 0.3; E3 topology, no allow-list)

| Run | n | Benign flag rate % | Benign raw model attack % | Attack conns blocked | Benign conns blocked | Gateway-subscriber conns blocked | Cloud delivery % |
|---|---|---|---|---|---|---|---|
| G0 | 3 | 0.99 (0.71–1.29) | 1.0 (0.7–1.3) | 348 (344–352) / 425 (424–425) | 0.3 (0.0–1.0) / 4 (4–5) (0.0 at teardown) | 0.3 (0.0–1.0) / 1 (1–2) (0.0 at teardown) | 95.6 (86.7–100.0) |
| G3 | 3 | 1.06 (0.86–1.44) | 1.2 (1.0–1.4) | 340 (337–344) / 422 (420–425) | 0.0 / 4 (0.0 at teardown) | 0.0 / 1 (0.0 at teardown) | 100.0 |

## Enforcement (escalation N = 5 blocks in 60 s; P5N without protection)

| Run | n | Attack pkts admitted | excl. UDP floods | Attack conns blocked | Refused by escalation | Escalated addresses | Non-attack conns refused | Benign conns blocked | Benign publishes failed | Cloud delivery % |
|---|---|---|---|---|---|---|---|---|---|---|
| P2 | 3 | 65567 (65346–65691) | 7690 (7471–7809) | 0 | 0 | 0.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |
| P3 | 3 | 202 (190–219) | 202 (190–219) | 17 (16–17) | 138 | 1.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |
| P4 | 3 | 65501 (65232–65706) | 7688 (7528–7839) | 0 | 0 | 0.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |
| P5 | 3 | 2295 (2225–2356) | 2095 (2025–2156) | 295 (290–301) | 72 (71–72) | 1.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |
| P5N | 3 | 227 (220–240) | 227 (220–240) | 21 (20–22) | 138 | 2.0 | 0.0 benign, 0.0 subscriber, 0.0 unlabelled | 0.0 (0.0 at teardown) | 0 | 100.0 |

- P3_vs_P2: admitted 65567 (IDS) → 202 (IPS); reduction 99.7 %; excluding UDP floods 7690 → 202, reduction 97.4 %
- P5_vs_P4: admitted 65501 (IDS) → 2295 (IPS); reduction 96.5 %; excluding UDP floods 7688 → 2095, reduction 72.7 %
- P5N_vs_P4: admitted 65501 (IDS) → 227 (IPS); reduction 99.7 %; excluding UDP floods 7688 → 227, reduction 97.1 %
- P3_vs_E3_reps_90_92 (E3 reps 90-92, per-connection blocking only): admitted 2754 → 202, change -92.7 %; excluding UDP floods 2514 → 202, change -92.0 %
- P5_vs_E5_reps_90_92 (E5 reps 90-92, per-connection blocking only): admitted 2734 → 2295, change -16.0 %; excluding UDP floods 2494 → 2095, change -16.0 %
- P5N_vs_E5_reps_90_92 (E5 reps 90-92, per-connection blocking only): admitted 2734 → 227, change -91.7 %; excluding UDP floods 2494 → 227, change -90.9 %
- reps 90–92 E2_vs_E3 (per-connection only): 65395 → 2754; reduction 95.8 %; excluding UDP floods 7702 → 2514, reduction 67.4 %
- reps 90–92 E4_vs_E5 (per-connection only): 64655 → 2734; reduction 95.8 %; excluding UDP floods 7715 → 2494, reduction 67.7 %

Escalations (address role, seconds after session start):

- P3 rep 93: attack-only address at 256.8 s
- P3 rep 94: attack-only address at 256.4 s
- P3 rep 95: attack-only address at 255.2 s
- P5 rep 93: attack-only address at 94.3 s
- P5 rep 94: attack-only address at 92.2 s
- P5 rep 95: attack-only address at 95.3 s
- P5N rep 93: attack-only address at 95.1 s, shared address (benign + attack) at 182.5 s
- P5N rep 94: attack-only address at 97.2 s, shared address (benign + attack) at 182.5 s
- P5N rep 95: attack-only address at 95.3 s, shared address (benign + attack) at 182.5 s

## Admission context (messages accepted by the cloud)

| Run | Address role | n | clear % | watch % | hostile % | unknown % | quarantined % |
|---|---|---|---|---|---|---|---|
| P1 | benign-only address | 1850 (1824–1887) | 75.0 (64.1–81.1) | 25.0 (18.9–35.9) | 0.0 | 0.0 | 0.0 |
| P2 | benign-only address | 1251 (1236–1269) | 70.8 (62.9–79.1) | 29.2 (20.9–37.1) | 0.0 | 0.0 | 0.0 |
| P3 | benign-only address | 1255 (1233–1279) | 74.1 (63.8–92.0) | 25.9 (8.0–36.2) | 0.0 | 0.0 | 0.0 |
| P4 | shared address (also attacks) | 679 (665–689) | 9.8 (9.0–10.5) | 90.2 (89.5–91.0) | 0.0 | 0.0 | 0.0 |
| P5 | shared address (also attacks) | 674 (650–688) | 18.9 (12.8–28.4) | 28.2 (18.0–34.3) | 52.8 (52.0–53.6) | 0.0 | 52.8 (52.0–53.6) |
| P5N | shared address (also attacks) | 678 (655–692) | 39.3 (32.1–48.1) | 35.1 (26.4–42.9) | 25.6 (25.0–26.3) | 0.0 | 25.6 (25.0–26.3) |

Missing or incomplete sessions: none
