# Next run: resource logging additions

Goal: turn the "Gateway resources" limitation into a result. No change to the firewall or gateway logic.

## 1. New sampler (gateway Pi)

A separate process, 1 Hz, gateway clock, one CSV per session.

| Source | Fields |
|---|---|
| Firewall, Mosquitto, Stage 2 processes | CPU user + sys seconds (cumulative), RSS, threads |
| System | CPU per core, free memory, load average |
| NFQUEUE (`/proc/net/netfilter/nfnetlink_queue`) | queue length, queue drops, user drops |
| Mosquitto `$SYS` topics | messages received/sent, clients, bytes |
| Pi firmware | CPU frequency, temperature, throttling flags |
| Sampler itself | its own CPU, to show it does not distort results |

## 2. Fixes to existing logging

- Cloud receiver: sample CPU/RSS on a 1 s timer, not per request.
- Optional: run the same sampler on client Pis for device-side cost.

## 3. Session settings

- Set the CPU governor to `performance` before each session (valid cycle counts).
- Record governor, frequency, and temperature in `meta.json`.

## 4. Run matrix

| Run | Stage 1 | Stage 2 | Workload | Reps |
|---|---|---|---|---|
| A0 | off | off | E3 traffic | 3 |
| A1 | on (IPS) | off | E3 traffic | 3 |
| A2 | off | on | E3 traffic | 3 |
| A3 | on (IPS) | on | E3 traffic | 3 |
| A4 | on (IDS) | on | E3 traffic | 3 |

A3 vs A4 gives the CPU and broker load saved by blocking. A0–A3 gives the cost of each stage.

## 5. Outputs for the paper

- Per-stage CPU (% of one core) and memory, median and peak.
- NFQUEUE drops and backlog under attack.
- Broker messages and CPU saved by blocking (IDS vs IPS).
- Receiver CPU and memory (corrected sampling).
