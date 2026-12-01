# Review response: new results from existing data (no new Pi runs)

All numbers below come from the Phase 4 logs already collected (E1–E5, reps 90–92), from the CICIoMT2024 split, or from local tests that use the deployed code.

| Script | Output |
|---|---|
| `experiments/review_extras.py` | `results/analysis/review_extras.json`, `paper/journal/figures/fig_rev_*.png` |
| `experiments/security_tests.py` | `results/analysis/security_tests.json` |
| `ml/compare_models.py` | `results/analysis/model_comparison.json` |

---

## Comment 1: "Why is it prevention if packets are accepted before classification?"

**Answer:** Stage 1 is a *reactive, connection-level* IPS. It does not stop the packets that lead to a verdict. It stops the rest of a connection once that connection has two consecutive attack verdicts. The evidence below shows the effect on what reaches the broker.

**New result: IDS vs IPS on the same attack schedule** (E2 vs E3, E4 vs E5; mean per run)

| | IDS (E2) | IPS (E3) | Reduction |
|---|---|---|---|
| Attack packets reaching Mosquitto | 65,395 | 2,754 | **95.8%** |
| Broker reply packets to attackers | 5,668 | 1,742 | **69.3%** |

E4 vs E5 gives the same picture: 64,655 → 2,734 packets (95.8%), and broker replies down 69.4%.

Per family (E2 → E3):

| Family | Reduction |
|---|---|
| UDP floods | 99.3–99.9% |
| Publish flood | 98.6% |
| Malformed MQTT | 98.3% |
| Connect floods | 4–6% (each connection is short-lived, so its packets arrive before the 2nd verdict) |
| SYN flood, vulnerability scan, port scan, slow connection | 0% |

Figure: `fig_rev_prevention.png`.

**Wording to adopt:** "reactive connection-level prevention". The paper should state the trade-off openly: holding packets until the verdict would add the 3 ms inspection time to every packet. Benign delay is shown in comment 3 (latency).

## Comment 2: G2–G4 not justified

Each goal now has stated criteria and a test (`security_tests.py`, N = 100 fresh envelopes per case, deployed verify/open code, ML-KEM-768 + ML-DSA-65).

| Goal | Case | Expected | Result |
|---|---|---|---|
| G3 | Valid envelope | accept | 100/100 |
| G3 | Bit flip: AES ciphertext / KEM ciphertext / nonce / signature | reject (signature) | 100/100 each |
| G3 | seq changed / device id changed | reject (signature) | 100/100 each |
| G3 | Signed by an unpinned key | reject | 100/100 |
| G3 | Fields spliced from two envelopes | reject | 100/100 |
| G3 | Device-hop signature presented on the uplink (domain separation) | reject | 100/100 |
| G3 | Exact resend of 100 accepted envelopes | no second accept | 99 replay (409) + 1 duplicate (200, not stored); 0 accepted twice |
| G2 | Encapsulated to the wrong cloud key | decryption fails | 100/100 |
| G2 | Plaintext marker present in the uplink body | 0 | 0/100 |
| G4 | Bit flip: ciphertext / KEM ciphertext | reject | 100/100 each |
| G4 | seq / device id changed | reject | 100/100 each |
| G4 | Device B's key claims to be device A | reject | 100/100 |
| G4 | Sealed to the wrong gateway key | decryption fails | 100/100 |
| G4 | Uplink-domain signature presented on the device hop | reject | 100/100 |
| G4 | Fresh KEM ciphertext and nonce per message | 100 distinct | 100/100 distinct |

- Forged envelopes are rejected before decapsulation: about 0.035 ms per rejection versus 0.058 ms per accept (PC timing). A forgery flood therefore costs the receiver less than valid traffic.
- **Honest gap:** the gateway does not keep per-device sequence state on the device hop. A replayed device envelope is opened and re-encrypted, and only the cloud receiver rejects it. State this, or add a gateway-side sequence check later. Adding the check is a code change only; no new run is needed for the test.
- G2 against a quantum adversary remains an assumption (IND-CCA2 of ML-KEM-768). The tests show only the classical observables: the plaintext is not visible, and a mis-keyed envelope cannot be opened.

## Comment 3: more types of results

### a) Blocking confusion matrix, including unclassified flows (connection level, 3 reps pooled)

| Run | Attack: blocked | Attack: flagged, not blocked | Attack: never flagged | Attack: unclassified | Benign blocked | Benign not blocked |
|---|---|---|---|---|---|---|
| E3 | 1,000 | 254 | 0 | 0 | 0 | 12 |
| E5 | 988 | 276 | 0 | 0 | 0 | 12 |

- Block precision is 1.000 and block recall is 0.797 (E3) and 0.782 (E5).
- At the connection level, every attack connection received at least one attack verdict; no attack connection was missed entirely.
- 8 of 12 benign connections were flagged at least once and none was blocked. That is the case for K = 2.
- The 36 or so `flow_unclassified` events per session are trailing fragments of connections that were already classified.

Figure: `fig_rev_outcomes.png`, one bar per family.

### b) Latency and jitter (benign publish-to-accept, ms, median / P95)

| Run | No attack window | Attack window |
|---|---|---|
| E2 (IDS) | 58.0 / 83.1 | 59.3 / 99.3 |
| E3 (IPS) | 57.7 / 87.3 | 59.0 / 96.3 |
| E4 (IDS) | 57.2 / 88.6 | 58.6 / 104.0 |
| E5 (IPS) | 56.3 / 87.4 | 58.2 / 109.1 |

- Attacks add about 1–2 ms to the median and 10–20 ms to the P95.
- Jitter (mean absolute difference between consecutive delays, per device) is 12–17 ms.
- Stage 1 inspection on benign flows: median 3.3 ms both inside and outside attack windows. Stage 2 re-encryption: 1.36–1.46 ms. Device open: 1.04–1.09 ms. None of these changes under attack.

Figure: `fig_rev_delay_windows.png`.

### c) Load robustness (inspection time vs queue packet rate)

Median inspection time stays between 2.86 and 3.34 ms from fewer than 50 to more than 1,000 packets/s (peak 1,222 packets/s). It does not grow with load in this range.

### d) Time to first detection (IDS runs)

| Families | Median time | Packets at first flag |
|---|---|---|
| SYN flood, vulnerability scan, slow connection, port scan | 9–13 ms | 3–6 |
| Connect floods | 23–34 ms | 9 |
| Publish flood | 260–290 ms | 20 |
| UDP flood, 5 threads | 200 ms | 20 |

### e) Reconnection and blocklist coverage

- After an address's first block, the attacker opened about 410 more attack connections per E3 run. About 80% of them were blocked on their own two verdicts, and about 280 packets from the rest were admitted.
- The blocklist grows to 312–340 entries per session.
- **What-if, address-level block:** in E5 the attacking address 10.82.71.15 also runs the benign publishers. Blocking the whole address at its first block would have cut 636–654 of about 680 benign publishes (about 95%). This is the measured reason for the per-connection block key.

### f) Robustness of τ, γ, K (logged probabilities of E1, E2 and E4, no allow-list; replay matches the deployed verdicts 100% on 41,355 verdicts)

| γ | K | Attack conns blocked (/2,547) | Benign blocked (/48) | Infrastructure blocked (/9) |
|---|---|---|---|---|
| 0 | 1 | 2,547 | 34 | 8 |
| 0 | 2 | 2,081 | 6 | 6 |
| 0.3 | 1 | 2,547 | 25 | 6 |
| **0.3** | **2** | **2,048** | **0** | **0** |
| 0.3 | 3 | 81 | 0 | 0 |
| 0.5 | 2 | 726 | 0 | 0 |

- τ between 0.3 and 0.8 hardly matters.
- Without the client-share rule (γ = 0), the gateway's own subscriber is blocked (infrastructure 6/9) and the benign flag rate is 12.3%. With γ = 0.3 it is 0.39%.
- K = 2 with γ = 0.3 is the only setting with zero benign or infrastructure blocks and about 80% of attack connections blocked. This justifies the deployed configuration and answers the allow-list concern.

Figure: `fig_rev_robustness.png`.

### g) Resources

- The cloud receiver used a median of 0% CPU (mean 0.33%) and 41 MB RSS during the sessions.
- **Not available without new runs:** gateway CPU, RAM, Mosquitto load and NFQUEUE backlog were not logged. State this in the limitations, or collect them in a later campaign.

### h) Cost-efficiency (`experiments/cost_efficiency.py` → `cost_efficiency.json`)

- Stage 1 timed inspection uses 2.4% (E2) and 3.6% (E4) of one core in IDS mode; the busiest second is about 0.2 s.
- Blocking reduces the classifier's own work: 20.8 → 7.0 s per run (E2→E3, −66%) and 17.3 → 5.1 s (E4→E5, −70%).
- Each block costs 16–21 ms of inspection; each 1,000 attack packets kept off the broker costs 83–112 ms.
- Stage 2 stays below 1% of a core.
- Capacity at the median timings is about 325 verdicts/s and about 400 messages/s per core.
- Byte cost: the live payload median is 288 B, and the envelope adds 4,425 B, about 16× the payload.
- The timers cover only the timed code, not whole-process CPU.

### i) Effective blocks and time to block (`block_effect.json`, `fig_time_to_block.png`)

- Only 336 of 1,000 E3 blocks (300 of 988 in E5) dropped a later packet. Every flood, malformed and UDP block did; about 1/3 of five-thread connect-flood blocks did; 5 of 165 serial connect-flood blocks did.
- Serial connect-flood blocks come about 10.5 s after the first packet, from the idle reaper, after the socket has closed.

## Comment 5: justified comparison (classifier choice)

**Setup:** same 32 features, same stratified 70/30 split (seed 42). Training used a 300k-row sample so that every model fits in memory; the full 1.13M rows ran out of memory for Random Forest. Testing used all 484,255 held-out rows. Timings are single-row predictions on the PC (one verdict at a time, as the firewall calls the model), not on the Pi.

| Model | Acc. | Macro-F1 | Attack-vs-benign P / R | 1-row ms (PC) | Size |
|---|---|---|---|---|---|
| LightGBM (deployed type) | 0.714 | 0.693 | 0.999 / 0.999 | 0.045 | 4.4 MB |
| LightGBM, full 1.13M rows | 0.714 | 0.711 | 0.999 / 0.999 | 0.034 | 2.9 MB |
| Random Forest (100 trees, unlimited depth) | 0.729 | 0.772 | 1.000 / 0.999 | 2.76 | **1.9 GB** |
| Extra Trees (100 trees) | 0.741 | 0.784 | 1.000 / 0.999 | 2.81 | **4.4 GB** |
| Random Forest (50 trees, depth 16) | 0.730 | 0.756 | 1.000 / 0.998 | 1.47 | 68 MB |
| Decision Tree (depth 16) | 0.736 | 0.748 | 1.000 / 0.999 | 0.023 | 2.0 MB |
| Decision Tree (unlimited) | 0.723 | 0.737 | 0.999 / 0.999 | 0.025 | 28 MB |
| HistGradientBoosting | 0.710 | 0.644 | 0.998 / 0.999 | 1.89 | 0.8 MB |
| MLP (64-32) | 0.606 | 0.549 | 1.000 / 0.998 | 0.065 | 0.09 MB |

**How to read this honestly:**

- **The decision that matters for blocking is attack vs benign.** On that decision every candidate is at 0.998–1.000 precision and recall. Macro-F1 differences come from confusing attack families with each other (for example, UDP flood 1 vs UDP flood 2), and that does not change a block decision.
- **Unlimited RF and Extra Trees** gain about 8 F1 points but are 1.9 GB and 4.4 GB, which does not fit a 4 GB Pi running Mosquitto. They are also about 60× slower per verdict.
- **A depth-16 decision tree matches or beats LightGBM offline:** macro-F1 0.748 vs 0.693, 2 MB, about 0.02 ms. LightGBM's advantage is smoother class probabilities for the τ rule. However, the robustness sweep (comment 3f) shows τ hardly matters. **The paper should therefore not claim LightGBM is the best model.** Claim instead that tree models within the Pi's memory and latency budget are equivalent for the attack-vs-benign decision, and that LightGBM is one such model. Swapping in the decision tree live would need new runs.

## Comments 4 and 6: writing, title, diagrams, references

These are writing tasks for the supervisor. Suggested new figures from the data above:

- Prevention bar chart
- Connection-outcome bars
- τ/γ/K robustness
- Delay inside vs outside attack windows

Suggested new diagrams, no data needed:

- Testbed diagram (3 Pis, PC, IPs, roles per run E1–E5)
- Enforcement timeline: first packet → verdicts → block → drops
- Message sequence: device seal → gateway open → re-encrypt → HTTPS → verify, decrypt, replay check

---

## New contributions added without new runs (`experiments/novel_extras.py`, `experiments/novel_tests.py`)

| Idea | Code | Result |
|---|---|---|
| Fan-out contamination | `novel_extras.py: fanout` | During attacks, 37–45% of subscriber verdicts are raw attack predictions, versus 0.4–5% outside attacks. This comes from the publish flood (57–61%) and malformed traffic (58–65%). After γ = 0.3, the rate is 0%. |
| Prevention metrics | `novel_extras.py: prevention` | Effective block rate is 0.27 (E3) and 0.24 (E5), against block recall of about 0.79. Time to effective block is 77 ms median and 0.42 s P95, with 6 packets admitted. |
| Two-level enforcement | `shared/admission_context.py`, firewall `FW_ESCALATE_*` (off by default), replay | E3, N = 5: residual 2,754 → 196 packets per run (−93%), with 0 benign refused. E5: protected −18%, unprotected −91%, with 0 benign refused. |
| Admission context (envelope V2) | `benign_pipeline` `GW_CONTEXT_FILE`, `https_server` quarantine, firewall `FW_CONTEXT_FILE` | All tamper, strip, inject and swap cases are rejected (100/100), and V1 is still accepted. Overhead is +50 B. Hostile tags: 0% on benign-only addresses, 53% on the shared address in E5. |
| Exhaustion and replay guard | `benign_pipeline` `GW_DEVICE_REPLAY_GUARD` (on by default) | A forged message costs about 0.66 of a valid open. A replay is fully re-opened without the guard; with the guard it is rejected in 1 µs. |
| Feature-gap table | paper Table `tab:features` | 32 columns used; 11 depend on capture windowing; 2 mix packets of different flows. |
| Batching | `novel_tests.py: batching` | Posted bytes per reading drop from 22× to 3.9× at 8 readings per envelope; the first reading then waits 14 s. |

Still needs live runs: MQTT-aware slow-connection features, a live run of escalation and context, and a benign client that reconnects.
