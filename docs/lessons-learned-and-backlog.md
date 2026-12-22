# Lessons Learned & Technical Backlog — Field Validation (Block 4B)

* **Baseline:** `Kitsune-py v0.6.0-dev` (commit `76507b2`, 60/60 deterministic tests)
* **Campaign Date:** 2026-12-19
* **Scope:** End-to-end passive SPAN validation (`AF_PACKET` + kernel cBPF + `802.1Q` VLAN tagging + Modbus/TCP + 300s soak telemetry)
* **Target Release:** `v0.6.0`

---

## 1. Validated Non-Negotiable Invariants

Before enumerating friction points, the following core invariants passed under real hardware SPAN conditions:

* **Passive Silence (`0 TX`):** `tx_delta: 0`, `nic_tx_delta: 0`, and `passive_silence_ok: true` across every capture run (burst validation of `9,005` frames and 300s soak of `4,686` frames).
* **Zero Capture-Socket Drops:** `kernel_drops: 0` across all `session_summary` records (`effective_fps: 15.84` during sustained soak).
* **Online Post-Grace Detection:** Log-normal threshold ($\tau$) calibrated cleanly in online single-pass mode, triggering real alerts after `FM_grace` / `AD_grace` (`tau: 0.141685`, `max_rmse: 0.479590`, `alerts_flagged: 4,226` in burst; `tau: 0.088037`, `max_rmse: 0.131820`, `alerts_flagged: 32` in soak).
* **Memory Envelope:** Resident set size (RSS) plateaued at `161.41 MiB` (`165,288 KB`), well under the `systemd` guardrail (`MemoryMax=1536M`).

---

## 2. Technical Lessons Learned (Root-Cause Analysis)

### LL-01 — `systemd` Hardening (`AF_NETLINK`) & `ExecStart` CLI Friction
* **Symptom:** Initial `kitsune-sensor.service` overrides failed at startup due to socket family restrictions and argument parsing errors.
* **Root Cause:**
  1. `RestrictAddressFamilies=AF_PACKET` alone blocked netlink interface/socket queries required during sensor initialization (`AF_NETLINK` missing).
  2. Non-existent shorthand flag (`--ndjson`) was attempted instead of `--format ndjson --out <path>`.
  3. Unquoted cBPF expressions containing spaces and parentheses broke `systemd` `ExecStart` tokenization.
* **Resolution:** Updated drop-in to include `RestrictAddressFamilies=AF_PACKET AF_NETLINK`, explicit `--format ndjson --out /var/log/kitsune/alerts.ndjson`, and quoted `--bpf "(tcp port 502) or (vlan and tcp port 502)"`.
* **Operational Rule:** The canonical unit file (`deploy/kitsune-sensor.service`) and field runbook must ship with `AF_NETLINK` enabled and quoted `--bpf` examples by default.

### LL-02 — Hypervisor Physical NIC Link Up vs. vSwitch Binding
* **Symptom:** Passive NIC (`ens192`) remained silent (`RX` stagnant) despite the SPAN switch reporting physical link UP (`1000 Mbps`) and the guest port group configured with VLAN `4095` (VGT) and Promiscuous Mode `Accept`.
* **Root Cause:** On ESXi, the physical uplink (`vmnic1`) had carrier UP at layer 1 but was not explicitly bound as an active uplink on `vSwitch1`.
* **Resolution:** Bound `vmnic1` to `vSwitch1`; traffic immediately flowed (`ens192` RX jumped from `2` to `157` frames with `0 TX`).
* **Operational Rule:** Pre-flight SPAN checklists must verify **logical vSwitch uplink binding**, never just physical link LED/speed status.

### LL-03 — L2 Control-Plane Traffic (`STP`) Contaminating Unfiltered SPAN Baselines
* **Symptom:** During extended burst validation (`9,005` frames), post-grace high-severity alerts (`severity: 9`, `SNR ~ 3.04–3.06`) fired on IEEE 802.1D Spanning Tree multicast frames (`dst_mac: 01:80:c2:00:00:00`).
* **Root Cause:** Hardware SPAN ports mirror switch control-plane/L2 frames alongside OT traffic. If the sensor runs without a scoped cBPF filter (or during mixed capture), periodic L2 control frames enter `AfterImage`, shifting `mu_log` / `sigma_log` and generating noisy alerts unrelated to Modbus/TCP.
* **Resolution:** Confirmed kernel cBPF scoping with `(tcp port 502) or (vlan and tcp port 502)` isolates industrial traffic cleanly, including `802.1Q`-tagged trunks.
* **Operational Rule:** Production OT deployments on SPAN/TAP interfaces must always pair `kitsune live` with an explicit kernel `--bpf` filter (accounting for `vlan and ...` on trunk ports) to prevent L2 control-plane noise from distorting the online baseline.

### LL-04 — Divergence Between `kernel_drops` and `nic_rx_dropped`
* **Symptom:** During the 300s soak test, `session_summary` reported `kernel_drops: 0` (`4,686` frames ingested out of `4,687` kernel packets), while `soak_telemetry.py` recorded `nic_rx_dropped_delta: 2` (`134` cumulative on `ens192`).
* **Root Cause:** `kernel_drops` measures packet loss in the `AF_PACKET` capture socket ring buffer (`TPACKET_V3`/socket stats), whereas `rx_dropped` in `/sys/class/net/<iface>/statistics/` reflects drops at the virtual NIC/hypervisor boundary (e.g., `e1000e` emulation, `802.1Q` trunk frames, or ring exhaustion before socket delivery).
* **Resolution:** Documented as a non-blocking virtual-edge observation rather than a Kitsune engine bottleneck.
* **Operational Rule:** Forensic reports and NIS2/IEC 62443 audit trails must report both metrics separately (`kernel_drops` for engine health; `nic_rx_dropped` for hypervisor/NIC edge health).

### LL-05 — `soak_telemetry.py` Warm-Up Slope Distortion & Summary Persistence
* **Symptom:**
  1. `soak_summary` calculated `rss_slope_kb_per_hour: 532744.5`, which naively looks like a massive memory leak.
  2. The 20 periodic samples were written to `soak_4b.ndjson` (up to `285.13s`), while the final `soak_summary` JSON (`300.14s`) printed to `stdout` without being persisted to the `--out` NDJSON file.
* **Root Cause:**
  1. Linear regression across the entire 300s window included the cold-start warm-up jump (`12.76 MiB` $\rightarrow$ `161.41 MiB` as Python, NumPy, Scapy, and KitNET structures allocated). Between `255s` and `285s`, RSS was completely flat (`165,288 KB`).
  2. `soak_telemetry.py` emitted `soak_summary` to `stdout` only instead of appending it as the closing NDJSON record.
* **Resolution:** Recorded the warm-up plateau (`~161.4 MiB`) manually in the Block 4B audit record and queued collector improvements in the backlog.
* **Operational Rule:** Never evaluate memory-leak slope on a cold-start window; discard initial warm-up samples and always persist `soak_summary` inside the NDJSON artifact for SHA-256 chain of custody.

---

## 3. Prioritized Engineering Backlog

| ID | Priority | Status | Component | Actionable Change | Definition of Done (DoD) |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`BK-4B-01`** | **P0** | Closed (`v0.6.0`) | `deploy/kitsune-sensor.service` | Add `AF_NETLINK` to `RestrictAddressFamilies`, standardize `--format ndjson --out`, and provide a quoted `--bpf` example for `802.1Q` + Modbus/TCP. | Service starts cleanly on Debian 13 with `systemctl start` and passes `systemd-analyze verify`. |
| **`BK-4B-02`** | **P0** | Closed (`v0.6.0`) | `docs/DOC-OPS-KITSUNE-FIELD-01.md` | Add field troubleshooting notes: ESXi `vmnic` vSwitch binding check, L2/STP SPAN noise filtering, and `kernel_drops` vs. `nic_rx_dropped` interpretation. | Runbook updated and cross-referenced from `README.md` and `CHANGELOG.md`. |
| **`BK-4B-03`** | **P1** | Closed (`v0.6.0`) | `scripts/soak_telemetry.py` | Append `soak_summary` as the final JSON line in `--out` NDJSON (in addition to `stdout`) so the artifact is self-contained under `SHA256SUMS`. | Unit/smoke test confirms `tail -n 1 <out>.ndjson` contains `"record_type": "soak_summary"`. |
| **`BK-4B-04`** | **P1** | Closed (`v0.6.0`) | `scripts/soak_telemetry.py` | Add `--warmup-sec` (default `60` or `120`) to compute `steady_state_rss_slope_kb_per_hour` separately from cold-start allocation. | Summary reports both `peak_hwm_mb` and steady-state slope without false-positive leak alarms. |
| **`BK-4B-05`** | **P2** | Closed (`v0.6.0`) | `src/kitsune/cli.py` | Ensure `kitsune live --help` explicitly shows quoted `--bpf` examples (`"(tcp port 502) or (vlan and tcp port 502)"`) and clarifies `--format` / `--out` usage. | `kitsune live --help` verified in local + CI (Linux & Windows `cp1252`, `NO_COLOR=1`). |
| **`BK-4B-06`** | **P2** | Closed (`main`) | `src/kitsune/features/live.py`, `siem.py`, `cli.py` | Expose `nic_rx_dropped_delta` from sysfs in `session_summary` (`NDJSON` + `CEF cs4`, severity `3`) and warn in CLI when `nic_rx_dropped_delta > 0` with `kernel_drops == 0`. | Portable unit + CLI tests with mocked sysfs counters (`69/69` green); zero new dependencies. |

---

## 4. Deferred Validation (Next Hardware Campaign)

The following hardware tests are **parked indefinitely** while physical rack hardware remains in cold storage and active development focuses on Session 5 (`kitsune sanitize` and unattended *PCAP-as-a-Service* in GCP `europe-southwest1`). They will only be resumed if a 24/7 continuous appliance pilot requires extended hardware qualification:

1. **Extended Soak Test (1–2 hours):** Run `soak_telemetry.py` with `--duration 3600` (or `7200`) once `BK-4B-03` and `BK-4B-04` are implemented to mathematically confirm zero steady-state RSS drift beyond the `~161.4 MiB` plateau.
2. **Negative cBPF Verification:** Inject non-matching traffic (ICMP / UDP / non-502 TCP) over `eth0` while `--bpf "(tcp port 502) or (vlan and tcp port 502)"` is active to verify `frames_ingested == 0` despite `ens192` RX incrementing.
3. **High-Rate Burst Stress:** Benchmark `effective_fps` ceiling and `nic_rx_dropped` behavior under elevated PPS (`100–500 fps`) and compare `e1000e` vs. `vmxnet3` virtual NIC drivers on ESXi.