# Acta de Validación de Campo — Bloque 4B (SPAN Pasivo + Soak Test)

* **Proyecto / Línea base:** `Kitsune-py` (`v0.6.0-dev`, commit `76507b2`, 60/60 tests deterministas)
* **Fecha de ejecución:** 2026-12-19
* **Estación de control y custodia:** `LAB-LNX-02`
* **Sonda auditada:** `LAB-KITSUNE-01` (Debian 13 mínimo, interfaz pasiva `ens192`, `kitsune-sensor.service` con `CAP_NET_RAW`)
* **Topología lógica validada:** Inyector determinista (`gro`/`gso`/`tso` `off`) $\rightarrow$ Switch SPAN por hardware (solo RX) $\rightarrow$ Hipervisor ESXi (`vSwitch1` / `PG-SPAN-OT`, `VLAN 4095` VGT, Promiscuous `Accept`) $\rightarrow$ Sonda pasiva `ens192` (`0 TX`, cBPF en kernel `"(tcp port 502) or (vlan and tcp port 502)"`)

---

## 1. Matriz de Resultados Certificados

| Hito / Prueba | Métricas verificadas | Silencio pasivo | Drops socket | Estado |
| :--- | :--- | :---: | :---: | :---: |
| **Enlace SPAN físico/virtual** | Enlace de uplink físico asignado a `vSwitch1`; incremento RX en `ens192` (`2 -> 157`) | `0 TX` | N/A | **Aprobado** |
| **Batería 1 (Modbus `FC 0x06`)** | `rx_packets: 237`, `frames_ingested: 244` | `tx_delta: 0` | `kernel_drops: 0` | **Aprobado** |
| **Filtrado cBPF + `802.1Q`** | `ExecStart` endurecido (`AF_NETLINK`, `--format ndjson --out`, `--bpf` entrecomillado); `135` pkts, pico `122.4 MiB` | `tx_delta: 0` | `kernel_drops: 0` | **Aprobado** |
| **Detección real post-gracia** | `frames_ingested: 9,005`, `tau: 0.141685`, `max_rmse: 0.479590`, `alerts_flagged: 4,226` | `tx_delta: 0` (`passive_silence_ok: true`) | `kernel_drops: 0` | **Aprobado** |
| **Soak Test 300 s (`soak_telemetry.py`)** | `20` muestras, `frames_ingested: 4,686` (`kernel_pkts: 4,687`), `effective_fps: 15.84`, `tau: 0.088037`, `max_rmse: 0.131820`, `alerts_flagged: 32`, RSS estable `161.41 MiB` (`165,288 KB`) | `tx_delta: 0` / `nic_tx_delta: 0` (`passive_silence_ok: true`) | `kernel_drops: 0` | **Aprobado con notas** |

---

## 2. Custodia Criptográfica de Evidencias (SHA-256)

Los artefactos crudos permanecen bajo custodia local fuera del repositorio público (`~/evidencias_4b/` en `LAB-LNX-02`) para evitar exposición de identificadores de red del laboratorio. Su integridad queda sellada mediante los siguientes resúmenes verificados con `sha256sum -c SHA256SUMS` (`OK`):

| Artefacto | Tamaño / Líneas | SHA-256 |
| :--- | :---: | :--- |
| `alerts.ndjson` | `22 KB` / `33` líneas | `799f72a3b7868c63ec5b9b3d4a3576ed35ffa2ea7b8b1379f18248c41d0908b4` |
| `soak_4b.ndjson` | `5.8 KB` / `20` líneas | `dd28606dabac1a45a369d269042fcb3f0d40750555e58162ced8ce7525f764a8` |

---

## 3. Observaciones de Borde y Notas de Auditoría (NIS2 / IEC 62443)

1. **Conformidad de no intrusión (silencio pasivo):** Todas las sesiones cerraron con `tx_delta: 0`, `nic_tx_delta: 0` y `passive_silence_ok: true`, acreditando visibilidad estrictamente pasiva sin inyección de tramas hacia el plano OT.
2. **Descartes de NIC virtual frente a socket de captura:** Se registró `nic_rx_dropped_delta: 2` (`134` acumulados en `ens192`) frente a `kernel_drops: 0` en el anillo `AF_PACKET`. Se documenta como fenómeno de borde en el hipervisor/NIC virtual (`e1000e` / `802.1Q` sobre ESXi 6.0), no atribuible al motor `AfterImage` / `KitNET`.
3. **Meseta de memoria (*warm-up*) y persistencia de resumen:** El proceso se estabilizó en `165,288 KB` (`~161.4 MiB`, muy por debajo de `MemoryMax=1536M`) sin crecimiento entre los segundos `255` y `285`. La pendiente OLS reportada en consola (`soak_summary` a `300.14 s`) refleja la asignación inicial en frío (`12.76 MiB -> 161.41 MiB`). El registro `soak_summary` se emitió a `stdout` (la última muestra persistida en `soak_4b.ndjson` corresponde a `285.13 s`); su persistencia directa en NDJSON y el parámetro `--warmup-sec` quedan registrados en `docs/lessons-learned-and-backlog.md` (`BK-4B-03`, `BK-4B-04`).
4. **Control de ruido L2 en SPAN:** El filtrado en kernel con `--bpf "(tcp port 502) or (vlan and tcp port 502)"` resulta obligatorio en puertos espejo con tráfico de control L2 (p. ej. STP multicast) para evitar contaminación de la línea base log-normal ($\mu_{\log}, \sigma_{\log}$).