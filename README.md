# Kitsune NIDS (v0.4.0)
### Unsupervised Online Network Intrusion Detection via Ensembles of Autoencoders

[![Kitsune NIDS Core CI](https://github.com/kitsune-research/Kitsune-py/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kitsune-research/Kitsune-py/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)
[![NumPy 2.x](https://img.shields.io/badge/NumPy-2.x%20Ready-013243.svg?logo=numpy&logoColor=white)](https://numpy.org/)
[![Paper: NDSS 2018](https://img.shields.io/badge/Paper-NDSS%202018-red.svg)](https://doi.org/10.14722/ndss.2018.23204)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

*Plug-and-play network anomaly detector executing incremental feature extraction in `O(1)` and ensemble inference bounded by `O(k^2)`.*

---

A modern, reproducible, and production-ready Python 3 implementation of **Kitsune**, an unsupervised online Network Intrusion Detection System (NIDS) powered by an ensemble of autoencoders (KitNET).

Based on the foundational research paper:

> Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, *"Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection"*, **Network and Distributed System Security Symposium (NDSS 2018)**.  
> https://dx.doi.org/10.14722/ndss.2018.23204

---

## Purpose & Positioning

Kitsune is designed for resource-constrained network edge devices (e.g., IoT gateways, industrial SCADA perimeters, embedded routers) requiring real-time, online anomaly detection without external GPU offloading or manual label curation.

This modernized repository addresses structural limitations of the legacy academic release:
* **Canonical `src-layout` Package Architecture:** Cleanly decoupled modular hierarchy under `src/kitsune/` (`__main__.py`, `cli.py`, `engine.py`, `metrics.py`, `threshold.py`, `features/`, `model/`), exposing `from kitsune import Kitsune` as an installable core library ready for service wrappers.
* **Deterministic Dependency Resolution (`uv.lock`):** Reproducible cross-platform dependency graph managed with **Astral `uv`** (PEP 621 / PEP 735) and pinned runtime (`.python-version` on `3.12`), eliminating dependency drift across Linux and Windows.
* **Zero-Friction CLI & Module Entrypoints:** Native subcommands powered by Typer and Rich (`kitsune` and `python -m kitsune`) for continuous streaming execution (`kitsune run`), visual demonstrations (`kitsune demo`), and automated forensic evaluation (`kitsune eval`).
* **Defensive Numerical Normalization:** Hardened `src/kitsune/model/da.py` against gradient saturation on unobserved packet bursts via bounded clipping (`clip(x, -1.0, 2.0)`), eliminating catastrophic RMSE explosions (reducing peak baseline residue from 681.91 down to 0.9595).
* **State-Exhaustion DoS Resilience (NDSS Sec. VI):** Amortized `O(1)` pruning within `src/kitsune/features/afterimage.py` (`incStatDB`) to purge stale flow states (`w_i < epsilon`), bounding memory footprint under spoofed IP floods.
* **Analytical Dynamic Thresholding:** Parametric baseline fitting (`3-sigma` and log-normal `tau = exp(mu_log + alpha * sigma_log)` in `src/kitsune/threshold.py`) replacing brittle empirical maximums, neutralizing SGD initial convergence artifacts.
* **NDSS 2018 Forensic Metrics Engine:** Built-in evaluation module (`src/kitsune/metrics.py` and `scripts/cross_benchmark_eval.py`) providing ROC AUC, Equal Error Rate (EER), and True Positive Rate (TPR) / False Negative Rate (FNR) constrained at ultra-low False Positive Rates (`FPR <= 0.001`) strictly in execution mode (`--skip-grace`).

---

## Architectural Blueprint

Kitsune processes unlabelled packet streams in constant time and memory `O(1)` through four sequential stages:

1. **Feature Extractor (`src/kitsune/features/`):** 100 continuous 1D/2D statistics across 5 damped windows (`lambda`: 100ms to 1min). Damped decay factor: `d_lambda(t) = 2^(-lambda * dt)`. `O(1)` state-pruning for memory exhaustion defense (NDSS Sec. VI).
2. **Feature Mapper (`src/kitsune/model/corclust.py`):** Incremental correlation distance clustering: `D_ij = 1 - (C_ij / sqrt(c_rs^(i) * c_rs^(j)))`. Dendrogram partitioned to bound sub-autoencoder size to `max_ae` (`m <= 10`).
3. **Ensemble Layer (`src/kitsune/model/kitnet.py` L1):** `k` independent 3-layer autoencoders (compression ratio `beta = 0.75`). 1-pass online SGD training (`max_iter = 1`) over benign traffic. Min-max normalization defensively saturated in `[-1.0, 2.0]`.
4. **Output Layer (`KitNET` L2) & Forensic Thresholding:** Single integrator autoencoder scoring non-linear relationships across subspace RMSEs. Analytical dynamic threshold calibration over benign execution floor.

### Repository Layout

```text
Kitsune-py/
├── src/kitsune/
│   ├── __init__.py            # Public package interface (Kitsune, __version__)
│   ├── __main__.py            # Module execution entrypoint (python -m kitsune)
│   ├── cli.py                 # Unified CLI entrypoint (kitsune demo, run, eval)
│   ├── engine.py              # Core streaming orchestrator
│   ├── metrics.py             # NDSS 2018 forensic metrics (AUC, EER, TPR@FPR)
│   ├── threshold.py           # Log-normal & 3-sigma baseline boundary calibration
│   ├── features/
│   │   ├── afterimage.py      # Damped incremental statistics & O(1) state pruning
│   │   ├── extractor.py       # Packet parser & R^100 feature vector builder
│   │   └── netstat.py         # MAC/IP/Socket channel state tracker
│   └── model/
│       ├── corclust.py        # Incremental Pearson correlation clustering (m <= 10)
│       ├── da.py              # 3-layer denoising autoencoder with bounded clipping
│       ├── kitnet.py          # Two-layer O(k^2) online autoencoder ensemble
│       └── utils.py           # Numerical activations & helper routines
├── tests/                     # Deterministic unit & invariant test suite
├── scripts/                   # Cross-engine benchmarks, verify_span.sh & prep_injector.sh
├── docs/                      # Architecture memos, GRD/EQF-7 corpus & SPAN validation
├── pyproject.toml             # PEP 621 / PEP 735 build & dependency specification
└── uv.lock                    # Cross-platform deterministic dependency lockfile
```

### Architectural Note: Feature Space Dimensionality (115 vs. 100)

Engineers comparing this implementation against the foundational NDSS 2018 paper may notice a deliberate divergence in feature dimensionality:
* **The Theoretical Formulation (`R^115`):** The paper (Table II) defines 115 features by extracting 23 statistical metrics across 5 damped time windows.
* **The Implementation Reality (`R^100`):** This production repository operates strictly in a 100-dimensional continuous space (20 metrics x 5 windows).
* **The Rationale:** The 15 omitted features correspond to channel jitter (inter-packet delay) statistics. Bypassing them in the continuous streaming loop avoids redundant timestamp diffing and optimizes packet ingestion throughput while preserving full anomaly detection fidelity.

---

## Documentation & Architecture Guides

### Canonical Release Specifications (v0.4.0 Engineering Baseline)
* [Technical Memorandum: Engine Architecture v0.4.0 (docs/TECH_MEMO_v0.4.0_ARCHITECTURE.md)](docs/TECH_MEMO_v0.4.0_ARCHITECTURE.md): Canonical memorandum formalizing AfterImage `O(1)` damped moments, `R^100` topology, KitNET agglomerative clustering (`m <= 10`), `O(k^2)` asymptotic complexity proof, and state-exhaustion pruning.
* [Memorando Técnico: Arquitectura del Motor v0.4.0 (docs/TECH_MEMO_v0.4.0_ARCHITECTURE_ES.md)](docs/TECH_MEMO_v0.4.0_ARCHITECTURE_ES.md): Especificación canónica en español con deducciones matemáticas íntegras y mecanismos de defensa frente a saturación de estado.

### Core Engineering Specifications (Corpus Técnico GRD / EQF 7)
* [`PED-01`: Manual Pedagógico Interno y Guía de Taller](docs/DOC-GRD-KITSUNE-PED-01.md): Deconstrucción de física de colas en el Edge, modelos mecánicos de AfterImage (`O(1)`) y KitNET (`O(k^2)`), calibración analítica y banco de evaluación para Blue Teams y SOC.
* [`ARCH-02`: Especificación Formal de Arquitectura y Diseño](docs/DOC-GRD-KITSUNE-ARCH-02.md): Formulación matemática de tuplas estadísticas continuas, decaimiento exponencial `d_lambda(t) = 2^(-lambda * dt)`, clustering incremental corClust y reducción cuadrática.
* [`BENCH-03`: Evaluación Empírica y Confrontación Arquitectónica (Kitsune vs. Suricata)](docs/DOC-GRD-KITSUNE-BENCH-03.md): Validación empírica sobre las 764.137 tramas de Mirai Botnet en bus virtual L2 frente a Suricata 8.0.8 (53.495 reglas ET Open), matriz de confusión y huella de memoria RSS.
* [`PROD-04`: Guía de Despliegue en Producción y Gobernanza BCP](docs/DOC-GRD-KITSUNE-PROD-04.md): Patrones de ingesta pasiva fuera de banda (SPAN, TAP físico y VPC Mirroring), integración SIEM en formato CEF/JSON, mitigación de baseline poisoning y plantillas de servicio.
* [`SPAN-05`: Certificación Física en Banco Hardware SPAN de 3 Nodos](docs/physical_span_testbed.md): Validación sobre FortiGate 30E (`sw0`), silencio pasivo (`0 TX`), fidelidad 1:1 Mirai (`r = 0.7175`) y scripts [`scripts/verify_span.sh`](scripts/verify_span.sh) y [`scripts/prep_injector.sh`](scripts/prep_injector.sh).
- **[Validación Live SPAN (`kitsune live`) y Benchmark OT/SCADA Modbus/TCP](docs/live_span_ot_benchmark.md)** — Ingesta pasiva `AF_PACKET` (`0 drops`, `0 TX`), detección Modbus/TCP intrusa (`AUC = 1.0000`) y prueba de frontera sigilosa con suplantación HMI (`AUC = 0.9975`).

---

## Quickstart & Installation

### Recommended: Deterministic Setup with Astral `uv`

Clone the repository and synchronize the locked environment (`uv.lock`) in seconds:

```bash
git clone https://github.com/kitsune-research/Kitsune-py.git
cd Kitsune-py

# Synchronize exact locked dependencies and install kitsune-nids in editable mode
uv sync --locked

# Verify test suite and CLI / module entrypoints
uv run pytest -v tests/
uv run kitsune --help
uv run python -m kitsune --help
```

*(Active development mirror: `https://github.com/paradiselord-dev/Kitsune-py.git`)*

### Alternative: Standard `pip` Editable Install

If you prefer managing your own virtual environment manually:

```bash
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Linux / macOS
source .venv/bin/activate

pip install --upgrade pip
pip install -e .
```

---

## Command Line Interface (CLI)

The unified CLI (`kitsune.cli:main`, also invocable via `python -m kitsune`) provides dedicated subcommands for production analysis, demos, and benchmark evaluation:

### 1. Interactive Demonstration (`kitsune demo`)
Executes an end-to-end unsupervised pipeline over the canonical Mirai botnet evaluation capture, fits the decision boundary, and renders an anomaly score plot:

```bash
uv run kitsune demo --limit 25000 --plot --plot-path docs/demo_plot.png
```

### 2. High-Throughput Stream Processing (`kitsune run`)
Ingests arbitrary network traces (PCAP, PCAPNG, or TSV) in continuous streaming mode with bounded `O(1)` memory:

```bash
uv run kitsune run -i traffic.pcap -o scores.csv -f csv --fm-grace 2000 --ad-grace 5000 -m 10
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-i, --input` | `Path` | *Required* | Path to input `.pcap`, `.pcapng`, or `.tsv` trace |
| `-o, --out` | `Path` | `output_scores.csv` | Destination path for the exported anomaly score trajectory |
| `-f, --format` | `str` | `csv` | Serialization format: `csv` or `ndjson` |
| `-n, --limit` | `int` | `0` | Maximum packets to process (use `0` for uncapped stream) |
| `--fm-grace` | `int` | `2000` | Packet budget for online feature mapping (`corClust`) |
| `--ad-grace` | `int` | `5000` | Packet budget for baseline autoencoder training (`KitNET` SGD) |
| `-m, --max-ae` | `int` | `10` | Maximum input dimension bound (`m <= 10`) per autoencoder |

### 3. Forensic Evaluation & Benchmarking (`kitsune eval`)
Audits raw anomaly scores against ground truth labels following the experimental design of NDSS 2018 (Section V-C & Figure 9). The `--skip-grace` flag ensures that metrics reflect purely the steady-state execution mode (`exec-mode`), excluding the initial training transient:

```bash
uv run kitsune eval -s scores.csv -l labels.csv -g 2000 -j docs/forensic_report_canonical.json
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-s, --scores` | `Path` | *Required* | Path to anomaly scores file (CSV with `rmse` column or raw values) |
| `-l, --labels` | `Path` | *Required* | Path to ground truth binary labels file (`0` benign, `1` anomaly) |
| `-g, --skip-grace` | `int` | `2000` | Packets to exclude from evaluation (`FM_grace` + `AD_grace`) |
| `-j, --json` | `Path` | `None` | Optional destination path to export structured JSON metrics |

---

## Empirical Benchmarks: Mirai Botnet Detection (NDSS 2018 Sec. V)

Evaluated against the canonical **Mirai Botnet** IoT dataset (`764,137` L2–L4 frames, `118.9` minutes duration) captured on a live multi-device IoT surveillance network.

### 1. Full-Trace Head-to-Head Confrontation: Kitsune NIDS vs. Suricata 8.0.8 (`764,137` Frames)

Executed over an isolated Layer-2 virtual bus (`veth-inj` <-> `veth-nids` at `5,000 pps`, hardware offloading disabled) comparing unsupervised online learning (`k = 16` autoencoders, `m <= 10`, `R^100`) against **Suricata 8.0.8** loaded with `53,495` active **Emerging Threats Open** rules (`AF_PACKET`). Full forensic report: [`docs/DOC-GRD-KITSUNE-BENCH-03.md`](docs/DOC-GRD-KITSUNE-BENCH-03.md).

| Engine / Operating Point | Paradigm & Knowledge Base | TPR (Detection) | FPR (False Alarms) | Resident Memory (RSS) |
| :--- | :--- | :---: | :---: | :---: |
| **Kitsune NIDS (`tau_0.001 = 0.302031`)** | Unsupervised online (`20k` benign grace, `max_iter=1`) | **88.22%** (`566,520` TP) | **0.10%** (`102` FP) | **~85 MB** |
| **Kitsune NIDS (`tau_3sigma = 0.114134`)** | Unsupervised online (`3-sigma` statistical cutoff) | **88.45%** (`567,987` TP) | **2.05%** (`2,096` FP) | **~85 MB** |
| **Suricata 8.0.8 IDS (`AF_PACKET`)** | Signature-based (`53,495` ET Open rules) | **0.00%** (`0` Mirai hits)* | `4,533` decoder alerts | **475.26 MB** (`486,668 KB`) |

*\*Suricata decoded `762,701` / `764,137` frames (`0.19%` kernel drops) and emitted `4,533` generic L2/L4 decoder alerts (`4,380` `Ethertype unknown`, `148` `UDPv4 invalid checksum`, `5` `STREAM 3way handshake`), triggering **zero** Mirai-specific malware or Telnet brute-force signatures.*

Reproduce the full-trace trajectory and cross-engine correlation audit locally:

```bash
uv run kitsune run --input mirai.pcap.tsv --limit 0 --out docs/mirai_full_scores.csv
uv run python scripts/cross_benchmark_eval.py
```

### 2. Isolated Infected-Host Sub-Trace Audit (`exec-mode` Window)

| Benchmark Metric | NDSS 2018 Criterion | Empirical Result |
| :--- | :--- | :--- |
| **Total Packets Evaluated** | Stream Length (`exec-mode`) | 118,000 |
| **Class Distribution** | Positives / Negatives | 10,555 (1) / 107,445 (0) |
| **Area Under Curve (AUC)** | Overall Ranking Quality (Higher is better) | **0.8614** |
| **Equal Error Rate (EER)** | Equilibrium where FPR == FNR (Lower is better) | **0.2067** (at `tau = 0.3040`) |
| **Operating Threshold** | Calibrated at `FPR <= 0.001` | `tau = 0.5113` |
| **Streaming Throughput** | Single Logical Core (Windows 11 / Py 3.11) | **885.9 pkts/s** (25,000 pkts in 28.22s) |

> **Forensic Audit Trace:** The machine-readable evaluation report is tracked in [`docs/forensic_report_canonical.json`](docs/forensic_report_canonical.json).

### 3. Full-Trace Streaming Validation on `LAB-LNX-02` (`mirai.pcap.tsv`, `764,136` Packets)

Executed end-to-end in continuous streaming mode (`FM_grace = 2,000`, `AD_grace = 5,000`, `m <= 10` yielding `k = 14` sub-autoencoders, `290.2 pkt/s` sustained throughput):
* **Bounded Peak Residue:** `Max RMSE = 0.7904` | `Median exec-mode RMSE = 0.6521`.
* **Analytical Thresholds (calibrated over benign `exec-mode` window `7,000..85,381`):** `tau_lognorm = 0.271600` (`567,415` alerts / `74.94%`) and `tau_3sigma = 0.152767` (`569,470` alerts / `75.21%`).

![Kitsune NIDS Full Mirai RMSE Trajectory](docs/mirai_full_rmse.png)

### Forensic Phase Analysis & Kinematics
* **Temporal Transition Boundary (`t = 52.00 min`):** Conforme a la Tabla III de NDSS 2018, los primeros 52 minutos constituyen el tráfico benigno de reposo de los 9 dispositivos IoT. Dicho instante temporal se cruza de manera determinista en el **paquete 85.381**.
* **Aislamiento de la Máquina Infectada (`192.168.2.108`):** Durante el ataque activo, los 8 dispositivos restantes mantienen comunicaciones legítimas concurrentes. Al aislar los flujos de la cámara infectada, el AUC escala de forma rigurosa al **0.8614**, con un equilibrio EER óptimo en `tau = 0.3040`.
* **Alineación con la Figura 9 de NDSS 2018:** Con `m = 10`, Kitsune reporta en el paper una tasa `TPR @ FPR=0 = 9.4 x 10^-5` sobre la captura de Mirai. En una ventana acotada de 10.555 paquetes de escaneo temprano, dicha probabilidad representa menos de 1 detección, coincidiendo con el 0.00% empírico observado al fijar falsa alarma cero absoluto.

### 4. Hardware Port Mirroring (SPAN) 3-Node Physical Validation (`0 TX`)

Validated over a physical 3-node out-of-band testbed (`LAB-ATK-01` -> **FortiGate 30E `sw0`** `lan2 -> lan4` -> `LAB-LNX-02` `enp3s0`). Full report: [`docs/physical_span_testbed.md`](docs/physical_span_testbed.md).

| Physical Audit & Fidelity Metric | Empirical Result | Operational Significance |
| :--- | :---: | :--- |
| **Passive L2 Silence (`TX delta` on `enp3s0`)** | **`0 packets`** | Zero network footprint (`PROMISC=ON`, no IP stack) |
| **Kernel Ring Buffer Integrity** | **`0 packets dropped`** | Lossless capture across 60,114 stress & 30,156 Mirai frames |
| **Deterministic SYN Flood Separation** | **`+119.1%` mean RMSE** | Benign floor `0.1633` (`0.00%` FP at `tau_3sigma = 0.8126`) -> `0.3579` |
| **1:1 Temporal Fidelity vs. Offline Mirai (`15k` RX)** | **`r = 0.7175` (`MAE = 0.1486`)** | Reproduces offline anomaly trajectory across physical ASIC |

![Physical SPAN Testbed Validation](docs/physical_span_validation.png)

---

## Testing & CI Pipeline

The automated test suite covers incremental statistics, correlation clustering, stochastic autoencoder training, log-normal calibration, memory pruning, and forensic metrics:

```bash
uv run pytest tests/ -v --tb=short --cov=kitsune --cov-report=term-missing
```

Physical SPAN hardware audit scripts: [`scripts/verify_span.sh`](scripts/verify_span.sh) (sensor L2 verification) and [`scripts/prep_injector.sh`](scripts/prep_injector.sh) (isolated replay node setup).

All pull requests and commits to `main` must pass the multi-platform matrix CI workflow (`.github/workflows/ci.yml`), powered by `astral-sh/setup-uv@v5`, `uv sync --locked`, and automated CLI/module entrypoint verification (`kitsune --help` and `python -m kitsune --help`):
* **Operating Systems:** Ubuntu 24.04, Windows Latest.
* **Python Runtimes:** 3.10, 3.11, 3.12.

---

## References

* Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, *"Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection"*, in **Proceedings of the Network and Distributed System Security Symposium (NDSS 2018)**, San Diego, CA, USA.
* NDSS 2018 Paper: https://dx.doi.org/10.14722/ndss.2018.23204

---

## Contact & Research Inquiries

This project is maintained under the **Kitsune Research Group** umbrella. For academic inquiries, architectural discussions, or enterprise deployments, please use the official channels:

* **Bug Reports & Code Architecture:** Open a formal [GitHub Issue](https://github.com/kitsune-research/Kitsune-py/issues).
* **Feature Requests & Q&A:** Utilize the [GitHub Discussions](https://github.com/kitsune-research/Kitsune-py/discussions) board.
* **Professional Network:** Connect with the maintainer on [LinkedIn](https://linkedin.com/in/davidsorianosanchez76a2461b7).

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
