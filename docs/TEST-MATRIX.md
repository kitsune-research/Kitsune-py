# Kitsune-py — Deterministic Test Matrix

- **Baseline commit:** `10c92eb` (`main` post-PR #4, PR #5, PR #6)
- **Total collected cases:** **91** deterministic tests across **21** test modules (`uv run pytest tests/ -q`)
- **CI matrix:** `6/6` jobs — Python `3.10`, `3.11`, `3.12` on `ubuntu-24.04` and `windows-latest` (`NO_COLOR=1`, `TERM=dumb`)
- **Execution invariant:** Zero external network traffic, zero live root privileges required, deterministic under `uv sync --locked`.

---

## Summary by Domain

| Domain | Modules | Collected Cases | Primary Guarantee |
| :--- | :---: | :---: | :--- |
| 1. NDSS 2018 Mathematical Core & Memory Bounds | 5 | 13 | $\mathbb{R}^{100}$ AfterImage decay, `corClust` $m \le 10$, KitNET online SGD & $\mathcal{O}(1)$ pruning |
| 2. Offline Extractor (`extractor.py` / `engine.py`) | 3 | 10 | Sub-µs `Decimal` relative epoch invariance, lazy Scapy backend loading & safe `tshark` stdin streaming |
| 3. Live Passive Capture (`AF_PACKET`) & Kernel cBPF | 3 | 15 | Zero-TX passive telemetry, `802.1Q`/L2 parsing, `SO_ATTACH_FILTER` before `bind()` |
| 4. Thresholding, ROC Metrics, SIEM & Soak Telemetry | 5 | 27 | Log-normal $\tau$, `--min-sigma-log` floor, `NDJSON v1.0`/`CEF:0`, steady-state RSS slope |
| 5. OT PCAP/PCAPNG Sanitizer (`SPEC-SANITIZE-01`) | 2 | 12 | DoD 1–7 (RFC 6598/LAA, Modbus 502, leak fail-closed, RMSE invariance, PCAPNG stripping) |
| 6. CLI Contracts & Windows/Linux Portability | 3 | 14 | `kitsune run`/`eval`/`live` flags, `cp1252` console safety & dual entrypoints |
| **Total** | **21** | **91** | **Full offline + live + compliance regression coverage** |

---

## 1. NDSS 2018 Mathematical Core & Memory Bounds (13 cases)

### `tests/test_afterimage.py` (3)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `TestAfterImageInvariants::test_damped_decay_factor_monotonicity` | Monotonicity of damped decay factor $d_\lambda(\Delta t) = 2^{-\lambda \Delta t}$. |
| `TestAfterImageInvariants::test_vector_dimension_is_r100` | `netStat.updateGetStats()` emits strictly a 100-dimensional vector ($\mathbb{R}^{100}$). |
| `TestAfterImageInvariants::test_temporal_stream_accumulation` | Streaming packet bursts update weight ($w$) and mean ($\mu$) consistently. |

### `tests/test_corclust.py` (3)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `TestCorClustInvariants::test_cluster_size_strictly_bounded_by_m` | `cluster(m)` strictly enforces $\max(\|c_i\|) \le m$ (NDSS 2018 bound $m \le 10$). |
| `TestCorClustInvariants::test_complete_and_disjoint_partitioning` | All $n$ features are partitioned into complete, mutually disjoint subsets. |
| `TestCorClustInvariants::test_correlation_matrix_properties` | Correlation distance matrix $D$ maintains zero diagonal and valid distance bounds. |

### `tests/test_feature_mapper.py` (2)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_corclust_initialization` | Validates `corClust` instantiation and baseline internal state. |
| `test_corclust_clustering_size_bound` | Confirms dendrogram partitioning respects the $m$ upper bound per cluster. |

### `tests/test_kitnet.py` (3)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `TestKitNETInvariants::test_state_transitions_and_grace_periods` | Deterministic state progression: `FM_grace` -> `AD_grace` -> `Execute` mode. |
| `TestKitNETInvariants::test_anomaly_sensitivity_rmse_elevation` | Out-of-distribution vectors produce elevated RMSE scores relative to benign baseline. |
| `TestKitNETInvariants::test_explicit_train_and_execute_divergence` | `execute()` yields deterministic RMSE without mutating autoencoder weights. |

### `tests/test_memory_pruning.py` (2)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_incstatdb_prune_inactive_retention` | Inactive stream eviction preserves recently active entries in `incStatDB`. |
| `test_incstatdb_emergency_pruning_on_limit` | Emergency pruning enforces $\mathcal{O}(1)$ memory cap when table limit is reached. |

---

## 2. Offline Extractor (`extractor.py` / `engine.py`) (10 cases)

### `tests/test_extractor_epoch.py` (4)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_relative_epoch_preserves_sub_microsecond_delta` | Modern Unix epochs (~1.79e9 s) retain 100 ns deltas via `Decimal` relative to `t0`. |
| `test_relative_epoch_handles_edecimal_and_out_of_order_packets` | Scapy `EDecimal` and out-of-order packets (`t < t0`) preserve precision without mutating `t0`. |
| `test_tsv_modern_epoch_matches_zero_based_epoch` | `FE` in `tsv` mode emits identical $\mathbb{R}^{100}$ vectors ($\le 10^{-12}$) for 2027 vs. 0-based epochs. |
| `test_scapy_modern_epoch_matches_zero_based_epoch` | `FE` in `scapy` mode preserves exact translation invariance across modern vs. 0-based epochs. |

### `tests/test_extractor_lazy_scapy.py` (3)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_importing_extractor_engine_and_cli_does_not_load_scapy` | Importing `extractor`, `engine`, and `cli` is silent and leaves `scapy` out of `sys.modules`. |
| `test_tsv_mode_never_imports_scapy` | Running `FE` on TSV traces never imports `scapy` and handles `sys.maxsize` explicitly. |
| `test_scapy_lazy_backend_parses_all_supported_layers` | Lazy Scapy fallback loads `IP`/`IPv6`/`TCP`/`UDP`/`ARP`/`ICMP` and emits $\mathbb{R}^{100}$ vectors. |

---

### `tests/test_extractor_tshark.py` (3)
| Test | Verifies |
| :--- | :--- |
| `test_pcap2tsv_uses_stdin_without_shell_and_handles_spaces` | Invokes `tshark -r -` with `shell=False` and binary `stdin`, safely handling spaces and shell metacharacters in file paths. |
| `test_pcap2tsv_raises_and_cleans_up_on_nonzero_exit` | Raises `RuntimeError` with `stderr` and deletes partial `.tsv` when `tshark` exits non-zero (e.g., AppArmor denial). |
| `test_pcap2tsv_raises_and_cleans_up_on_empty_output` | Fails fast with `RuntimeError` and removes empty `.tsv` instead of raising an opaque `StopIteration`. |

## 3. Live Passive Capture (`AF_PACKET`) & Kernel cBPF (15 cases)

### `tests/test_bpf.py` (6)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_compile_bpf_real_libpcap_expressions` | Real `libpcap` compiles standard and `vlan and ...` cBPF filters cleanly. |
| `test_compile_bpf_empty_and_missing_libpcap` | Empty expressions and missing `libpcap` fail cleanly with explicit errors. |
| `test_compile_bpf_mocked_libpcap_lifecycle_and_errors` | Mocked `ctypes`/`libpcap` handles compilation, cleanup (`pcap_freecode`), and syntax errors. |
| `test_attach_bpf_validates_bounds_and_calls_setsockopt` | `attach_bpf()` validates instruction bounds and invokes `SO_ATTACH_FILTER`. |
| `test_afpacket_capture_attaches_bpf_before_bind_and_cleans_on_error` | cBPF filter attaches strictly before `bind()` and closes socket on failure. |
| `test_live_cli_forwards_bpf_and_handles_invalid_expression` | `kitsune live --bpf` forwards expressions and exits cleanly on invalid BPF syntax. |

### `tests/test_live_afpacket.py` (5)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_parse_ethernet_frame_icmp_ipv6_and_pure_l2` | Pure-Python L2 parser decodes ICMP, IPv6, and pure L2 frames accurately. |
| `test_read_interface_tx_packets_portable` | Portable `sysfs` `tx_packets` reader for passive zero-TX verification. |
| `test_afpacket_capture_raises_when_unavailable` | Raises explicit error on platforms without `AF_PACKET` support (e.g., Windows). |
| `test_afpacket_capture_lifecycle_stats_and_timeouts` | Verifies socket lifecycle, `PACKET_STATISTICS` (`kernel_drops`), and read timeouts. |
| `test_read_interface_rx_dropped_portable` | Portable `sysfs` `rx_dropped` reader (`BK-4B-06`) across Linux and non-Linux hosts. |

### `tests/test_live_capture.py` (4)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_parse_ipv4_tcp_and_8021q_modbus` | Decodes IPv4/TCP and `802.1Q` VLAN-tagged Modbus/TCP frames. |
| `test_parse_arp_and_raw_l2_fallback` | Decodes ARP frames and falls back safely on non-IP raw L2 payloads. |
| `test_live_kitsune_streaming_r100_and_inference` | End-to-end `LiveKitsune` streaming pipeline emits $\mathbb{R}^{100}$ features and RMSE scores. |
| `test_cli_live_help` | `kitsune live --help` renders cleanly without runtime errors. |

---

## 4. Thresholding, ROC Metrics, SIEM & Soak Telemetry (27 cases)

### `tests/test_threshold.py` (3)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_fit_lognormal_baseline_numerical_stability` | Numerically stable log-normal baseline fitting ($\mu_{\log}, \sigma_{\log}$) on benign RMSEs. |
| `test_calculate_lognormal_threshold_fpr_calibration` | Threshold $\tau$ calibrates accurately to target False Positive Rate (FPR). |
| `test_evaluate_detection_profile_snr_separation` | Detection profile evaluates SNR separation between baseline and anomaly distributions. |

### `tests/test_threshold_guard.py` (6)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_fit_lognormal_baseline_rejects_insufficient_samples` | Rejects under-sampled baseline windows before fitting. |
| `test_assess_baseline_variance_normal_and_low_paths` | Classifies normal vs. degenerate low-variance OT baselines. |
| `test_assess_baseline_variance_rejects_negative_inputs` *(3 parametrized cases)* | Rejects negative `sigma_log`, `min_sigma_log`, or threshold parameters. |
| `test_calculate_lognormal_threshold_min_sigma_floor_and_errors` | Enforces `--min-sigma-log` variance floor and validates invalid inputs. |

### `tests/test_metrics.py` (2)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_compute_roc_metrics_perfect_separation` | ROC-AUC, TPR/FPR, and threshold sweep metrics on cleanly separable scores. |
| `test_compute_roc_metrics_input_validation` | Validates mismatched lengths, empty arrays, and single-class label errors. |

### `tests/test_siem.py` (12)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_cef_helpers_and_escaping` | Escapes pipes, backslashes, and `=` tokens per `CEF:0` specification. |
| `test_compute_cef_severity_tiers` *(6 parametrized cases)* | Maps RMSE-to-threshold ratios (`ratio` / `is_alert`) to CEF severity tiers (`1`, `5`, `7`, `9`). |
| `test_ndjson_event_alert_and_telemetry_serialization` | Serializes `NDJSON v1.0` alert and telemetry records with required schema keys. |
| `test_ndjson_summary_passive_silence_states` | Encodes passive-silence verification states (`tx_packets_delta == 0`, `N/A`, non-zero). |
| `test_format_cef_event_ip_and_non_ip_paths` | Formats `CEF:0` events for both IPv4/IPv6 and pure L2/ARP traffic. |
| `test_format_cef_summary_severity_escalation` | Escalates `CEF:0` summary severity on drops or passive-silence violations. |
| `test_summary_nic_rx_dropped_delta_ndjson_and_cef` | Surfaces `nic_rx_dropped_delta` (`BK-4B-06`) in both `NDJSON v1.0` and `CEF:0` summaries. |

### `tests/test_soak_telemetry.py` (4)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_steady_state_slope_excludes_cold_start_warmup` | Excludes cold-start RSS ramp so steady-state memory slope reflects plateau accurately. |
| `test_steady_state_slope_returns_none_when_insufficient_samples` | Returns `None` instead of noisy slopes when post-warmup samples are insufficient. |
| `test_main_persists_soak_summary_as_closing_ndjson_record` | Persists closing `soak_summary` NDJSON record with `--warmup-sec` (`BK-4B-03`/`04`). |
| `test_negative_warmup_sec_rejected` | Rejects negative `--warmup-sec` CLI arguments cleanly. |

---

## 5. OT PCAP/PCAPNG Sanitizer (`SPEC-SANITIZE-01`) (12 cases)

### `tests/test_sanitize.py` (8)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_dod1_ipv4_prefix_rfc6598_and_specials` | DoD 1: Prefix-preserving IPv4 pseudonymization into RFC 6598 (`100.64.0.0/10`) + specials. |
| `test_dod2_mac_laa_specials_and_arp_coherence` | DoD 2: Locally Administered MACs (LAA), broadcast/multicast preservation & ARP coherence. |
| `test_dod3_secondary_leaks_closed_and_checksums_valid` | DoD 3: Eliminates secondary payload/header leaks and recalculates valid L3/L4 checksums. |
| `test_dod4_ot_headers_modbus_502_only` | DoD 4: Preserves Modbus/TCP (port 502) structural headers while zeroing sensitive payloads. |
| `test_dod5_timestamp_shifting_and_preserve` | DoD 5: Supports deterministic timestamp shifting and exact preservation modes. |
| `test_dod6_classification_map_permissions_and_fail_closed_leak_check` | DoD 6: Restrictive permissions on mapping files and fail-closed `verify_no_leaks()`. |
| `test_dod7_kitsune_rmse_invariance_multiflow_ot` | DoD 7: Exact Kitsune RMSE invariance across multi-flow OT traffic pre/post sanitization. |
| `test_pcapng_epb_conversion_strips_metadata` | Converts PCAPNG Enhanced Packet Blocks while stripping host/interface metadata blocks. |

### `tests/test_cli_sanitize.py` (4)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_cli_sanitize_help_renders_cleanly` | `kitsune sanitize --help` renders cleanly across narrow/dumb terminals. |
| `test_cli_sanitize_end_to_end_and_default_manifest` | End-to-end `kitsune sanitize` execution and default JSON manifest generation. |
| `test_cli_sanitize_strict_aborts_on_ipv6_lldp` | `--strict` mode fails closed on unhandled IPv6/LLDP frames. |
| `test_cli_sanitize_refuses_overwrite_and_same_path` | Refuses overwriting existing outputs or using identical input/output paths. |

---

## 6. CLI Contracts & Windows/Linux Portability (14 cases)

### `tests/test_cli_batch.py` (4)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_run_cli_validation_errors` | Rejects missing inputs and invalid flags in `kitsune run`. |
| `test_run_cli_csv_and_ndjson_streaming` | Validates streaming CSV and NDJSON outputs from `kitsune run`. |
| `test_eval_cli_benchmark_and_json_export` | Runs `kitsune eval` benchmark pipeline and verifies JSON metrics export. |
| `test_eval_cli_mismatch_and_error_paths` | Handles label/score length mismatches and invalid file paths in `kitsune eval`. |

### `tests/test_cli_live.py` (9)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_live_cli_rejects_invalid_arguments` | Rejects malformed flags and invalid thresholds in `kitsune live`. |
| `test_live_cli_ndjson_auto_calibration_and_sigma_floor` | Validates `NDJSON` auto-calibration and `--min-sigma-log` guard end-to-end. |
| `test_live_cli_cef_alerts_only_and_health_summary` | Validates `--format cef --alerts-only` and closing health summary. |
| `test_live_cli_csv_limit_and_na_tx_delta` | Validates CSV output, packet `--limit`, and `N/A` `tx_packets_delta` fallback. |
| `test_live_cli_handles_capture_exceptions` *(2 parametrized cases)* | Clean error reporting on `PermissionError` and `RuntimeError` during capture. |
| `test_live_cli_help_documents_quoted_bpf_and_format` | Verifies `--help` documents quoted `--bpf` expressions and output formats. |
| `test_live_cli_warns_on_nic_rx_dropped_when_kernel_drops_zero` | Emits edge-drop warning when NIC drops occur while `kernel_drops == 0` (`BK-4B-06`). |
| `test_live_cli_clamps_nic_rx_dropped_reset_and_handles_missing_sysfs` | Clamps counter resets to `0` and degrades gracefully when `sysfs` is absent. |

### `tests/test_cli_portability.py` (1)
| Test Case | Invariant / Behavior Verified |
| :--- | :--- |
| `test_cli_module_and_script_help_cp1252` | Verifies `kitsune --help` and `python -m kitsune --help` under Windows `cp1252` encoding. |
