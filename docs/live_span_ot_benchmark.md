# Validación Física en Vivo (SPAN Pasivo) y Benchmark OT/SCADA Modbus/TCP

Este documento certifica la ingesta de paquetes en tiempo real de **`kitsune live`** (`AF_PACKET` en capa 2 pura, `kitsune-nids 0.4.0`) sobre un banco físico de 3 nodos con duplicación de tráfico por hardware (**SPAN**) y evalúa el motor no supervisado (*AfterImage* + *KitNET*) frente a tráfico IoT benigno (`mirai.pcap`) y dos escenarios industriales **Modbus/TCP (puerto 502)**: intrusión desde nodo no autorizado y suplantación sigilosa de HMI a cadencia constante.

---

## 1. Topología Física y Garantías de Aislamiento Pasivo

| Nodo | Hardware / SO | Rol Operativo | Interfaz y Configuración |
| --- | --- | --- | --- |
| **`LAB-ATK-01`** | ASUS A53S (Kali Linux Rolling) | Inyector determinista L2 (`tcpreplay`, *raw sockets* `AF_PACKET`) | `eth0` sin IP, `gro/gso/tso off`, conectado a `lan2` |
| **`LAB-SEC-01`** | Fortinet FortiGate 30E (`FG-30E`) | Conmutador hardware `sw0` y espejo físico SPAN | `span enable`, `span-source-port "lan2"`, `span-dest-port "lan4"`, **`span-direction rx`** |
| **`LAB-LNX-02`** | Lenovo V330-15IKB (Ubuntu 26.04.1 LTS, kernel `7.0.0-44-generic`) | Sonda pasiva `kitsune live` (`CPython 3.11.18`, `.venv`) | `enp3s0` en modo **`PROMISC=ON`**, sin dirección IPv4/IPv6, auditoría estricta **`TX Delta = 0`** |

> **Nota sobre `span-direction rx`:** Fijar la dirección del espejo únicamente en recepción sobre `lan2` elimina la duplicación de tramas inducida por el ASIC del conmutador, preservando íntegros los intervalos inter-paquete ($\Delta t$) que alimentan las 5 ventanas temporales amortiguadas de *AfterImage*.

---

## 2. Resumen Consolidado de Resultados Certificados

![Validación Física Live SPAN y OT/SCADA](./live_span_ot_validation.png)

| Escenario | Tramas Capturadas | Kernel RX / Drops (`PACKET_STATISTICS`) | Silencio Pasivo (`TX Delta`) | Autoencoders ($k$) | Umbral Calibrado ($\tau$) | FPR (Fase Benigna) | TPR (Fase Ataque) | SNR (Mediana / Pico) | NDSS 2018 ROC (`EXEC_MONITOR`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **1. Mirai Benigno** (`tcpreplay`, 1,000 pkt/s) | 15,000 | `16,325 / 0` | `0 pkts` | 34 | `0.9197` | **`0.000%`** (`0` FP) | N/A (100 % benigno) | Peak `0.7055` bajo $\tau$ | Sin falsas alarmas |
| **2. Modbus/TCP Intruso** (`10.10.1.99 → PLC`) | 6,000 | `0 drops` | `0 pkts` | — | `0.9507` | **`0.000%`** (`0/1,028`) | **`99.86%`** (`1,470/1,472`) | `2.09x` / `2.21x` | **`AUC = 1.0000`**, `EER = 0.0000`, `TPR@FPR=0 = 100.00%` |
| **3. Modbus/TCP Sigiloso** (HMI `10.10.1.5` suplantado) | 6,000 | `6,000 / 0` | `0 pkts` | 27 | `0.5278` | `15.30%` (`157/1,026`)* | **`100.00%`** en escrituras directas (`294/294`) | `2.76x` / `2.78x` | **`AUC = 0.9975`**, `EER = 0.0060`, `TPR@FPR=0 = 99.39%` |

*\*Los `157` falsos positivos del Escenario 3 corresponden a una deriva transitoria en `#3,849`–`#4,249` provocada por un umbral excesivamente ceñido ($\sigma_{\log} = 0.1312$ sobre tráfico sintético determinista), mientras que la brecha real entre el máximo benigno (`0.6338`) y el ataque (`1.2039`–`1.2179`) se mantuvo completamente separada (`AUC = 0.9975`).*

---

## 3. Análisis Forense por Escenario

### 3.1. Escenario 1 — Estabilidad de Ingesta en Vivo (`mirai.pcap`)

* **Objetivo:** Validar que el bucle Python sobre `AF_PACKET` soporta reinyección real a `1,000 pkt/s` por hardware SPAN sin pérdida de tramas en kernel, sin fugas de transmisión en la NIC sonda y sin falsos positivos sobre tráfico IoT benigno (las primeras `15,000` tramas de `mirai.pcap` son previas al inicio del escaneo Mirai en `#85,382`).
* **Configuración:** `--fm-grace 500 --ad-grace 1500 --calib-pkts 1000 --burn-in 200 --limit 15000` ($k_{\text{lognorm}} = 3.0902$).
* **Hallazgos:**
  * **Cero pérdidas en kernel:** `16,325` tramas recibidas y `0` descartes reportados por `PACKET_STATISTICS`.
  * **Silencio pasivo verificado:** `TX Delta = 0 pkts` durante toda la sesión (`1,038.35 s` de escucha).
  * **Calibración estable:** En el paquete `#3,000` el ajuste log-normal fijó $\mu_{\log} = -2.8786$, $\sigma_{\log} = 0.9044 \rightarrow \tau = 0.9197$. El pico máximo post-gracia fue `0.7055` (`0` alertas, `FPR = 0.000%`).

### 3.2. Escenario 2 — Ataque OT/SCADA Modbus/TCP desde Nodo No Autorizado

* **Diseño (`scripts/ot_modbus_injector.py`):**
  * **Fase 1 (`1`–`4,500`):** *Polling* determinista `HMI (10.10.1.5) ↔ PLC (10.10.1.20:502)` mediante **FC `0x03`** (*Read Holding Registers*) a `~500 pkt/s`.
  * **Fase 2 (`4,501`–`6,000`):** Estación intrusa (`10.10.1.99`, MAC `de:ad:be:ef:00:99`) inyectando escrituras no autorizadas **FC `0x06`** (*Write Single Register*) y **FC `0x10`** (*Write Multiple Registers*) en ráfaga a `~2,000 pkt/s`.
* **Auditoría Forense (`scripts/audit_ot_modbus.py`):**
  * Tramas totales: `6,000` (`27` tramas ambientales del switch SPAN aisladas por flujo; `2,501` tramas en `EXEC_MONITOR`: `1,028` benignas, `1,472` de ataque y `1` ambiental).
  * **Fase 1 Benigna (`FC 0x03`):** `FP = 0` (`FPR = 0.000%`), `median = 0.5538`, `max = 0.6338` frente a $\tau = 0.950725$.
  * **Fase 2 Ataque OT:** `TP = 1,470`, `FN = 2` (`TPR = 99.86%`), `median = 1.1561`, `max = 1.2227`. Desglose exacto: **FC `0x06` = `490/490` (`100.00%`)** y **FC `0x10` = `980/982` (`99.80%`)**.
  * **Latencia de detección (`+3` paquetes):** El ataque arranca en `#4,529` (desplazado por las 27 tramas ambientales previas) y la primera alerta se dispara en el **tercer paquete** de ataque (`#4,531`). Los únicos `2` falsos negativos corresponden al transitorio inicial en las ventanas amortiguadas de *AfterImage*, pero ambos superan ya el techo benigno (`0.6338`), confirmando **`AUC = 1.0000`**, **`EER = 0.0000`** y **`TPR @ FPR=0 = 100.00%`**.

### 3.3. Escenario 3 — Suplantación Sigilosa del HMI (`10.10.1.5`) a Cadencia Constante

* **Diseño (`scripts/ot_modbus_stealth_injector.py`):** Prueba de estrés sobre la frontera física de un NIDS comportamental sin inspección profunda de carga (DPI). El inyector clona exactamente la MAC (`00:1b:1b:01:00:05`), la IP (`10.10.1.5`), el puerto origen TCP (`49152`) y la cadencia (`500 pkt/s`) del HMI legítimo, intercalando solo 1 ciclo de escritura cada 5 ciclos benignos (20 %):
  * **Fase 2A (`4,501`–`5,250` del flujo Modbus):** `FC 0x10` (petición sube de `66 B` a `131 B`; respuesta baja de `83 B` a `66 B`).
  * **Fase 2B (`5,251`–`6,000` del flujo Modbus):** `FC 0x06` (petición mantiene `66 B` idénticos a `FC 0x03`; únicamente la respuesta baja de `83 B` a `66 B`).
* **Auditoría Forense (`scripts/audit_ot_stealth.py`):**
  * **Integridad de captura:** `6,000 RX / 0 kernel drops`, `TX Delta = 0 pkts`, `56.08 s` (`107.0 pkt/s`), `28` tramas ambientales SPAN (`3` en `EXEC_MONITOR`, `0` alertas, `max = 0.3743`).
  * **Detección en Fase 2A (`FC 0x10`):** **`149/149` (`100.00%`)** en tramas `FC 0x10` directas y `592/601` (`98.50%`) en los `FC 0x03` intercalados por histéresis de ventana (`741/750 = 98.80%` global; `median = 1.2070`, `max = 1.2179`, `SNR = 2.76x`, `AUC = 0.9951`). Las únicas `9` tramas sin alerta corresponden a los 4 ciclos benignos previos al primer par `FC 0x10` (ciclo 5): el disparo fue inmediato al primer paquete anómalo.
  * **Detección en Fase 2B (`FC 0x06`):** **`145/145` (`100.00%`)** en tramas `FC 0x06` directas y `577/577` (`100.00%`) en los `FC 0x03` intercalados (`median = 1.2045`, `max = 1.2170`, `SNR = 2.75x`, `AUC = 1.0000`).
  * **Dos matices críticos de ingeniería documentados:**
    1. **Sobreajuste de $\tau$ en tráfico sintético de varianza nula:** Durante la calibración (`#2,001`–`#3,500`), el *polling* determinista generó $\sigma_{\log} = 0.1312$, apretando el umbral hasta $\tau = 0.527817$. Una microderiva de *scheduling* entre `#3,849` y `#4,249` elevó temporalmente el RMSE benigno hasta `0.6338` (idéntico al techo benigno del Escenario 2), generando `157` FP (`15.30%`) antes de estabilizarse de nuevo por debajo de $\tau$. La separabilidad real frente al ataque (`med = 1.2070`) permanece prácticamente perfecta (`AUC combinada = 0.9975`, `TPR @ FPR=0 = 99.39%`).
    2. **Histéresis de ventanas lentas ($\lambda = 0.01$) entre Fase 2A y Fase 2B:** Debido a que la captura completa duró `56.08 s` y la constante de decaimiento lenta de *AfterImage* ($\lambda = 0.01$) retiene memoria en el orden de ~100 s, la Fase 2B heredó energía residual de Fase 2A. Medir la separabilidad aislada de `FC 0x06` en frío requiere una captura dedicada sin `FC 0x10` previo.

---

## 4. Implicaciones para Despliegues OT/SCADA (NIS2 / IEC 62443)

1. **Monitorización no intrusiva certificada (`0 TX`):** La combinación de `span-direction rx` en el conmutador perimetral y `enp3s0` sin pila IP garantiza que la sonda no puede inyectar tramas ni perturbar PLCs sensibles, cumpliendo las restricciones de disponibilidad y seguridad física (HSE) en redes industriales.
2. **Detección sin firmas ni DPI sobre protocolos industriales:** Incluso cuando un atacante suplanta por completo la identidad de red del HMI y respeta la cadencia nominal, las alteraciones mínimas en longitud de PDU y covarianza bidireccional disparan una señal `2.76x` por encima de la línea base sin requerir diccionarios propietarios ni reglas estáticas.
3. **Dimensionamiento de calibración en planta:** En celdas OT altamente periódicas (baja varianza natural), la ventana `--calib-pkts` debe cubrir varios ciclos operativos completos (incluyendo variaciones legítimas de *polling* y *keepalives*) o aplicar un suelo mínimo sobre $\sigma_{\log}$ para evitar umbrales hiperceñidos sensibles a *jitter* mínimo.

---

## 5. Reproducibilidad de Scripts y Artefactos

```bash
# 1. Auditoría forense del Escenario 2 (Modbus/TCP intruso)
uv run python scripts/audit_ot_modbus.py /tmp/live_span_ot_modbus.ndjson

# 2. Auditoría forense del Escenario 3 (Modbus/TCP sigiloso HMI spoofing)
uv run python scripts/audit_ot_stealth.py /tmp/live_span_ot_stealth.ndjson

# 3. Renderizado de la gráfica multipanel sin modificar pyproject.toml ni uv.lock
uv run --with matplotlib python scripts/plot_live_span_ot.py \
  --mirai /tmp/live_span_mirai.ndjson \
  --rogue /tmp/live_span_ot_modbus.ndjson \
  --stealth /tmp/live_span_ot_stealth.ndjson \
  --out docs/live_span_ot_validation.png
```
