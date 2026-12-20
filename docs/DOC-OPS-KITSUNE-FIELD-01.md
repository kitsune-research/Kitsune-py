# Manual Práctico de Campo — Kitsune NIDS (`v0.5.0`)

### Operación Linux (`LAB-LNX-02`), Redes SPAN Pasivas (`kitsune live`) y Gobernanza GitHub/CI

**Código de documento:** `DOC-OPS-KITSUNE-FIELD-01`

**Línea base certificada:** `kitsune-nids v0.5.0` · `23` tests deterministas · CI `6/6` en verde (`ubuntu-24.04` / `windows-latest`, Python `3.10`–`3.12`)

**Ámbito:** Operación diaria de campo, validación en banco físico de 3 nodos y mantenimiento reproducible del repositorio en remotos duales.

## Índice

1. [Ficha del Entorno e Invariantes de Campo](#1-ficha-del-entorno-e-invariantes-de-campo)

2. [Bloque A — Operación Linux y Entorno Determinista `uv` en `LAB-LNX-02`](#2-bloque-a--operación-linux-y-entorno-determinista-uv-en-lab-lnx-02)

   * 2.1. Diagnóstico físico, de enlace y control de NetworkManager sobre `enp3s0`

   * 2.2. Ciclo de vida de la interfaz pasiva (`PROMISC=ON`, sin IP, sin ARP)

   * 2.3. Verificación del endurecimiento de sistema (`sysctl`, `noatime` y `systemd-inhibit`)

   * 2.4. Disciplina de entorno Python con Astral `uv` y protección de `uv.lock`

   * 2.5. Validación local de pruebas y respaldo forense de `/tmp`

   * 2.6. Ejemplo práctico A: Secuencia completa de apertura de jornada en `LAB-LNX-02`

3. [Bloque B — Redes SPAN Pasivas, Inyección Determinista y `kitsune live`](#3-bloque-b--redes-span-pasivas-inyección-determinista-y-kitsune-live)

   * 3.1. Configuración y verificación del espejo por hardware en `LAB-SEC-01` (FortiGate 30E)

   * 3.2. Preparación del nodo inyector `LAB-ATK-01` y supresión de *hardware offloading*

   * 3.3. Auditoría previa de silencio pasivo (`0 TX`) y anillo kernel (`0 drops`)

   * 3.4. Anatomía operativa de `kitsune live`: parámetros, fases y calibración de $\tau$

   * 3.5. Diagnóstico de fenómenos de campo (calibración hiperceñida e histéresis en $\lambda = 0.01$)

   * 3.6. Ejemplos prácticos B: Mirai en vivo, Modbus/TCP (intruso y sigiloso) y modo 24/7

   * [3.7. Operación *Appliance* en `LAB-KITSUNE-01`: BPF en kernel, `systemd` (`CAP_NET_RAW`) y *soak test*](#37-operación-appliance-en-lab-kitsune-01-bpf-en-kernel-systemd-cap_net_raw-y-soak-test)

4. [Bloque C — Gobernanza GitHub Dual, Guardrails Anti-Regresión y CI](#4-bloque-c--gobernanza-github-dual-guardrails-anti-regresión-y-ci)

   * 4.1. Topología SSH dual (`origin` y `upstream`) e identidad `noreply` (`GH007`)

   * 4.2. Flujo único de publicación con `git ship` y *hook* `.git/hooks/pre-push`

   * 4.3. Los cinco *guardrails* anti-regresión (Linux, Windows `cp1252`, PowerShell y Rich)

   * 4.4. Protocolo paso a paso de *Release* SemVer y corrección segura de etiquetas

   * 4.5. Matriz de diagnóstico rápido ante fallos de CI

   * 4.6. Ejemplo práctico C: Ciclo íntegro de parcheo, validación y publicación dual

5. [Apéndice — Checklists Operativos (Apertura, Ejecución y Apagado en Frío)](#5-apéndice--checklists-operativos-apertura-ejecución-y-apagado-en-frío)

## 1. Ficha del Entorno e Invariantes de Campo

### Inventario del banco físico de 3 nodos y estación activa

| Nodo | Hardware / SO | Rol operativo | Interfaz / Puerto clave | Estado / Ruta crítica | 
| ----- | ----- | ----- | ----- | ----- | 
| **`LAB-LNX-02`** | Lenovo V330-15IKB · Ubuntu Desktop `26.04.1 LTS` (*resolute*), kernel `7.0.0-44-generic`, `6,6 GiB` RAM, HDD `5400 RPM` + `/swap.img` (`4,0 GiB`) | Estación de ingeniería y sonda SPAN pasiva `AF_PACKET` | `enp3s0` (captura L2 sin IP, conectada a `lan4`) | `~/workspace/Kitsune-py` · `.venv` (`CPython 3.11.18`, `uv 0.13.12`) | 
| **`LAB-SEC-01`** | Fortinet FortiGate 30E (`sw0`, SoC3 ARM, *fanless*) | Conmutador físico y origen del espejo hardware SPAN | `lan2` (origen) $\to$ `lan4` (destino SPAN, `span-direction rx`) | `lan4` desacoplado de L3 (sin IP) | 
| **`LAB-ATK-01`** | ASUS A53S · Kali Linux Rolling Edition | Inyector determinista L2–L4 (`tcpreplay`, Scapy, inyectores OT) | NIC Ethernet cableada a `lan2` | *Offloading* desactivado (`gro/gso/tso off`) | 
| **`LAB-WS-01`** | Windows 11 · Python, Npcap SDK, Wireshark | Referencia cruzada de portabilidad Windows | N/A | Contraste `cp1252` / PowerShell | 

### Invariantes operativas no negociables

1. **Silencio pasivo absoluto (`TX Delta = 0`):** la interfaz `enp3s0` jamás debe emitir tramas ARP, DHCP, Router Solicitation (IPv6) ni mDNS hacia el puerto espejo `lan4`. En redes OT/ICS, cualquier emisión invalida la garantía de no intrusión.

2. **Integridad sin pérdidas (`0 kernel drops`):** toda prueba certificable debe confirmar `0` descartes en `PACKET_STATISTICS` al cierre del *socket* `AF_PACKET`.

3. **Preservación temporal (**$\Delta t$**):** en el inyector (`LAB-ATK-01`), `gro`, `gso` y `tso` deben permanecer desactivados; la coalescencia de paquetes en NIC altera los tiempos entre llegadas que alimentan las cinco ventanas amortiguadas de `AfterImage` ($d_\lambda(t) = 2^{-\lambda \Delta t}$).

4. **Higiene de dependencias (`uv.lock`):** herramientas de análisis puntual (`matplotlib`, `pandas`) nunca se añaden a `pyproject.toml`; se ejecutan de forma efímera con `uv run --with`.

5. **Sincronización dual estricta:** todo *commit* en `main` y toda etiqueta SemVer se publican en `origin` (`paradiselord-dev/Kitsune-py`) y `upstream` (`kitsune-research/Kitsune-py`) tras superar la suite local.

## 2. Bloque A — Operación Linux y Entorno Determinista `uv` en `LAB-LNX-02`

### 2.1. Diagnóstico físico, de enlace y control de NetworkManager sobre `enp3s0`

Antes de iniciar cualquier captura, verifica capa física (L1), banderas de enlace (L2), ausencia total de pila IP (L3) y que NetworkManager no esté intentando levantar DHCP sobre la NIC de captura.

```
# 1. Comprobar estado físico del enlace, velocidad y dúplex
sudo ethtool enp3s0 | grep -E "Speed|Duplex|Link detected|Auto-negotiation"

# 2. Inspeccionar banderas L2 y contadores acumulados RX/TX/dropped
ip -s link show dev enp3s0

# 3. Confirmar ausencia de direcciones IPv4 e IPv6 (incluyendo link-local fe80::)
ip addr show dev enp3s0

# 4. Verificar si NetworkManager gestiona la interfaz (ideal: unmanaged o disconnected)
nmcli device status | grep -E "DEVICE|enp3s0"


```

* **Lectura esperada en operación pasiva:** `Link detected: yes`, sin líneas `inet` ni `inet6` (o con `ipv6.method disabled` / `disable_ipv6=1`), y `TX packets` congelado.

* **Si NetworkManager intenta asignar IP o enviar peticiones DHCP/IPv6:**

```
# Desconectar cualquier perfil activo sobre enp3s0 y deshabilitar IPv6 en la NIC
sudo nmcli device disconnect enp3s0 2>/dev/null || true
sudo sysctl -w net.ipv6.conf.enp3s0.disable_ipv6=1
sudo ip addr flush dev enp3s0


```

### 2.2. Ciclo de vida de la interfaz pasiva (`PROMISC=ON`, sin IP, sin ARP)

El paso de la interfaz a modo sonda y su restauración limpia al finalizar deben seguir siempre este par de comandos:

**Activación en modo sonda pasiva:**

```
sudo ip link set dev enp3s0 down
sudo ip addr flush dev enp3s0
sudo sysctl -w net.ipv6.conf.enp3s0.disable_ipv6=1
sudo ip link set dev enp3s0 arp off multicast off promisc on up
sudo ethtool -K enp3s0 gro off lro off tso off gso off 2>/dev/null || true


```

* **Por qué cada bandera importa:**

  * `arp off`: impide respuestas ARP involuntarias del kernel ante tráfico reflejado.

  * `multicast off`: bloquea suscripciones IGMP/MLD espontáneas.

  * `promisc on`: permite al controlador aceptar tramas cuya MAC destino no coincide con la de `enp3s0`.

  * `gro off lro off`: obliga al kernel a entregar cada trama Ethernet individual tal cual llegó por el cable, sin fusionarla en super-tramas que distorsionarían las longitudes en $\mathbb{R}^{100}$.

**Restauración limpia al terminar la sesión:**

```
sudo ip link set dev enp3s0 promisc off
ip link show dev enp3s0 | grep -o "PROMISC" || echo "PROMISC=OFF confirmado"


```

### 2.3. Verificación del endurecimiento de sistema (`sysctl`, `noatime` y `systemd-inhibit`)

`LAB-LNX-02` mantiene un perfil persistido orientado a evitar *drops* en ráfagas y reducir contención de I/O sobre el disco mecánico SATA (`5400 RPM`). Comprueba su vigencia antes de pruebas exigentes:

```
# 1. Confirmar buffers de red y gestión de memoria persistidos en /etc/sysctl.d/99-lab-lnx02.conf
sysctl net.core.rmem_max net.core.rmem_default net.core.netdev_max_backlog vm.swappiness vm.vfs_cache_pressure

# 2. Confirmar montura raíz con noatime
findmnt -n -o SOURCE,TARGET,OPTIONS /

# 3. Revisar estado térmico/swap antes de una corrida larga
free -h


```

* **Valores de referencia certificados en `LAB-LNX-02`:** `net.core.rmem_max = 16777216`, `net.core.rmem_default = 2097152`, `net.core.netdev_max_backlog = 5000`, `vm.swappiness = 10`, `vm.vfs_cache_pressure = 50` y `/` montado con `rw,noatime`.

* **Protección frente a suspensión en ejecuciones largas (escritura de trazas o *soak tests*):** envuelve siempre el comando con `systemd-inhibit` para impedir que el escritorio suspenda la CPU o apague la NIC por inactividad:

```
sudo systemd-inhibit --what=idle:sleep:handle-lid-switch \
  --who="kitsune-live" --why="Captura pasiva SPAN en curso" \
  .venv/bin/kitsune live --interface enp3s0 --alerts-only --out /tmp/live_24x7.ndjson


```

### 2.4. Disciplina de entorno Python con Astral `uv` y protección de `uv.lock`

Ubuntu `26.04.1 LTS` trae Python `3.14.4` de sistema, pero el proyecto fija su entorno determinista en `CPython 3.11.18` mediante `.python-version` y `uv.lock`.

| Operación | Comando exacto | Cuándo usarlo | 
| ----- | ----- | ----- | 
| **Comprobar versión e instalación** | `cat .python-version && uv run python --version && uv run python -c "import kitsune; print(kitsune.__version__)"` | Al abrir terminal para confirmar `3.11.18` y `0.5.0`. | 
| **Sincronizar sin alterar lockfile** | `uv sync --locked` | Tras `git pull` o al verificar que el entorno coincide bit a bit con `uv.lock`. | 
| **Regenerar `uv.lock`** | `uv lock && uv sync --locked` | **Únicamente** cuando cambie `pyproject.toml` (nueva dependencia o *bump* de versión). | 
| **Ejecutar script auxiliar con dependencias efímeras** | `uv run --with matplotlib python scripts/plot_live_span_ot.py` | Para graficar o auditar sin contaminar `pyproject.toml` ni `uv.lock`. | 
| **Lanzar `kitsune live` con privilegios `CAP_NET_RAW`** | `sudo .venv/bin/kitsune live ...` | Al abrir *sockets* `AF_PACKET`: evita que `sudo uv run` recree entornos bajo `/root`. | 

> **Regla crítica con `sudo`:** usa siempre `sudo .venv/bin/kitsune` (ruta directa al binario del entorno virtual del usuario) en lugar de `sudo uv run kitsune`. Ejecutar `uv` como `root` puede cambiar permisos en `.venv/` o buscar cachés en `/root/.cache/uv`.

### 2.5. Validación local de pruebas y respaldo forense de `/tmp`

```
# Suite completa con cobertura por módulo
uv run pytest tests/ -v --tb=short --cov=kitsune --cov-report=term-missing

# Comprobación rápida de los tres entrypoints del CLI
uv run kitsune --help >/dev/null && uv run python -m kitsune --help >/dev/null && uv run kitsune live --help >/dev/null && echo "CLI OK"

# Salvaguarda de trazas volátiles de /tmp antes de reiniciar o apagar
mkdir -p ~/kitsune_lab_backups
cp -n /tmp/live_span_*.ndjson ~/kitsune_lab_backups/ 2>/dev/null || true
ls -lh ~/kitsune_lab_backups/


```

### 2.6. Ejemplo práctico A: Secuencia completa de apertura de jornada en `LAB-LNX-02`

```
cd ~/workspace/Kitsune-py

# 1. Confirmar versión, rama y árbol limpio
git status --short
git describe --tags --always
uv run python -c "import sys, kitsune; print(sys.version.split()[0], kitsune.__version__)"

# 2. Verificar sincronía con uv.lock y salud de la suite (23 tests)
uv sync --locked
uv run pytest tests/ -q

# 3. Inspeccionar estado base de la NIC pasiva y buffers del kernel
ip -s link show dev enp3s0
sysctl -n net.core.rmem_max net.core.netdev_max_backlog


```

* **Criterio de paso (*Go/No-Go*):** `git status --short` vacío, versión `3.11.18 0.5.0`, `23 passed`, `net.core.rmem_max` igual a `16777216` y `enp3s0` sin direcciones IP.

## 3. Bloque B — Redes SPAN Pasivas, Inyección Determinista y `kitsune live`

### 3.1. Configuración y verificación del espejo por hardware en `LAB-SEC-01` (FortiGate 30E)

El FortiGate 30E (`sw0`) replica las tramas en su silicio (ASIC/SoC3) desde el puerto de origen `lan2` hacia el puerto de captura `lan4`.

```
config system virtual-switch
    edit "lan"
        set span enable
        set span-source-port "lan2"
        set span-dest-port "lan4"
        set span-direction rx
    next
end


```

**Comprobación por consola CLI de FortiOS (SSH o RS-232 `9600-8-N-1`):**

```
show system virtual-switch
diagnose hardware deviceinfo nic lan2
diagnose hardware deviceinfo nic lan4


```

* **Por qué `span-direction rx` y no `both`:** al fijar `rx` sobre `lan2`, el switch refleja únicamente las tramas que **entran** desde `LAB-ATK-01` hacia el switch. Usar `both` en escenarios con respuestas o *broadcast* reflejado puede duplicar tramas en `lan4`, corrompiendo las estadísticas de volumen y correlación de `AfterImage`.

* **Ruido ambiental esperado del switch:** incluso con `lan2` en silencio, el FortiGate 30E puede emitir periódicamente tramas de control de capa 2 (en la certificación `v0.5.0` se registraron `27` tramas ambientales en 6.000 paquetes de Modbus/TCP). `kitsune live` absorbe este ruido en su baseline o lo descarta mediante el filtro de protocolo L2/L3 sin disparar falsas alarmas.

### 3.2. Preparación del nodo inyector `LAB-ATK-01` y supresión de *hardware offloading*

En `LAB-ATK-01` (Kali Linux conectado a `lan2`), antes de reproducir cualquier PCAP o lanzar un inyector Python/Scapy:

```
# 1. Identificar la interfaz Ethernet cableada a lan2 (ej. eth0 o enp2s0)
ip -br link show

# 2. Ejecutar el script oficial de preparación del repositorio
sudo bash scripts/prep_injector.sh eth0

# 3. Verificación manual de que el offloading está desactivado
sudo ethtool -k eth0 | grep -E "generic-receive-offload|generic-segmentation-offload|tcp-segmentation-offload"


```

* **Salida obligatoria:** `off` en `generic-receive-offload`, `generic-segmentation-offload` y `tcp-segmentation-offload`. Si cualquiera queda en `on`, la NIC agrupará segmentos TCP antes de ponerlos en el cable, reduciendo artificialmente el número de tramas y deformando el vector de 100 dimensiones.

* **Aislamiento del plano de gestión:** mantén la sesión SSH o gestión de Kali en una interfaz distinta (o consola local) para no mezclar paquetes SSH con la inyección en `lan2`.

### 3.3. Auditoría previa de silencio pasivo (`0 TX`) y anillo kernel (`0 drops`)

En `LAB-LNX-02`, ejecuta siempre la auditoría automatizada antes de abrir `kitsune live`:

```
sudo bash scripts/verify_span.sh enp3s0


```

Qué valida `scripts/verify_span.sh`:

1. Estado operativo `UP` y bandera `PROMISC` activa en `enp3s0`.

2. Ausencia de direcciones IPv4/IPv6 asignadas a la interfaz de escucha.

3. Toma del contador `TX packets` inicial y final durante una ventana de escucha para certificar `TX Delta = 0`.

4. Verificación de recepción real de tramas (`RX Delta` mayor que cero) cuando hay tráfico de prueba en `lan2`.

**Lectura manual instantánea de `TX Delta` antes y después de cualquier corrida:**

```
TX_PRE=$(cat /sys/class/net/enp3s0/statistics/tx_packets)
RX_PRE=$(cat /sys/class/net/enp3s0/statistics/rx_packets)
# ... ejecutar prueba ...
TX_POST=$(cat /sys/class/net/enp3s0/statistics/tx_packets)
RX_POST=$(cat /sys/class/net/enp3s0/statistics/rx_packets)
echo "RX Delta = $((RX_POST - RX_PRE)) | TX Delta = $((TX_POST - TX_PRE))"


```

### 3.4. Anatomía operativa de `kitsune live`: parámetros, fases y calibración de $\tau$

`kitsune live` (`src/kitsune/features/live.py`) abre un *socket* crudo `AF_PACKET` (`ETH_P_ALL`) en Python puro con decodificación de etiquetas VLAN `802.1Q`, IPv4, ARP y *fallback* L2 crudo, sin escribir ningún PCAP intermedio y manteniendo consumo de memoria acotado en $\mathcal{O}(1)$.

#### Tabla completa de parámetros CLI (`kitsune live`)

| Parámetro | Tipo | Defecto | Función operativa | 
| ----- | ----- | ----- | ----- | 
| `-i, --interface` | `str` | *Obligatorio* | Interfaz pasiva SPAN (ej. `enp3s0`). Requiere `root` o `CAP_NET_RAW`. | 
| `-n, --limit` | `int` | `0` | Límite de tramas a procesar (`0` = continuo hasta `Ctrl+C` / `SIGTERM`). | 
| `-o, --out` | `Path` | `None` | Ruta de salida en streaming (`ndjson` o `csv`). | 
| `-f, --format` | `str` | `ndjson` | Formato de serialización: `ndjson` (recomendado para SIEM/auditoría) o `csv`. | 
| `--alerts-only` | `bool` | `False` | Escribe solo tramas con $\text{RMSE} > \tau$ (modo sonda 24/7). | 
| `--fm-grace` | `int` | `1000` | Presupuesto de tramas benignas para clustering incremental (`corClust`, $m \le 10$). | 
| `--ad-grace` | `int` | `2000` | Presupuesto de tramas benignas para entrenamiento SGD online (`max_iter = 1`). | 
| `--calib-pkts` | `int` | `1000` | Tramas benignas post-gracia usadas para ajustar el umbral log-normal $\tau$ (se ignora si se pasa `--tau`). | 
| `--burn-in` | `int` | `200` | Muestras iniciales descartadas al arrancar calibración para omitir el transitorio de convergencia SGD. | 
| `--k-risk` | `float` | `3.0902` | Multiplicador de cola log-normal ($k = 3.0902$ fija objetivo analítico $\text{FPR} \le 10^{-3}$). | 
| `--tau` | `float` | `None` | Umbral RMSE fijo manual (omite la fase de calibración automática). | 
| `-m, --max-ae` | `int` | `10` | Cota máxima de dimensiones por sub-autoencoder en `corClust` (garantiza complejidad $\mathcal{O}(k^2)$). | 

#### Ciclo secuencial de fases y calibración matemática

Cada paquete que entra por `enp3s0` atraviesa cinco fases deterministas:

1. **`FM_GRACE` (`1 .. fm_grace`):** `corClust` estima distancias de correlación incremental $D_{ij} = 1 - \frac{C_{ij}}{\sqrt{c_{rs}^{(i)} c_{rs}^{(j)}}}$ y particiona $\mathbb{R}^{100}$ en $k$ subespacios con tamaño máximo $m \le 10$. El RMSE devuelto es `0.0`.

2. **`AD_GRACE` (`fm_grace + 1 .. fm_grace + ad_grace`):** entrenamiento online de una sola pasada (`max_iter = 1`) de la capa L1 ($k$ autoencoders) y la capa L2 (integrador), con recorte defensivo de entrada en `[-1.0, 2.0]` (`src/kitsune/model/da.py`). El RMSE devuelto es `0.0`.

3. **`BURN_IN` (primeras `burn_in` tramas de `calib_pkts`):** `KitNET` ya puntúa en modo ejecución, pero las muestras se descartan para que los residuos iniciales de convergencia SGD no inflen artificialmente $\sigma_{\log}$.

4. **`CALIBRATION` (tramas restantes de `calib_pkts`):** sobre los residuos benignos positivos $r_i$, el motor ajusta el umbral analítico log-normal:

   $$
   \tau = \exp(\mu_{\log} + k_{\text{risk}} \cdot \sigma_{\log})
   $$

   donde $\mu_{\log}$ y $\sigma_{\log}$ son la media y desviación estándar de $\ln(r_i)$.

5. **`EXEC_MONITOR` (resto del flujo):** evaluación continua en tiempo real; toda trama con $\text{RMSE} > \tau$ se marca como alerta (`alert: true`). Al finalizar, el sensor consulta `getsockopt(..., PACKET_STATISTICS)` y reporta `rx_packets`, `kernel_drops` y `tx_delta`.

> **Regla de dimensionamiento de ventanas:** la suma `fm_grace + ad_grace + calib_pkts` debe quedar **estrictamente contenida** dentro del tráfico benigno puro de la captura o de la ventana inicial de planta. Si el ataque comienza antes de cerrar `CALIBRATION`, se produce *baseline poisoning* y $\tau$ se dispara artificialmente, cegando la detección.

### 3.5. Diagnóstico de fenómenos de campo (hallazgos certificados en `v0.5.0`)

Dos comportamientos físicos documentados durante la validación OT/SCADA que debes saber reconocer al leer gráficas y logs:

* **Calibración hiperceñida en *polling* SCADA sintético o excesivamente regular:** cuando el tráfico benigno de calibración tiene varianza casi nula (cadencia fija exacta y tramas idénticas), $\sigma_{\log}$ cae a valores muy pequeños (en el Escenario 3 sigiloso cayó a $\sigma_{\log} = 0.1312$, fijando $\tau = 0.5278$). Un pequeño *jitter* del planificador de SO de pocos milisegundos puede cruzar momentáneamente ese umbral generando ráfagas de falsos positivos (`157` alertas en Fase 1, `15.30 %`, aun con el techo benigno en `0.6338` muy por debajo del suelo de ataque en `1.2039`, `AUC = 0.9975`).

  * *Mitigación operativa actual (`v0.5.0`):* si detectas $\sigma_{\log}$ inferior a `0.15` en un entorno SCADA rígido, calibra con una ventana más amplia (`--calib-pkts 2000` o superior) o aplica un `--tau` manual auditado sobre el percentil benigno; en `v0.6.0` esto quedará automatizado con un suelo configurable en `threshold.py`.

* **Histéresis de la ventana amortiguada lenta (**$\lambda = 0.01$**):** `AfterImage` mantiene una ventana de horizonte cercano a 1 minuto ($\lambda = 0.01$). Tras un ataque intenso de escrituras múltiples (`FC 0x10`), el estado estadístico de esa ventana tarda decenas de segundos en decaer hacia el suelo benigno. Si encadenas un segundo ataque sigiloso (`FC 0x06`) justo después sin pausa de enfriamiento, su RMSE heredará residuo de la fase anterior.

  * *Mitigación operativa:* intercala al menos `90–120 segundos` de tráfico benigno (o reinicia el sensor en frío) cuando quieras aislar la separabilidad pura de dos vectores de ataque consecutivos.

### 3.6. Ejemplos prácticos B: Escenarios certificados en vivo sobre `enp3s0`

#### Ejemplo B.1 — Línea base benigna IoT (`Mirai`, 15.000 tramas a `1,000 pkt/s`)

**Paso 1 (en `LAB-LNX-02`):** lanzar el sensor pasivo antes de iniciar la inyección:

```
sudo .venv/bin/kitsune live \
  --interface enp3s0 \
  --limit 15000 \
  --fm-grace 1000 \
  --ad-grace 2000 \
  --calib-pkts 1500 \
  --burn-in 200 \
  --k-risk 3.0902 \
  --format ndjson \
  --out /tmp/live_span_mirai.ndjson


```

**Paso 2 (en `LAB-ATK-01`):** inyectar las primeras `15,000` tramas benignas por `lan2`:

```
sudo tcpreplay --intf1=eth0 --pps=1000 --limit=15000 ~/pcaps/mirai.pcap


```

**Resultado de referencia certificado (`v0.5.0`):** `16,325 RX / 0 drops`, `TX Delta = 0`, $\tau = 0.9197$, pico benigno `0.7055` inferior a $\tau$, **`FPR = 0.000%` (`0` alertas)**.

#### Ejemplo B.2 — Benchmark OT/SCADA Modbus/TCP (puerto `502`: intruso y sigiloso)

**Caso 2A — Intrusión desde estación no autorizada (`10.10.1.99`** $\to$ **PLC):**

En `LAB-LNX-02`:

```
sudo .venv/bin/kitsune live \
  --interface enp3s0 \
  --limit 6000 \
  --fm-grace 500 \
  --ad-grace 1500 \
  --calib-pkts 1500 \
  --burn-in 200 \
  --format ndjson \
  --out /tmp/live_span_ot_modbus.ndjson


```

En `LAB-ATK-01`:

```
sudo python3 scripts/ot_modbus_injector.py --iface eth0 --pps 500


```

Auditoría forense en `LAB-LNX-02`:

```
uv run python scripts/audit_ot_modbus.py /tmp/live_span_ot_modbus.ndjson


```

* **Referencia certificada (`v0.5.0`):** `0 drops`, `0 TX`, $\tau = 0.9507$, `FPR = 0.000%` (`0/1,028`), `TPR = 99.86%` (detección a `+3` paquetes del inicio del ataque), `SNR = 2.09x`, **`AUC = 1.0000`**, `EER = 0.0000`, `TPR@FPR=0 = 100.00%`.

**Caso 2B — Prueba de frontera sigilosa (suplantación completa de MAC/IP/puerto de HMI `10.10.1.5`):**

En `LAB-LNX-02`:

```
sudo .venv/bin/kitsune live \
  --interface enp3s0 \
  --limit 6000 \
  --fm-grace 500 \
  --ad-grace 1500 \
  --calib-pkts 1500 \
  --burn-in 200 \
  --format ndjson \
  --out /tmp/live_span_ot_stealth.ndjson


```

En `LAB-ATK-01`:

```
sudo python3 scripts/ot_modbus_stealth_injector.py --iface eth0 --pps 500


```

Auditoría y regeneración de la gráfica multipanel sin ensuciar `uv.lock` en `LAB-LNX-02`:

```
uv run python scripts/audit_ot_stealth.py /tmp/live_span_ot_stealth.ndjson
uv run --with matplotlib python scripts/plot_live_span_ot.py


```

* **Referencia certificada (`v0.5.0`):** `6,000 RX / 0 drops`, `0 TX`, $\tau = 0.5278$, `100.00%` en escrituras directas `FC 0x10`/`FC 0x06` (`294/294`), `SNR = 2.76x`, **`AUC = 0.9975`**, `EER = 0.0060`, `TPR@FPR=0 = 99.39%`.

#### Ejemplo B.3 — Operación continua 24/7 en modo `--alerts-only` con monitoreo en vivo

Terminal 1 (sonda pasiva protegida contra suspensión):

```
sudo systemd-inhibit --what=idle:sleep:handle-lid-switch \
  --who="kitsune-nids" --why="Sensor SPAN continuo" \
  .venv/bin/kitsune live \
    --interface enp3s0 \
    --limit 0 \
    --fm-grace 1000 \
    --ad-grace 2000 \
    --calib-pkts 2000 \
    --burn-in 300 \
    --alerts-only \
    --format ndjson \
    --out /tmp/kitsune_alerts_24x7.ndjson


```

Terminal 2 (vigilancia de alertas en tiempo real y huella RSS):

```
# Seguir alertas conforme se escriben en disco
tail -f /tmp/kitsune_alerts_24x7.ndjson

# Vigilar consumo de memoria residente (RSS) y CPU del proceso cada 5 segundos
watch -n 5 'ps -eo pid,pcpu,pmem,rss,cmd | grep "[k]itsune live"'


```

* **Detención limpia:** pulsa `Ctrl+C` (`SIGINT`) una sola vez en Terminal 1 para que el *handler* cierre el *socket*, imprima el sumario final de `PACKET_STATISTICS` (`drops` y `TX Delta`) y vacíe el búfer del fichero NDJSON.

### 3.7. Operación *Appliance* en `LAB-KITSUNE-01`: BPF en kernel, `systemd` (`CAP_NET_RAW`) y *soak test*

Con el nodo dedicado **`LAB-KITSUNE-01`** (Debian 13 mínimo sobre ESXi `LAB-IND-01`, `2 vCPU`, `2048 MB` RAM, interfaz de gestión `ens224` e interfaz pasiva `ens192` en `PG-SPAN-OT` / `VLAN 4095`), la sonda se despliega como servicio desatendido sin privilegios completos de `root` y con descarte de ruido IT en espacio de kernel.

#### 3.7.1. Filtrado cBPF en kernel (`--bpf`) y matiz `802.1Q` (`VLAN 4095`)

`kitsune live --bpf` compila expresiones estándar `tcpdump`/`libpcap` mediante `ctypes` (`src/kitsune/features/bpf.py`, sin añadir dependencias a `uv.lock`) y adjunta el *bytecode* al socket `AF_PACKET` con `SO_ATTACH_FILTER` **antes** de `bind()`, descartando tráfico irrelevante en el kernel antes de entrar en Python.

> **Nota crítica sobre *trunks* `802.1Q` (`VLAN 4095` en ESXi):** Una expresión como `tcp port 502` solo coincide con tramas Ethernet **sin etiqueta VLAN**. Para capturar tráfico tanto sin etiquetar como etiquetado `802.1Q` en el puerto espejo, incluir explícitamente la rama `vlan and ...`:

```bash
# Captura enfocada a OT (Modbus/TCP + ARP) en trunk VLAN 4095 y enlaces sin etiqueta
.venv/bin/kitsune live -i ens192 \
  --bpf "(tcp port 502 or arp) or (vlan and (tcp port 502 or arp))" \
  --min-sigma-log 0.15 --alerts-only --out /var/log/kitsune/alerts.ndjson

# Alternativa: ingesta amplia descartando ruido multicast/descubrimiento IT
.venv/bin/kitsune live -i ens192 \
  --bpf "not (udp port 5353 or udp port 1900 or udp port 137 or udp port 138)" \
  --min-sigma-log 0.15 --alerts-only --out /var/log/kitsune/alerts.ndjson
```

#### 3.7.2. Despliegue `systemd` con privilegios mínimos (`CAP_NET_RAW`)

La plantilla `deploy/kitsune-sensor.service` ejecuta la sonda bajo el usuario no privilegiado `parad` otorgando únicamente `AmbientCapabilities=CAP_NET_RAW` (`NoNewPrivileges=true`, `ProtectSystem=strict`, `MemoryMax=1536M`, directorio gestionado `/var/log/kitsune` y volcado inmediato `buffering=1` + cierre limpio por `SIGTERM` para escribir `session_summary`).

Secuencia de instalación y operación en `LAB-KITSUNE-01`:

```bash
cd ~/Kitsune-py && git pull
sudo cp deploy/kitsune-sensor.env.example /etc/default/kitsune-sensor
sudo cp deploy/kitsune-sensor.service /etc/systemd/system/kitsune-sensor.service
sudo nano /etc/default/kitsune-sensor   # Ajustar KITSUNE_BPF si aplica
sudo systemctl daemon-reload
sudo systemctl enable --now kitsune-sensor.service

# Verificación de estado, logs y privilegios efectivos
systemctl status kitsune-sensor.service --no-pager
journalctl -u kitsune-sensor.service -n 30 --no-pager
```

#### 3.7.3. Auditoría de *soak test* prolongado (`scripts/soak_telemetry.py`)

Para certificar la poda $\mathcal{O}(1)$ de `incStatDB`, la estabilidad de `VmRSS` dentro de la cota de `2 GB` de la VM y el silencio absoluto `0 TX` durante sesiones prolongadas (2–4+ horas en desatendido), lanzar el colector ligero (*stdlib-only*):

```bash
# Ejecutar en tmux en LAB-KITSUNE-01 mientras corre kitsune-sensor.service
python3 scripts/soak_telemetry.py \
  --match "kitsune live" \
  --interface ens192 \
  --interval 30 \
  --alerts-file /var/log/kitsune/alerts.ndjson \
  --out /tmp/soak_lab_kitsune_01.ndjson
```

**Criterios de certificación (DoD `v0.6.0`):**
* `passive_silence_ok: true` (`nic_tx_delta == 0` durante toda la ventana).
* `peak_hwm_mb < 1536` con `rss_slope_kb_per_hour` estabilizado tras las fases de gracia (sin fuga lineal de memoria).
* `nic_rx_dropped_delta == 0` y `kernel_drops == 0` en el registro `session_summary` al detener el servicio.


#### 3.7.4. Hallazgos de campo y diagnóstico certificado (Bloque 4B)

La validación de extremo a extremo sobre `LAB-KITSUNE-01` (commit `76507b2`, acta en `docs/acta-bloque-4b.md` y *backlog* en `docs/lessons-learned-and-backlog.md`) fija cuatro reglas operativas obligatorias para despliegues SPAN virtualizados:

1. **Enlace físico vs. asignación de *vSwitch* en ESXi:** Que la NIC física de espejo muestre enlace `1000 Mbps UP` no garantiza tráfico en `ens192`. Verificar siempre en el hipervisor que el *uplink* físico esté explícitamente asignado a `vSwitch1` (`PG-SPAN-OT`, `VLAN 4095`, modo promiscuo en *Accept*) antes de depurar el sensor.
2. **Endurecimiento `systemd` (`AF_NETLINK` y comillas en `--bpf`):** `RestrictAddressFamilies` debe incluir `AF_PACKET AF_NETLINK` (solo `AF_PACKET` bloquea consultas de interfaz al arranque). Usar siempre `--format ndjson --out <ruta>` y entrecomillar la expresión cBPF (`--bpf "(tcp port 502) or (vlan and tcp port 502)"`) para evitar rupturas de *tokenización* en `ExecStart`.
3. **Separación de contadores (`kernel_drops` vs. `nic_rx_dropped`):** Un valor `kernel_drops: 0` en `session_summary` acredita que el anillo `AF_PACKET` y el motor `AfterImage`/`KitNET` no pierden tramas; si `soak_telemetry.py` reporta `nic_rx_dropped_delta > 0`, auditar el borde virtual del hipervisor (`e1000e` vs. `vmxnet3`, tramas `802.1Q`).
4. **Lectura del *soak test* en arranque frío:** Evaluar la estabilidad de memoria sobre la meseta post-*warm-up* (`~161.4 MiB` frente a `MemoryMax=1536M` en el Bloque 4B) y no sobre la pendiente lineal global de ventanas cortas (5 min), donde domina la carga inicial de Python/NumPy/KitNET.

---

## 4. Bloque C — Gobernanza GitHub Dual, Guardrails Anti-Regresión y CI

### 4.1. Topología SSH dual (`origin` y `upstream`) e identidad `noreply` (`GH007`)

El repositorio local en `~/workspace/Kitsune-py` empuja de forma simétrica al fork personal y a la organización oficial mediante autenticación SSH Ed25519:

| Remoto | URL SSH | Propósito | 
| ----- | ----- | ----- | 
| **`origin`** | `git@github.com:paradiselord-dev/Kitsune-py.git` | Fork personal / portafolio sincronizado | 
| **`upstream`** | `git@github.com:kitsune-research/Kitsune-py.git` | Repositorio canónico de la organización y fuente de Releases | 

**Verificación de identidad (protección anti-rechazo `GH007` por correo privado) y remotos:**

```
git remote -v
git config --get user.name
git config --get user.email
ssh -T git@github.com


```

* **Valores obligatorios:** `user.name = paradiselord-dev` y `user.email = 331220296+paradiselord-dev@users.noreply.github.com`.

### 4.2. Flujo único de publicación con `git ship` y *hook* `.git/hooks/pre-push`

Para eliminar olvidos de sincronización entre `origin` y `upstream`, toda publicación en `main` utiliza el alias local `git ship`:

```
# Verificar definición del alias en .git/config
git config --get alias.ship
# Salida esperada:
# !f() { git add -A && git commit -m "$1" && git push origin main && git push upstream main; }; f


```

Antes de que `git push` envíe ningún objeto a GitHub, el *hook* `.git/hooks/pre-push` ejecuta la barrera local de validación:

```
uv run pytest tests/ -q \
  && uv run kitsune --help >/dev/null \
  && uv run python -m kitsune --help >/dev/null \
  && uv run kitsune live --help >/dev/null


```

**Estándar obligatorio de mensajes (Conventional Commits):**
`<tipo>(<ámbito>): <descripción imperativa en presente>`

* `feat(live): ...` / `feat(cli): ...` — nuevas funcionalidades.

* `fix(ci): ...` / `fix(tests): ...` / `fix(afterimage): ...` — correcciones.

* `docs(readme): ...` / `docs(testbed): ...` / `docs(spec): ...` — documentación técnica.

* `chore(release): ...` — subidas de versión y mantenimiento de metadatos.

> **Precaución antes de lanzar `git ship`:** como el alias incluye `git add -A`, ejecuta siempre `git status --short` antes para garantizar que no haya archivos temporales, capturas `.pcap`/`.ndjson` ni artefactos de prueba sin ignorar dentro de `~/workspace/Kitsune-py`.

### 4.3. Los cinco *guardrails* anti-regresión (Linux, Windows `cp1252`, PowerShell y Rich)

Todo parche sobre `src/kitsune/`, `tests/` o `.github/workflows/ci.yml` debe respetar estas cinco reglas nacidas de incidencias reales ya resueltas en CI:

1. **Posición inviolable de `from __future__ import annotations`:** debe ser siempre la primera sentencia ejecutable del módulo Python. Insertar un `import` por encima provoca `SyntaxError` inmediato.

2. **Blindaje de consola Windows (`cp1252`):** `src/kitsune/cli.py` debe conservar `reconfigure(encoding="utf-8", errors="replace")` sobre `sys.stdout` y `sys.stderr`, y `ci.yml` debe mantener `PYTHONUTF8: "1"`.

3. **Variables de entorno en `env:` del *job* (compatibilidad PowerShell):** en `.github/workflows/ci.yml`, `NO_COLOR: "1"` y `TERM: "dumb"` van **en el bloque `env:` del *job***, jamás como prefijo POSIX inline (`NO_COLOR=1 uv run ...`) dentro de `run:`, porque `windows-latest` ejecuta `run:` en PowerShell y falla con `The term 'NO_COLOR=1' is not recognized`.

4. **Saneado de secuencias ANSI en tests de CLI:** en *runners* Linux con `GITHUB_ACTIONS=true`, Rich puede inyectar códigos de color que parten nombres de opciones (`--interface`). Los tests que validan `--help` (`tests/test_live_capture.py`) deben fijar `NO_COLOR=1`/`TERM=dumb` y limpiar escapes con la expresión regular `\x1b\[[0-9;]*m`.

5. **Aislamiento de `uv.lock`:** si `uv sync --locked` falla tras un cambio en `pyproject.toml`, ejecuta `uv lock && uv sync --locked` antes de hacer `commit`; nunca modifiques `uv.lock` a mano.

### 4.4. Protocolo paso a paso de *Release* SemVer y corrección segura de etiquetas

Secuencia exacta certificada en `v0.5.0`:

1. **Auditar referencias a la versión saliente (`X.Y.Z`) antes de editar:**

   ```
   grep -rn "0\.5\.0" src/ tests/ .github/ pyproject.toml
   
   
   ```

2. **Actualizar la versión en exactamente tres archivos fuente:**

   * `pyproject.toml` (`version = "X.Y.Z"`)

   * `src/kitsune/__init__.py` (`__version__ = "X.Y.Z"`)

   * `README.md` (cabecera `# Kitsune NIDS (vX.Y.Z)`)
     *(Los memorandos históricos como `docs/TECH_MEMO_v0.4.0_*` permanecen congelados y no se renombran).*

3. **Resincronizar el grafo bloqueado y verificar el árbol:**

   ```
   uv lock && uv sync --locked && git status --short
   
   
   ```

4. **Publicar el *commit* de versión en ambos remotos y esperar el `6/6` verde en GitHub Actions:**

   ```
   git ship "chore(release): bump version to X.Y.Z"
   
   
   ```

5. **Crear y empujar la etiqueta anotada una vez confirmado CI en verde:**

   ```
   git tag -a vX.Y.Z -m "vX.Y.Z: Descripción técnica del hito"
   git push origin vX.Y.Z && git push upstream vX.Y.Z
   
   
   ```

6. **Publicar la Release en GitHub** (`kitsune-research/Kitsune-py` $\to$ *Releases* $\to$ *Draft a new release* sobre `vX.Y.Z`) y confirmar estado final:

   ```
   git describe --tags --exact-match && git status --short
   
   
   ```

* **Regla de oro sobre etiquetas publicadas:** una vez publicada la Release oficial en GitHub (como `v0.4.0` o `v0.5.0`), **nunca se reescribe ni se mueve su tag**. Solo si una etiqueta recién empujada *aún sin Release publicada* apunta a un *commit* que falló en CI (como ocurrió con el fallo de PowerShell antes de publicar `v0.5.0`), se reasigna sobre el *commit* corregido en verde:

  ```
  git tag -f -a vX.Y.Z -m "vX.Y.Z: Descripción técnica del hito"
  git push --force origin vX.Y.Z && git push --force upstream vX.Y.Z
  
  
  ```

### 4.5. Matriz de diagnóstico rápido ante fallos de CI

| Síntoma en GitHub Actions | Causa raíz | Solución quirúrgica | 
| ----- | ----- | ----- | 
| `The term 'NO_COLOR=1' is not recognized` solo en `windows-latest` | Prefijo de variable POSIX en paso `run:` ejecutado por PowerShell | Mover `NO_COLOR: "1"` y `TERM: "dumb"` al bloque `env:` del *job* en `.github/workflows/ci.yml`. | 
| `AssertionError` buscando `--interface` en `test_cli_live_help` solo en `ubuntu-24.04` | Rich inserta secuencias ANSI partiendo flags bajo `GITHUB_ACTIONS=true` | Inyectar `NO_COLOR=1`/`TERM=dumb` en el `CliRunner` y aplicar `re.sub(r"\x1b\[[0-9;]*m", "", output)`. | 
| `UnicodeEncodeError: 'charmap' codec can't encode...` en Windows | Consola heredada `cp1252` sin reconfiguración UTF-8 | Verificar `PYTHONUTF8: "1"` en CI y `sys.stdout.reconfigure(encoding="utf-8", errors="replace")` en `cli.py`. | 
| `SyntaxError: from __future__ imports must occur at the beginning of the file` | Parche insertó un `import` encima de `from __future__` | Mover `from __future__ import annotations` a la primera línea ejecutable del módulo. | 
| `error: The lockfile at uv.lock needs to be updated, but --locked was provided` | Cambió `pyproject.toml` (o `version`) sin regenerar `uv.lock` | Ejecutar `uv lock && uv sync --locked` e incluir `uv.lock` en el *commit*. | 
| Error `GH007: Your push would publish a private email address` | Correo real en la configuración Git del *commit* | Configurar `user.email` con `331220296+paradiselord-dev@users.noreply.github.com` y enmendar el autor (`git commit --amend --reset-author`). | 

### 4.6. Ejemplo práctico C: Ciclo íntegro de parcheo, validación y publicación dual

```
cd ~/workspace/Kitsune-py

# 1. Confirmar punto de partida limpio y sincronizado
git fetch origin && git fetch upstream
git status --short

# 2. (Tras editar código o documentación) Auditar el diff exacto
git diff --stat
git diff

# 3. Pre-flight local completo (misma matriz lógica que el hook pre-push + cobertura)
uv run pytest tests/ -v --tb=short --cov=kitsune --cov-report=term-missing
NO_COLOR=1 TERM=dumb uv run kitsune --help >/dev/null
NO_COLOR=1 TERM=dumb uv run python -m kitsune --help >/dev/null
NO_COLOR=1 TERM=dumb uv run kitsune live --help >/dev/null

# 4. Revisar que no haya ficheros basura antes de git add -A
git status --short

# 5. Publicar en origin (paradiselord-dev) y upstream (kitsune-research)
git ship "fix(scope): descripcion concisa del cambio"

# 6. Confirmar convergencia de HEAD en local, origin y upstream
git rev-parse --short HEAD origin/main upstream/main


```

* **Verificación final:** los tres hashes devueltos por `git rev-parse --short` son idénticos y la pestaña **Actions** en `kitsune-research/Kitsune-py` marca los `6/6` *jobs* en verde.

## 5. Apéndice — Checklists Operativos (Apertura, Ejecución y Apagado en Frío)

### Checklist 1: Pre-vuelo del banco físico (antes de inyectar)

| Paso | Nodo | Comando / Verificación | Criterio OK | 
| ----- | ----- | ----- | ----- | 
| 1 | `LAB-SEC-01` | `show system virtual-switch` | `span enable`, `lan2` $\to$ `lan4`, `span-direction rx` | 
| 2 | `LAB-ATK-01` | `sudo bash scripts/prep_injector.sh eth0` | `gro/gso/tso off` confirmados | 
| 3 | `LAB-LNX-02` | `ip addr show dev enp3s0` | Sin IPv4 ni IPv6 | 
| 4 | `LAB-LNX-02` | `sudo bash scripts/verify_span.sh enp3s0` | `PROMISC=ON`, `TX Delta = 0` | 
| 5 | `LAB-LNX-02` | `uv sync --locked && uv run pytest tests/ -q` | `23 passed`, `kitsune-nids 0.5.0` | 

### Checklist 2: Cierre limpio y apagado en frío del laboratorio

```
# En LAB-LNX-02:
# 1. Restaurar NIC de captura
sudo ip link set dev enp3s0 promisc off
ip link show dev enp3s0 | grep -o "PROMISC" || echo "PROMISC=OFF confirmado"

# 2. Respaldar trazas útiles fuera de /tmp y fuera del árbol Git
mkdir -p ~/kitsune_lab_backups
cp -n /tmp/live_span_*.ndjson ~/kitsune_lab_backups/ 2>/dev/null || true

# 3. Verificar árbol Git limpio y sincronizado
git -C ~/workspace/Kitsune-py status --short
git -C ~/workspace/Kitsune-py rev-parse --short HEAD origin/main upstream/main

# 4. Apagar nodos en orden seguro:
#    LAB-ATK-01 (sudo poweroff) -> LAB-LNX-02 (sudo poweroff) -> LAB-SEC-01 (corte alimentación)


```