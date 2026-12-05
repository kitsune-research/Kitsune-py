# Anatomía del Espacio Vectorial $\mathbb{R}^{100}$: Extractor `AfterImage`

> **Referencia fundacional:** Y. Mirsky, T. Doitshman, Y. Elovici y A. Shabtai, *"Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection"*, NDSS 2018.

En `Kitsune-py`, cada paquete de red capturado en la interfaz se transforma en tiempo real en un vector numérico denso $\mathbf{x} \in \mathbb{R}^{100}$ sin inspeccionar el *payload* (cifrado o en claro) y sin almacenar historiales de paquetes en memoria. Este documento desglosa la intuición física, la formulación matemática y el significado forense de cada una de las 100 dimensiones.

---

## 1. El Problema de las Ventanas Deslizantes y la Solución `AfterImage`

Un detector de anomalías en red necesita contexto temporal: un paquete TCP SYN de 60 bytes es completamente normal aislado, pero 5.000 paquetes SYN idénticos en 200 milisegundos constituyen un escaneo horizontal o una inundación *SYN flood*.

* **Enfoque clásico (ventanas deslizantes):** Guarda los últimos $N$ paquetes o los paquetes de los últimos $T$ segundos en una cola en memoria. Su coste espacial y temporal escala como $\mathcal{O}(n)$ con el caudal de red, colapsando la RAM y la caché de CPU ante ráfagas volumétricas.
* **Enfoque `AfterImage` (estadísticas incrementales amortiguadas):** Mantiene únicamente **5 escalares por flujo y escala temporal**, actualizados en $\mathcal{O}(1)$ cada vez que llega un paquete. En lugar de cortar abruptamente el pasado fuera de una ventana fija, aplica un decaimiento exponencial continuo en función del tiempo transcurrido ($\Delta t$) desde el último evento.

---

## 2. Las 5 Escalas Temporales ($\lambda$)

Cuando llega un paquete en el instante $t_{\text{cur}}$ sobre un flujo cuyo último paquete ocurrió en $T_{\text{last}}$, el extractor calcula el intervalo $\Delta t = t_{\text{cur}} - T_{\text{last}}$ y el factor de amortiguamiento:

$$\gamma = d_\lambda(\Delta t) = 2^{-\lambda \Delta t}$$

Cada característica se evalúa simultáneamente en **5 horizontes temporales** definidos por el parámetro de decaimiento $\lambda \in \{5, 3, 1, 0.1, 0.01\}$:

| $\lambda$ | Vida media ($1/\lambda$) | Horizonte efectivo aproximado | Qué fenómenos de red captura mejor |
| :--- | :--- | :--- | :--- |
| **`5`** | `0.20 s` | **~100 ms** | Micro-ráfagas (*micro-bursts*), inundaciones DoS instantáneas y tormentas ARP. |
| **`3`** | `0.33 s` | **~500 ms** | Escaneos rápidos de puertos (*SYN/UDP scan*) y negociación de *handshakes* TCP/TLS. |
| **`1`** | `1.00 s` | **~1.5 s** | Ráfagas cortas de fuerza bruta (SSH/Telnet/HTTP) y secuencias de comandos interactivos. |
| **`0.1`** | `10.0 s` | **~10 s** | Transferencias sostenidas, *scraping* automatizado y sesiones anómalas de aplicación. |
| **`0.01`** | `100 s` | **~1 min** | Exfiltración lenta de datos, *beaconing* periódico de C2 y derivas de comportamiento. |

---

## 3. Estado Incremental y Estadísticas 1D / 2D

Para cada flujo $i$ y ventana $\lambda$, `AfterImage` mantiene la tupla de estado mínimo:

$$IS_{i,\lambda} := (w, LS, SS, SR_{ij}, T_{\text{last}})$$

Al recibir un paquete de longitud $x_{\text{cur}}$ bytes, el estado se actualiza en tres operaciones aritméticas:

$$w \leftarrow \gamma w + 1, \qquad LS \leftarrow \gamma LS + x_{\text{cur}}, \qquad SS \leftarrow \gamma SS + x_{\text{cur}}^2$$

*(Nota sobre resiliencia DoS: ante ataques de spoofing masivo con IPs/MACs aleatorias, `Kitsune-py` ejecuta poda amortizada en $\mathcal{O}(1)$ purgando entradas inactivas cuyo peso amortiguado colapsa por debajo de $w < \epsilon$, manteniendo la huella de RAM acotada).*

A partir de esa tupla se derivan **3 estadísticas unidimensionales (1D)** sobre el tráfico saliente y **4 estadísticas bidimensionales (2D)** que miden la relación entre el flujo saliente ($i$) y el entrante ($j$):

### Estadísticas 1D (3 métricas por ventana)
1. **`weight` ($w$):** Peso temporal acumulado. Actúa como un contador suavizado de paquetes recientes: crece rápido durante ráfagas intensas y decae exponencialmente en silencio.
2. **`mean` ($\mu$):** Tamaño medio amortiguado de paquete en bytes:
   $$\mu = \frac{LS}{w}$$
3. **`std` ($\sigma$):** Desviación estándar amortiguada del tamaño de paquete (dispersión respecto a $\mu$):
   $$\sigma = \sqrt{\max\left(0, \frac{SS}{w} - \mu^2\right)}$$

### Estadísticas 2D Bidireccionales (4 métricas adicionales por ventana)
4. **`magnitude` ($M_{ij}$):** Norma euclídea de las medias de tamaño en ambos sentidos ($i$: saliente, $j$: entrante). Mide la intensidad conjunta del intercambio:
   $$M_{ij} = \sqrt{\mu_i^2 + \mu_j^2}$$
5. **`radius` ($R_{ij}$):** Norma euclídea de las desviaciones estándar en ambos sentidos. Cuantifica la variabilidad combinada del canal:
   $$R_{ij} = \sqrt{\sigma_i^2 + \sigma_j^2}$$
6. **`cov` ($Cov_{ij}$):** Covarianza residual amortiguada entre el tamaño de los paquetes enviados y recibidos, calculada a partir de la suma de productos cruzados de residuos $SR_{ij}$:
   $$Cov_{ij} = \frac{SR_{ij}}{w_i + w_j}$$
7. **`pcc` ($P_{ij}$):** Coeficiente de correlación de Pearson entre ambos sentidos del flujo, acotado en $[-1, 1]$. Revela si las respuestas del destino guardan proporción lineal con las peticiones del origen:
   $$P_{ij} = \frac{Cov_{ij}}{\sigma_i \cdot \sigma_j}$$

---

## 4. Los 4 Contextos de Red y su Lectura Forense

`AfterImage` agrupa el tráfico en **4 niveles de granularidad** desde capa de enlace (L2) hasta sesión de transporte (L4), sumando $3 + 3 + 7 + 7 = 20$ estadísticas por ventana $\times 5$ ventanas $= \mathbf{100}$ **características**:

| Rango de índices | Prefijo | Clave de agregación | Estadísticas por $\lambda$ | Ventanas | Total |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **`00 – 14`** | **`MI_dir`** | `SrcMAC-IP` (1D saliente) | `weight`, `mean`, `std` (3) | 5 | **15** |
| **`15 – 29`** | **`H`** | `SrcIP` (1D saliente) | `weight`, `mean`, `std` (3) | 5 | **15** |
| **`30 – 64`** | **`HH`** | `SrcIP` $\leftrightarrow$ `DstIP` (1D + 2D) | `weight`, `mean`, `std`, `magnitude`, `radius`, `cov`, `pcc` (7) | 5 | **35** |
| **`65 – 99`** | **`HpHp`** | `SrcIP:Port` $\leftrightarrow$ `DstIP:Port` (1D + 2D) | `weight`, `mean`, `std`, `magnitude`, `radius`, `cov`, `pcc` (7) | 5 | **35** |

### ¿Por qué 100 características y no 115?
El artículo original de NDSS 2018 contemplaba un quinto grupo de 15 características (`HH_jit`, 3 métricas $\times$ 5 ventanas) dedicado al *jitter* entre paquetes. `Kitsune-py` omite deliberadamente esas 15 dimensiones para evitar colas de retardo inter-paquete y garantizar que el cálculo por paquete sea estrictamente $\mathcal{O}(1)$ y determinista.

### Qué detecta cada bloque en un incidente real
* **`MI_dir` (`SrcMAC-IP`, 15 features):** Perfil de emisión de una interfaz física asociada a una IP. Reacciona de inmediato ante **suplantación ARP (*ARP spoofing*)**, cambios anómalos de dirección MAC o dispositivos recién conectados que inyectan tráfico fuera de patrón.
* **`H` (`SrcIP`, 15 features):** Comportamiento global de un *host* emisor hacia toda la red. Es el primer bloque en dispararse ante **escaneos horizontales** (como la fase de propagación de *Mirai*, donde un nodo envía miles de paquetes pequeños a múltiples IPs) o infecciones que convierten el equipo en nodo de ataque saliente.
* **`HH` (`Channel`: `SrcIP` $\leftrightarrow$ `DstIP`, 35 features):** Dinámica bidireccional entre dos máquinas. Las métricas 2D (`magnitude`, `radius`, `cov`, `pcc`) detectan **asimetrías severas**: por ejemplo, una exfiltración masiva donde un *host* envía paquetes de MTU máxima (`1500 B`) recibiendo solo pequeños `ACK` (`60 B`), o una denegación de servicio dirigida hacia un único servidor.
* **`HpHp` (`Socket`: `SrcIP:Port` $\leftrightarrow$ `DstIP:Port`, 35 features):** Aislamiento a nivel de socket TCP/UDP. Permite detectar **ataques quirúrgicos contra un servicio concreto** (fuerza bruta en Telnet/SSH, inyección de comandos sobre puertos industriales o abuso de un servicio específico) incluso cuando el resto del tráfico legítimo entre ambos *hosts* sigue operando con normalidad.

---

## 5. Puente hacia `KitNET`: Partición Correlacional (`corClust`)

El vector $\mathbf{x} \in \mathbb{R}^{100}$ no se entrega a una única red neuronal monolítica (cuyo coste de entrenamiento crecería como $\mathcal{O}(n^2) = 100^2$). Durante el período de calibración inicial (`FM_grace_period`), `corClust` mide la matriz de distancia de correlación entre las 100 características:

$$D_{ij} = 1 - \frac{C_{ij}}{\sqrt{c_{rs}^{(i)}} \sqrt{c_{rs}^{(j)}}}$$

Mediante *clustering* jerárquico aglomerativo, agrupa las características altamente correlacionadas en $k$ subespacios disjuntos garantizando que ningún grupo supere $m \le 10$ entradas. Cada subespacio alimenta a un autoencoder ligero independiente en la capa $L^{(1)}$, reduciendo la complejidad asintótica de $\mathcal{O}(n^2)$ a $\mathcal{O}(k \cdot m^2 + k^2) = \mathcal{O}(k^2)$.

---

## 6. Índice Canónico Completo (`00 – 99`)

<!-- AUTO-GENERATED-FEATURES-TABLE-START -->
| Índice | Nombre canónico (`NetStat`) | Contexto de flujo | Horizonte temporal | Estadística |
| :---: | :--- | :--- | :--- | :--- |
| `00` | `MI_dir_5_weight` | L2/L3 Origen (`SrcMAC-IP`) | 5 | `weight` |
| `01` | `MI_dir_5_mean` | L2/L3 Origen (`SrcMAC-IP`) | 5 | `mean` |
| `02` | `MI_dir_5_std` | L2/L3 Origen (`SrcMAC-IP`) | 5 | `std` |
| `03` | `MI_dir_3_weight` | L2/L3 Origen (`SrcMAC-IP`) | 3 | `weight` |
| `04` | `MI_dir_3_mean` | L2/L3 Origen (`SrcMAC-IP`) | 3 | `mean` |
| `05` | `MI_dir_3_std` | L2/L3 Origen (`SrcMAC-IP`) | 3 | `std` |
| `06` | `MI_dir_1_weight` | L2/L3 Origen (`SrcMAC-IP`) | 1 | `weight` |
| `07` | `MI_dir_1_mean` | L2/L3 Origen (`SrcMAC-IP`) | 1 | `mean` |
| `08` | `MI_dir_1_std` | L2/L3 Origen (`SrcMAC-IP`) | 1 | `std` |
| `09` | `MI_dir_0.1_weight` | L2/L3 Origen (`SrcMAC-IP`) | 0.1 | `weight` |
| `10` | `MI_dir_0.1_mean` | L2/L3 Origen (`SrcMAC-IP`) | 0.1 | `mean` |
| `11` | `MI_dir_0.1_std` | L2/L3 Origen (`SrcMAC-IP`) | 0.1 | `std` |
| `12` | `MI_dir_0.01_weight` | L2/L3 Origen (`SrcMAC-IP`) | 0.01 | `weight` |
| `13` | `MI_dir_0.01_mean` | L2/L3 Origen (`SrcMAC-IP`) | 0.01 | `mean` |
| `14` | `MI_dir_0.01_std` | L2/L3 Origen (`SrcMAC-IP`) | 0.01 | `std` |
| `15` | `HH_5_weight_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 5 | `weight_0` |
| `16` | `HH_5_mean_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 5 | `mean_0` |
| `17` | `HH_5_std_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 5 | `std_0` |
| `18` | `HH_5_radius_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 5 | `radius_0_1` |
| `19` | `HH_5_magnitude_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 5 | `magnitude_0_1` |
| `20` | `HH_5_covariance_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 5 | `covariance_0_1` |
| `21` | `HH_5_pcc_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 5 | `pcc_0_1` |
| `22` | `HH_3_weight_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 3 | `weight_0` |
| `23` | `HH_3_mean_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 3 | `mean_0` |
| `24` | `HH_3_std_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 3 | `std_0` |
| `25` | `HH_3_radius_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 3 | `radius_0_1` |
| `26` | `HH_3_magnitude_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 3 | `magnitude_0_1` |
| `27` | `HH_3_covariance_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 3 | `covariance_0_1` |
| `28` | `HH_3_pcc_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 3 | `pcc_0_1` |
| `29` | `HH_1_weight_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 1 | `weight_0` |
| `30` | `HH_1_mean_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 1 | `mean_0` |
| `31` | `HH_1_std_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 1 | `std_0` |
| `32` | `HH_1_radius_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 1 | `radius_0_1` |
| `33` | `HH_1_magnitude_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 1 | `magnitude_0_1` |
| `34` | `HH_1_covariance_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 1 | `covariance_0_1` |
| `35` | `HH_1_pcc_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 1 | `pcc_0_1` |
| `36` | `HH_0.1_weight_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.1 | `weight_0` |
| `37` | `HH_0.1_mean_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.1 | `mean_0` |
| `38` | `HH_0.1_std_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.1 | `std_0` |
| `39` | `HH_0.1_radius_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.1 | `radius_0_1` |
| `40` | `HH_0.1_magnitude_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.1 | `magnitude_0_1` |
| `41` | `HH_0.1_covariance_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.1 | `covariance_0_1` |
| `42` | `HH_0.1_pcc_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.1 | `pcc_0_1` |
| `43` | `HH_0.01_weight_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.01 | `weight_0` |
| `44` | `HH_0.01_mean_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.01 | `mean_0` |
| `45` | `HH_0.01_std_0` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.01 | `std_0` |
| `46` | `HH_0.01_radius_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.01 | `radius_0_1` |
| `47` | `HH_0.01_magnitude_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.01 | `magnitude_0_1` |
| `48` | `HH_0.01_covariance_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.01 | `covariance_0_1` |
| `49` | `HH_0.01_pcc_0_1` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | 0.01 | `pcc_0_1` |
| `50` | `HH_jit_5_weight` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `5_weight` |
| `51` | `HH_jit_5_mean` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `5_mean` |
| `52` | `HH_jit_5_std` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `5_std` |
| `53` | `HH_jit_3_weight` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `3_weight` |
| `54` | `HH_jit_3_mean` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `3_mean` |
| `55` | `HH_jit_3_std` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `3_std` |
| `56` | `HH_jit_1_weight` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `1_weight` |
| `57` | `HH_jit_1_mean` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `1_mean` |
| `58` | `HH_jit_1_std` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `1_std` |
| `59` | `HH_jit_0.1_weight` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `0.1_weight` |
| `60` | `HH_jit_0.1_mean` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `0.1_mean` |
| `61` | `HH_jit_0.1_std` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `0.1_std` |
| `62` | `HH_jit_0.01_weight` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `0.01_weight` |
| `63` | `HH_jit_0.01_mean` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `0.01_mean` |
| `64` | `HH_jit_0.01_std` | Canal Bidireccional (`SrcIP` ↔ `DstIP`) | jit | `0.01_std` |
| `65` | `HpHp_5_weight_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 5 | `weight_0` |
| `66` | `HpHp_5_mean_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 5 | `mean_0` |
| `67` | `HpHp_5_std_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 5 | `std_0` |
| `68` | `HpHp_5_radius_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 5 | `radius_0_1` |
| `69` | `HpHp_5_magnitude_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 5 | `magnitude_0_1` |
| `70` | `HpHp_5_covariance_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 5 | `covariance_0_1` |
| `71` | `HpHp_5_pcc_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 5 | `pcc_0_1` |
| `72` | `HpHp_3_weight_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 3 | `weight_0` |
| `73` | `HpHp_3_mean_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 3 | `mean_0` |
| `74` | `HpHp_3_std_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 3 | `std_0` |
| `75` | `HpHp_3_radius_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 3 | `radius_0_1` |
| `76` | `HpHp_3_magnitude_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 3 | `magnitude_0_1` |
| `77` | `HpHp_3_covariance_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 3 | `covariance_0_1` |
| `78` | `HpHp_3_pcc_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 3 | `pcc_0_1` |
| `79` | `HpHp_1_weight_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 1 | `weight_0` |
| `80` | `HpHp_1_mean_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 1 | `mean_0` |
| `81` | `HpHp_1_std_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 1 | `std_0` |
| `82` | `HpHp_1_radius_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 1 | `radius_0_1` |
| `83` | `HpHp_1_magnitude_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 1 | `magnitude_0_1` |
| `84` | `HpHp_1_covariance_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 1 | `covariance_0_1` |
| `85` | `HpHp_1_pcc_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 1 | `pcc_0_1` |
| `86` | `HpHp_0.1_weight_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.1 | `weight_0` |
| `87` | `HpHp_0.1_mean_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.1 | `mean_0` |
| `88` | `HpHp_0.1_std_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.1 | `std_0` |
| `89` | `HpHp_0.1_radius_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.1 | `radius_0_1` |
| `90` | `HpHp_0.1_magnitude_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.1 | `magnitude_0_1` |
| `91` | `HpHp_0.1_covariance_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.1 | `covariance_0_1` |
| `92` | `HpHp_0.1_pcc_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.1 | `pcc_0_1` |
| `93` | `HpHp_0.01_weight_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.01 | `weight_0` |
| `94` | `HpHp_0.01_mean_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.01 | `mean_0` |
| `95` | `HpHp_0.01_std_0` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.01 | `std_0` |
| `96` | `HpHp_0.01_radius_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.01 | `radius_0_1` |
| `97` | `HpHp_0.01_magnitude_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.01 | `magnitude_0_1` |
| `98` | `HpHp_0.01_covariance_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.01 | `covariance_0_1` |
| `99` | `HpHp_0.01_pcc_0_1` | Socket L4 (`SrcIP:Port` ↔ `DstIP:Port`) | 0.01 | `pcc_0_1` |
<!-- AUTO-GENERATED-FEATURES-TABLE-END -->