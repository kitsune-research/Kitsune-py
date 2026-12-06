# Procesamiento Paso a Paso de Tramas en Kitsune NIDS (`AfterImage` + `KitNET`)

Cada trama que entra en **Kitsune** recorre una tubería lineal y acotada en memoria ($\mathcal{O}(1)$ por paquete): se diseccionan sus cabeceras en 9 escalares, se actualizan 4 tablas hash de estadísticas amortiguadas (`AfterImage`), se ensambla un vector continuo $\vec{x} \in \mathbb{R}^{100}$ y se proyecta a través del ensamble neuronal (`KitNET`) antes de descartar la trama por completo.

---

## 1. Disección de Cabeceras y Construcción de Claves Hash

Al llegar una trama (vía `tshark`/TSV, `Scapy` o interfaz SPAN), el extractor ignora por completo el *payload* de aplicación y lee únicamente **9 campos**:

$$(\, t_{\text{cur}},\; s_{\text{cur}},\; \text{srcMAC},\; \text{dstMAC},\; \text{srcIP},\; \text{dstIP},\; \text{srcPort},\; \text{dstPort},\; \text{proto} \,)$$

Con ellos construye en el acto las **4 claves de indexación** que determinan qué registros internos de `AfterImage` (`incStatDB`) va a tocar esa trama:

| Tabla `incStatDB` | Clave primaria (flujo saliente $S_i$) | Clave espejo (flujo entrante $S_j$) | Regla de degradación si faltan capas |
| :--- | :--- | :--- | :--- |
| **`MI_dir`** *(Host-MAC-IP)* | `srcMAC + "_" + srcIP` | *(unidireccional)* | Si es **ARP** (sin IP), usa `srcMAC` + IP anunciada / `srcMAC`. |
| **`H`** *(Host-IP)* | `srcIP` | *(unidireccional)* | Si no hay cabecera IP (p. ej. ARP/L2 puro), usa `srcMAC`. |
| **`HH`** *(Channel L3)* | `srcIP -> dstIP` | `dstIP -> srcIP` | Si no hay IP, colapsa a `srcMAC -> dstMAC`. |
| **`HpHp`** *(Socket L4)* | `srcIP:srcPort -> dstIP:dstPort` | `dstIP:dstPort -> srcIP:srcPort` | Si es **ICMP** o **ARP** (sin puertos TCP/UDP), colapsa a clave L3/L2 con puerto vacío/protocolo. |

Cada entrada de cualquiera de estas 4 tablas almacena **5 tuplas de estado**, una por cada tasa de decaimiento $\lambda \in \{5,\; 3,\; 1,\; 0.1,\; 0.01\}$ (horizontes efectivos de $\approx 100\text{ ms}$, $500\text{ ms}$, $1.5\text{ s}$, $10\text{ s}$ y $1\text{ min}$):

$$IS_{i,\lambda} := (w,\; LS,\; SS,\; SR_{ij},\; T_{\text{last}})$$

---

## 2. Traza Numérica Quirúrgica: 3 Tramas Consecutivas en `AfterImage`

Para interiorizar la mecánica exacta, sigamos el estado interno de una sesión real entre un cliente (`AA:AA` / `10.10.10.10:54321`) y un servidor (`BB:BB` / `10.10.10.1:443`) observando primero la ventana $\lambda = 1$ (semivida de $1\text{ s}$) y comparándola al final con $\lambda = 5$ y $\lambda = 0.01$.

### Trama #1 — Cliente envía TCP SYN (`t = 100.000 s`, `s = 60 B`)

1. **Búsqueda en las 4 tablas:** Ninguna de las 4 claves existe todavía; se inicializan a $(0, 0, 0, 0, \text{None})$.
2. **Actualización 1D** ($x_{\text{cur}} = 60$):

$$w = 1.0, \qquad LS = 60.0, \qquad SS = 60^2 = 3600.0, \qquad T_{\text{last}} = 100.000$$

3. **Derivación instantánea 1D:**

$$\mu = \frac{LS}{w} = 60.0\text{ B}, \qquad \sigma = \sqrt{\max\left(0,\; \frac{3600}{1} - 60^2\right)} = 0.0\text{ B}$$

4. **Cruce 2D (`HH` y `HpHp`):** Busca el flujo espejo $S_j$ (`10.10.10.1 -> 10.10.10.10`). Como aún no ha respondido ($w_j = 0,\; \mu_j = 0,\; \sigma_j = 0$):

$$M = \sqrt{60^2 + 0^2} = 60.0, \qquad R = \sqrt{0^2 + 0^2} = 0.0, \qquad \text{Cov} = 0.0, \qquad \text{PCC} = 0.0$$

### Trama #2 — Servidor responde TCP SYN-ACK/Data (`t = 100.500 s`, `s = 1400 B`)

1. **El flujo activo ahora es $S_j$** (`BB:BB` / `10.10.10.1:443 -> 10.10.10.10:54321`), que nace con:

$$w_j = 1.0, \qquad LS_j = 1400.0, \qquad SS_j = 1.960.000, \qquad \mu_j = 1400.0\text{ B}, \qquad \sigma_j = 0.0\text{ B}$$

2. **Envejecimiento pasivo del espejo $S_i$ antes del cruce 2D:** Han pasado $\Delta t = 100.500 - 100.000 = 0.5\text{ s}$. Para $\lambda = 1$:

$$\gamma = 2^{-1 \cdot 0.5} = 2^{-0.5} \approx 0.7071$$

`AfterImage` amortigua $S_i$ sin añadir ningún paquete nuevo ($w_i \leftarrow 0.7071$, $LS_i \leftarrow 42.426$, $SS_i \leftarrow 2545.58$, $T_{\text{last}} \leftarrow 100.500$). El invariante $\mu_i = 42.426 / 0.7071 = 60.0\text{ B}$ permanece intacto, mientras su **peso** $w_i$ ha envejecido.

3. **Métricas 2D (`HH` y `HpHp`) emitidas para la Trama #2:**

$$M = \sqrt{\mu_j^2 + \mu_i^2} = \sqrt{1400^2 + 60^2} \approx 1401.29\text{ B}$$

Además, amortigua la suma residual cruzada $SR_{ij} \leftarrow \gamma \cdot SR_{ij} + (x_j - \mu_j)(x_i^{\text{last}} - \mu_i)$, que en cuanto ambos sentidos varíen de tamaño alimentará $\text{Cov} = \frac{SR_{ij}}{w_i + w_j}$ y $\text{PCC} = \frac{\text{Cov}}{\sigma_i \sigma_j}$.

### Trama #3 — Cliente envía petición (`t = 101.000 s`, `s = 120 B`)

Ha transcurrido exactamente $1.0\text{ s}$ desde la Trama #1 del cliente (y $0.5\text{ s}$ desde que el espejo la tocó en $t=100.5$). Gracias a la propiedad de semigrupo de la exponencial ($2^{-\lambda \Delta t_1} \cdot 2^{-\lambda \Delta t_2} = 2^{-\lambda(\Delta t_1 + \Delta t_2)}$), el decaimiento total sobre la Trama #1 depende **solo** del tiempo transcurrido ($1.0\text{ s}$), sin almacenar colas.

Para $\lambda = 1$, $\gamma_{\text{total}} = 2^{-1 \cdot 1.0} = 0.5$:

1. **Acumulación:**

$$w = 0.5 \cdot 1.0 + 1 = 1.5$$

$$LS = 0.5 \cdot 60 + 120 = 150.0$$

$$SS = 0.5 \cdot 3600 + 120^2 = 1800 + 14400 = 16200.0$$

2. **Estadísticos resultantes en $\lambda = 1$:**

$$\mu = \frac{150.0}{1.5} = 100.0\text{ B}, \qquad \sigma = \sqrt{\frac{16200.0}{1.5} - 100.0^2} = \sqrt{800.0} \approx 28.28\text{ B}$$

#### Cómo ve esa misma Trama #3 cada escala temporal ($\lambda$) en paralelo

| Ventana | Factor $\gamma = 2^{-\lambda \cdot 1.0}$ | Peso $w$ resultante | Media $\mu$ resultante | Interpretación física en el sensor |
| :--- | :--- | :--- | :--- | :--- |
| **$\lambda = 5$** *(~100 ms)* | $2^{-5} = 0.03125$ | $1.031$ | **$118.18\text{ B}$** | Memoria ultracorta: la trama de hace 1 s casi se evaporó; responde rápido a ráfagas cortas. |
| **$\lambda = 1$** *(~1.5 s)* | $2^{-1} = 0.50000$ | $1.500$ | **$100.00\text{ B}$** | Balance intermedio: pondera al 50 % el paquete previo de hace 1 s. |
| **$\lambda = 0.01$** *(~1 min)* | $2^{-0.01} \approx 0.99309$ | $1.993$ | **$90.10\text{ B}$** | Memoria larga: retiene ambos paquetes casi al 100 %; captura variaciones sostenidas en el tiempo. |

---

## 3. Ensamblaje del Vector $\vec{x} \in \mathbb{R}^{100}$ y Poda Defensiva

Inmediatamente tras actualizar las 4 tablas para la trama en curso, `AfterImage` concatena las lecturas en un único vector plano de 100 flotantes:

| Bloque | Contexto | Índices en $\vec{x}$ | Métricas extraídas por cada $\lambda \in \{5, 3, 1, 0.1, 0.01\}$ | Dimensión |
| :--- | :--- | :--- | :--- | :--- |
| **`MI_dir`** | `(srcMAC, srcIP)` | **`00 – 14`** | $w, \mu, \sigma$ (3 estadísticas 1D $\times$ 5 ventanas) | **15** |
| **`H`** | `srcIP` | **`15 – 29`** | $w, \mu, \sigma$ (3 estadísticas 1D $\times$ 5 ventanas) | **15** |
| **`HH`** | `(srcIP, dstIP)` | **`30 – 64`** | $w, \mu, \sigma$ + $M, R, \text{Cov}, \text{PCC}$ (7 estadísticas $\times$ 5 ventanas) | **35** |
| **`HpHp`** | `(srcIP:sport, dstIP:dport)` | **`65 – 99`** | $w, \mu, \sigma$ + $M, R, \text{Cov}, \text{PCC}$ (7 estadísticas $\times$ 5 ventanas) | **35** |

Dos salvaguardas de diseño clave en este paso:
* **Supresión de `HH_jit`:** Kitsune omite deliberadamente las métricas de *jitter* entre llegadas para evitar listas enlazadas en memoria y mantener latencia estricta $\mathcal{O}(1)$ por paquete.
* **Poda de estado ($w < \epsilon$):** La poda amortizada en $\mathcal{O}(1)$ purga automáticamente cualquier tupla cuyo peso amortiguado caiga por debajo de $\epsilon$, manteniendo acotada la huella de RAM.

---

## 4. Recorrido del Vector $\vec{x} \in \mathbb{R}^{100}$ dentro de `KitNET`

El vector $\vec{x}$ abandona `AfterImage` y entra en `KitNET`, que lo procesa según el contador global de paquetes $t$:

### A. Fase `FM_grace` ($1 \le t \le N_{\text{FM}}$) — Mapeo Correlacional (`corClust`)

1. `KitNET` no puntúa aún (emite `RMSE = 0.0`).
2. `corClust` actualiza incrementalmente las sumas de residuos y productos cruzados entre las 100 dimensiones de $\vec{x}$.
3. Exactamente al llegar al paquete $N_{\text{FM}}$, calcula la matriz de distancia de correlación:

$$D_{ij} = 1 - \frac{C_{ij}}{\sqrt{c_{rs}^{(i)}}\sqrt{c_{rs}^{(j)}}}$$

4. Ejecuta *clustering* jerárquico aglomerativo sobre $D$ y corta el dendrograma garantizando que ningún clúster supere $m \le 10$ dimensiones. El resultado es una partición fija $\mathcal{V} = \{\vec{v}_1, \dots, \vec{v}_k\}$ donde cada una de las 100 *features* pertenece a exactamente un subespacio (p. ej., $k = 16$ en `mirai.pcap`).
5. Instancia $k$ autoencoders pequeños de 3 capas en la **Capa Ensemble $L^{(1)}$** (cada uno con $\dim(\vec{v}_i) \le m$ entradas y $\lceil 0.75 \cdot \dim(\vec{v}_i) \rceil$ neuronas ocultas sigmoides) y un único autoencoder maestro $\theta_0$ en la **Capa de Salida $L^{(2)}$** ($k$ entradas y $\lceil 0.75 \cdot k \rceil$ neuronas ocultas).

### B. Fase `AD_grace` ($N_{\text{FM}} < t \le N_{\text{FM}} + N_{\text{AD}}$) — Entrenamiento Online SGD

Para cada paquete de tráfico benigno, en una **única pasada (`max_iter = 1`)**:
1. **Slicing:** Trocea $\vec{x}$ en los $k$ subvectores $\vec{v}_1, \dots, \vec{v}_k$.
2. **Normalización defensiva:** Escala cada dimensión usando los mínimos/máximos acumulados online y aplica *clipping* estricto a $[-1.0, 2.0]$ para evitar saturación en la función sigmoide $f(z) = \frac{1}{1 + e^{-z}}$.
3. **Paso en $L^{(1)}$:** Cada autoencoder $\theta_i$ reconstruye su subvector ($\vec{v}_i \to \hat{\vec{v}}_i$), calcula su error local $z_i = \text{RMSE}(\vec{v}_i, \hat{\vec{v}}_i)$ y actualiza sus pesos por descenso de gradiente estocástico (SGD) con tasa $\eta$.
4. **Paso en $L^{(2)}$:** El vector de errores $\vec{z} = (z_1, \dots, z_k)$ entra en el autoencoder integrador $\theta_0$, que aprende la correlación normal entre los errores residuales de todos los subespacios y actualiza sus pesos por SGD.

### C. Fase de Ejecución ($t > N_{\text{FM}} + N_{\text{AD}}$) — Vigilancia en $\mathcal{O}(k^2)$

1. **Congelación total:** Los mínimos/máximos de normalización y todos los pesos de $L^{(1)}$ y $L^{(2)}$ quedan congelados ($\eta = 0$).
2. **Propagación *forward* pura:** $\vec{x} \xrightarrow{\text{slice + clip } [-1, 2]} L^{(1)} \xrightarrow{\vec{z} \in \mathbb{R}^k} L^{(2)} \xrightarrow{\hat{\vec{z}}}$. Como $m \le 10$ es constante, el coste por paquete queda acotado a $\mathcal{O}(k \cdot m^2 + k^2) = \mathcal{O}(k^2)$.
3. **Cálculo del *score* de anomalía y umbral:**

$$\text{RMSE}(\vec{z}, \hat{\vec{z}}) = \sqrt{\frac{1}{k}\sum_{i=1}^k (z_i - \hat{z}_i)^2}$$

Este escalar único se compara contra el umbral analítico log-normal calibrado sobre el régimen benigno:

$$\tau = \exp(\mu_{\log} + \alpha \cdot \sigma_{\log})$$

Si $\text{RMSE} > \tau$, el paquete se marca como anómalo. Acto seguido, tanto la trama original como el vector $\vec{x}$ se liberan de memoria y la tubería queda lista para la siguiente trama.

---

## 5. Comportamiento ante Distintos Patrones de Tráfico

| Patrón de Tráfico | Comportamiento en `AfterImage` ($\mathbb{R}^{100}$) | Reacción en `KitNET` ($L^{(1)} \rightarrow L^{(2)}$) |
| :--- | :--- | :--- |
| **1. Flujo benigno habitual** | Pesos $w$, medias $\mu$ y correlaciones 2D coherentes con el perfil aprendido en `AD_grace`. | Reconstrucción estable en $L^{(1)}$ y $L^{(2)}$; $\text{RMSE} \le \tau$ (**Normal**). |
| **2. Desviación de cadencia / ráfaga** | Desacoplamiento de pesos $w$ entre ventanas cortas ($\lambda = 5, 3$) y largas ($\lambda = 0.01$) en `MI_dir` y `H`. | Errores locales $z_i$ elevados en subespacios temporales; $L^{(2)}$ eleva el $\text{RMSE}$ (**Anomalía**). |
| **3. Cambio de asociación MAC/IP** | `H` mantiene `srcIP`, pero `MI_dir` crea una entrada nueva con estadísticas distintas para `(srcMAC, srcIP)`. | Divergencia entre subespacios de `MI_dir` y `H` que eleva el error de reconstrucción en $L^{(2)}$ (**Anomalía**). |
| **4. Múltiples destinos / puertos nuevos** | `MI_dir` y `H` crecen en tasa mientras `HH` y `HpHp` acumulan flujos breves o unidireccionales. | Múltiples autoencoders en $L^{(1)}$ registran error residual simultáneo y superan $\tau$ (**Anomalía**). |
