# Physical SPAN Testbed Validation (3-Node Hardware Architecture)

Este documento certifica el despliegue, aislamiento de capa 2 y fidelidad de deteccion de **Kitsune-py** sobre un enlace fisico **Port Mirroring (SPAN)** gestionado por hardware, validando su viabilidad como sonda pasiva no intrusiva para entornos criticos (OT/ICS, NIS2 e IEC 62443).

---

## 1. Topologia Fisica y Aislamiento de Red

    +-------------------------+          +-------------------------+          +-------------------------+
    |   Nodo Inyector (ATK)   |          |   Switch Hardware SPAN  |          |   Sonda Pasiva (NIDS)   |
    |   LAB-ATK-01 (Kali)     |  lan2    |   FortiGate 30E (sw0)   |  lan4    |   LAB-LNX-02 (Ubuntu)   |
    |   eth0: 192.168.2.50/24 |--------->|   Mirror: both (RX/TX)  |--------->|   enp3s0: 0 IPs/PROMISC |
    +-------------------------+          +-------------------------+          +-------------------------+

* **Plano de Inyeccion (LAB-ATK-01):** Portatil Kali Linux aislado mediante `scripts/prep_injector.sh` (radio Wi-Fi desactivada, demonio SSH detenido y direccionamiento estatico `192.168.2.50/24` en `eth0`).
* **Conmutador Fisico (FortiGate 30E):** Espejo por hardware configurado en el internal switch `sw0` replicando el trafico del puerto origen `lan2` hacia el puerto destino aislado `lan4` (`span-direction both`).
* **Sonda Pasiva (LAB-LNX-02):** Equipo Ubuntu Desktop ejecutando Kitsune sobre `enp3s0` configurada mediante `scripts/verify_span.sh` con modo promiscuo activo (`PROMISC=ON`), pila IPv4/IPv6 deshabilitada y emision cero garantizada en capa L2.

---

## 2. Certificacion de Silencio Pasivo (0 TX) e Integridad de Captura

Durante la reinyeccion activa de trafico a traves del switch fisico, se auditaron los contadores del kernel en `enp3s0` (`/sys/class/net/enp3s0/statistics/tx_packets`) y las estadisticas de `libpcap`:

| Metrica de Auditoria Fisica | Resultado Medido | Criterio de Certificacion |
| :--- | :--- | :--- |
| **Trafico saliente emitido (TX delta)** | **0 paquetes** | Silencio pasivo absoluto en capa L2 (sin ARP, IPv6 RS ni mDNS) |
| **Paquetes descartados por el kernel** | **0 packets dropped** | Sin desbordamiento de anillo RX en `enp3s0` |
| **Rendimiento de procesamiento Kitsune** | **1,182 - 1,342 pkt/s** | Procesamiento streaming en CPU sin aceleracion GPU |

---

## 3. Resultados Experimentales

![Validacion Fisica SPAN](physical_span_validation.png)

### Prueba A: Stress Test Determinista (60,114 paquetes, FM=2000, AD=5000)
* **Comportamiento del ASIC sw0:** Al inyectar tramas broadcast (`ff:ff:ff:ff:ff:ff`) sobre un espejo bidireccional (`both`), el switch refleja cada paquete en recepcion (`lan2`) y en inundacion (flooding), duplicando exactamente las `30,000` tramas inyectadas (`60,114` paquetes totales).
* **Separacion de Regimen:** Tras estabilizar las ventanas de gracia (`k = 35` autoencoders en `KitNET`), el regimen benigno estacionario (`7,001-40,000`) mantuvo un `RMSE_medio = 0.163349` (`0.00%` falsos positivos bajo `tau_3.0s = 0.812648`), mientras que la rafaga de escaneo TCP SYN (`>40,000`) elevo la media de reconstruccion en un **+119.1%** (`RMSE_medio = 0.357916`).

### Prueba B: Fidelidad Temporal 1:1 sobre Trafico Real Mirai (15,000 paquetes alineados RX)
* **Comparativa SPAN vs. Offline:** Al aislar los `15,000` eventos RX originales de `lan2` y compararlos paquete a paquete contra la ejecucion offline directa de `mirai.pcap`, la trayectoria fisica SPAN reproduce la dinamica de anomalias con una **correlacion de Pearson `r = 0.717454`** y un **Error Absoluto Medio `MAE = 0.148585`** (`RMSE_max = 0.696208` en SPAN frente a `0.553640` offline).
* **Recomendacion de Despliegue:** Configurar `set span-direction rx` en el FortiGate 30E para evitar la duplicacion de tramas unknown unicast/broadcast en el ASIC y mantener intactos los intervalos `dt` de `AfterImage`.

---

## 4. Reproduccion Rapida

    # 1. En el sensor pasivo (LAB-LNX-02): verificar aislamiento L2 y capturar
    ./scripts/verify_span.sh enp3s0
    sudo tcpdump -i enp3s0 -Z root -s 0 -w /tmp/span_capture.pcap

    # 2. En el nodo inyector (LAB-ATK-01): aislar interfaz y reinyectar traza
    ./scripts/prep_injector.sh eth0 192.168.2.50/24
    sudo tcpreplay -i eth0 /tmp/mirai_15k_unicast.pcap

    # 3. En el sensor pasivo (LAB-LNX-02): puntuar con Kitsune-py
    kitsune run --input /tmp/span_capture.pcap --fm-grace 2000 --ad-grace 5000 --out /tmp/span_scores.csv
