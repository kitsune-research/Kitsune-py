# Contraste Empírico Offline: Suricata 8.0.3 (ET Open) vs. Kitsune v0.4.0 (`mirai.pcap`)

## 1. Entorno y Metodología de Prueba

* **Host de ejecución:** `LAB-LNX-02` (`Lenovo V330-15IKB`, Ubuntu `26.04.1 LTS`, `CPython 3.11.18`).
* **Traza evaluada:** `mirai.pcap` (`764.137` paquetes, `50,63 MB` de carga útil).
* **Configuración Suricata:** Versión `8.0.3 RELEASE` en modo *offline* (`suricata -r mirai.pcap -k none`) con reglas `Emerging Threats Open` actualizadas (`suricata-update`).
* **Configuración Kitsune:** Versión `0.4.0` (`kitsune run --fm-grace 5000 --ad-grace 50000 --max-ae 10`), generando una partición `corClust` de **16 autoencoders** sobre las 100 *features* de `AfterImage`.

## 2. Resultados Cuantitativos Comparados

| Dimensión / Métrica | Suricata 8.0.3 (`ET Open`) | Kitsune `v0.4.0` (`AfterImage` + `KitNET`) |
| :--- | :--- | :--- |
| **Paradigma de detección** | Firmas deterministas + decodificación L2–L7 | Detección de anomalías no supervisada (*Zero-Day*) |
| **Paquetes procesados** | `764.137` | `764.137` (`55.000` *grace* + `709.136` evaluados) |
| **Tiempo de procesamiento** | **`27,60 s`** (motor C multihilo) | `2.772,73 s` pipeline (`2.792,34 s` *wall*, Python monohilo) |
| **Throughput medio** | **`27.686,1 pkt/s`** | `275,6 pkt/s` |
| **Huella máxima de RAM (`MaxRSS`)** | `615.904 KB` (`601,5 MB`) | **`326.340 KB` (`318,7 MB`)** |
| **Dependencia de firmas** | Alta (requiere regla explícita para el vector) | **Nula** (aprendizaje en línea sobre tráfico local) |
| **Alertas de amenaza / botnet Mirai** | **`0` alertas** (punto ciego ante patrón no firmado) | **`569.287` paquetes anómalos (`80,28 %` > $\tau$)** |
| **Ruido / Avisos de protocolo** | `4.580` (`4.412` Ethertype unknown, `168` UDP csum) | N/A (opera sobre estadísticas incrementales de flujo) |
| **Umbral y dinámica de score** | Binario por regla (`alert` / `pass`) | $\mu = 0,013985$, $\sigma = 0,013685$, $\tau = \mu + 3\sigma = 0,055039$ |
| **Detección sostenida y pico** | Sin detección de ataque | Sostenida desde `#58.280` · Pico RMSE **`0,667177`** (`#175.587`) |

## 3. Conclusiones Operativas y Arquitectónicas

1. **Cobertura Zero-Day frente a Punto Ciego de Firmas:** Suricata `8.0.3` con reglas `ET Open` completas no disparó ninguna alerta de malware, escaneo o inundación sobre `mirai.pcap`, emitiendo únicamente avisos de decodificación de capa 2/4 (`Generic Protocol Command Decode`). Kitsune `v0.4.0` aisló el `80,28 %` del tráfico post-entrenamiento como anómalo (`RMSE > 0,055039`) sin conocimiento previo del ataque, multiplicando el error de reconstrucción por **47,7x** respecto a la media basal (`0,667177` frente a `0,013985`).
2. **Eficiencia de Memoria vs. Cuello de Botella de CPU:** Kitsune mantiene una huella de RAM un **47 % inferior** a Suricata (`318,7 MB` vs. `601,5 MB`) gracias a sus estructuras $\mathcal{O}(1)$ en `AfterImage`, pero su implementación actual en Python monohilo (`275,6 pkt/s`) es **100 veces más lenta** que el motor C multihilo de Suricata (`27.686 pkt/s`).
3. **Justificación de Arquitectura Híbrida y Roadmap Cython/Rust:** En despliegue industrial (`OT/SCADA` / NIS2), ambos motores son complementarios: Suricata actúa como filtro determinista de alta velocidad para amenazas conocidas y metadatos protocolarios, mientras Kitsune vigila desviaciones comportamentales silenciosas o *zero-day* en segmentos críticos de bajo/medio caudal, justificando la aceleración nativa del núcleo `AfterImage` + `KitNET` en versiones futuras.
