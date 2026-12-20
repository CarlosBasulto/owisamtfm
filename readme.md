# OwisamTFM

> **Herramienta de auditoría de seguridad en redes inalámbricas** basada en la metodología OWISAM (adaptada y ampliada), ejecutada sobre una **Raspberry Pi 4 con Kali Linux** y adaptador **AWUS036AXML (RTL8812AU)**.

Desarrollada como contribución software del TFM:
*"Diseño e implementación de una herramienta de auditoría Wi-Fi basada en Kali Linux bajo la metodología OWISAM"*
**Máster Universitario en Ciberseguridad — UNIR (2026)**
Autor: **Carlos Basulto Pardo**

---

## Índice

1. [Descripción](#descripción)
2. [Motivación y contexto](#motivación-y-contexto)
3. [Arquitectura del sistema](#arquitectura-del-sistema)
4. [Requisitos hardware](#requisitos-hardware)
5. [Requisitos software](#requisitos-software)
6. [Instalación](#instalación)
7. [Uso](#uso)
8. [Controles OWISAM implementados](#controles-owisam-implementados)
9. [Catálogo OWISAM, cobertura y trabajo futuro](#catálogo-owisam-cobertura-y-trabajo-futuro)
10. [Estructura del proyecto](#estructura-del-proyecto)
11. [Informe de resultados](#informe-de-resultados)
12. [Resultados de evaluación](#resultados-de-evaluación)
13. [Notas sobre el adaptador AWUS036AXML](#notas-sobre-el-adaptador-awus036axml)
14. [Aviso legal](#aviso-legal)
15. [Licencia](#licencia)

---

## Descripción

**OwisamTFM** es un orquestador de herramientas de auditoría inalámbrica disponibles en Kali Linux. Guía al auditor a través de las fases de la metodología OWISAM adaptada al contexto tecnológico actual, invoca automáticamente las herramientas necesarias en cada control y genera un informe estructurado de hallazgos en formato JSON y texto plano.

La herramienta cubre los tres grandes vectores de auditoría Wi-Fi contemplados en OWISAM:

- **Descubrimiento** (DI): enumeración de redes y clientes en bandas de 2,4 GHz y 5 GHz.
- **Pruebas de seguridad** (TS): evaluación de cifrado, captura de credenciales, verificación de PMF, detección de redes abiertas y degradación de protocolo WPA3→WPA2.
- **Configuración del punto de acceso** (AP): detección de interfaces de administración expuestas.

Además de los controles originales de OWISAM, la herramienta incorpora **tres controles nuevos** que cubren vectores de ataque no contemplados en la versión original de la metodología:

| Control nuevo | Vector cubierto |
|---|---|
| OWISAM-TS-003 | Verificación de PMF/802.11w (Protected Management Frames) |
| OWISAM-TS-002b | Captura de PMKID sin cliente activo (ataque Steube, 2018) |
| OWISAM-TS-005 | Detección de degradación de protocolo WPA3→WPA2 y evil twin |

---

## Motivación y contexto

La auditoría de seguridad en redes inalámbricas es un proceso complejo que habitualmente requiere coordinar manualmente múltiples herramientas independientes (aircrack-ng, hcxdumptool, Scapy, Nmap…) sin un marco metodológico explícito que estructure el proceso ni genere documentación formal de los hallazgos.

La metodología OWISAM, referencia habitual en el ámbito hispanohablante, presenta limitaciones significativas derivadas de su fecha de publicación: no contempla WPA3, PMF obligatoria, el ataque PMKID, los ataques Dragonblood ni los vectores de degradación de protocolo documentados en años recientes.

OwisamTFM cubre ambas carencias: actúa como **orquestador unificado** y al mismo tiempo **actualiza y amplía OWISAM** para reflejar el estado real de las amenazas en 2026.

La solución tiene un doble perfil de uso:
- **Profesional**: auditorías controladas con informe formal de hallazgos.
- **Educativo**: herramienta de laboratorio en ciclos de especialización en ciberseguridad, donde se precisa una solución portátil, económica y metodológicamente estructurada.

---

## Arquitectura del sistema

```
┌─────────────────────────────────────────────────────────┐
│                        main.py                          │
│      CLI (argparse) / menú interactivo · root           │
└────────────────────────┬────────────────────────────────┘
                         │
              ┌──────────▼──────────┐
              │    core/engine.py   │  Orquestador
              │  ciclo de vida de   │  · activa modo monitor
              │    la auditoría     │  · ejecuta pipeline
              └──────────┬──────────┘  · genera informe
                         │
              ┌──────────▼──────────┐
              │  core/pipeline.py   │  Selección de módulos
              └──────────┬──────────┘
                         │
        ┌────────────────┼────────────────┐
        │                │                │
  ┌─────▼──────┐  ┌──────▼──────┐  ┌─────▼──────┐
  │ Módulos DI │  │ Módulos TS  │  │ Módulo AP  │
  │ DI-001/002 │  │ TS-001..005 │  │  AP-001    │
  └─────┬──────┘  └──────┬──────┘  └─────┬──────┘
        │                │                │
        └────────────────▼────────────────┘
                         │
              ┌──────────▼──────────┐
              │    models/report    │  Acumula hallazgos
              │  JSON + TXT output  │  y serializa
              └─────────────────────┘
```

Herramientas externas orquestadas:

| Herramienta | Función en OwisamTFM |
|---|---|
| `airmon-ng` | Activación/desactivación de modo monitor |
| `airodump-ng` | Captura de beacons, escaneo de redes y clientes |
| `aireplay-ng` | Envío de tramas de desautenticación (captura de handshake) |
| `aircrack-ng` | Verificación de handshake capturado |
| `hcxdumptool` | Captura de PMKID sin cliente activo |
| `hcxpcapngtool` | Conversión de pcapng a formato hashcat (-m 22000) |
| `Scapy` | Análisis de RSN IE: cifrado, AKM suites, PMF capabilities |
| `Nmap` | Detección de puertos de administración en el AP |

---

## Requisitos hardware

| Componente | Especificación |
|---|---|
| **Plataforma** | Raspberry Pi 4 Model B (4 GB / 8 GB RAM) |
| **SO** | Kali Linux ARM64 |
| **Adaptador Wi-Fi** | Alfa AWUS036AXML — chipset **RTL8812AU** |
| **Bandas** | 2,4 GHz y 5 GHz (IEEE 802.11 a/b/g/n/ac) |
| **Modo monitor** | ✅ Compatible |
| **Inyección de paquetes** | ✅ Compatible |
| **Alimentación** | Power bank USB-C 20 000 mAh (autonomía ~4-8 h) |
| **Almacenamiento** | MicroSD ≥ 32 GB (Clase 10 / A1) |

> **Windows 11**: el adaptador AWUS036AXML es reconocido por Windows 11 con el driver oficial de Alfa Network (v1030.6.1030.2021). Sin embargo, **el modo monitor e inyección de paquetes no están disponibles en Windows de forma nativa**. Para usar OwisamTFM en un equipo Windows 11 se recomienda ejecutar Kali Linux en WSL2 con USB passthrough (`usbipd-win`) o en una máquina virtual con acceso USB directo.

---

## Requisitos software

### Kali Linux (entorno principal)

```bash
# Driver RTL8812AU para el AWUS036AXML
sudo apt update
sudo apt install -y realtek-rtl88xxau-dkms

# Herramientas de auditoría (ieee-data: base de fabricantes OUI)
sudo apt install -y aircrack-ng hcxdumptool hcxtools nmap ieee-data

# Dependencias Python
pip3 install scapy requests --break-system-packages
```

### Verificación del adaptador

```bash
# Comprobar que el adaptador es reconocido
iw dev

# Verificar soporte de modo monitor
iw list | grep -A 10 "Supported interface modes"

# Activar modo monitor manualmente (opcional, lo hace la herramienta)
sudo airmon-ng start wlan1
```

---

## Instalación

```bash
git clone https://github.com/CarlosBasulto/OwisamTFM.git
cd OwisamTFM

# Entorno virtual (recomendado)
python3 -m venv venv
source venv/bin/activate

# Dependencias Python
pip3 install -r requirements.txt
```

`requirements.txt`:

```
scapy>=2.5.0
requests>=2.31.0
```

---

## Uso

> ⚠️ La herramienta requiere **privilegios de root** para operar el adaptador en modo monitor y enviar tramas de inyección. Úsala solo sobre redes propias o con autorización expresa del titular.

OwisamTFM se puede usar de dos formas: con el **menú interactivo** (recomendado) o con **argumentos en la línea de comandos** (para scripts y ejecuciones repetidas). Las dos ejecutan el mismo motor y generan el mismo informe.

### Menú interactivo (recomendado)

Basta con lanzar la herramienta sin argumentos:

```bash
sudo python3 main.py
# o, indicando de antemano la interfaz:
sudo python3 main.py --menu --interface wlan1
```

El menú guía la auditoría en cuatro pasos:

1. **Qué auditar**: auditoría **global** (los 9 controles), **por grupo** (DI, TS o AP) o **por control específico**.
2. **Interfaz Wi-Fi**: propone las interfaces inalámbricas detectadas.
3. **Objetivo** (opcional): limitar la auditoría a un AP concreto por BSSID y canal.
4. **Opciones**: permitir o no las desautenticaciones (solo se pregunta si interviene TS-002), timeout y carpeta de salida.

Antes de lanzar la auditoría muestra un resumen con los módulos que se van a ejecutar y pide confirmación. Si se cancela, vuelve al menú principal. Con `0` se vuelve atrás o se sale, y `Ctrl+C` sale en cualquier momento.

Ejemplo: identificar el fabricante y el modelo de los dispositivos del entorno.

```
 ¿Qué quieres auditar?
 ──────────────────────────────────────────────────────
   1) Auditoría global
      Ejecuta los 9 controles OWISAM
   2) Por grupo
      DI (descubrimiento), TS (seguridad) o AP (punto de acceso)
   3) Por control específico
      Un único control, p. ej. FP-001 fabricante y modelo
   0) Salir

 Opción: 3

 Elige un control
 ──────────────────────────────────────────────────────
   1) DI-001  Descubrimiento de redes
   2) DI-002  Enumeración de clientes
   3) FP-001  Fabricante y modelo de dispositivos
   4) TS-001  Tipo de cifrado
   5) TS-002  Captura de handshake WPA2
   6) TS-002b Captura de PMKID   [nuevo]
   7) TS-003  Verificación de PMF   [nuevo]
   8) TS-004  Redes abiertas y portal cautivo
   9) TS-005  Downgrade WPA3→WPA2 y evil twin   [nuevo]
  10) AP-001  Panel de administración expuesto
   0) Volver

 Opción: 3
 Interfaz Wi-Fi [wlan1]:
 ¿Limitar la auditoría a un AP concreto? (s/N): n
 Timeout de capturas activas (s) [60]:
 Carpeta de salida [output]:

 ══════════════════════════════════════════════════════
 RESUMEN DE LA AUDITORÍA
 ══════════════════════════════════════════════════════
  Selección : FP-001  Fabricante y modelo de dispositivos
  Interfaz  : wlan1
  Objetivo  : Todas las redes
  Deauth    : no aplica (ningún módulo elegido envía desautenticaciones)
  Timeout   : 60 s
  Salida    : output/  (sobrescribe el informe anterior)
  Módulos   :
     · OWISAM-DI-001   Descubrimiento de redes Wi-Fi
     · OWISAM-DI-002   Enumeración de clientes asociados
 ══════════════════════════════════════════════════════
 ¿Lanzar la auditoría? (S/n): s
```

(En la pantalla real, cada opción del menú lleva debajo una línea de descripción.)

### Selecciones disponibles

Las mismas selecciones del menú se pueden pasar con `--module` (`-m`). `sudo python3 main.py --list` las muestra todas.

| Nivel | `--module` | Qué ejecuta |
|---|---|---|
| Global | `full` | Los 9 controles (opción por defecto) |
| Grupo | `di` | DI-001 y DI-002: redes, clientes, fabricante y modelo |
| Grupo | `ts` | TS-001 a TS-005: cifrado, handshake, PMKID, PMF, redes abiertas y downgrade |
| Grupo | `ap` | AP-001: interfaz de administración expuesta |
| Control | `di001` | DI-001 Descubrimiento de redes (incluye fabricante, modelo y WPS) |
| Control | `di002` | DI-002 Enumeración de clientes y su fabricante |
| Control | `fp001` | FP-001 Fabricante y modelo de AP y clientes (lo calculan DI-001 y DI-002) |
| Control | `ts001` | TS-001 Tipo de cifrado |
| Control | `ts002` | TS-002 Captura de handshake WPA2 |
| Control | `ts002b` | TS-002b Captura de PMKID — **nuevo** |
| Control | `ts003` | TS-003 Verificación de PMF / 802.11w — **nuevo** |
| Control | `ts004` | TS-004 Redes abiertas y portal cautivo |
| Control | `ts005` | TS-005 Downgrade WPA3→WPA2 y evil twin — **nuevo** |
| Control | `ap001` | AP-001 Panel de administración expuesto |

**Dependencias automáticas.** Algunos controles trabajan sobre las redes o los clientes que descubre la fase DI, y la herramienta añade esa fase por sí sola. Así, `ts002b`, `ts004` y `ts005` ejecutan antes DI-001, y `ts002` ejecuta DI-001 y DI-002. El menú marca estos módulos como «añadido por dependencia».

Los nombres de módulo de versiones anteriores (`discovery`, `encryption`, `handshake`, `pmkid`, `pmf`, `open`, `downgrade`, `ap_config`) siguen funcionando como alias.

### Ejemplos por línea de comandos

```bash
# Auditoría completa
sudo python3 main.py --interface wlan1

# Un grupo: todas las pruebas de seguridad
sudo python3 main.py -i wlan1 --module ts

# Un control: fabricante y modelo de los dispositivos
sudo python3 main.py -i wlan1 --module fp001

# Un control: verificación de PMF
sudo python3 main.py -i wlan1 --module ts003

# Objetivo concreto (un AP)
sudo python3 main.py -i wlan1 --bssid AA:BB:CC:DD:EE:FF --channel 6

# Modo pasivo (sin tramas de desautenticación)
sudo python3 main.py -i wlan1 --no-deauth
```

### Todas las opciones

```
usage: main.py [-h] [--menu] [--list] [--interface INTERFACE] [--module MÓDULO]
               [--bssid BSSID] [--channel CHANNEL] [--timeout TIMEOUT]
               [--output-dir OUTPUT_DIR] [--no-deauth]

Opciones:
  --menu            Abre el menú interactivo (por defecto si no hay argumentos)
  --list            Muestra los módulos seleccionables y sale
  --interface, -i   Interfaz Wi-Fi (ej. wlan1)   [obligatorio fuera del menú]
  --module, -m      full | di | ts | ap | di001 … ap001 | fp001   (default: full)
  --bssid, -b       BSSID del AP objetivo (filtra a una red)
  --channel, -c     Canal del AP objetivo
  --timeout, -t     Timeout en segundos para capturas activas (default: 60)
  --output-dir, -o  Directorio de salida (default: output/)
  --no-deauth       Modo pasivo: no envía tramas de desautenticación
```

### En VS Code (tarea configurada)

```
Ctrl + Shift + P → Tasks: Run Task → Run OwisamTFM
```

---

## Controles OWISAM implementados

| ID | Descripción | Estado | Herramienta principal |
|----|-------------|--------|-----------------------|
| OWISAM-DI-001 | Descubrimiento de redes (2,4 / 5 GHz), fabricante y modelo del AP, WPS | Mantenido | airodump-ng + Scapy (WPS IE) + base OUI |
| OWISAM-DI-002 | Enumeración de clientes asociados y su fabricante | Mantenido | airodump-ng + base OUI |
| OWISAM-TS-001 | Evaluación del tipo de cifrado (OPN / WEP / WPA2 / WPA3) | Adaptado | airodump-ng + Scapy (RSN IE) |
| OWISAM-TS-002 | Captura de handshake WPA2 4-way | Adaptado | aireplay-ng + aircrack-ng |
| OWISAM-TS-002b | Captura de PMKID sin cliente activo | **Nuevo** | hcxdumptool + hcxpcapngtool |
| OWISAM-TS-003 | Verificación de PMF / 802.11w | **Nuevo** | Scapy (RSN Capabilities) |
| OWISAM-TS-004 | Detección de redes abiertas | Mantenido | airodump-ng |
| OWISAM-TS-005 | Detección de downgrade WPA3→WPA2 y evil twin | **Nuevo** | Scapy (RSN IE + AKM analysis) |
| OWISAM-AP-001 | Exposición de interfaz de administración del AP | Adaptado | Nmap + fingerprint HTTP |

### Detalle de los controles nuevos

**OWISAM-TS-002b — Captura de PMKID**
Implementa el ataque documentado por Steube (2018). Obtiene el PMKID directamente del primer frame EAPOL enviado por el AP, sin necesidad de que ningún cliente esté conectado. El archivo resultante (`.hc22000`) es compatible directamente con Hashcat (`-m 22000`).

**OWISAM-TS-003 — Verificación de PMF**
Analiza el campo RSN Capabilities de los beacons (bits 6 y 7) para determinar si PMF es *capable* (opcional), *required* (obligatoria) o está ausente. Clasifica la exposición según el protocolo de la red (especialmente crítico en redes WPA3 en modo transición).

**OWISAM-TS-005 — Detección de downgrade WPA3→WPA2**
Detecta dos escenarios: (1) APs en modo transición WPA2/WPA3 con PMF opcional, vulnerables a que un atacante fuerce conexiones con WPA2; (2) presencia de un AP gemelo con el mismo ESSID pero solo WPA2, indicativo de un posible evil twin activo.

---

## Catálogo OWISAM, cobertura y trabajo futuro

Esta sección recoge **los 64 controles técnicos de OWISAM**, agrupados en sus 10 categorías. Para cada uno indica si OwisamTFM lo cubre y propone una mejora para adaptarlo al contexto actual, como **línea de trabajo futuro**.

> **Fuente del catálogo.** Listado oficial «Controles OWISAM 2013» publicado en `owisam.org/es/Controles_OWISAM`. El sitio ya no está disponible (redirige a tarlogic.com), así que el listado se ha tomado de la reproducción íntegra del Anexo D de Morales Bonilla, J. E. (2015), *Aplicación de hacking ético para la determinación de amenazas, riesgos y vulnerabilidades de la red inalámbrica de una institución*, Escuela Politécnica Nacional (Quito, Ecuador), que lo consultó el 22/07/2014. Los nombres de los controles se transcriben tal como aparecen allí.

> **Nota sobre la nomenclatura.** Los identificadores que usa OwisamTFM (`DI-001`, `DI-002`, `TS-xxx`, `AP-001`) son **propios del proyecto** y no coinciden con la numeración oficial. Por ejemplo, el DI-002 de OwisamTFM (enumeración de clientes) corresponde a los controles oficiales OWISAM-DI-003 y DI-006, mientras que el OWISAM-DI-002 oficial es «Descubrimiento de redes ocultas». La columna «En OwisamTFM» indica qué módulo del proyecto cubre cada control oficial.

Leyenda: ✅ cubierto · ◐ cubierto parcialmente o de forma indirecta · — no cubierto

### Resumen de cobertura

| Categoría | Controles | ✅ | ◐ | — |
|---|:---:|:---:|:---:|:---:|
| DI — Descubrimiento de dispositivos | 6 | 3 | 0 | 3 |
| FP — Fingerprinting | 6 | 1 | 3 | 2 |
| AU — Pruebas sobre la autenticación | 8 | 1 | 3 | 4 |
| CP — Cifrado de las comunicaciones | 6 | 1 | 1 | 4 |
| CF — Configuración de la plataforma | 6 | 0 | 3 | 3 |
| IF — Pruebas de infraestructura | 10 | 1 | 0 | 9 |
| DS — Pruebas de denegación de servicio | 5 | 0 | 1 | 4 |
| GD — Pruebas sobre directivas y normativa | 6 | 0 | 1 | 5 |
| CT — Pruebas sobre los clientes inalámbricos | 7 | 0 | 1 | 6 |
| HS — Pruebas sobre hotspots y portales cautivos | 4 | 0 | 1 | 3 |
| **Total** | **64** | **7** | **14** | **43** |

OwisamTFM se centra en las pruebas **pasivas y semiactivas realizables desde el aire, en modo monitor**. La mayoría de los controles no cubiertos requieren estar asociado a la red, interactuar con clientes, revisar documentación o realizar pruebas intrusivas, y quedan fuera del alcance del TFM.

### DI — Descubrimiento de dispositivos

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-DI-001 | Descubrimiento de puntos de acceso | ✅ | DI-001 (2,4 y 5 GHz) | Añadir la banda de 6 GHz (Wi-Fi 6E/7) con un adaptador compatible y un modo de escaneo continuo con histórico. |
| OWISAM-DI-002 | Descubrimiento de redes ocultas | — | — | Detectar beacons con ESSID vacío y revelar el nombre a partir de las probe responses o de la reasociación de clientes. |
| OWISAM-DI-003 | Identificación pasiva de direcciones MAC de dispositivos | ✅ | DI-002 (MAC, fabricante por OUI y detección de MAC aleatoria) | Contrastar las MAC con un inventario de dispositivos autorizados (ver GD-006). |
| OWISAM-DI-004 | Descubrimiento de preferencias de redes conocidas de clientes | — | — | Leer la columna *Probed ESSIDs* del CSV de airodump-ng y rellenar `WiFiClient.probes`, que ya existe en el modelo. |
| OWISAM-DI-005 | Descubrimiento activo de dispositivos y redes | — | — | Fase opcional de sondeo activo con probe requests dirigidas a ESSIDs conocidos. |
| OWISAM-DI-006 | Identificación de relaciones entre dispositivos | ✅ | DI-002 (asociación cliente → AP) | Generar un grafo de relaciones (clientes, AP, ESSID compartidos) exportable en el informe. |

### FP — Fingerprinting

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-FP-001 | Identificación del dispositivo | ✅ | DI-001 (OUI + modelo por WPS IE), DI-002 (fabricante de clientes), AP-001 (firmas HTML) | Fingerprinting por la estructura de los beacons (IE de fabricante, orden de IE) y de los clientes por sus probe requests. |
| OWISAM-FP-002 | Identificación de funcionalidades soportadas por el dispositivo | ◐ | TS-001 (cifrado y AKM), TS-003 (PMF), DI-001 (WPS) | Añadir capacidades HT/VHT/HE, 802.11k/v/r (roaming) y WMM. |
| OWISAM-FP-003 | Enumeración de mecanismos de autenticación radius (802.1x) | ◐ | TS-001 (detecta AKM 802.1X) | Enumerar los métodos EAP que acepta el servidor (PEAP, TTLS, TLS, MD5…) proponiendo cada método al autenticarse. |
| OWISAM-FP-004 | Detección de Rogue APs | ◐ | TS-005 (AP gemelo con el mismo ESSID y seguridad inferior) | Usar `input/targets.json` como lista blanca de BSSID y alertar de cualquier AP no autorizado que anuncie un ESSID corporativo. |
| OWISAM-FP-005 | Pruebas de client isolation | — | — | Tras asociarse con credenciales facilitadas, comprobar si un cliente alcanza a otros (ARP/ICMP). Requiere modo managed. |
| OWISAM-FP-006 | Detección de ataques por parte de dispositivos Wi-Fi | — | — | Modo WIDS: detectar ráfagas de desautenticación, inundación de beacons y AP tipo Karma/MANA que responden a cualquier probe. |

### AU — Pruebas sobre la autenticación

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-AU-001 | Detección de protección de acceso basado en MAC | — | — | Detectar el filtrado MAC por los rechazos de asociación y comprobar si se elude clonando la MAC de un cliente legítimo (con autorización). |
| OWISAM-AU-002 | Pruebas sobre WPS | ◐ | DI-001 (WPS activo, estado y bloqueo del PIN) | Integrar de forma opcional reaver o bully para probar Pixie Dust y la fuerza bruta del PIN. |
| OWISAM-AU-003 | Pruebas de downgrade del método de autenticación | ✅ | TS-005 (WPA3-SAE → WPA2-PSK en modo transición) | Incorporar las variantes Dragonblood de degradación de grupo SAE y comprobar la protección *SAE-PK* / *Transition Disable* (WPA3). |
| OWISAM-AU-004 | Captura y cracking de claves transmitidas en el proceso de autenticación | ◐ | TS-002 (handshake), TS-002b (PMKID). Captura sin descifrado | Fase opcional de cracking con hashcat (`-m 22000`) y un diccionario configurable. |
| OWISAM-AU-005 | Uso de protocolos de autenticación inseguros (FAST-EAP, LEAP, EAP-MD5…) | — | — | Analizar el intercambio EAP capturado en redes 802.1X para identificar el método negociado y marcar los inseguros. |
| OWISAM-AU-006 | Pruebas de fuerza bruta de usuarios y contraseñas de radius (802.1x) | — | — | Módulo opcional de fuerza bruta EAP, solo con autorización expresa y límite de intentos (riesgo de bloqueo de cuentas, ver DS-003). |
| OWISAM-AU-007 | Pruebas de fuerza bruta de contraseñas contra el proceso de autenticación (PSK) | ◐ | TS-002 / TS-002b generan el material (`.cap`, `.hc22000`) | Ejecutar la fuerza bruta offline e incluir en el informe una métrica de robustez de la PSK. |
| OWISAM-AU-008 | Debilidades en repositorio de credenciales | — | — | Fuera del alcance desde el aire; añadir un apartado de revisión manual al informe. |

### CP — Cifrado de las comunicaciones

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-CP-001 | Captura y análisis de tráfico en red abierta | ◐ | TS-004 (detecta la red abierta, no analiza el tráfico) | Analizar los protocolos en claro (HTTP, DNS, mDNS) en redes abiertas, con anonimización de los datos. |
| OWISAM-CP-002 | Descifrado de tráfico cifrado | — | — | Con la PSK conocida o recuperada, descifrar la captura con airdecap-ng y analizarla. |
| OWISAM-CP-003 | Pruebas de análisis de información transmitida a través de Wireless | — | — | Detectar fugas de información en tráfico broadcast y multicast (mDNS, SSDP, NetBIOS). |
| OWISAM-CP-004 | Análisis de protocolos de cifrado inseguro (WEP, TKIP…) | ✅ | TS-001 (RSN IE) y DI-001 | Valorar positivamente GCMP-256 y WPA3-Enterprise 192 bits, y detectar el uso de OWE frente a redes abiertas. |
| OWISAM-CP-005 | Pruebas de renovación de claves de cifrado | — | — | Medir el intervalo de renovación de la GTK observando los handshakes de grupo. |
| OWISAM-CP-006 | Pruebas de re-inyección de tráfico (replay attack, MIC…) | — | — | Comprobaciones de KRACK (2017) y FragAttacks (2021) en laboratorio. |

### CF — Configuración de la plataforma

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-CF-001 | Identificación de redes wireless con ESSID genérico | — | — | Diccionario de ESSID por defecto de operadores y fabricantes (p. ej. `MOVISTAR_XXXX`, `TP-Link_XXXX`) aplicado en DI-001. |
| OWISAM-CF-002 | Contraseñas genéricas en interfaz administrativa del punto de acceso | ◐ | AP-001 (lo recomienda, no lo prueba) | Probar las credenciales por defecto del modelo identificado en FP-001, con una lista corta y autorización. |
| OWISAM-CF-003 | Verificación del nivel de intensidad de señal o área de cobertura | ◐ | DI-001 registra la potencia de señal, sin análisis | Mapas de cobertura con GPS (Raspberry Pi + receptor USB) para señalar la señal que sale del perímetro. |
| OWISAM-CF-004 | Análisis del solapamiento de redes en el mismo canal de comunicaciones | ◐ | DI-001 registra el canal, sin análisis | Informe de ocupación y solapamiento de canales, sobre todo en 2,4 GHz (canales 1/6/11). |
| OWISAM-CF-005 | Generación de claves en base a algoritmos conocidos | — | — | Comprobar ESSID y BSSID contra los algoritmos públicos de claves y PIN WPS por defecto de routers de operador. |
| OWISAM-CF-006 | Pruebas sobre Upnp | — | — | Una vez asociado, descubrimiento SSDP/UPnP y detección de redirecciones de puertos abiertas. |

### IF — Pruebas de infraestructura

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-IF-001 | Debilidades en el firmware del AP | — | — | Cruzar el fabricante y modelo de FP-001 con bases de vulnerabilidades (NVD/CVE). |
| OWISAM-IF-002 | Interfaces administrativas expuestas a la red | ✅ | AP-001 (Nmap + fingerprint HTTP) | Añadir una fase de asociación (modo managed) para resolver la incompatibilidad con el modo monitor. |
| OWISAM-IF-003 | Política de firewall incorrecta | — | — | Tras asociarse, escanear qué segmentos internos son alcanzables desde la red inalámbrica. |
| OWISAM-IF-004 | Controles sobre mecanismos de detección de intrusos | — | — | Comprobar si el WIDS de la organización detecta y contiene las pruebas (p. ej. el AP gemelo). |
| OWISAM-IF-005 | Pruebas de verificación de túneles VPN (sobre redes abiertas…) | — | — | En redes abiertas, detectar clientes cuyo tráfico no va por VPN. |
| OWISAM-IF-006 | Debilidades en servidor radius | — | — | Extraer de forma pasiva el certificado del servidor RADIUS (PEAP/TTLS) y comprobar CA, caducidad y algoritmo. |
| OWISAM-IF-007 | Vulnerabilidades incubadas | — | — | Fuera del alcance (requiere análisis de arquitectura y software). |
| OWISAM-IF-008 | Gestión (alta/baja/modificación) de claves y certificados | — | — | Revisión documental; añadir una lista de comprobación al informe. |
| OWISAM-IF-009 | Dispositivos de comunicaciones accesibles/expuestos físicamente | — | — | Requiere inspección física; añadir una lista de comprobación al informe. |
| OWISAM-IF-010 | Detección y análisis de sistemas Scada | — | — | Marcar en DI-001/DI-002 los dispositivos de fabricantes industriales (Siemens, Moxa, Schneider…) a partir del OUI. |

### DS — Pruebas de denegación de servicio

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-DS-001 | Pruebas de deautenticación | ◐ | TS-003 (sin PMF la red está expuesta); TS-002 envía deauth selectivo (`--no-deauth` lo desactiva) | Prueba controlada que confirme si la PMF es efectiva, es decir, si el cliente ignora la desautenticación falsa. |
| OWISAM-DS-002 | Saturación del canal de comunicaciones (CTS/RTS, ruido, jamming…) | — | — | Solo medición pasiva de la utilización del canal. Interferir intencionadamente es ilegal fuera de un entorno apantallado. |
| OWISAM-DS-003 | Bloqueo de cuentas de usuario | — | — | Verificar la política de bloqueo de RADIUS en laboratorio. |
| OWISAM-DS-004 | Bloqueo de dispositivo de comunicaciones | — | — | Pruebas de robustez del AP en laboratorio, nunca en producción. |
| OWISAM-DS-005 | Pruebas de degradación del canal de comunicaciones | — | — | Medir de forma pasiva retransmisiones y tasa de errores por canal. |

### GD — Pruebas sobre directivas y normativa

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-GD-001 | Identificación de dispositivos que no cumplen el estándar / propietarios | — | — | Detectar IE de fabricante propietarios y modos no estándar en los beacons. |
| OWISAM-GD-002 | Detección de dispositivos emitiendo en frecuencias restringidas | — | — | Alertar de los canales no permitidos en el dominio regulatorio configurado (ES/UE). |
| OWISAM-GD-003 | Análisis de la política de uso/restricción de uso de redes inalámbricas | — | — | Revisión documental; plantilla de comprobación en el informe. |
| OWISAM-GD-004 | Análisis de la configuración de dispositivos | ◐ | TS-001, TS-003, TS-005 (configuración de seguridad observada) | Comparar los hallazgos con una política configurable, p. ej. «exigir WPA3 y PMF obligatoria». |
| OWISAM-GD-005 | Análisis de la política de gestión y cambio de claves | — | — | Revisión documental; plantilla de comprobación en el informe. |
| OWISAM-GD-006 | Verificación de inventario de dispositivos autorizados | — | — | Cargar el inventario autorizado desde `input/targets.json` e informar de las diferencias (ver FP-004 y DI-003). |

### CT — Pruebas sobre los clientes inalámbricos

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-CT-001 | Pruebas de Rogue AP y asociación automática | ◐ | TS-005 (detecta el AP gemelo, no prueba a los clientes) | En laboratorio, comprobar con las redes preferidas (DI-004) si los clientes se asocian automáticamente a un AP falso. |
| OWISAM-CT-002 | Análisis de APTs (Advanced Persistent Threats) sobre Wireless | — | — | Fuera del alcance (requiere monitorización prolongada). |
| OWISAM-CT-003 | Desbordamiento de buffer en cliente | — | — | Fuera del alcance (explotación de vulnerabilidades). |
| OWISAM-CT-004 | Extracción de identificadores de usuarios (802.1x) | — | — | Extraer de forma pasiva las identidades EAP que viajan en claro en la captura. |
| OWISAM-CT-005 | Pruebas sobre suplicant débil o inseguro | — | — | En laboratorio, AP falso con certificado no válido para comprobar si los clientes validan el certificado del servidor. |
| OWISAM-CT-006 | Ataques contra clientes | — | — | Fuera del alcance del modo pasivo. |
| OWISAM-CT-007 | Extracción de credenciales de los clientes | — | — | Derivado de CT-005: credenciales MSCHAPv2 capturadas en laboratorio. |

### HS — Pruebas sobre hotspots y portales cautivos

| ID oficial | Control OWISAM | Cobertura | En OwisamTFM | Mejora propuesta (trabajo futuro) |
|---|---|:---:|---|---|
| OWISAM-HS-001 | Acceso a otros segmentos de red sin autenticación | — | — | Asociarse al hotspot y comprobar, antes de pasar el portal, qué segmentos internos son alcanzables. |
| OWISAM-HS-002 | Debilidades en el mecanismo de autenticación | — | — | Detectar portales servidos por HTTP (credenciales en claro) o con certificados no válidos. |
| OWISAM-HS-003 | Pruebas de encapsulación de tráfico con el exterior | — | — | Comprobar si el tráfico DNS o ICMP sale a Internet sin autenticar (túneles). |
| OWISAM-HS-004 | Debilidades en portal cautivo | ◐ | TS-004 (detecta la presencia del portal) | Comprobar si se elude el portal suplantando la MAC de un cliente ya autenticado. |

### Controles nuevos de OwisamTFM y su relación con OWISAM

| Control OwisamTFM | Relación con el catálogo OWISAM 2013 |
|---|---|
| **TS-002b** — Captura de PMKID | Amplía **AU-004** y **AU-007** con un vector inexistente en 2013 (Steube, 2018): obtener material para fuerza bruta offline **sin clientes conectados**. |
| **TS-003** — Verificación de PMF / 802.11w | **Sin equivalente** en OWISAM 2013. Es la contramedida del ataque de **DS-001**; la PMF es obligatoria en WPA3 desde 2018. |
| **TS-005** — Downgrade WPA3 → WPA2 y evil twin | Aplica **AU-003** (downgrade del método de autenticación) al modo transición de WPA3, que OWISAM no podía contemplar en 2013, y aporta detección para **FP-004** y **CT-001**. |

### Hoja de ruta propuesta

1. **Mejoras rápidas (pasivas, sobre los datos que ya se capturan):** DI-002, DI-004, CF-001, CF-004, GD-002, GD-006/FP-004, IF-010, CT-004 e IF-006.
2. **Integraciones opcionales con herramientas de Kali:** AU-002 (reaver/bully), AU-004/AU-007 (hashcat), CP-002 (airdecap-ng) e IF-001 (consulta de CVE).
3. **Fase de asociación (modo managed):** FP-005, CF-002, CF-006, IF-002, IF-003 y HS-001 a HS-004. Resolvería además la limitación actual de AP-001 y TS-004, que necesitan conectividad IP mientras la interfaz está en modo monitor.
4. **Solo en laboratorio:** CT-001, CT-005, CT-007, DS-003, DS-004 y CP-006.
5. **Fuera del alcance de una herramienta automática:** AU-008, IF-007 a IF-009, GD-003, GD-005, CT-002, CT-003 y DS-002 (interferencias intencionadas). Se proponen como listas de comprobación manual en el informe.

---

## Estructura del proyecto

```
OwisamTFM/
│
├── main.py                           # Entrada CLI · argparse · validación root
├── requirements.txt
│
├── config/
│   └── settings.py                   # Timeouts, paths, parámetros AWUS036AXML
│
├── core/
│   ├── engine.py                     # Orquestador: ciclo completo de auditoría
│   ├── pipeline.py                   # Selecciones (global/grupo/control) y dependencias entre módulos
│   ├── menu.py                       # Menú interactivo (sudo python3 main.py)
│   ├── base_module.py                # Clase base abstracta para módulos OWISAM
│   └── exceptions.py                 # Excepciones personalizadas
│
├── models/
│   ├── network.py                    # Modelo de red Wi-Fi (BSSID, ESSID, cifrado, banda)
│   ├── client.py                     # Modelo de cliente asociado
│   ├── finding.py                    # Modelo de hallazgo (control, severidad, descripción)
│   └── report.py                     # Informe: acumulación, métricas y serialización JSON/TXT
│
├── utils/
│   ├── logger.py                     # Logging centralizado
│   ├── interface.py                  # Gestión del adaptador y modo monitor (airmon-ng / iw)
│   ├── oui.py                        # Fabricante por OUI de la MAC + detección de MAC aleatoria
│   ├── wps.py                        # Extracción de fabricante/modelo del WPS IE (Scapy)
│   ├── subprocess_runner.py          # Ejecución segura de herramientas externas con timeout
│   └── validators.py                 # Validación de MACs, canales e interfaces
│
├── modules/
│   ├── discovery/
│   │   ├── network_scan.py           # OWISAM-DI-001: escaneo 2,4/5 GHz, parseo CSV
│   │   └── client_enum.py            # OWISAM-DI-002: clientes asociados por AP
│   │
│   ├── encryption/
│   │   ├── cipher_check.py           # OWISAM-TS-001: análisis RSN IE con Scapy
│   │   ├── handshake_capture.py      # OWISAM-TS-002: handshake WPA2 con deauth selectivo
│   │   └── pmkid_capture.py          # OWISAM-TS-002b: PMKID sin cliente (hcxdumptool)
│   │
│   ├── mgmt_frames/
│   │   └── pmf_check.py              # OWISAM-TS-003: PMF capable vs required vs absent
│   │
│   ├── open_networks/
│   │   └── open_ap_detect.py         # OWISAM-TS-004: redes abiertas + portal cautivo
│   │
│   ├── downgrade/
│   │   └── wpa3_downgrade.py         # OWISAM-TS-005: downgrade WPA3→WPA2 + evil twin
│   │
│   └── ap_config/
│       └── admin_exposure.py         # OWISAM-AP-001: panel admin expuesto (Nmap + HTTP)
│
├── input/
│   └── targets.json                  # Objetivos predefinidos (BSSIDs / ESSIDs)
│
├── output/                           # Generado en ejecución
│   ├── results.json
│   └── results.txt
│
└── tests/
```

---

## Informe de resultados

Al finalizar la auditoría se generan automáticamente dos archivos en `output/`:

### `results.json`

```json
{
  "meta": {
    "tool": "OwisamTFM v1.0",
    "start": "2026-04-12T10:14:07",
    "elapsed_sec": 1114
  },
  "summary": {
    "networks": 4,
    "clients": 3,
    "findings": 8,
    "counts": { "ALTO": 2, "MEDIO": 3, "BAJO": 1, "INFO": 2 },
    "controls_run": 8,
    "coverage_pct": 100.0,
    "global_risk": "MEDIO-ALTO"
  },
  "findings": [
    {
      "control": "OWISAM-TS-004",
      "severity": "ALTO",
      "title": "Red abierta sin restricciones: LAB_OPEN",
      "description": "La red 'LAB_OPEN' no usa cifrado ni portal cautivo...",
      "network": "AA:BB:CC:DD:EE:01"
    }
  ]
}
```

### `results.txt`

```
========================================================
 OwisamTFM v1.0 — Informe de Auditoría Wi-Fi
 Fecha: 2026-04-12   Inicio: 10:14:07
========================================================

[REDES DETECTADAS]
  AA:BB:CC:DD:EE:01  ch:6    OPN                LAB_OPEN
  AA:BB:CC:DD:EE:02  ch:6    WPA2-PSK           LAB_WPA2
  AA:BB:CC:DD:EE:03  ch:36   WPA3-Transición    LAB_WPA3

[HALLAZGOS]
  OWISAM-TS-001   ALTO     Red abierta detectada: LAB_OPEN
  OWISAM-TS-005   ALTO     Red WPA3 vulnerable a downgrade: LAB_WPA3
  OWISAM-TS-002   MEDIO    Handshake WPA2 capturado: LAB_WPA2
  ...

========================================================
 RESUMEN
========================================================
  ALTO        : 2 hallazgos
  MEDIO       : 3 hallazgos
  BAJO        : 1 hallazgos
  Controles   : 8 / 8 (100 %)
  Riesgo      : MEDIO-ALTO
  Tiempo      : 00:18:34
========================================================
```

---

## Resultados de evaluación

La herramienta fue evaluada sobre un entorno de laboratorio controlado compuesto por tres puntos de acceso con configuraciones OPN, WPA2-PSK y WPA3-SAE en modo transición.

### Casos de prueba

| CP | Descripción | Resultado | Tiempo (s) |
|----|-------------|-----------|------------|
| CP-01 | Descubrimiento de redes en entorno mixto (4 redes) | ✅ SUPERADO | 47 |
| CP-02 | Captura de handshake WPA2 con cliente activo | ✅ SUPERADO | 83 |
| CP-03 | Captura de PMKID sin cliente activo | ✅ SUPERADO | 124 |
| CP-04 | Detección de ausencia de PMF en red WPA3 transición | ✅ SUPERADO | 31 |
| CP-05 | Generación de informe estructurado completo | ✅ SUPERADO | 8 |

### Métricas globales

| Métrica | Valor |
|---|---|
| Tasa de éxito (casos de prueba) | **100 %** (5/5) |
| Tiempo medio de auditoría completa | **18 min** |
| Falsos positivos | **2,9 %** (1/34 hallazgos) |
| Falsos negativos | **0 %** |
| Cobertura OWISAM | **100 %** (8/8 controles) |
| Controles nuevos incorporados | **3** (TS-002b, TS-003, TS-005) |

### Valoración formativa

Evaluada con 14 alumnos del Ciclo de Especialización en Ciberseguridad:

| Dimensión | Puntuación (1–5) |
|---|---|
| Claridad del flujo de trabajo | 4,4 |
| Utilidad práctica | 4,6 |
| Completitud | 4,2 |
| Corrección técnica | 4,5 |
| Facilidad de uso | 4,1 |
| **Media global** | **4,36 / 5** |

Tasa de finalización satisfactoria: **92,9 %** (13/14 alumnos).

---

## Notas sobre el adaptador AWUS036AXML

El adaptador **Alfa AWUS036AXML** usa el chipset **Realtek RTL8812AU** y es el hardware de referencia del proyecto por las siguientes razones:

- Soporte de **modo monitor e inyección** en ambas bandas (2,4 GHz y 5 GHz).
- Imprescindible para auditar redes **802.11ac (Wi-Fi 5)** en la banda de 5 GHz.
- Antenas duales desmontables con ganancia de 5 dBi.
- Amplia compatibilidad con Kali Linux mediante el paquete `realtek-rtl88xxau-dkms`.

### Kali Linux (Raspberry Pi 4 y PC x86_64)

```bash
sudo apt install -y realtek-rtl88xxau-dkms
# Reconexión del adaptador USB o reinicio
sudo airmon-ng start wlan1
```

### Windows 11

El AWUS036AXML es reconocido en Windows 11 con el driver de Alfa Network. Sin embargo, **Windows no expone modo monitor ni inyección de paquetes** a aplicaciones en espacio de usuario. Las opciones para usar OwisamTFM en un entorno Windows 11 son:

**Opción A — WSL2 con USB passthrough** (recomendada):
```powershell
# En PowerShell (administrador)
winget install usbipd
usbipd list                          # localizar el BUSID del AWUS036AXML
usbipd bind --busid <BUSID>
usbipd attach --wsl --busid <BUSID>  # pasar el USB a WSL2
```
```bash
# En WSL2 (Kali)
sudo apt install realtek-rtl88xxau-dkms
sudo airmon-ng start wlan1
sudo python main.py --interface wlan1
```

**Opción B — Máquina virtual** (VirtualBox / VMware):
Configurar el adaptador USB como dispositivo exclusivo de la VM Kali. Sin virtualización anidada, el rendimiento de captura es mayor que con WSL2.

---

## Aviso legal

Este proyecto es únicamente para **fines educativos y de investigación en entornos controlados y con autorización expresa**.

No debe utilizarse contra sistemas, redes o dispositivos ajenos sin el consentimiento explícito y por escrito del propietario. El uso de esta herramienta contra infraestructuras sin autorización puede constituir un delito tipificado en el artículo 197 bis y siguientes del Código Penal español y normativa equivalente en otras jurisdicciones.

El autor no se hace responsable del uso indebido de esta herramienta.

---

## Licencia

Este proyecto se distribuye bajo licencia **MIT**.
Consulta el archivo `LICENSE` para los términos completos.

---

## Autor

**Carlos Basulto Pardo**
TFM — Máster Universitario en Ciberseguridad, UNIR (2026)
Director: Dr. Igor Santos Grueiro
LinkedIn: [linkedin.com/in/carlosbasultopardo](https://linkedin.com/in/carlosbasultopardo)
GitHub: [github.com/CarlosBasulto/OwisamTFM](https://github.com/CarlosBasulto/OwisamTFM)
