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
9. [Catálogo OWISAM y cobertura del proyecto](#catálogo-owisam-y-cobertura-del-proyecto)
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
│              CLI (argparse) · validación root           │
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

> ⚠️ La herramienta requiere **privilegios de root** para operar el adaptador en modo monitor y enviar tramas de inyección.

### Auditoría completa (todos los controles OWISAM)

```bash
sudo python main.py --interface wlan1
```

### Módulo específico

```bash
# Solo descubrimiento de redes
sudo python main.py --interface wlan1 --module discovery

# Solo verificación de PMF
sudo python main.py --interface wlan1 --module pmf

# Solo captura de PMKID
sudo python main.py --interface wlan1 --module pmkid
```

### Objetivo concreto (un AP)

```bash
sudo python main.py --interface wlan1 --bssid AA:BB:CC:DD:EE:FF --channel 6
```

### Modo pasivo (sin tramas de desautenticación)

```bash
sudo python main.py --interface wlan1 --no-deauth
```

### Todas las opciones

```
usage: main.py [-h] --interface INTERFACE
               [--module {discovery,encryption,handshake,pmkid,pmf,open,downgrade,ap_config,full}]
               [--bssid BSSID] [--channel CHANNEL]
               [--timeout TIMEOUT] [--output-dir OUTPUT_DIR]
               [--no-deauth]

Opciones:
  --interface, -i   Interfaz Wi-Fi en modo monitor (ej. wlan1)   [obligatorio]
  --module, -m      Módulo a ejecutar (default: full)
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

## Catálogo OWISAM y cobertura del proyecto

La metodología OWISAM agrupa sus controles en **10 categorías**. La siguiente tabla resume los controles principales de cada categoría e indica cuáles cubre OwisamTFM.

> **Nota sobre la nomenclatura.** Los identificadores `TS-xxx` y `AP-xxx` que usa OwisamTFM son propios del proyecto: agrupan los controles por fase de auditoría (*pruebas de seguridad* y *punto de acceso*). La columna «Control OwisamTFM» indica con qué control del proyecto se corresponde cada control de la metodología. En las categorías DI se conserva la numeración original.

Leyenda: ✅ cubierto · ◐ cubierto parcialmente o de forma indirecta · — no cubierto

### DI — Descubrimiento de dispositivos

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Descubrimiento activo y pasivo de redes inalámbricas | ✅ | DI-001 (2,4 y 5 GHz) |
| Identificación de relaciones entre clientes y puntos de acceso | ✅ | DI-002 |
| Detección de redes ocultas (ESSID no difundido) | — | — |
| Detección de puntos de acceso no autorizados (*rogue AP*) | ◐ | TS-005 (AP gemelo con el mismo ESSID) |

### FP — Fingerprinting

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Identificación del fabricante y modelo del dispositivo | ✅ | DI-001 (fabricante por el OUI del BSSID y modelo por el WPS IE), DI-002 (fabricante de los clientes y detección de MAC aleatorias), AP-001 (firmas en el HTML del panel) |
| Identificación de los mecanismos de autenticación y cifrado admitidos | ✅ | TS-001 (análisis del RSN IE) |

### AU — Autenticación

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Captura del intercambio de autenticación WPA/WPA2-PSK | ✅ | TS-002 (handshake 4-way) |
| Obtención de material de ataque PSK sin cliente asociado | ✅ | TS-002b (PMKID) — **nuevo** |
| WPS habilitado o vulnerable | ◐ | DI-001 (detecta WPS activo y si el PIN está bloqueado; no ataca el PIN) |
| Métodos EAP inseguros en redes 802.1X (LEAP, EAP-MD5…) | — | — |
| Control de acceso basado solo en filtrado MAC | — | — |

### CP — Cifrado y protección de las comunicaciones

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Redes abiertas sin cifrado | ✅ | TS-004 |
| Uso de cifrado débil u obsoleto (WEP, TKIP) | ✅ | TS-001 |
| Protección de las tramas de gestión (802.11w / PMF) | ✅ | TS-003 — **nuevo** |
| Degradación de protocolo WPA3 → WPA2 (modo transición) | ✅ | TS-005 — **nuevo** |

### CF — Configuración de la plataforma

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| ESSID por defecto o que revela información del fabricante u organización | — | — |
| Configuración por defecto del dispositivo | ◐ | AP-001 (lo recomienda, no lo prueba) |
| Alcance de la señal más allá del perímetro físico | — | — |

### IF — Infraestructura

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Interfaz de administración del AP accesible desde la red inalámbrica | ✅ | AP-001 (Nmap + fingerprint HTTP) |
| Firmware vulnerable o desactualizado | — | — |
| Segmentación entre la red inalámbrica y la red cableada | — | — |

### DS — Denegación de servicio

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Exposición a ataques de desautenticación/desasociación | ◐ | TS-003 (la ausencia de PMF implica exposición) |

> La herramienta envía desautenticaciones selectivas solo como apoyo a TS-002, y pueden desactivarse con `--no-deauth`. No ejecuta pruebas de denegación de servicio.

### GD — Políticas y directivas

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Existencia de políticas de uso, gestión de claves y ciclo de vida | — | — (requiere revisión documental, no es automatizable) |

### CT — Pruebas sobre los clientes inalámbricos

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Redes preferidas expuestas en *probe requests* | — | — |
| Susceptibilidad de los clientes a puntos de acceso falsos (*evil twin*) | ◐ | TS-005 (detección del AP gemelo) |

### HS — Hotspots y portales cautivos

| Control principal | Cobertura | Control OwisamTFM |
|---|:---:|---|
| Detección de portales cautivos | ✅ | TS-004 |
| Evasión del portal cautivo y aislamiento entre clientes | — | — |

### Resumen de cobertura

| Categoría | Controles OwisamTFM |
|---|---|
| DI — Descubrimiento | DI-001, DI-002 |
| FP — Fingerprinting | DI-001, DI-002, TS-001, AP-001 |
| AU — Autenticación | TS-002, **TS-002b**, DI-001 (detección de WPS) |
| CP — Cifrado | TS-001, TS-004, **TS-003**, **TS-005** |
| CF / IF — Configuración e infraestructura | AP-001 |
| DS — Denegación de servicio | TS-003 (indirecto) |
| CT — Clientes | **TS-005** (indirecto) |
| HS — Hotspots | TS-004 |
| GD — Políticas | — |

Los **tres controles nuevos** (en negrita) amplían OWISAM con vectores que la metodología original no contempla: el ataque PMKID (Steube, 2018), la protección de tramas de gestión obligatoria en WPA3 (802.11w) y la degradación de WPA3 a WPA2 en modo transición (familia Dragonblood, 2019).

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
│   ├── pipeline.py                   # Construcción dinámica del pipeline de módulos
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
