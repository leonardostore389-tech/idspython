# 🛡️ Sistema de Detección de Intrusos en Red (IDS)

## Network Intrusion Detection System

Sistema profesional de detección de intrusos diseñado para monitorear el tráfico de red en tiempo real, identificar patrones sospechosos y generar alertas de seguridad.

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Status](https://img.shields.io/badge/Status-Production-success.svg)

---

## 📋 Tabla de Contenidos

- [Características](#características)
- [Arquitectura](#arquitectura)
- [Instalación](#instalación)
- [Uso](#uso)
- [Configuración](#configuración)
- [Dashboard Web](#dashboard-web)
- [Detección de Amenazas](#detección-de-amenazas)
- [API REST](#api-rest)
- [Deployment en Cloud](#deployment-en-cloud)
- [Contribuir](#contribuir)
- [Licencia](#licencia)

---

## ✨ Características

### 🔍 Detección de Amenazas
- **Port Scanning**: Detecta escaneos de puertos (Nmap, SYN scan, NULL scan, XMAS scan)
- **Fuerza Bruta**: Identifica intentos de fuerza bruta en SSH, FTP, HTTP, RDP
- **DDoS**: Detecta ataques de denegación de servicio
- **Inyección SQL**: Reconoce patrones de inyección SQL
- **XSS**: Identifica intentos de Cross-Site Scripting
- **Blacklist**: Bloqueo automático de IPs maliciosas conocidas
- **Anomalías de Protocolo**: Detecta comportamientos anómalos en TCP/UDP/ICMP

### 📊 Dashboard Web
- Visualización en tiempo real de amenazas
- Gráficos interactivos (Chart.js)
- Actualización automática vía WebSocket
- Estadísticas detalladas por severidad
- Timeline de eventos
- Top IPs atacantes

### 💾 Almacenamiento
- Base de datos SQLite para alertas y eventos
- Logs estructurados en JSON Lines
- Exportación a CSV/JSON
- Historial de amenazas

### 🔔 Alertas
- 4 niveles de severidad: LOW, MEDIUM, HIGH, CRITICAL
- Alertas en consola con colores
- Logs en archivo
- Notificaciones por email (configurable)
- WebSocket para dashboard en tiempo real

### ⚙️ Configuración
- Archivos YAML para configuración
- Reglas personalizables
- Blacklist/Whitelist de IPs
- Umbrales ajustables
- Filtros BPF para captura selectiva

---

## 🏗️ Arquitectura

```
┌─────────────────────────────────────────────────────────────┐
│                     Sistema IDS                              │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────┐    ┌───────────────┐    ┌──────────────┐ │
│  │   Packet     │───▶│   Detection   │───▶│    Alert     │ │
│  │   Capture    │    │    Engine     │    │   Manager    │ │
│  │  (Scapy)     │    │               │    │              │ │
│  └──────────────┘    └───────────────┘    └──────────────┘ │
│         │                    │                     │         │
│         │                    │                     │         │
│         ▼                    ▼                     ▼         │
│  ┌──────────────────────────────────────────────────────┐  │
│  │              Database (SQLite)                        │  │
│  └──────────────────────────────────────────────────────┘  │
│                              │                              │
│                              ▼                              │
│  ┌──────────────────────────────────────────────────────┐  │
│  │        Web Dashboard (Flask + Socket.IO)             │  │
│  └──────────────────────────────────────────────────────┘  │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Componentes

1. **Packet Capture**: Intercepta tráfico de red usando Scapy
2. **Detection Engine**: Analiza paquetes contra reglas y patrones
3. **Alert Manager**: Gestiona alertas y notificaciones
4. **Database**: Almacena eventos y estadísticas
5. **Web Dashboard**: Interfaz web para visualización

---

## 🚀 Instalación

### Requisitos Previos

- Python 3.9 o superior
- Permisos de root/administrador (para captura de paquetes)
- Sistema operativo: Linux, macOS, o Windows

### Instalación Rápida

```bash
# Clonar el repositorio
git clone https://github.com/tu-usuario/ids-network-security.git
cd ids-network-security

# Crear entorno virtual
python3 -m venv venv
source venv/bin/activate  # En Windows: venv\Scripts\activate

# Instalar dependencias
pip install -r requirements.txt

# Crear directorios necesarios
mkdir -p logs data exports
```

### Verificar Instalación

```bash
python main.py --help
```

---

## 💻 Uso

### Modo Básico

```bash
# Ejecutar con permisos de root
sudo python3 main.py
```

### Especificar Interfaz de Red

```bash
sudo python3 main.py -i eth0
```

### Modo Verbose

```bash
sudo python3 main.py -v
```

### Ver Estadísticas

```bash
sudo python3 main.py --stats
```

### Iniciar Dashboard Web

```bash
# Terminal 1: Iniciar IDS
sudo python3 main.py

# Terminal 2: Iniciar Dashboard
python3 web_dashboard/app.py
```

Acceder al dashboard en: `http://localhost:5000`

---

## ⚙️ Configuración

### Archivo Principal: `config/config.yaml`

```yaml
capture:
  interface: eth0              # Interfaz de red
  bpf_filter: ""               # Filtro BPF
  packet_count: 0              # 0 = infinito

detection:
  port_scan_threshold: 10      # Puertos para detectar scanning
  ddos_threshold: 1000         # Paquetes para detectar DDoS
  brute_force_threshold: 5     # Intentos para detectar fuerza bruta
```

### Reglas de Detección: `rules/signatures.json`

```json
{
  "name": "SQL_INJECTION",
  "description": "Intento de inyección SQL",
  "pattern": "union.*select",
  "severity": "HIGH",
  "enabled": true
}
```

### Blacklist de IPs: `rules/blacklist_ips.txt`

```
192.0.2.1
198.51.100.42
203.0.113.100
```

---

## 📊 Dashboard Web

### Características

- **Vista en Tiempo Real**: Actualización automática cada 30 segundos
- **Gráficos Interactivos**:
  - Línea de tiempo de amenazas
  - Distribución por severidad
  - Top tipos de amenazas
  - IPs más activas
- **Alertas Recientes**: Lista de las últimas 20 alertas
- **Estadísticas**: Contadores por nivel de severidad

### Endpoints API

| Endpoint | Método | Descripción |
|----------|--------|-------------|
| `/api/stats` | GET | Estadísticas generales |
| `/api/alerts` | GET | Lista de alertas |
| `/api/alerts/<id>` | GET | Detalles de alerta |
| `/api/threats/timeline` | GET | Timeline de amenazas |
| `/api/threats/by-type` | GET | Amenazas por tipo |
| `/api/top-sources` | GET | Top IPs atacantes |
| `/api/blocked-ips` | GET | IPs bloqueadas |
| `/api/block-ip` | POST | Bloquear IP manualmente |

---

## 🔍 Detección de Amenazas

### Port Scanning

Detecta cuando una IP escanea múltiples puertos en un corto período:

- **Umbral**: 10 puertos en 60 segundos (configurable)
- **Tipos detectados**: SYN scan, NULL scan, XMAS scan
- **Severidad**: HIGH

### Fuerza Bruta

Identifica múltiples intentos fallidos de autenticación:

- **Servicios monitoreados**: SSH (22), FTP (21), RDP (3389), HTTP (80/443)
- **Umbral**: 5 intentos en 5 minutos
- **Severidad**: HIGH

### DDoS

Detecta volumen anormal de paquetes desde una IP:

- **Umbral**: 1000 paquetes en 10 segundos
- **Severidad**: CRITICAL

### Inyección SQL

Patrones conocidos de SQL injection:

```sql
' OR 1=1 --
UNION SELECT
'; DROP TABLE
```

- **Severidad**: HIGH

### XSS (Cross-Site Scripting)

Detección de scripts maliciosos:

```html
<script>alert('XSS')</script>
<img src=x onerror=alert(1)>
```

- **Severidad**: MEDIUM

---

## 🌐 Deployment en Cloud

### AWS

```bash
# 1. Crear EC2 instance (Ubuntu)
# 2. Configurar Security Group (permitir puerto 5000)
# 3. SSH a la instancia
ssh -i your-key.pem ubuntu@ec2-ip

# 4. Instalar dependencias
sudo apt update
sudo apt install python3-pip libpcap-dev
pip3 install -r requirements.txt

# 5. Ejecutar IDS
sudo python3 main.py &
python3 web_dashboard/app.py &
```

### Docker

```dockerfile
FROM python:3.9-slim

RUN apt-get update && apt-get install -y libpcap-dev

WORKDIR /app
COPY . /app

RUN pip install -r requirements.txt

CMD ["python", "main.py"]
```

### Azure

Usar Azure Container Instances o Azure VMs

### Google Cloud

Desplegar en Google Compute Engine o Cloud Run

---

## 📁 Estructura del Proyecto

```
ids-network-security/
├── main.py                     # Punto de entrada
├── requirements.txt            # Dependencias
├── README.md                   # Documentación
│
├── src/                        # Código fuente
│   ├── __init__.py
│   ├── packet_capture.py       # Captura de paquetes
│   ├── detection_engine.py     # Motor de detección
│   ├── alert_manager.py        # Gestión de alertas
│   ├── database.py             # Base de datos
│   └── utils.py                # Utilidades
│
├── config/                     # Configuración
│   └── config.yaml
│
├── rules/                      # Reglas de detección
│   ├── signatures.json
│   ├── blacklist_ips.txt
│   └── whitelist_ips.txt
│
├── web_dashboard/              # Dashboard web
│   ├── app.py
│   └── templates/
│       └── dashboard.html
│
├── logs/                       # Logs del sistema
│   ├── ids.log
│   └── alerts.log
│
├── data/                       # Base de datos
│   └── ids.db
│
└── tests/                      # Tests unitarios
    ├── test_detection.py
    └── test_analyzer.py
```

---

## 🧪 Testing

```bash
# Ejecutar tests
pytest tests/

# Con cobertura
pytest --cov=src tests/

# Test específico
pytest tests/test_detection.py -v
```

---

## 📈 Métricas de Rendimiento

- **Paquetes procesados**: ~10,000 pps (paquetes por segundo)
- **Latencia de detección**: < 50ms
- **Uso de memoria**: ~100-200 MB
- **Uso de CPU**: 10-30% (depende del tráfico)

---

## 🔒 Seguridad

- Ejecución con privilegios mínimos necesarios
- Validación de entradas
- Sanitización de datos
- Logs de auditoría
- Encriptación de datos sensibles (opcional)

---

## 🤝 Contribuir

Las contribuciones son bienvenidas! Por favor:

1. Fork el proyecto
2. Crea una rama para tu feature (`git checkout -b feature/AmazingFeature`)
3. Commit tus cambios (`git commit -m 'Add some AmazingFeature'`)
4. Push a la rama (`git push origin feature/AmazingFeature`)
5. Abre un Pull Request

---

## 📝 Roadmap

- [ ] Machine Learning para detección de anomalías
- [ ] Integración con SIEM
- [ ] Soporte para IPv6
- [ ] Dashboard móvil
- [ ] Exportación a PCAP
- [ ] Respuestas automáticas (bloqueo de IPs)
- [ ] Clustering distribuido
- [ ] API GraphQL

---

## 📄 Licencia

Este proyecto está bajo la Licencia MIT. Ver `LICENSE` para más detalles.

---

## 👤 Autor

**Tu Nombre**
- Portfolio: [tu-portfolio.com](https://tu-portfolio.com)
- LinkedIn: [tu-linkedin](https://linkedin.com/in/tu-perfil)
- GitHub: [@tu-usuario](https://github.com/tu-usuario)

---

## 🙏 Agradecimientos

- Scapy por la biblioteca de captura de paquetes
- Flask por el framework web
- Chart.js por las visualizaciones
- La comunidad de ciberseguridad

---

## 📞 Soporte

¿Tienes preguntas? Abre un issue en GitHub o contacta por email.

---

**⭐ Si este proyecto te fue útil, considera darle una estrella en GitHub!**
