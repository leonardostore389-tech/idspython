# 📦 Guía de Instalación Completa

## Sistema de Detección de Intrusos (IDS)

Esta guía te llevará paso a paso a través del proceso de instalación y configuración del Sistema IDS.

---

## 📋 Requisitos del Sistema

### Hardware Mínimo
- **CPU**: 2 cores
- **RAM**: 2 GB
- **Disco**: 5 GB de espacio libre
- **Red**: Tarjeta de red compatible

### Software
- **Sistema Operativo**: Linux (Ubuntu 20.04+, Debian 10+, CentOS 8+), macOS, o Windows 10+
- **Python**: 3.9 o superior
- **Privilegios**: Acceso root/administrador

---

## 🐧 Instalación en Linux (Ubuntu/Debian)

### 1. Actualizar el Sistema

```bash
sudo apt update
sudo apt upgrade -y
```

### 2. Instalar Dependencias del Sistema

```bash
sudo apt install -y \
    python3 \
    python3-pip \
    python3-venv \
    libpcap-dev \
    build-essential \
    git
```

### 3. Clonar el Repositorio

```bash
cd ~
git clone https://github.com/tu-usuario/ids-network-security.git
cd ids-network-security
```

### 4. Crear Entorno Virtual

```bash
python3 -m venv venv
source venv/bin/activate
```

### 5. Instalar Dependencias Python

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 6. Crear Directorios Necesarios

```bash
mkdir -p logs data exports
```

### 7. Configurar Permisos

```bash
# Dar permisos de ejecución
chmod +x main.py
chmod +x simulate_traffic.py

# Configurar capabilities para no requerir sudo (opcional)
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
```

### 8. Verificar Instalación

```bash
python3 main.py --help
```

---

## 🍎 Instalación en macOS

### 1. Instalar Homebrew (si no lo tienes)

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

### 2. Instalar Dependencias

```bash
brew install python@3.9
brew install libpcap
```

### 3. Clonar y Configurar

```bash
cd ~
git clone https://github.com/tu-usuario/ids-network-security.git
cd ids-network-security

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

mkdir -p logs data exports
```

### 4. Verificar Instalación

```bash
python3 main.py --help
```

---

## 🪟 Instalación en Windows

### 1. Instalar Python

Descarga Python 3.9+ desde [python.org](https://www.python.org/downloads/)

**Importante**: Marca la opción "Add Python to PATH"

### 2. Instalar Npcap

Descarga e instala Npcap desde [npcap.com](https://npcap.com/#download)

**Importante**: Marca la opción "Install Npcap in WinPcap API-compatible Mode"

### 3. Clonar el Repositorio

```powershell
cd C:\
git clone https://github.com/tu-usuario/ids-network-security.git
cd ids-network-security
```

### 4. Crear Entorno Virtual

```powershell
python -m venv venv
venv\Scripts\activate
```

### 5. Instalar Dependencias

```powershell
pip install --upgrade pip
pip install -r requirements.txt
```

### 6. Crear Directorios

```powershell
New-Item -ItemType Directory -Force -Path logs, data, exports
```

### 7. Ejecutar como Administrador

Abre PowerShell como Administrador y ejecuta:

```powershell
python main.py
```

---

## 🔧 Configuración Inicial

### 1. Editar Configuración

```bash
nano config/config.yaml
```

**Cambios recomendados**:

```yaml
capture:
  interface: eth0  # Cambiar a tu interfaz (eth0, wlan0, etc.)

detection:
  port_scan_threshold: 10
  ddos_threshold: 1000
```

### 2. Configurar Reglas

**Agregar IPs a la Blacklist**:

```bash
echo "192.0.2.1" >> rules/blacklist_ips.txt
echo "198.51.100.42" >> rules/blacklist_ips.txt
```

**Agregar IPs a la Whitelist**:

```bash
echo "192.168.1.1" >> rules/whitelist_ips.txt
```

### 3. Verificar Interfaz de Red

```bash
# Linux/macOS
ip addr show
# o
ifconfig

# Windows
ipconfig
```

Nota el nombre de tu interfaz principal (ej: `eth0`, `wlan0`, `en0`)

---

## 🚀 Primera Ejecución

### 1. Iniciar el IDS

```bash
# Linux/macOS
sudo python3 main.py

# Windows (PowerShell como Admin)
python main.py
```

### 2. Iniciar el Dashboard Web (opcional)

En otra terminal:

```bash
cd web_dashboard
python app.py
```

Accede a: `http://localhost:5000`

### 3. Probar con Tráfico Simulado

En otra terminal:

```bash
sudo python3 simulate_traffic.py 127.0.0.1 -t port_scan
```

---

## 🐳 Instalación con Docker

### 1. Crear Dockerfile

Ya incluido en el proyecto.

### 2. Construir Imagen

```bash
docker build -t ids-network-security .
```

### 3. Ejecutar Contenedor

```bash
docker run -d \
  --name ids \
  --network host \
  --privileged \
  -v $(pwd)/logs:/app/logs \
  -v $(pwd)/data:/app/data \
  ids-network-security
```

### 4. Ver Logs

```bash
docker logs -f ids
```

---

## ☁️ Deployment en Cloud

### AWS EC2

```bash
# 1. Crear instancia EC2 (Ubuntu 20.04)
# 2. Configurar Security Group:
#    - Inbound: Puerto 5000 (dashboard)
#    - Outbound: Todos

# 3. Conectar por SSH
ssh -i your-key.pem ubuntu@ec2-public-ip

# 4. Instalar
sudo apt update
sudo apt install -y python3 python3-pip libpcap-dev git
git clone https://github.com/tu-usuario/ids-network-security.git
cd ids-network-security
pip3 install -r requirements.txt

# 5. Ejecutar
sudo python3 main.py &
python3 web_dashboard/app.py &
```

### Google Cloud Platform

```bash
# 1. Crear VM instance
# 2. Configurar firewall rule para puerto 5000
# 3. SSH a la instancia
# 4. Seguir pasos de instalación Linux
```

### Azure

```bash
# 1. Crear VM (Ubuntu)
# 2. Configurar NSG (Network Security Group)
# 3. SSH a la VM
# 4. Seguir pasos de instalación Linux
```

---

## 🔍 Verificación de Instalación

### Test de Componentes

```bash
# 1. Verificar Python
python3 --version

# 2. Verificar libpcap
python3 -c "from scapy.all import *; print('Scapy OK')"

# 3. Verificar permisos
sudo python3 -c "from scapy.all import sniff; print('Permisos OK')"

# 4. Verificar base de datos
ls -l data/ids.db

# 5. Verificar logs
ls -l logs/
```

---

## 🛠️ Solución de Problemas

### Error: "Permission denied"

**Solución**:
```bash
# Ejecutar con sudo
sudo python3 main.py
```

### Error: "No module named 'scapy'"

**Solución**:
```bash
# Activar entorno virtual
source venv/bin/activate
pip install -r requirements.txt
```

### Error: "Cannot find interface"

**Solución**:
```bash
# Listar interfaces
ip addr show  # Linux
ifconfig      # macOS
ipconfig      # Windows

# Editar config.yaml con la interfaz correcta
```

### Error: "Address already in use" (Dashboard)

**Solución**:
```bash
# Cambiar puerto en config/config.yaml
web_dashboard:
  port: 5001  # Cambiar a puerto libre
```

### Windows: Error con Npcap

**Solución**:
1. Desinstalar Npcap
2. Reinstalar con "WinPcap API-compatible Mode"
3. Reiniciar el sistema

---

## 📊 Verificar que Funciona

### 1. Generar Tráfico de Prueba

```bash
# En una terminal
sudo python3 main.py

# En otra terminal
sudo python3 simulate_traffic.py 127.0.0.1 -t port_scan
```

### 2. Verificar Alertas

```bash
# Ver logs en tiempo real
tail -f logs/alerts.log

# Ver en base de datos
sqlite3 data/ids.db "SELECT * FROM alerts LIMIT 10;"
```

### 3. Acceder al Dashboard

Abre: `http://localhost:5000`

Deberías ver:
- Estadísticas actualizadas
- Gráficos de amenazas
- Alertas recientes

---

## 🎯 Próximos Pasos

1. **Personalizar Reglas**: Edita `rules/signatures.json`
2. **Ajustar Umbrales**: Modifica `config/config.yaml`
3. **Configurar Alertas**: Habilita notificaciones por email
4. **Monitorear Producción**: Configura logging rotativo
5. **Backup**: Programa respaldos de `data/ids.db`

---

## 📞 Soporte

¿Problemas con la instalación?

- Abre un issue en GitHub
- Consulta la documentación completa
- Contacta al soporte

---

¡Instalación completa! 🎉

Tu Sistema IDS está listo para detectar amenazas.
