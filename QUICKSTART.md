# 🚀 Quick Start Guide

## Sistema de Detección de Intrusos (IDS)

Guía rápida para poner en marcha el IDS en menos de 5 minutos.

---

## ⚡ Instalación Rápida

### Linux/macOS

```bash
# 1. Clonar repositorio
git clone https://github.com/tu-usuario/ids-network-security.git
cd ids-network-security

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Crear directorios
mkdir -p logs data exports

# 4. ¡Listo!
sudo python3 main.py
```

### Windows

```powershell
# 1. Instalar Npcap desde https://npcap.com
# 2. Clonar repositorio
git clone https://github.com/tu-usuario/ids-network-security.git
cd ids-network-security

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Ejecutar (como Administrador)
python main.py
```

---

## 📊 Dashboard Web

```bash
# Terminal 1: IDS
sudo python3 main.py

# Terminal 2: Dashboard
python3 web_dashboard/app.py
```

**Acceder**: http://localhost:5000

---

## 🧪 Probar con Tráfico Simulado

```bash
# Generar port scan de prueba
sudo python3 simulate_traffic.py 127.0.0.1 -t port_scan

# Ver alertas generadas
tail -f logs/alerts.log
```

---

## 🎯 Comandos Útiles

### Iniciar IDS
```bash
sudo python3 main.py
```

### Especificar interfaz
```bash
sudo python3 main.py -i eth0
```

### Modo verbose
```bash
sudo python3 main.py -v
```

### Ver estadísticas
```bash
sudo python3 main.py --stats
```

---

## 📝 Configuración Básica

### Cambiar interfaz de red

**Editar**: `config/config.yaml`

```yaml
capture:
  interface: eth0  # Cambiar a: wlan0, en0, etc.
```

### Ajustar umbrales de detección

```yaml
detection:
  port_scan_threshold: 10     # Número de puertos
  ddos_threshold: 1000        # Número de paquetes
  brute_force_threshold: 5    # Intentos de login
```

---

## 🔍 Verificar que Funciona

### 1. Comprobar alertas
```bash
cat logs/alerts.log | tail -20
```

### 2. Ver base de datos
```bash
sqlite3 data/ids.db "SELECT * FROM alerts ORDER BY id DESC LIMIT 10;"
```

### 3. Acceder al dashboard
Abre tu navegador en: http://localhost:5000

---

## 🐳 Docker (Opcional)

### Opción 1: Docker simple
```bash
docker build -t ids .
docker run --network host --privileged ids
```

### Opción 2: Docker Compose
```bash
docker-compose up -d
docker-compose logs -f
```

---

## 🛠️ Solución Rápida de Problemas

### "Permission denied"
```bash
sudo python3 main.py
```

### "No module named 'scapy'"
```bash
pip install -r requirements.txt
```

### "Cannot find interface eth0"
```bash
# Ver interfaces disponibles
ip addr show  # Linux
ifconfig      # macOS
ipconfig      # Windows

# Cambiar en config.yaml
```

---

## 📚 Siguiente Paso

Lee la documentación completa: [README.md](README.md)

---

## 💡 Ejemplos de Uso

### Monitorear red WiFi
```bash
sudo python3 main.py -i wlan0
```

### Generar reporte de 24h
```python
python3 -c "
from src.database import Database
db = Database({'path': 'data/ids.db'})
stats = db.get_threat_statistics('24h')
print(stats)
"
```

### Bloquear IP manualmente
```bash
curl -X POST http://localhost:5000/api/block-ip \
  -H "Content-Type: application/json" \
  -d '{"ip_address": "192.0.2.1", "reason": "Malicious activity"}'
```

---

## 🎓 Recursos

- **Documentación completa**: [README.md](README.md)
- **Instalación detallada**: [INSTALL.md](INSTALL.md)
- **GitHub**: https://github.com/tu-usuario/ids-network-security

---

## ✅ Checklist de Inicio

- [ ] Python 3.9+ instalado
- [ ] Dependencias instaladas
- [ ] Interfaz de red identificada
- [ ] IDS ejecutándose
- [ ] Dashboard accesible
- [ ] Tráfico de prueba generado
- [ ] Alertas verificadas

---

¡Listo para detectar amenazas! 🛡️
