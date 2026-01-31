# Dockerfile para Sistema IDS
FROM python:3.9-slim

LABEL maintainer="tu-email@example.com"
LABEL description="Network Intrusion Detection System"

# Instalar dependencias del sistema
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    tcpdump \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

# Crear directorio de trabajo
WORKDIR /app

# Copiar archivos de requisitos
COPY requirements.txt .

# Instalar dependencias Python
RUN pip install --no-cache-dir -r requirements.txt

# Copiar código fuente
COPY . .

# Crear directorios necesarios
RUN mkdir -p logs data exports

# Exponer puerto del dashboard
EXPOSE 5000

# Variables de entorno
ENV PYTHONUNBUFFERED=1

# Comando por defecto
CMD ["python", "main.py"]
