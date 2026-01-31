"""
Módulo de Utilidades
Funciones auxiliares para el sistema IDS
"""

import yaml
import logging
import logging.handlers
from pathlib import Path
from datetime import datetime


def load_config(config_file):
    """
    Carga el archivo de configuración YAML
    
    Args:
        config_file: Ruta al archivo de configuración
        
    Returns:
        dict: Configuración cargada
    """
    try:
        with open(config_file, 'r') as f:
            config = yaml.safe_load(f)
        return config
    except FileNotFoundError:
        print(f"Advertencia: Archivo de configuración no encontrado: {config_file}")
        print("Usando configuración por defecto")
        return get_default_config()
    except Exception as e:
        print(f"Error cargando configuración: {e}")
        return get_default_config()


def get_default_config():
    """
    Retorna una configuración por defecto
    
    Returns:
        dict: Configuración por defecto
    """
    return {
        'capture': {
            'interface': 'eth0',
            'bpf_filter': '',
            'packet_count': 0
        },
        'detection': {
            'port_scan_threshold': 10,
            'port_scan_time_window': 60,
            'ddos_threshold': 1000,
            'ddos_time_window': 10,
            'brute_force_threshold': 5,
            'brute_force_time_window': 300
        },
        'alerts': {
            'log_file': 'logs/alerts.log',
            'enable_console': True,
            'enable_file': True,
            'enable_email': False,
            'min_severity': 'LOW'
        },
        'database': {
            'path': 'data/ids.db'
        },
        'logging': {
            'level': 'INFO',
            'file': 'logs/ids.log',
            'max_bytes': 10485760,  # 10MB
            'backup_count': 5
        }
    }


def setup_logging(config):
    """
    Configura el sistema de logging
    
    Args:
        config: Configuración de logging
    """
    log_level = config.get('level', 'INFO')
    log_file = config.get('file', 'logs/ids.log')
    max_bytes = config.get('max_bytes', 10485760)
    backup_count = config.get('backup_count', 5)
    
    # Asegurar que el directorio de logs existe
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)
    
    # Configurar formato
    log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    date_format = '%Y-%m-%d %H:%M:%S'
    
    # Handler para archivo con rotación
    file_handler = logging.handlers.RotatingFileHandler(
        log_file,
        maxBytes=max_bytes,
        backupCount=backup_count
    )
    file_handler.setFormatter(logging.Formatter(log_format, date_format))
    
    # Handler para consola
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter(log_format, date_format))
    
    # Configurar logger raíz
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level))
    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)


def format_bytes(size):
    """
    Formatea bytes en formato legible
    
    Args:
        size: Tamaño en bytes
        
    Returns:
        str: Tamaño formateado
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} PB"


def format_duration(seconds):
    """
    Formatea duración en formato legible
    
    Args:
        seconds: Segundos
        
    Returns:
        str: Duración formateada
    """
    if seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        minutes = seconds / 60
        return f"{minutes:.1f}m"
    elif seconds < 86400:
        hours = seconds / 3600
        return f"{hours:.1f}h"
    else:
        days = seconds / 86400
        return f"{days:.1f}d"


def validate_ip(ip_address):
    """
    Valida si una cadena es una dirección IP válida
    
    Args:
        ip_address: Cadena a validar
        
    Returns:
        bool: True si es válida
    """
    import re
    pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if not re.match(pattern, ip_address):
        return False
    
    parts = ip_address.split('.')
    return all(0 <= int(part) <= 255 for part in parts)


def is_private_ip(ip_address):
    """
    Verifica si una IP es privada
    
    Args:
        ip_address: Dirección IP
        
    Returns:
        bool: True si es privada
    """
    if not validate_ip(ip_address):
        return False
    
    parts = [int(x) for x in ip_address.split('.')]
    
    # Rangos privados RFC 1918
    if parts[0] == 10:
        return True
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    if parts[0] == 192 and parts[1] == 168:
        return True
    
    # Localhost
    if parts[0] == 127:
        return True
    
    return False


def get_protocol_name(protocol_number):
    """
    Obtiene el nombre del protocolo desde su número
    
    Args:
        protocol_number: Número de protocolo
        
    Returns:
        str: Nombre del protocolo
    """
    protocols = {
        1: 'ICMP',
        6: 'TCP',
        17: 'UDP',
        47: 'GRE',
        50: 'ESP',
        51: 'AH',
        89: 'OSPF'
    }
    return protocols.get(protocol_number, f'Protocol-{protocol_number}')


def get_port_service(port):
    """
    Obtiene el servicio común asociado a un puerto
    
    Args:
        port: Número de puerto
        
    Returns:
        str: Nombre del servicio
    """
    common_ports = {
        20: 'FTP-DATA',
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        445: 'SMB',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        5900: 'VNC',
        8080: 'HTTP-Proxy',
        8443: 'HTTPS-Alt'
    }
    return common_ports.get(port, f'Port-{port}')


def sanitize_filename(filename):
    """
    Sanitiza un nombre de archivo
    
    Args:
        filename: Nombre de archivo
        
    Returns:
        str: Nombre sanitizado
    """
    import re
    # Remover caracteres no válidos
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    # Limitar longitud
    max_length = 255
    if len(filename) > max_length:
        filename = filename[:max_length]
    return filename


def create_timestamp():
    """
    Crea un timestamp en formato ISO
    
    Returns:
        str: Timestamp
    """
    return datetime.now().isoformat()


def parse_timestamp(timestamp_str):
    """
    Parsea un timestamp ISO
    
    Args:
        timestamp_str: String de timestamp
        
    Returns:
        datetime: Objeto datetime
    """
    try:
        return datetime.fromisoformat(timestamp_str)
    except:
        return None


def calculate_packet_rate(packet_count, duration_seconds):
    """
    Calcula la tasa de paquetes por segundo
    
    Args:
        packet_count: Número de paquetes
        duration_seconds: Duración en segundos
        
    Returns:
        float: Paquetes por segundo
    """
    if duration_seconds <= 0:
        return 0
    return packet_count / duration_seconds


def get_severity_color(severity):
    """
    Obtiene el color ANSI para un nivel de severidad
    
    Args:
        severity: Nivel de severidad
        
    Returns:
        str: Código de color ANSI
    """
    colors = {
        'LOW': '\033[94m',      # Azul
        'MEDIUM': '\033[93m',   # Amarillo
        'HIGH': '\033[91m',     # Rojo
        'CRITICAL': '\033[95m', # Magenta
        'INFO': '\033[92m'      # Verde
    }
    return colors.get(severity, '\033[0m')


def print_banner():
    """Imprime el banner del sistema"""
    banner = """
    ╔═══════════════════════════════════════════════════════╗
    ║                                                       ║
    ║     Sistema de Detección de Intrusos en Red (IDS)    ║
    ║                                                       ║
    ║     Network Intrusion Detection System               ║
    ║     Version 1.0                                       ║
    ║                                                       ║
    ╚═══════════════════════════════════════════════════════╝
    """
    print(banner)


def export_to_json(data, filename):
    """
    Exporta datos a JSON
    
    Args:
        data: Datos a exportar
        filename: Nombre del archivo
    """
    import json
    try:
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        return True
    except Exception as e:
        logging.error(f"Error exportando JSON: {e}")
        return False


def export_to_csv(data, filename, headers=None):
    """
    Exporta datos a CSV
    
    Args:
        data: Lista de diccionarios
        filename: Nombre del archivo
        headers: Lista de headers (opcional)
    """
    import csv
    try:
        if not data:
            return False
        
        if headers is None:
            headers = data[0].keys()
        
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=headers)
            writer.writeheader()
            writer.writerows(data)
        return True
    except Exception as e:
        logging.error(f"Error exportando CSV: {e}")
        return False
