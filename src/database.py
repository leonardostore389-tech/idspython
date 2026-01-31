"""
Módulo de Base de Datos
Maneja el almacenamiento persistente de alertas y eventos
"""

import logging
import sqlite3
import json
from datetime import datetime, timedelta
from pathlib import Path


class Database:
    """Clase para gestión de base de datos SQLite"""
    
    def __init__(self, config):
        """
        Inicializa la conexión a la base de datos
        
        Args:
            config: Configuración de base de datos
        """
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # Configuración
        self.db_path = config.get('path', 'data/ids.db')
        
        # Asegurar que el directorio existe
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        
        # Conectar y crear tablas
        self.conn = None
        self.connect()
        self.create_tables()
    
    def connect(self):
        """Establece conexión con la base de datos"""
        try:
            self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row  # Para acceder por nombre de columna
            self.logger.info(f"Conexión a BD establecida: {self.db_path}")
        except Exception as e:
            self.logger.error(f"Error conectando a BD: {e}")
            raise
    
    def create_tables(self):
        """Crea las tablas necesarias si no existen"""
        try:
            cursor = self.conn.cursor()
            
            # Tabla de alertas
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER,
                    timestamp TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    protocol TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    details TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Tabla de estadísticas
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    packets_analyzed INTEGER,
                    threats_detected INTEGER,
                    alerts_generated INTEGER,
                    blocked_ips INTEGER
                )
            ''')
            
            # Tabla de IPs bloqueadas
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    reason TEXT,
                    blocked_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    expires_at TEXT
                )
            ''')
            
            # Índices para mejorar rendimiento
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp 
                ON alerts(timestamp)
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_source_ip 
                ON alerts(source_ip)
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_severity 
                ON alerts(severity)
            ''')
            
            self.conn.commit()
            self.logger.info("Tablas de BD creadas/verificadas")
        
        except Exception as e:
            self.logger.error(f"Error creando tablas: {e}")
            raise
    
    def save_alert(self, alert_data):
        """
        Guarda una alerta en la base de datos
        
        Args:
            alert_data: Diccionario con datos de la alerta
        """
        try:
            cursor = self.conn.cursor()
            
            cursor.execute('''
                INSERT INTO alerts (
                    alert_id, timestamp, threat_type, severity, description,
                    source_ip, destination_ip, protocol, src_port, dst_port, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert_data.get('alert_id'),
                alert_data.get('timestamp'),
                alert_data.get('threat_type'),
                alert_data.get('severity'),
                alert_data.get('description'),
                alert_data.get('source_ip'),
                alert_data.get('destination_ip'),
                alert_data.get('protocol'),
                alert_data.get('src_port'),
                alert_data.get('dst_port'),
                json.dumps(alert_data.get('details', {}))
            ))
            
            self.conn.commit()
        
        except Exception as e:
            self.logger.error(f"Error guardando alerta: {e}")
    
    def get_recent_alerts(self, limit=50):
        """
        Obtiene las alertas más recientes
        
        Args:
            limit: Número máximo de alertas
            
        Returns:
            list: Lista de alertas
        """
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT * FROM alerts 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        
        except Exception as e:
            self.logger.error(f"Error obteniendo alertas: {e}")
            return []
    
    def get_alerts_by_severity(self, severity):
        """
        Obtiene alertas filtradas por severidad
        
        Args:
            severity: Nivel de severidad
            
        Returns:
            list: Lista de alertas
        """
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT * FROM alerts 
                WHERE severity = ?
                ORDER BY timestamp DESC
            ''', (severity,))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        
        except Exception as e:
            self.logger.error(f"Error obteniendo alertas por severidad: {e}")
            return []
    
    def get_alerts_by_ip(self, ip_address):
        """
        Obtiene alertas asociadas a una IP
        
        Args:
            ip_address: Dirección IP
            
        Returns:
            list: Lista de alertas
        """
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT * FROM alerts 
                WHERE source_ip = ? OR destination_ip = ?
                ORDER BY timestamp DESC
            ''', (ip_address, ip_address))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        
        except Exception as e:
            self.logger.error(f"Error obteniendo alertas por IP: {e}")
            return []
    
    def get_alerts_in_range(self, time_range='24h'):
        """
        Obtiene alertas en un rango de tiempo
        
        Args:
            time_range: Rango de tiempo (24h, 7d, 30d)
            
        Returns:
            list: Lista de alertas
        """
        try:
            # Calcular timestamp de inicio
            now = datetime.now()
            if time_range == '24h':
                start_time = now - timedelta(hours=24)
            elif time_range == '7d':
                start_time = now - timedelta(days=7)
            elif time_range == '30d':
                start_time = now - timedelta(days=30)
            else:
                start_time = now - timedelta(hours=24)
            
            cursor = self.conn.cursor()
            cursor.execute('''
                SELECT * FROM alerts 
                WHERE timestamp >= ?
                ORDER BY timestamp DESC
            ''', (start_time.isoformat(),))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        
        except Exception as e:
            self.logger.error(f"Error obteniendo alertas en rango: {e}")
            return []
    
    def save_statistics(self, stats):
        """
        Guarda estadísticas del sistema
        
        Args:
            stats: Diccionario con estadísticas
        """
        try:
            cursor = self.conn.cursor()
            
            cursor.execute('''
                INSERT INTO statistics (
                    timestamp, packets_analyzed, threats_detected,
                    alerts_generated, blocked_ips
                ) VALUES (?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                stats.get('packets_analyzed', 0),
                stats.get('threats_detected', 0),
                stats.get('alerts_generated', 0),
                stats.get('blocked_ips', 0)
            ))
            
            self.conn.commit()
        
        except Exception as e:
            self.logger.error(f"Error guardando estadísticas: {e}")
    
    def block_ip(self, ip_address, reason, duration_hours=24):
        """
        Bloquea una IP en la base de datos
        
        Args:
            ip_address: IP a bloquear
            reason: Razón del bloqueo
            duration_hours: Duración del bloqueo en horas
        """
        try:
            cursor = self.conn.cursor()
            expires_at = datetime.now() + timedelta(hours=duration_hours)
            
            cursor.execute('''
                INSERT OR REPLACE INTO blocked_ips (
                    ip_address, reason, expires_at
                ) VALUES (?, ?, ?)
            ''', (ip_address, reason, expires_at.isoformat()))
            
            self.conn.commit()
            self.logger.info(f"IP bloqueada: {ip_address}")
        
        except Exception as e:
            self.logger.error(f"Error bloqueando IP: {e}")
    
    def is_ip_blocked(self, ip_address):
        """
        Verifica si una IP está bloqueada
        
        Args:
            ip_address: IP a verificar
            
        Returns:
            bool: True si está bloqueada
        """
        try:
            cursor = self.conn.cursor()
            now = datetime.now().isoformat()
            
            cursor.execute('''
                SELECT * FROM blocked_ips 
                WHERE ip_address = ? AND (expires_at IS NULL OR expires_at > ?)
            ''', (ip_address, now))
            
            return cursor.fetchone() is not None
        
        except Exception as e:
            self.logger.error(f"Error verificando IP bloqueada: {e}")
            return False
    
    def get_blocked_ips(self):
        """
        Obtiene todas las IPs bloqueadas activas
        
        Returns:
            list: Lista de IPs bloqueadas
        """
        try:
            cursor = self.conn.cursor()
            now = datetime.now().isoformat()
            
            cursor.execute('''
                SELECT * FROM blocked_ips 
                WHERE expires_at IS NULL OR expires_at > ?
                ORDER BY blocked_at DESC
            ''', (now,))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        
        except Exception as e:
            self.logger.error(f"Error obteniendo IPs bloqueadas: {e}")
            return []
    
    def get_threat_statistics(self, time_range='24h'):
        """
        Obtiene estadísticas de amenazas
        
        Args:
            time_range: Rango de tiempo
            
        Returns:
            dict: Estadísticas
        """
        try:
            alerts = self.get_alerts_in_range(time_range)
            
            threat_types = {}
            severities = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
            top_sources = {}
            
            for alert in alerts:
                # Contar tipos de amenazas
                threat_type = alert['threat_type']
                threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
                
                # Contar severidades
                severity = alert['severity']
                severities[severity] += 1
                
                # Top IPs
                src_ip = alert.get('source_ip')
                if src_ip:
                    top_sources[src_ip] = top_sources.get(src_ip, 0) + 1
            
            return {
                'total_alerts': len(alerts),
                'threat_types': threat_types,
                'severities': severities,
                'top_sources': dict(sorted(top_sources.items(), key=lambda x: x[1], reverse=True)[:10])
            }
        
        except Exception as e:
            self.logger.error(f"Error obteniendo estadísticas: {e}")
            return {}
    
    def close(self):
        """Cierra la conexión a la base de datos"""
        if self.conn:
            self.conn.close()
            self.logger.info("Conexión a BD cerrada")
