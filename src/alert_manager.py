"""
Gestor de Alertas de Seguridad
Maneja la creación, registro y notificación de alertas
"""

import logging
import json
from datetime import datetime
from pathlib import Path


class AlertManager:
    """Gestiona las alertas de seguridad del IDS"""
    
    # Niveles de severidad
    SEVERITY_LEVELS = {
        'LOW': 1,
        'MEDIUM': 2,
        'HIGH': 3,
        'CRITICAL': 4
    }
    
    def __init__(self, config, db):
        """
        Inicializa el gestor de alertas
        
        Args:
            config: Configuración de alertas
            db: Base de datos
        """
        self.config = config
        self.db = db
        self.logger = logging.getLogger(__name__)
        
        # Configuración de alertas
        self.alert_log_file = config.get('log_file', 'logs/alerts.log')
        self.enable_console = config.get('enable_console', True)
        self.enable_file = config.get('enable_file', True)
        self.enable_email = config.get('enable_email', False)
        self.min_severity = config.get('min_severity', 'LOW')
        
        # Asegurar que el directorio de logs existe
        Path(self.alert_log_file).parent.mkdir(parents=True, exist_ok=True)
        
        # Contador de alertas
        self.alert_count = 0
        self.alerts_by_severity = {
            'LOW': 0,
            'MEDIUM': 0,
            'HIGH': 0,
            'CRITICAL': 0
        }
    
    def create_alert(self, alert_data):
        """
        Crea y procesa una nueva alerta
        
        Args:
            alert_data: Diccionario con información de la alerta
        """
        try:
            # Asignar ID único
            self.alert_count += 1
            alert_data['alert_id'] = self.alert_count
            
            # Verificar nivel de severidad mínimo
            severity = alert_data.get('severity', 'MEDIUM')
            if not self._should_alert(severity):
                return
            
            # Actualizar contador
            self.alerts_by_severity[severity] += 1
            
            # Registrar en consola
            if self.enable_console:
                self._log_to_console(alert_data)
            
            # Registrar en archivo
            if self.enable_file:
                self._log_to_file(alert_data)
            
            # Guardar en base de datos
            self.db.save_alert(alert_data)
            
            # Enviar notificación por email (si está habilitado)
            if self.enable_email and severity in ['HIGH', 'CRITICAL']:
                self._send_email_notification(alert_data)
        
        except Exception as e:
            self.logger.error(f"Error creando alerta: {e}", exc_info=True)
    
    def _should_alert(self, severity):
        """
        Determina si se debe generar la alerta según el nivel mínimo
        
        Args:
            severity: Nivel de severidad de la alerta
            
        Returns:
            bool: True si se debe alertar
        """
        min_level = self.SEVERITY_LEVELS.get(self.min_severity, 1)
        alert_level = self.SEVERITY_LEVELS.get(severity, 1)
        return alert_level >= min_level
    
    def _log_to_console(self, alert_data):
        """Registra la alerta en consola con formato"""
        severity = alert_data['severity']
        threat_type = alert_data['threat_type']
        description = alert_data['description']
        src_ip = alert_data.get('source_ip', 'Unknown')
        
        # Colores ANSI para terminal
        colors = {
            'LOW': '\033[94m',      # Azul
            'MEDIUM': '\033[93m',   # Amarillo
            'HIGH': '\033[91m',     # Rojo
            'CRITICAL': '\033[95m'  # Magenta
        }
        reset = '\033[0m'
        
        color = colors.get(severity, '')
        
        message = (
            f"{color}[ALERTA {severity}]{reset} "
            f"{threat_type} - {description} "
            f"(Origen: {src_ip})"
        )
        
        print(message)
    
    def _log_to_file(self, alert_data):
        """Registra la alerta en archivo JSON Lines"""
        try:
            with open(self.alert_log_file, 'a') as f:
                f.write(json.dumps(alert_data) + '\n')
        except Exception as e:
            self.logger.error(f"Error escribiendo en log: {e}")
    
    def _send_email_notification(self, alert_data):
        """
        Envía notificación por email para alertas críticas
        (Implementación básica - expandir según necesidades)
        """
        # TODO: Implementar envío de emails
        # Ejemplo: usar smtplib o servicios como SendGrid, AWS SES
        self.logger.info(f"Email notification would be sent for: {alert_data['threat_type']}")
    
    def get_recent_alerts(self, limit=50):
        """
        Obtiene las alertas más recientes
        
        Args:
            limit: Número máximo de alertas a retornar
            
        Returns:
            list: Lista de alertas
        """
        return self.db.get_recent_alerts(limit)
    
    def get_alerts_by_severity(self, severity):
        """
        Obtiene alertas filtradas por severidad
        
        Args:
            severity: Nivel de severidad
            
        Returns:
            list: Lista de alertas
        """
        return self.db.get_alerts_by_severity(severity)
    
    def get_alerts_by_ip(self, ip_address):
        """
        Obtiene todas las alertas asociadas a una IP
        
        Args:
            ip_address: Dirección IP
            
        Returns:
            list: Lista de alertas
        """
        return self.db.get_alerts_by_ip(ip_address)
    
    def get_statistics(self):
        """Retorna estadísticas de alertas"""
        return {
            'total_alerts': self.alert_count,
            'by_severity': self.alerts_by_severity.copy(),
            'critical_alerts': self.alerts_by_severity['CRITICAL'],
            'high_alerts': self.alerts_by_severity['HIGH']
        }
    
    def generate_report(self, time_range='24h'):
        """
        Genera un reporte de alertas
        
        Args:
            time_range: Rango de tiempo (24h, 7d, 30d)
            
        Returns:
            dict: Reporte de alertas
        """
        alerts = self.db.get_alerts_in_range(time_range)
        
        # Análisis básico
        threat_types = {}
        top_sources = {}
        
        for alert in alerts:
            # Contar tipos de amenazas
            threat_type = alert['threat_type']
            threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
            
            # Top IPs origen
            src_ip = alert.get('source_ip', 'Unknown')
            top_sources[src_ip] = top_sources.get(src_ip, 0) + 1
        
        # Top 10 amenazas y orígenes
        top_threats = sorted(threat_types.items(), key=lambda x: x[1], reverse=True)[:10]
        top_ips = sorted(top_sources.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return {
            'time_range': time_range,
            'total_alerts': len(alerts),
            'by_severity': self._count_by_severity(alerts),
            'top_threats': top_threats,
            'top_source_ips': top_ips,
            'timestamp': datetime.now().isoformat()
        }
    
    def _count_by_severity(self, alerts):
        """Cuenta alertas por severidad"""
        counts = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
        for alert in alerts:
            severity = alert.get('severity', 'MEDIUM')
            counts[severity] += 1
        return counts
