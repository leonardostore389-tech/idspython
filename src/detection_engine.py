"""
Motor de Detección de Amenazas
Analiza paquetes y detecta patrones sospechosos
"""

import logging
import json
import re
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from pathlib import Path


class DetectionEngine:
    """Motor principal de detección de intrusos"""
    
    def __init__(self, config, alert_manager, db):
        """
        Inicializa el motor de detección
        
        Args:
            config: Configuración de detección
            alert_manager: Gestor de alertas
            db: Base de datos
        """
        self.config = config
        self.alert_manager = alert_manager
        self.db = db
        self.logger = logging.getLogger(__name__)
        
        # Reglas de detección
        self.signatures = []
        self.blacklist_ips = set()
        self.whitelist_ips = set()
        
        # Tracking de conexiones
        self.connection_tracker = defaultdict(lambda: {
            'count': 0,
            'ports': set(),
            'first_seen': None,
            'last_seen': None
        })
        
        # Tracking de intentos de login
        self.failed_logins = defaultdict(list)
        
        # Tracking de port scanning
        self.port_scan_tracker = defaultdict(lambda: {
            'ports': set(),
            'timestamps': []
        })
        
        # Estadísticas
        self.stats = {
            'packets_analyzed': 0,
            'threats_detected': 0,
            'alerts_generated': 0,
            'blocked_ips': 0
        }
        
        # Umbrales configurables
        self.thresholds = {
            'port_scan_ports': config.get('port_scan_threshold', 10),
            'port_scan_time': config.get('port_scan_time_window', 60),  # segundos
            'ddos_packets': config.get('ddos_threshold', 1000),
            'ddos_time': config.get('ddos_time_window', 10),  # segundos
            'brute_force_attempts': config.get('brute_force_threshold', 5),
            'brute_force_time': config.get('brute_force_time_window', 300)  # segundos
        }
    
    def load_rules(self):
        """Carga las reglas de detección desde archivos"""
        try:
            # Cargar firmas
            signatures_file = Path('rules/signatures.json')
            if signatures_file.exists():
                with open(signatures_file, 'r') as f:
                    self.signatures = json.load(f)
                self.logger.info(f"Cargadas {len(self.signatures)} firmas de detección")
            
            # Cargar IPs en blacklist
            blacklist_file = Path('rules/blacklist_ips.txt')
            if blacklist_file.exists():
                with open(blacklist_file, 'r') as f:
                    self.blacklist_ips = {line.strip() for line in f if line.strip()}
                self.logger.info(f"Cargadas {len(self.blacklist_ips)} IPs en blacklist")
            
            # Cargar IPs en whitelist
            whitelist_file = Path('rules/whitelist_ips.txt')
            if whitelist_file.exists():
                with open(whitelist_file, 'r') as f:
                    self.whitelist_ips = {line.strip() for line in f if line.strip()}
                self.logger.info(f"Cargadas {len(self.whitelist_ips)} IPs en whitelist")
        
        except Exception as e:
            self.logger.error(f"Error cargando reglas: {e}")
    
    def analyze_packet(self, packet_info, raw_packet):
        """
        Analiza un paquete y detecta amenazas
        
        Args:
            packet_info: Información extraída del paquete
            raw_packet: Paquete original de Scapy
        """
        self.stats['packets_analyzed'] += 1
        
        # Skip IPs en whitelist
        if packet_info['src_ip'] in self.whitelist_ips:
            return
        
        threats = []
        
        # 1. Verificar blacklist de IPs
        threat = self._check_blacklist(packet_info)
        if threat:
            threats.append(threat)
        
        # 2. Detectar port scanning
        threat = self._detect_port_scan(packet_info)
        if threat:
            threats.append(threat)
        
        # 3. Detectar intentos de DDoS
        threat = self._detect_ddos(packet_info)
        if threat:
            threats.append(threat)
        
        # 4. Detectar fuerza bruta
        threat = self._detect_brute_force(packet_info)
        if threat:
            threats.append(threat)
        
        # 5. Verificar firmas conocidas
        threat = self._check_signatures(packet_info)
        if threat:
            threats.append(threat)
        
        # 6. Detectar anomalías en protocolos
        threat = self._detect_protocol_anomalies(packet_info)
        if threat:
            threats.append(threat)
        
        # 7. Detectar payloads maliciosos
        threat = self._detect_malicious_payload(packet_info)
        if threat:
            threats.append(threat)
        
        # Generar alertas para amenazas detectadas
        for threat in threats:
            self._generate_alert(threat, packet_info)
    
    def _check_blacklist(self, packet_info):
        """Verifica si la IP origen está en la blacklist"""
        if packet_info['src_ip'] in self.blacklist_ips:
            return {
                'type': 'BLACKLISTED_IP',
                'severity': 'HIGH',
                'description': f"Tráfico desde IP en blacklist: {packet_info['src_ip']}"
            }
        return None
    
    def _detect_port_scan(self, packet_info):
        """Detecta escaneo de puertos"""
        if packet_info['protocol'] != 'TCP' or not packet_info['dst_port']:
            return None
        
        src_ip = packet_info['src_ip']
        dst_port = packet_info['dst_port']
        timestamp = datetime.fromisoformat(packet_info['timestamp'])
        
        # Actualizar tracker
        tracker = self.port_scan_tracker[src_ip]
        tracker['ports'].add(dst_port)
        tracker['timestamps'].append(timestamp)
        
        # Limpiar timestamps antiguos
        time_threshold = timestamp - timedelta(seconds=self.thresholds['port_scan_time'])
        tracker['timestamps'] = [
            ts for ts in tracker['timestamps'] 
            if ts > time_threshold
        ]
        
        # Verificar si excede el umbral
        if len(tracker['ports']) >= self.thresholds['port_scan_ports']:
            # Port scan detectado
            ports_scanned = len(tracker['ports'])
            return {
                'type': 'PORT_SCAN',
                'severity': 'HIGH',
                'description': f"Port scan detectado desde {src_ip} - {ports_scanned} puertos escaneados",
                'details': {
                    'ports': list(tracker['ports'])[:20],  # Primeros 20 puertos
                    'total_ports': ports_scanned
                }
            }
        
        return None
    
    def _detect_ddos(self, packet_info):
        """Detecta ataques de denegación de servicio"""
        src_ip = packet_info['src_ip']
        timestamp = datetime.fromisoformat(packet_info['timestamp'])
        
        # Actualizar tracker de conexiones
        tracker = self.connection_tracker[src_ip]
        
        if tracker['first_seen'] is None:
            tracker['first_seen'] = timestamp
        
        tracker['count'] += 1
        tracker['last_seen'] = timestamp
        
        # Calcular tasa de paquetes
        time_diff = (tracker['last_seen'] - tracker['first_seen']).total_seconds()
        
        if time_diff > 0 and time_diff <= self.thresholds['ddos_time']:
            packet_rate = tracker['count'] / time_diff
            
            if tracker['count'] >= self.thresholds['ddos_packets']:
                return {
                    'type': 'DDOS_ATTACK',
                    'severity': 'CRITICAL',
                    'description': f"Posible ataque DDoS desde {src_ip}",
                    'details': {
                        'packet_count': tracker['count'],
                        'time_window': time_diff,
                        'packet_rate': round(packet_rate, 2)
                    }
                }
        
        # Limpiar trackers antiguos
        if time_diff > self.thresholds['ddos_time'] * 2:
            tracker['count'] = 0
            tracker['first_seen'] = timestamp
        
        return None
    
    def _detect_brute_force(self, packet_info):
        """Detecta intentos de fuerza bruta en servicios comunes"""
        # Puertos comúnmente atacados
        auth_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            80: 'HTTP',
            443: 'HTTPS',
            3389: 'RDP',
            3306: 'MySQL',
            5432: 'PostgreSQL'
        }
        
        if packet_info['protocol'] != 'TCP':
            return None
        
        dst_port = packet_info['dst_port']
        if dst_port not in auth_ports:
            return None
        
        # Verificar flags TCP (RST indica intento fallido común)
        flags = packet_info.get('flags', '')
        src_ip = packet_info['src_ip']
        timestamp = datetime.fromisoformat(packet_info['timestamp'])
        
        # Registrar intento
        self.failed_logins[f"{src_ip}:{dst_port}"].append(timestamp)
        
        # Limpiar intentos antiguos
        time_threshold = timestamp - timedelta(seconds=self.thresholds['brute_force_time'])
        self.failed_logins[f"{src_ip}:{dst_port}"] = [
            ts for ts in self.failed_logins[f"{src_ip}:{dst_port}"]
            if ts > time_threshold
        ]
        
        # Verificar umbral
        attempts = len(self.failed_logins[f"{src_ip}:{dst_port}"])
        if attempts >= self.thresholds['brute_force_attempts']:
            service = auth_ports[dst_port]
            return {
                'type': 'BRUTE_FORCE',
                'severity': 'HIGH',
                'description': f"Intento de fuerza bruta en {service} desde {src_ip}",
                'details': {
                    'service': service,
                    'port': dst_port,
                    'attempts': attempts
                }
            }
        
        return None
    
    def _check_signatures(self, packet_info):
        """Verifica el payload contra firmas conocidas"""
        if 'payload' not in packet_info or not packet_info['payload']:
            return None
        
        try:
            payload_str = packet_info['payload'].decode('utf-8', errors='ignore').lower()
        except:
            return None
        
        for signature in self.signatures:
            if signature['enabled']:
                pattern = signature.get('pattern', '')
                if re.search(pattern, payload_str, re.IGNORECASE):
                    return {
                        'type': 'SIGNATURE_MATCH',
                        'severity': signature.get('severity', 'MEDIUM'),
                        'description': signature.get('description', 'Firma maliciosa detectada'),
                        'details': {
                            'signature_name': signature.get('name', 'Unknown'),
                            'pattern': pattern
                        }
                    }
        
        return None
    
    def _detect_protocol_anomalies(self, packet_info):
        """Detecta anomalías en protocolos"""
        # TTL sospechosamente bajo (posible spoofing)
        if 'ttl' in packet_info and packet_info['ttl'] < 10:
            return {
                'type': 'LOW_TTL',
                'severity': 'MEDIUM',
                'description': f"TTL sospechosamente bajo: {packet_info['ttl']}",
                'details': {'ttl': packet_info['ttl']}
            }
        
        # Verificar flags TCP sospechosas
        if packet_info['protocol'] == 'TCP':
            flags = packet_info.get('flags', '')
            
            # NULL scan (sin flags)
            if flags == '':
                return {
                    'type': 'NULL_SCAN',
                    'severity': 'MEDIUM',
                    'description': 'NULL scan detectado (sin flags TCP)'
                }
            
            # XMAS scan (FIN, PSH, URG)
            if 'F' in str(flags) and 'P' in str(flags) and 'U' in str(flags):
                return {
                    'type': 'XMAS_SCAN',
                    'severity': 'MEDIUM',
                    'description': 'XMAS scan detectado'
                }
        
        return None
    
    def _detect_malicious_payload(self, packet_info):
        """Detecta payloads potencialmente maliciosos"""
        if 'payload' not in packet_info or not packet_info['payload']:
            return None
        
        try:
            payload_str = packet_info['payload'].decode('utf-8', errors='ignore').lower()
        except:
            return None
        
        # Patrones de inyección SQL
        sql_patterns = [
            r"(\bunion\b.*\bselect\b)",
            r"(\bor\b\s*\d+\s*=\s*\d+)",
            r"(\band\b\s*\d+\s*=\s*\d+)",
            r"(';.*--)",
            r"(\bdrop\b.*\btable\b)"
        ]
        
        for pattern in sql_patterns:
            if re.search(pattern, payload_str, re.IGNORECASE):
                return {
                    'type': 'SQL_INJECTION',
                    'severity': 'HIGH',
                    'description': 'Posible intento de inyección SQL',
                    'details': {'pattern': pattern}
                }
        
        # Patrones de XSS
        xss_patterns = [
            r"<script[^>]*>",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*="
        ]
        
        for pattern in xss_patterns:
            if re.search(pattern, payload_str, re.IGNORECASE):
                return {
                    'type': 'XSS_ATTEMPT',
                    'severity': 'MEDIUM',
                    'description': 'Posible intento de XSS',
                    'details': {'pattern': pattern}
                }
        
        return None
    
    def _generate_alert(self, threat, packet_info):
        """Genera una alerta de seguridad"""
        self.stats['threats_detected'] += 1
        self.stats['alerts_generated'] += 1
        
        alert = {
            'timestamp': datetime.now().isoformat(),
            'threat_type': threat['type'],
            'severity': threat['severity'],
            'description': threat['description'],
            'source_ip': packet_info['src_ip'],
            'destination_ip': packet_info['dst_ip'],
            'protocol': packet_info['protocol'],
            'src_port': packet_info.get('src_port'),
            'dst_port': packet_info.get('dst_port'),
            'details': threat.get('details', {})
        }
        
        # Enviar alerta al gestor
        self.alert_manager.create_alert(alert)
        
        # Log de la amenaza
        self.logger.warning(
            f"[{threat['severity']}] {threat['type']}: {threat['description']}"
        )
    
    def get_statistics(self):
        """Retorna estadísticas del motor de detección"""
        return self.stats.copy()
