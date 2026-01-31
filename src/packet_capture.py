"""
Módulo de Captura de Paquetes
Captura y procesa el tráfico de red en tiempo real
"""

import logging
import threading
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
from datetime import datetime


class PacketCapture:
    """Clase para capturar y procesar paquetes de red"""
    
    def __init__(self, config, detection_engine):
        """
        Inicializa el capturador de paquetes
        
        Args:
            config: Configuración de captura
            detection_engine: Motor de detección
        """
        self.config = config
        self.detection_engine = detection_engine
        self.logger = logging.getLogger(__name__)
        
        self.interface = config.get('interface', 'eth0')
        self.filter_string = config.get('bpf_filter', '')
        self.packet_count = config.get('packet_count', 0)  # 0 = infinito
        self.running = False
        self.capture_thread = None
        
        self.packets_captured = 0
        
    def start(self):
        """Inicia la captura de paquetes en un thread separado"""
        if self.running:
            self.logger.warning("La captura ya está en ejecución")
            return
        
        self.running = True
        self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.capture_thread.start()
        self.logger.info(f"Captura iniciada en interfaz: {self.interface}")
        
        # Mantener el programa en ejecución
        try:
            self.capture_thread.join()
        except KeyboardInterrupt:
            self.stop()
    
    def stop(self):
        """Detiene la captura de paquetes"""
        self.running = False
        self.logger.info(f"Captura detenida. Total paquetes: {self.packets_captured}")
    
    def _capture_loop(self):
        """Loop principal de captura"""
        try:
            self.logger.info("Iniciando sniffing de paquetes...")
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                filter=self.filter_string,
                store=False,
                stop_filter=lambda x: not self.running,
                count=self.packet_count
            )
        except PermissionError:
            self.logger.error("Error: Se requieren permisos de root/administrador")
            self.logger.error("Ejecuta: sudo python3 main.py")
            self.running = False
        except Exception as e:
            self.logger.error(f"Error en captura: {e}", exc_info=True)
            self.running = False
    
    def _process_packet(self, packet):
        """
        Procesa cada paquete capturado
        
        Args:
            packet: Paquete de Scapy
        """
        try:
            self.packets_captured += 1
            
            # Extraer información del paquete
            packet_info = self._extract_packet_info(packet)
            
            if packet_info:
                # Enviar al motor de detección
                self.detection_engine.analyze_packet(packet_info, packet)
                
                # Log cada 1000 paquetes
                if self.packets_captured % 1000 == 0:
                    self.logger.info(f"Paquetes procesados: {self.packets_captured}")
        
        except Exception as e:
            self.logger.error(f"Error procesando paquete: {e}")
    
    def _extract_packet_info(self, packet):
        """
        Extrae información relevante del paquete
        
        Args:
            packet: Paquete de Scapy
            
        Returns:
            dict: Información del paquete
        """
        info = {
            'timestamp': datetime.now().isoformat(),
            'protocol': None,
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
            'flags': None,
            'payload_size': len(packet),
            'raw_packet': packet
        }
        
        # Paquetes IP
        if IP in packet:
            info['src_ip'] = packet[IP].src
            info['dst_ip'] = packet[IP].dst
            info['ttl'] = packet[IP].ttl
            
            # TCP
            if TCP in packet:
                info['protocol'] = 'TCP'
                info['src_port'] = packet[TCP].sport
                info['dst_port'] = packet[TCP].dport
                info['flags'] = packet[TCP].flags
                info['seq'] = packet[TCP].seq
                info['ack'] = packet[TCP].ack
                
                # Payload
                if packet[TCP].payload:
                    try:
                        info['payload'] = bytes(packet[TCP].payload)[:200]  # Primeros 200 bytes
                    except:
                        info['payload'] = None
            
            # UDP
            elif UDP in packet:
                info['protocol'] = 'UDP'
                info['src_port'] = packet[UDP].sport
                info['dst_port'] = packet[UDP].dport
                
                if packet[UDP].payload:
                    try:
                        info['payload'] = bytes(packet[UDP].payload)[:200]
                    except:
                        info['payload'] = None
            
            # ICMP
            elif ICMP in packet:
                info['protocol'] = 'ICMP'
                info['icmp_type'] = packet[ICMP].type
                info['icmp_code'] = packet[ICMP].code
        
        # ARP
        elif ARP in packet:
            info['protocol'] = 'ARP'
            info['src_ip'] = packet[ARP].psrc
            info['dst_ip'] = packet[ARP].pdst
            info['src_mac'] = packet[ARP].hwsrc
            info['dst_mac'] = packet[ARP].hwdst
            info['arp_op'] = packet[ARP].op  # 1=request, 2=reply
        
        return info if info['protocol'] else None
    
    def get_stats(self):
        """Retorna estadísticas de captura"""
        return {
            'packets_captured': self.packets_captured,
            'interface': self.interface,
            'running': self.running
        }
