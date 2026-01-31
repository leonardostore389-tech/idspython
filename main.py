#!/usr/bin/env python3
"""
Sistema de Detección de Intrusos en Red (IDS)
Autor: Tu Nombre
Descripción: Sistema IDS básico para monitoreo de tráfico de red y detección de amenazas
"""

import sys
import signal
import argparse
import logging
from pathlib import Path

from src.packet_capture import PacketCapture
from src.detection_engine import DetectionEngine
from src.alert_manager import AlertManager
from src.database import Database
from src.utils import load_config, setup_logging


class NetworkIDS:
    """Clase principal del Sistema de Detección de Intrusos"""
    
    def __init__(self, config_file='config/config.yaml'):
        """
        Inicializa el sistema IDS
        
        Args:
            config_file: Ruta al archivo de configuración
        """
        self.config = load_config(config_file)
        self.running = False
        
        # Configurar logging
        setup_logging(self.config.get('logging', {}))
        self.logger = logging.getLogger(__name__)
        
        # Inicializar componentes
        self.logger.info("Inicializando componentes del IDS...")
        self.db = Database(self.config.get('database', {}))
        self.alert_manager = AlertManager(self.config.get('alerts', {}), self.db)
        self.detection_engine = DetectionEngine(
            self.config.get('detection', {}), 
            self.alert_manager,
            self.db
        )
        self.packet_capture = PacketCapture(
            self.config.get('capture', {}),
            self.detection_engine
        )
        
    def start(self):
        """Inicia el sistema IDS"""
        self.logger.info("=" * 60)
        self.logger.info("Sistema de Detección de Intrusos - INICIANDO")
        self.logger.info("=" * 60)
        
        try:
            self.running = True
            self.detection_engine.load_rules()
            self.packet_capture.start()
            
            self.logger.info("IDS en ejecución. Presiona Ctrl+C para detener.")
            
        except KeyboardInterrupt:
            self.stop()
        except Exception as e:
            self.logger.error(f"Error crítico: {e}", exc_info=True)
            self.stop()
    
    def stop(self):
        """Detiene el sistema IDS de forma segura"""
        if self.running:
            self.logger.info("\nDeteniendo el sistema IDS...")
            self.running = False
            self.packet_capture.stop()
            self.db.close()
            self.logger.info("Sistema IDS detenido correctamente")
            sys.exit(0)
    
    def show_stats(self):
        """Muestra estadísticas del sistema"""
        stats = self.detection_engine.get_statistics()
        print("\n" + "=" * 60)
        print("ESTADÍSTICAS DEL IDS")
        print("=" * 60)
        print(f"Paquetes analizados: {stats['packets_analyzed']}")
        print(f"Amenazas detectadas: {stats['threats_detected']}")
        print(f"Alertas generadas: {stats['alerts_generated']}")
        print(f"IPs bloqueadas: {stats['blocked_ips']}")
        print("=" * 60 + "\n")


def signal_handler(sig, frame):
    """Maneja señales del sistema para cierre graceful"""
    print("\n\nSeñal de interrupción recibida...")
    sys.exit(0)


def main():
    """Función principal"""
    parser = argparse.ArgumentParser(
        description='Sistema de Detección de Intrusos en Red',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        '-c', '--config',
        default='config/config.yaml',
        help='Archivo de configuración (default: config/config.yaml)'
    )
    
    parser.add_argument(
        '-i', '--interface',
        help='Interfaz de red a monitorear (override config)'
    )
    
    parser.add_argument(
        '--stats',
        action='store_true',
        help='Mostrar estadísticas y salir'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Modo verboso (DEBUG)'
    )
    
    args = parser.parse_args()
    
    # Registrar manejador de señales
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Crear instancia del IDS
    ids = NetworkIDS(config_file=args.config)
    
    # Override de interfaz si se especifica
    if args.interface:
        ids.config['capture']['interface'] = args.interface
    
    # Mostrar estadísticas o iniciar
    if args.stats:
        ids.show_stats()
    else:
        ids.start()


if __name__ == '__main__':
    main()
