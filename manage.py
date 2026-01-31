#!/usr/bin/env python3
"""
Utilidades de Gestión para el IDS
Scripts administrativos para gestión del sistema
"""

import sys
import os
import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path

# Agregar src al path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '.'))

from src.database import Database
from src.utils import load_config, export_to_json, export_to_csv


class IDSManager:
    """Clase de gestión del IDS"""
    
    def __init__(self):
        self.config = load_config('config/config.yaml')
        self.db = Database(self.config.get('database', {}))
    
    def show_statistics(self, time_range='24h'):
        """Muestra estadísticas del sistema"""
        print("\n" + "="*60)
        print(f"ESTADÍSTICAS DEL IDS ({time_range})")
        print("="*60 + "\n")
        
        stats = self.db.get_threat_statistics(time_range)
        
        print(f"Total de Alertas: {stats['total_alerts']}")
        print("\nPor Severidad:")
        for severity, count in stats['severities'].items():
            print(f"  {severity:10s}: {count}")
        
        print("\nTipos de Amenazas:")
        for threat_type, count in list(stats['threat_types'].items())[:10]:
            print(f"  {threat_type:25s}: {count}")
        
        print("\nTop 10 IPs Origen:")
        for ip, count in list(stats['top_sources'].items())[:10]:
            print(f"  {ip:20s}: {count}")
        
        print("\n" + "="*60 + "\n")
    
    def export_alerts(self, output_file, format='json', time_range='24h'):
        """Exporta alertas a archivo"""
        print(f"Exportando alertas ({time_range}) a {output_file}...")
        
        alerts = self.db.get_alerts_in_range(time_range)
        
        if format == 'json':
            success = export_to_json(alerts, output_file)
        elif format == 'csv':
            success = export_to_csv(alerts, output_file)
        else:
            print(f"Formato no soportado: {format}")
            return
        
        if success:
            print(f"✓ {len(alerts)} alertas exportadas correctamente")
        else:
            print("✗ Error en la exportación")
    
    def generate_report(self, output_file=None):
        """Genera reporte detallado"""
        print("Generando reporte completo...")
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'statistics_24h': self.db.get_threat_statistics('24h'),
            'statistics_7d': self.db.get_threat_statistics('7d'),
            'recent_alerts': self.db.get_recent_alerts(50),
            'blocked_ips': self.db.get_blocked_ips(),
            'critical_alerts': self.db.get_alerts_by_severity('CRITICAL')
        }
        
        if output_file:
            export_to_json(report, output_file)
            print(f"✓ Reporte guardado en {output_file}")
        else:
            print(json.dumps(report, indent=2, default=str))
    
    def clean_old_data(self, days=30):
        """Limpia datos antiguos de la base de datos"""
        print(f"Limpiando datos anteriores a {days} días...")
        
        cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
        
        cursor = self.db.conn.cursor()
        
        # Contar registros a eliminar
        cursor.execute('SELECT COUNT(*) FROM alerts WHERE timestamp < ?', (cutoff_date,))
        count = cursor.fetchone()[0]
        
        if count == 0:
            print("No hay datos antiguos para eliminar")
            return
        
        response = input(f"¿Eliminar {count} alertas antiguas? (yes/no): ")
        if response.lower() != 'yes':
            print("Operación cancelada")
            return
        
        # Eliminar
        cursor.execute('DELETE FROM alerts WHERE timestamp < ?', (cutoff_date,))
        self.db.conn.commit()
        
        print(f"✓ {count} alertas eliminadas")
        
        # Vacuum para recuperar espacio
        cursor.execute('VACUUM')
        print("✓ Base de datos optimizada")
    
    def list_blocked_ips(self):
        """Lista IPs bloqueadas"""
        print("\n" + "="*60)
        print("IPs BLOQUEADAS")
        print("="*60 + "\n")
        
        blocked = self.db.get_blocked_ips()
        
        if not blocked:
            print("No hay IPs bloqueadas")
            return
        
        for item in blocked:
            print(f"IP: {item['ip_address']}")
            print(f"  Razón: {item['reason']}")
            print(f"  Bloqueada: {item['blocked_at']}")
            print(f"  Expira: {item['expires_at']}")
            print()
    
    def block_ip(self, ip_address, reason, duration=24):
        """Bloquea una IP"""
        print(f"Bloqueando IP {ip_address}...")
        self.db.block_ip(ip_address, reason, duration)
        print(f"✓ IP bloqueada por {duration} horas")
    
    def backup_database(self, backup_dir='backups'):
        """Crea backup de la base de datos"""
        Path(backup_dir).mkdir(exist_ok=True)
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_file = f"{backup_dir}/ids_backup_{timestamp}.db"
        
        print(f"Creando backup en {backup_file}...")
        
        import shutil
        shutil.copy2(self.config['database']['path'], backup_file)
        
        print("✓ Backup creado correctamente")
    
    def optimize_database(self):
        """Optimiza la base de datos"""
        print("Optimizando base de datos...")
        
        cursor = self.db.conn.cursor()
        
        # Analizar
        cursor.execute('ANALYZE')
        
        # Vacuum
        cursor.execute('VACUUM')
        
        # Reindex
        cursor.execute('REINDEX')
        
        print("✓ Base de datos optimizada")
    
    def show_top_threats(self, limit=10, time_range='24h'):
        """Muestra las principales amenazas"""
        print(f"\nTop {limit} Amenazas ({time_range}):\n")
        
        stats = self.db.get_threat_statistics(time_range)
        
        for i, (threat_type, count) in enumerate(list(stats['threat_types'].items())[:limit], 1):
            print(f"{i:2d}. {threat_type:30s} ({count} veces)")


def main():
    """Función principal"""
    parser = argparse.ArgumentParser(
        description='Utilidades de gestión del IDS',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Comandos disponibles')
    
    # Stats
    stats_parser = subparsers.add_parser('stats', help='Mostrar estadísticas')
    stats_parser.add_argument('--range', default='24h', help='Rango de tiempo (24h, 7d, 30d)')
    
    # Export
    export_parser = subparsers.add_parser('export', help='Exportar alertas')
    export_parser.add_argument('output', help='Archivo de salida')
    export_parser.add_argument('--format', choices=['json', 'csv'], default='json')
    export_parser.add_argument('--range', default='24h', help='Rango de tiempo')
    
    # Report
    report_parser = subparsers.add_parser('report', help='Generar reporte')
    report_parser.add_argument('--output', help='Archivo de salida (opcional)')
    
    # Clean
    clean_parser = subparsers.add_parser('clean', help='Limpiar datos antiguos')
    clean_parser.add_argument('--days', type=int, default=30, help='Días a mantener')
    
    # Block IP
    block_parser = subparsers.add_parser('block', help='Bloquear IP')
    block_parser.add_argument('ip', help='Dirección IP')
    block_parser.add_argument('--reason', default='Manual block', help='Razón')
    block_parser.add_argument('--duration', type=int, default=24, help='Duración en horas')
    
    # List blocked
    subparsers.add_parser('blocked', help='Listar IPs bloqueadas')
    
    # Backup
    backup_parser = subparsers.add_parser('backup', help='Crear backup')
    backup_parser.add_argument('--dir', default='backups', help='Directorio de backups')
    
    # Optimize
    subparsers.add_parser('optimize', help='Optimizar base de datos')
    
    # Top threats
    top_parser = subparsers.add_parser('top', help='Top amenazas')
    top_parser.add_argument('--limit', type=int, default=10, help='Número de amenazas')
    top_parser.add_argument('--range', default='24h', help='Rango de tiempo')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    manager = IDSManager()
    
    # Ejecutar comando
    if args.command == 'stats':
        manager.show_statistics(args.range)
    
    elif args.command == 'export':
        manager.export_alerts(args.output, args.format, args.range)
    
    elif args.command == 'report':
        manager.generate_report(args.output)
    
    elif args.command == 'clean':
        manager.clean_old_data(args.days)
    
    elif args.command == 'block':
        manager.block_ip(args.ip, args.reason, args.duration)
    
    elif args.command == 'blocked':
        manager.list_blocked_ips()
    
    elif args.command == 'backup':
        manager.backup_database(args.dir)
    
    elif args.command == 'optimize':
        manager.optimize_database()
    
    elif args.command == 'top':
        manager.show_top_threats(args.limit, args.range)


if __name__ == '__main__':
    main()
