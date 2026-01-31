#!/usr/bin/env python3
"""
Simulador de Tráfico para Testing del IDS
Genera tráfico de red simulado para probar las capacidades de detección
"""

import sys
import time
import random
from scapy.all import IP, TCP, UDP, ICMP, send, RandIP
import argparse


class TrafficSimulator:
    """Generador de tráfico de red simulado"""
    
    def __init__(self, target_ip, interface='eth0'):
        """
        Inicializa el simulador
        
        Args:
            target_ip: IP objetivo
            interface: Interfaz de red
        """
        self.target_ip = target_ip
        self.interface = interface
        
    def simulate_port_scan(self, num_ports=20):
        """
        Simula un escaneo de puertos
        
        Args:
            num_ports: Número de puertos a escanear
        """
        print(f"[*] Simulando port scan a {self.target_ip}...")
        
        ports = random.sample(range(1, 65536), num_ports)
        
        for port in ports:
            packet = IP(dst=self.target_ip)/TCP(dport=port, flags='S')
            send(packet, verbose=0, iface=self.interface)
            time.sleep(0.1)
        
        print(f"[✓] Port scan completado - {num_ports} puertos escaneados")
    
    def simulate_ddos(self, num_packets=2000, interval=0.001):
        """
        Simula un ataque DDoS
        
        Args:
            num_packets: Número de paquetes a enviar
            interval: Intervalo entre paquetes
        """
        print(f"[*] Simulando ataque DDoS a {self.target_ip}...")
        
        for i in range(num_packets):
            packet = IP(dst=self.target_ip)/TCP(dport=80, flags='S')
            send(packet, verbose=0, iface=self.interface)
            time.sleep(interval)
            
            if (i + 1) % 500 == 0:
                print(f"    Enviados {i + 1} paquetes...")
        
        print(f"[✓] Ataque DDoS simulado - {num_packets} paquetes enviados")
    
    def simulate_syn_flood(self, duration=10):
        """
        Simula un SYN flood
        
        Args:
            duration: Duración en segundos
        """
        print(f"[*] Simulando SYN flood a {self.target_ip}...")
        
        start_time = time.time()
        count = 0
        
        while time.time() - start_time < duration:
            packet = IP(src=RandIP(), dst=self.target_ip)/TCP(sport=random.randint(1024, 65535), 
                                                               dport=80, flags='S')
            send(packet, verbose=0, iface=self.interface)
            count += 1
        
        print(f"[✓] SYN flood completado - {count} paquetes enviados en {duration}s")
    
    def simulate_brute_force(self, port=22, attempts=10):
        """
        Simula un ataque de fuerza bruta
        
        Args:
            port: Puerto objetivo (SSH=22, FTP=21, etc.)
            attempts: Número de intentos
        """
        print(f"[*] Simulando fuerza bruta en puerto {port}...")
        
        for i in range(attempts):
            packet = IP(dst=self.target_ip)/TCP(dport=port, flags='S')
            send(packet, verbose=0, iface=self.interface)
            time.sleep(0.5)
        
        print(f"[✓] Fuerza bruta simulada - {attempts} intentos")
    
    def simulate_icmp_flood(self, num_packets=1000):
        """
        Simula un ICMP flood (ping flood)
        
        Args:
            num_packets: Número de paquetes ICMP
        """
        print(f"[*] Simulando ICMP flood a {self.target_ip}...")
        
        for i in range(num_packets):
            packet = IP(dst=self.target_ip)/ICMP()
            send(packet, verbose=0, iface=self.interface)
            
            if (i + 1) % 250 == 0:
                print(f"    Enviados {i + 1} paquetes...")
        
        print(f"[✓] ICMP flood completado")
    
    def simulate_null_scan(self, num_ports=15):
        """
        Simula un NULL scan
        
        Args:
            num_ports: Número de puertos
        """
        print(f"[*] Simulando NULL scan a {self.target_ip}...")
        
        ports = random.sample(range(1, 1024), num_ports)
        
        for port in ports:
            packet = IP(dst=self.target_ip)/TCP(dport=port, flags='')
            send(packet, verbose=0, iface=self.interface)
            time.sleep(0.1)
        
        print(f"[✓] NULL scan completado")
    
    def simulate_xmas_scan(self, num_ports=15):
        """
        Simula un XMAS scan
        
        Args:
            num_ports: Número de puertos
        """
        print(f"[*] Simulando XMAS scan a {self.target_ip}...")
        
        ports = random.sample(range(1, 1024), num_ports)
        
        for port in ports:
            packet = IP(dst=self.target_ip)/TCP(dport=port, flags='FPU')
            send(packet, verbose=0, iface=self.interface)
            time.sleep(0.1)
        
        print(f"[✓] XMAS scan completado")
    
    def simulate_udp_flood(self, num_packets=1000):
        """
        Simula un UDP flood
        
        Args:
            num_packets: Número de paquetes UDP
        """
        print(f"[*] Simulando UDP flood a {self.target_ip}...")
        
        for i in range(num_packets):
            port = random.randint(1, 65535)
            packet = IP(dst=self.target_ip)/UDP(dport=port)
            send(packet, verbose=0, iface=self.interface)
        
        print(f"[✓] UDP flood completado")
    
    def run_all_simulations(self):
        """Ejecuta todas las simulaciones"""
        print("\n" + "="*60)
        print("INICIANDO SIMULACIÓN COMPLETA DE AMENAZAS")
        print("="*60 + "\n")
        
        simulations = [
            ("Port Scan", lambda: self.simulate_port_scan(15)),
            ("Brute Force SSH", lambda: self.simulate_brute_force(22, 8)),
            ("NULL Scan", lambda: self.simulate_null_scan(10)),
            ("XMAS Scan", lambda: self.simulate_xmas_scan(10)),
            ("ICMP Flood", lambda: self.simulate_icmp_flood(500)),
            ("UDP Flood", lambda: self.simulate_udp_flood(500)),
            ("DDoS Simulation", lambda: self.simulate_ddos(1500, 0.002))
        ]
        
        for name, func in simulations:
            print(f"\n--- {name} ---")
            func()
            time.sleep(2)  # Pausa entre simulaciones
        
        print("\n" + "="*60)
        print("SIMULACIÓN COMPLETA FINALIZADA")
        print("="*60 + "\n")


def main():
    """Función principal"""
    parser = argparse.ArgumentParser(
        description='Simulador de tráfico para testing del IDS',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        'target',
        help='IP objetivo para la simulación'
    )
    
    parser.add_argument(
        '-i', '--interface',
        default='eth0',
        help='Interfaz de red (default: eth0)'
    )
    
    parser.add_argument(
        '-t', '--type',
        choices=['port_scan', 'ddos', 'brute_force', 'null_scan', 
                'xmas_scan', 'icmp_flood', 'udp_flood', 'all'],
        default='all',
        help='Tipo de simulación'
    )
    
    args = parser.parse_args()
    
    # Verificar permisos
    import os
    if os.geteuid() != 0:
        print("Error: Este script requiere permisos de root")
        print("Ejecuta: sudo python3 simulate_traffic.py <target_ip>")
        sys.exit(1)
    
    print("\n⚠️  ADVERTENCIA: Este script generará tráfico de red malicioso simulado")
    print("    Solo debe usarse en entornos de prueba controlados")
    print("    IP Objetivo:", args.target)
    
    response = input("\n¿Continuar? (yes/no): ")
    if response.lower() != 'yes':
        print("Operación cancelada")
        sys.exit(0)
    
    simulator = TrafficSimulator(args.target, args.interface)
    
    # Ejecutar simulación según tipo
    if args.type == 'all':
        simulator.run_all_simulations()
    elif args.type == 'port_scan':
        simulator.simulate_port_scan()
    elif args.type == 'ddos':
        simulator.simulate_ddos()
    elif args.type == 'brute_force':
        simulator.simulate_brute_force()
    elif args.type == 'null_scan':
        simulator.simulate_null_scan()
    elif args.type == 'xmas_scan':
        simulator.simulate_xmas_scan()
    elif args.type == 'icmp_flood':
        simulator.simulate_icmp_flood()
    elif args.type == 'udp_flood':
        simulator.simulate_udp_flood()


if __name__ == '__main__':
    main()
