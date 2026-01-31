"""
Dashboard Web para el IDS
Interfaz web para visualizar alertas y estadísticas en tiempo real
"""

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import sys
import os
from datetime import datetime, timedelta
import threading
import time

# Agregar el directorio padre al path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.database import Database
from src.utils import load_config

app = Flask(__name__)
app.config['SECRET_KEY'] = 'ids-secret-key-change-in-production'
socketio = SocketIO(app, cors_allowed_origins="*")

# Cargar configuración
config = load_config('config/config.yaml')
db = Database(config.get('database', {}))


@app.route('/')
def index():
    """Página principal del dashboard"""
    return render_template('dashboard.html')


@app.route('/api/stats')
def get_stats():
    """Obtiene estadísticas generales"""
    try:
        stats_24h = db.get_threat_statistics('24h')
        stats_7d = db.get_threat_statistics('7d')
        
        recent_alerts = db.get_recent_alerts(10)
        blocked_ips = db.get_blocked_ips()
        
        return jsonify({
            'status': 'success',
            'data': {
                'last_24h': stats_24h,
                'last_7d': stats_7d,
                'recent_alerts': recent_alerts,
                'blocked_ips': len(blocked_ips)
            }
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/alerts')
def get_alerts():
    """Obtiene alertas con filtros opcionales"""
    try:
        limit = request.args.get('limit', 50, type=int)
        severity = request.args.get('severity', None)
        time_range = request.args.get('time_range', '24h')
        
        if severity:
            alerts = db.get_alerts_by_severity(severity)
        else:
            alerts = db.get_alerts_in_range(time_range)
        
        # Limitar resultados
        alerts = alerts[:limit]
        
        return jsonify({
            'status': 'success',
            'data': alerts,
            'count': len(alerts)
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/alerts/<int:alert_id>')
def get_alert_detail(alert_id):
    """Obtiene detalles de una alerta específica"""
    try:
        # Implementar búsqueda por ID
        alerts = db.get_recent_alerts(1000)
        alert = next((a for a in alerts if a.get('alert_id') == alert_id), None)
        
        if alert:
            return jsonify({
                'status': 'success',
                'data': alert
            })
        else:
            return jsonify({
                'status': 'error',
                'message': 'Alert not found'
            }), 404
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/threats/timeline')
def get_threats_timeline():
    """Obtiene línea de tiempo de amenazas"""
    try:
        time_range = request.args.get('time_range', '24h')
        alerts = db.get_alerts_in_range(time_range)
        
        # Agrupar por hora
        timeline = {}
        for alert in alerts:
            timestamp = datetime.fromisoformat(alert['timestamp'])
            hour_key = timestamp.strftime('%Y-%m-%d %H:00')
            
            if hour_key not in timeline:
                timeline[hour_key] = {
                    'timestamp': hour_key,
                    'count': 0,
                    'severities': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
                }
            
            timeline[hour_key]['count'] += 1
            severity = alert.get('severity', 'MEDIUM')
            timeline[hour_key]['severities'][severity] += 1
        
        # Convertir a lista ordenada
        timeline_list = sorted(timeline.values(), key=lambda x: x['timestamp'])
        
        return jsonify({
            'status': 'success',
            'data': timeline_list
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/threats/by-type')
def get_threats_by_type():
    """Obtiene amenazas agrupadas por tipo"""
    try:
        time_range = request.args.get('time_range', '24h')
        stats = db.get_threat_statistics(time_range)
        
        threat_types = stats.get('threat_types', {})
        
        # Convertir a formato para gráficos
        data = [
            {'type': k, 'count': v}
            for k, v in sorted(threat_types.items(), key=lambda x: x[1], reverse=True)
        ]
        
        return jsonify({
            'status': 'success',
            'data': data
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/threats/by-severity')
def get_threats_by_severity():
    """Obtiene amenazas agrupadas por severidad"""
    try:
        time_range = request.args.get('time_range', '24h')
        stats = db.get_threat_statistics(time_range)
        
        severities = stats.get('severities', {})
        
        return jsonify({
            'status': 'success',
            'data': severities
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/top-sources')
def get_top_sources():
    """Obtiene las IPs origen más activas"""
    try:
        time_range = request.args.get('time_range', '24h')
        limit = request.args.get('limit', 10, type=int)
        
        stats = db.get_threat_statistics(time_range)
        top_sources = stats.get('top_sources', {})
        
        # Convertir a lista
        data = [
            {'ip': k, 'count': v}
            for k, v in list(top_sources.items())[:limit]
        ]
        
        return jsonify({
            'status': 'success',
            'data': data
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/blocked-ips')
def get_blocked_ips_api():
    """Obtiene lista de IPs bloqueadas"""
    try:
        blocked = db.get_blocked_ips()
        
        return jsonify({
            'status': 'success',
            'data': blocked,
            'count': len(blocked)
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/block-ip', methods=['POST'])
def block_ip():
    """Bloquea manualmente una IP"""
    try:
        data = request.json
        ip_address = data.get('ip_address')
        reason = data.get('reason', 'Manual block')
        duration = data.get('duration', 24)
        
        if not ip_address:
            return jsonify({
                'status': 'error',
                'message': 'IP address required'
            }), 400
        
        db.block_ip(ip_address, reason, duration)
        
        return jsonify({
            'status': 'success',
            'message': f'IP {ip_address} blocked successfully'
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# WebSocket events
@socketio.on('connect')
def handle_connect():
    """Cliente conectado"""
    print('Cliente conectado al dashboard')
    emit('connected', {'message': 'Connected to IDS Dashboard'})


@socketio.on('disconnect')
def handle_disconnect():
    """Cliente desconectado"""
    print('Cliente desconectado del dashboard')


@socketio.on('request_update')
def handle_update_request():
    """Cliente solicita actualización"""
    try:
        stats = db.get_threat_statistics('24h')
        recent_alerts = db.get_recent_alerts(10)
        
        emit('stats_update', {
            'stats': stats,
            'alerts': recent_alerts,
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        emit('error', {'message': str(e)})


def broadcast_new_alerts():
    """Thread para enviar nuevas alertas en tiempo real"""
    last_check = datetime.now()
    
    while True:
        try:
            time.sleep(5)  # Verificar cada 5 segundos
            
            # Obtener alertas nuevas desde last_check
            current_time = datetime.now()
            alerts = db.get_alerts_in_range('24h')
            
            # Filtrar alertas nuevas
            new_alerts = [
                a for a in alerts
                if datetime.fromisoformat(a['timestamp']) > last_check
            ]
            
            if new_alerts:
                socketio.emit('new_alerts', {
                    'alerts': new_alerts,
                    'count': len(new_alerts)
                })
            
            last_check = current_time
        
        except Exception as e:
            print(f"Error en broadcast: {e}")


def start_dashboard(host='0.0.0.0', port=5000, debug=False):
    """
    Inicia el servidor del dashboard
    
    Args:
        host: Host para bind
        port: Puerto
        debug: Modo debug
    """
    # Iniciar thread de broadcast
    broadcast_thread = threading.Thread(target=broadcast_new_alerts, daemon=True)
    broadcast_thread.start()
    
    print(f"\n{'='*60}")
    print(f"Dashboard Web iniciado en http://{host}:{port}")
    print(f"{'='*60}\n")
    
    socketio.run(app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=True)


if __name__ == '__main__':
    web_config = config.get('web_dashboard', {})
    start_dashboard(
        host=web_config.get('host', '0.0.0.0'),
        port=web_config.get('port', 5000),
        debug=web_config.get('debug', False)
    )
