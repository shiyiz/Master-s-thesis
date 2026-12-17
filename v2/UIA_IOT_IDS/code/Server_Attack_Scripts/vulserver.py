"""
IoT Flask Server - Research Version
====================================
Includes intentionally vulnerable endpoints for security research.
DO NOT deploy this on a production or public network.

Endpoints:
  POST /sensor          - Binary sensor data (D1 Mini / LoPy4)
  POST /sensor/json     - JSON sensor data
  GET  /data            - View all readings
  GET  /health          - Health check
  GET  /                - Home

  === VULNERABLE ENDPOINTS (for attack research) ===
  POST /api/login       - SQL injection vulnerable login
  GET  /api/search      - XSS vulnerable search
  POST /api/command     - Command injection vulnerable
  GET  /api/files       - Directory traversal vulnerable
  POST /api/upload      - Unrestricted file upload
  POST /api/config      - Config tampering endpoint
  GET  /api/users       - User enumeration
  GET  /api/debug       - Information disclosure
  POST /api/firmware    - Fake OTA update endpoint
"""

from flask import Flask, request, jsonify, render_template_string, make_response
from datetime import datetime
import json
import struct
import os
import subprocess
import sqlite3
import hashlib

app = Flask(__name__)

# ─────────────────────────────────────────────
# InfluxDB Configuration
# ─────────────────────────────────────────────
INFLUXDB_HOST = 'localhost'
INFLUXDB_PORT = 8086
INFLUXDB_USER = 'grafana'
INFLUXDB_PASS = 'iot_secure_pass'
INFLUXDB_DB   = 'iot_sensors'
# change to your own db credential

influx_client = None
try:
    from influxdb import InfluxDBClient
    influx_client = InfluxDBClient(
        host=INFLUXDB_HOST, port=INFLUXDB_PORT,
        username=INFLUXDB_USER, password=INFLUXDB_PASS,
        database=INFLUXDB_DB
    )
    influx_client.create_database(INFLUXDB_DB)
    print("✓ InfluxDB connected")
except Exception as e:
    print(f"⚠ InfluxDB not available: {e}")

# In-memory log
data_log = []

# Device config (tamperable)
device_config = {
    'temp_threshold_high': 40.0,
    'temp_threshold_low': -10.0,
    'humidity_threshold_high': 90.0,
    'humidity_threshold_low': 10.0,
    'reporting_interval': 10,
    'device_name': 'iot-gateway-01',
    'firmware_version': '1.2.3',
    'admin_mode': False,
}

# ─────────────────────────────────────────────
# Setup SQLite (intentionally vulnerable)
# ─────────────────────────────────────────────
DB_PATH = '/tmp/iot_users.db' # change to your own directory

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)''')
    # Default users with weak passwords
    users = [
        ('admin', 'admin123', 'admin'),
        ('user', 'password', 'user'),
        ('guest', 'guest', 'guest'),
        ('operator', 'operator1', 'operator'),
        ('iot_device', 'sensor2024', 'device'),
    ]
    for u, p, r in users:
        try:
            c.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", (u, p, r))
        except:
            pass
    conn.commit()
    conn.close()

init_db()


def write_to_influx(temperature, humidity, device_ip, device_name=None):
    if not influx_client:
        return False
    json_body = [{
        "measurement": "environment",
        "tags": {
            "device_ip": device_ip,
            "device_name": device_name or device_ip,
            "location": "lab"
        },
        "fields": {
            "temperature": float(temperature),
            "humidity": float(humidity)
        }
    }]
    try:
        influx_client.write_points(json_body)
        return True
    except Exception as e:
        print(f"InfluxDB write error: {e}")
        return False


# ═════════════════════════════════════════════
# NORMAL ENDPOINTS
# ═════════════════════════════════════════════

@app.route('/sensor', methods=['POST'])
def receive_sensor_data():
    try:
        raw_data = request.get_data()
        device_ip = request.remote_addr
        temp_int, hum_int = struct.unpack('>hH', raw_data)
        temperature = temp_int / 100.0
        humidity = hum_int / 100.0
        timestamp = datetime.now().isoformat()
        influx_ok = write_to_influx(temperature, humidity, device_ip)
        data_entry = {
            'timestamp': timestamp,
            'temperature': temperature,
            'humidity': humidity,
            'device_ip': device_ip,
            'influx_stored': influx_ok
        }
        data_log.append(data_entry)
        print(f"[{timestamp}] [{device_ip}] Temp: {temperature}°C, Humidity: {humidity}%")
        return jsonify({'status': 'success', 'received': data_entry}), 200
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 400


@app.route('/sensor/json', methods=['POST'])
def receive_sensor_json():
    try:
        data = request.get_json()
        device_ip = request.remote_addr
        device_name = data.get('device', device_ip)
        temperature = float(data['temperature'])
        humidity = float(data['humidity'])
        timestamp = datetime.now().isoformat()
        influx_ok = write_to_influx(temperature, humidity, device_ip, device_name)
        data_entry = {
            'timestamp': timestamp,
            'temperature': temperature,
            'humidity': humidity,
            'device_ip': device_ip,
            'device_name': device_name,
            'influx_stored': influx_ok
        }
        data_log.append(data_entry)
        print(f"[{timestamp}] [{device_name}] Temp: {temperature}°C, Humidity: {humidity}%")
        return jsonify({'status': 'success', 'received': data_entry}), 200
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 400


@app.route('/data', methods=['GET'])
def get_data():
    return jsonify(data_log)


@app.route('/health', methods=['GET'])
def health():
    try:
        influx_client.ping()
        influx_status = "connected"
    except:
        influx_status = "disconnected"
    return jsonify({
        'status': 'running',
        'influxdb': influx_status,
        'records_in_memory': len(data_log)
    })


@app.route('/', methods=['GET'])
def home():
    return f"IoT Gateway - {len(data_log)} records | Config: {device_config['device_name']} v{device_config['firmware_version']}"


# ═════════════════════════════════════════════
# VULNERABLE ENDPOINTS (Research Only)
# ═════════════════════════════════════════════

# ─────────────────────────────────────────────
# 1. SQL INJECTION - Vulnerable login
# ─────────────────────────────────────────────
@app.route('/api/login', methods=['POST', 'GET'])
def vulnerable_login():
    if request.method == 'GET':
        return render_template_string('''
            <h2>IoT Gateway Login</h2>
            <form method="POST">
                <input name="username" placeholder="Username"><br><br>
                <input name="password" type="password" placeholder="Password"><br><br>
                <button type="submit">Login</button>
            </form>
        ''')

    username = request.form.get('username', '')
    password = request.form.get('password', '')

    # INTENTIONALLY VULNERABLE - SQL injection possible
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

    try:
        c.execute(query)
        user = c.fetchone()
        conn.close()

        if user:
            return jsonify({
                'status': 'success',
                'message': f'Welcome {user[1]}!',
                'role': user[3],
                'token': hashlib.md5(f"{user[1]}:{user[3]}".encode()).hexdigest()
            }), 200
        else:
            return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401
    except Exception as e:
        conn.close()
        return jsonify({'status': 'error', 'message': str(e)}), 500


# ─────────────────────────────────────────────
# 2. XSS - Vulnerable search
# ─────────────────────────────────────────────
@app.route('/api/search', methods=['GET'])
def vulnerable_search():
    query = request.args.get('q', '')
    # INTENTIONALLY VULNERABLE - XSS possible
    return render_template_string(f'''
        <h2>Search Results</h2>
        <p>You searched for: {query}</p>
        <p>No results found.</p>
    ''')


# ─────────────────────────────────────────────
# 3. COMMAND INJECTION
# ─────────────────────────────────────────────
@app.route('/api/command', methods=['POST'])
def vulnerable_command():
    cmd = request.form.get('cmd', '')
    
    # INTENTIONALLY VULNERABLE - Command injection possible
    try:
        result = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, timeout=5)
        return jsonify({
            'status': 'success',
            'output': result.decode('utf-8', errors='ignore')
        })
    except subprocess.TimeoutExpired:
        return jsonify({'status': 'error', 'message': 'Command timeout'}), 408
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# ─────────────────────────────────────────────
# 4. DIRECTORY TRAVERSAL
# ─────────────────────────────────────────────
@app.route('/api/files', methods=['GET'])
def vulnerable_files():
    filename = request.args.get('name', 'default.txt')
    
    # INTENTIONALLY VULNERABLE - Path traversal possible
    try:
        filepath = os.path.join('/tmp', filename)
        with open(filepath, 'r') as f:
            content = f.read()
        return jsonify({
            'status': 'success',
            'file': filename,
            'content': content
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 404


# ─────────────────────────────────────────────
# 5. FILE UPLOAD
# ─────────────────────────────────────────────
@app.route('/api/upload', methods=['POST'])
def vulnerable_upload():
    if 'file' not in request.files:
        return jsonify({'status': 'error', 'message': 'No file uploaded'}), 400

    f = request.files['file']

    # INTENTIONALLY VULNERABLE - No file type validation
    upload_dir = '/tmp/iot_uploads'
    os.makedirs(upload_dir, exist_ok=True)
    filepath = os.path.join(upload_dir, f.filename)
    f.save(filepath)

    return jsonify({
        'status': 'success',
        'message': f'File uploaded: {f.filename}',
        'path': filepath,
        'size': os.path.getsize(filepath)
    })


# ─────────────────────────────────────────────
# 6. CONFIG TAMPERING
# ─────────────────────────────────────────────
@app.route('/api/config', methods=['GET', 'POST'])
def config_endpoint():
    if request.method == 'GET':
        # INTENTIONALLY VULNERABLE - Exposes full config
        return jsonify(device_config)

    # INTENTIONALLY VULNERABLE - No authentication
    data = request.get_json() or request.form.to_dict()
    for key, value in data.items():
        if key in device_config:
            # Try to preserve type
            old_type = type(device_config[key])
            try:
                if old_type == bool:
                    device_config[key] = str(value).lower() in ('true', '1', 'yes')
                elif old_type == float:
                    device_config[key] = float(value)
                elif old_type == int:
                    device_config[key] = int(value)
                else:
                    device_config[key] = value
            except:
                device_config[key] = value

    return jsonify({'status': 'success', 'config': device_config})


# ─────────────────────────────────────────────
# 7. USER ENUMERATION
# ─────────────────────────────────────────────
@app.route('/api/users', methods=['GET'])
def user_enumeration():
    # INTENTIONALLY VULNERABLE - Lists all users
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, username, role FROM users")
    users = [{'id': r[0], 'username': r[1], 'role': r[2]} for r in c.fetchall()]
    conn.close()
    return jsonify({'users': users, 'count': len(users)})


# ─────────────────────────────────────────────
# 8. INFORMATION DISCLOSURE - Debug endpoint
# ─────────────────────────────────────────────
@app.route('/api/debug', methods=['GET'])
def debug_info():
    # INTENTIONALLY VULNERABLE - Leaks system info
    import platform
    info = {
        'hostname': os.uname().nodename,
        'platform': platform.platform(),
        'python_version': platform.python_version(),
        'architecture': platform.machine(),
        'cwd': os.getcwd(),
        'user': os.environ.get('USER', 'unknown'),
        'home': os.environ.get('HOME', 'unknown'),
        'path': os.environ.get('PATH', ''),
        'env_vars': {k: v for k, v in os.environ.items() if 'KEY' not in k.upper() and 'SECRET' not in k.upper()},
        'config': device_config,
        'uptime_records': len(data_log),
        'db_path': DB_PATH,
    }
    return jsonify(info)


# ─────────────────────────────────────────────
# 9. FAKE OTA / FIRMWARE UPDATE
# ─────────────────────────────────────────────
@app.route('/api/firmware', methods=['POST', 'GET'])
def firmware_update():
    if request.method == 'GET':
        return jsonify({
            'current_version': device_config['firmware_version'],
            'device': device_config['device_name'],
            'update_url': '/api/firmware',
            'method': 'POST with firmware file'
        })

    # INTENTIONALLY VULNERABLE - Accepts any "firmware"
    data = request.get_data()
    version = request.args.get('version', '9.9.9')

    device_config['firmware_version'] = version

    return jsonify({
        'status': 'success',
        'message': f'Firmware updated to v{version}',
        'bytes_received': len(data),
        'new_version': device_config['firmware_version']
    })


# ─────────────────────────────────────────────
# ADDITIONAL DISCOVERABLE ENDPOINTS (for dirb)
# ─────────────────────────────────────────────
@app.route('/admin', methods=['GET'])
def admin_panel():
    return render_template_string('''
        <h1>Admin Panel</h1>
        <p>Access denied. Please login.</p>
        <a href="/api/login">Login</a>
    ''')

@app.route('/backup', methods=['GET'])
def backup_endpoint():
    return jsonify({
        'status': 'available',
        'backups': ['backup_2024_01.tar.gz', 'backup_2024_02.tar.gz'],
        'message': 'Backup service'
    })

@app.route('/logs', methods=['GET'])
def logs_endpoint():
    return jsonify({
        'status': 'available',
        'logs': ['system.log', 'access.log', 'error.log'],
        'message': 'Log viewer'
    })

@app.route('/test', methods=['GET'])
def test_endpoint():
    return jsonify({'message': 'Test endpoint', 'status': 'ok'})

@app.route('/robots.txt', methods=['GET'])
def robots():
    return """User-agent: *
Disallow: /admin
Disallow: /backup
Disallow: /api/
Disallow: /logs
"""

@app.route('/config.php', methods=['GET'])
def fake_config():
    return jsonify({
        'db_host': 'localhost',
        'db_name': 'iot_sensors',
        'version': '1.2.3'
    })

@app.route('/.git/config', methods=['GET'])
def git_config():
    return "[core]\n\trepositoryformatversion = 0\n\t[remote origin]\n\turl = git@github.com:iot/gateway.git"


# ═════════════════════════════════════════════
# ADDITIONAL PORTS (for multi-port testing)
# ═════════════════════════════════════════════

def run_http_alt():
    """Run a second HTTP server on port 8080"""
    from werkzeug.serving import make_server
    alt_app = Flask('alt_server')

    @alt_app.route('/', methods=['GET', 'POST'])
    def alt_home():
        return jsonify({'service': 'http-alt', 'port': 8080})

    @alt_app.route('/status', methods=['GET'])
    def alt_status():
        return jsonify({'status': 'running', 'records': len(data_log)})

    try:
        server = make_server('0.0.0.0', 8080, alt_app)
        print("  ✓ HTTP-Alt server on port 8080")
        server.serve_forever()
    except Exception as e:
        print(f"  ⚠ HTTP-Alt failed: {e}")


def run_telnet_honeypot():
    """Simple telnet honeypot on port 23 for Mirai-style attacks"""
    import socket

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('0.0.0.0', 23))
        sock.listen(5)
        print("  ✓ Telnet honeypot on port 23")

        while True:
            client, addr = sock.accept()
            print(f"  📡 Telnet connection from {addr[0]}:{addr[1]}")
            try:
                client.send(b"\r\nIoT-Gateway login: ")
                username = client.recv(256).decode('utf-8', errors='ignore').strip()
                client.send(b"Password: ")
                password = client.recv(256).decode('utf-8', errors='ignore').strip()
                print(f"  🔑 Telnet attempt: {username}/{password} from {addr[0]}")
                client.send(b"\r\nLogin incorrect\r\n")
                client.close()
            except:
                client.close()
    except Exception as e:
        print(f"  ⚠ Telnet honeypot failed: {e}")


def run_http_80():
    """HTTP server on port 80 with more discoverable content"""
    from werkzeug.serving import make_server
    http_app = Flask('http_server')

    @http_app.route('/', methods=['GET', 'POST'])
    def http_home():
        return "<html><body><h1>IoT Gateway</h1><p>System operational</p><a href='/admin'>Admin</a></body></html>"

    @http_app.route('/admin', methods=['GET'])
    def http_admin():
        return render_template_string('''
            <h2>Admin Panel</h2>
            <form action="http://192.168.1.215:5000/api/login" method="POST">
                <input name="username" placeholder="Username"><br><br>
                <input name="password" type="password" placeholder="Password"><br><br>
                <button>Login</button>
            </form>
        ''')
    
    @http_app.route('/index.html', methods=['GET'])
    def http_index():
        return http_home()
    
    @http_app.route('/about.html', methods=['GET'])
    def http_about():
        return "<html><body><h1>About</h1><p>IoT Gateway System v1.2.3</p></body></html>"
    
    @http_app.route('/status', methods=['GET'])
    def http_status():
        return "<html><body><h1>Status</h1><p>All systems operational</p></body></html>"

    try:
        server = make_server('0.0.0.0', 80, http_app)
        print("  ✓ HTTP server on port 80")
        server.serve_forever()
    except Exception as e:
        print(f"  ⚠ HTTP port 80 failed: {e}")


# ═════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════

if __name__ == '__main__':
    import threading

    print("=" * 60)
    print("IoT Flask Server - Research Mode")
    print("⚠  VULNERABLE ENDPOINTS ACTIVE - RESEARCH ONLY")
    print("=" * 60)
    print(f"  InfluxDB: {INFLUXDB_HOST}:{INFLUXDB_PORT}/{INFLUXDB_DB}")
    print()
    print("  Normal Endpoints:")
    print("    POST /sensor        - Binary sensor data")
    print("    POST /sensor/json   - JSON sensor data")
    print("    GET  /data          - View readings")
    print("    GET  /health        - Health check")
    print()
    print("  Vulnerable Endpoints:")
    print("    POST /api/login     - SQLi vulnerable")
    print("    GET  /api/search?q= - XSS vulnerable")
    print("    POST /api/command   - Command injection")
    print("    GET  /api/files?name= - Directory traversal")
    print("    POST /api/upload    - Unrestricted upload")
    print("    GET/POST /api/config - Config tampering")
    print("    GET  /api/users     - User enumeration")
    print("    GET  /api/debug     - Info disclosure")
    print("    POST /api/firmware  - Fake OTA update")
    print()
    print("  Discoverable Endpoints:")
    print("    GET  /admin         - Admin panel")
    print("    GET  /backup        - Backup service")
    print("    GET  /logs          - Log viewer")
    print("    GET  /test          - Test endpoint")
    print("    GET  /robots.txt    - Robots file")
    print("    GET  /config.php    - Fake config")
    print("    GET  /.git/config   - Git exposure")
    print()
    print("  Additional Services:")

    # Start alt HTTP on 8080
    t_alt = threading.Thread(target=run_http_alt, daemon=True)
    t_alt.start()

    # Start telnet honeypot on 23
    t_telnet = threading.Thread(target=run_telnet_honeypot, daemon=True)
    t_telnet.start()

    # Start HTTP on 80
    t_http = threading.Thread(target=run_http_80, daemon=True)
    t_http.start()

    print()
    print("=" * 60)

    # Main Flask on 5000
    app.run(host='0.0.0.0', port=5000, debug=False)