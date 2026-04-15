from flask import Flask, request, jsonify, render_template, send_from_directory
from functools import wraps
import jwt
import datetime
import subprocess
import sqlite3
import hashlib
import os
import socket

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(32).hex()

VPN_IP = "100.96.1.2"

# ──────────────────────────────────────────
# Banco de dados SQLite
# ──────────────────────────────────────────
DB = "csa_lab.db"

def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        created_at TEXT DEFAULT (datetime('now'))
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT DEFAULT (datetime('now','localtime')),
        event TEXT NOT NULL,
        username TEXT,
        client_ip TEXT,
        detail TEXT
    )""")
    # Usuários padrão
    for username, password, role in [
        ("admin", "admin123", "admin"),
        ("professor", "prof123", "professor"),
        ("usuario", "user123", "user"),
    ]:
        ph = hashlib.sha256(password.encode()).hexdigest()
        c.execute("INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?,?,?)",
                  (username, ph, role))
    conn.commit()
    conn.close()

def log_event(event, username=None, client_ip=None, detail=None):
    conn = sqlite3.connect(DB)
    conn.execute("INSERT INTO audit_log (event, username, client_ip, detail) VALUES (?,?,?,?)",
                 (event, username, client_ip, detail))
    conn.commit()
    conn.close()

def get_logs(limit=50):
    conn = sqlite3.connect(DB)
    rows = conn.execute(
        "SELECT id, timestamp, event, username, client_ip, detail FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    conn.close()
    return [{"id": r[0], "timestamp": r[1], "event": r[2],
             "username": r[3], "client_ip": r[4], "detail": r[5]} for r in rows]

# ──────────────────────────────────────────
# JWT helpers
# ──────────────────────────────────────────
def create_token(username, role):
    payload = {
        "sub": username,
        "role": role,
        "iat": datetime.datetime.utcnow(),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=2)
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm="HS256")

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth.split(" ", 1)[1]
        if not token:
            token = request.cookies.get("token")
        if not token:
            log_event("AUTH_FAIL", client_ip=request.remote_addr, detail="Token ausente")
            return jsonify({"error": "Token ausente ou inválido"}), 401
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            request.current_user = data["sub"]
            request.current_role = data["role"]
        except jwt.ExpiredSignatureError:
            log_event("AUTH_FAIL", client_ip=request.remote_addr, detail="Token expirado")
            return jsonify({"error": "Token expirado"}), 401
        except jwt.InvalidTokenError:
            log_event("AUTH_FAIL", client_ip=request.remote_addr, detail="Token inválido")
            return jsonify({"error": "Token inválido"}), 401
        return f(*args, **kwargs)
    return decorated

def require_role(*roles):
    def decorator(f):
        @wraps(f)
        @require_auth
        def decorated(*args, **kwargs):
            if request.current_role not in roles:
                log_event("ACCESS_DENIED", username=request.current_user,
                          client_ip=request.remote_addr,
                          detail=f"Role '{request.current_role}' sem permissão para {request.path}")
                return jsonify({"error": "Acesso negado — permissão insuficiente"}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

# ──────────────────────────────────────────
# Rotas — Frontend
# ──────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html", vpn_ip=VPN_IP)

# ──────────────────────────────────────────
# Rotas — API Auth
# ──────────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    if not username or not password:
        log_event("LOGIN_FAIL", client_ip=request.remote_addr, detail="Campos vazios")
        return jsonify({"error": "Usuário e senha são obrigatórios"}), 400

    ph = hashlib.sha256(password.encode()).hexdigest()
    conn = sqlite3.connect(DB)
    row = conn.execute("SELECT username, role FROM users WHERE username=? AND password_hash=?",
                       (username, ph)).fetchone()
    conn.close()

    if not row:
        log_event("LOGIN_FAIL", username=username, client_ip=request.remote_addr,
                  detail="Credenciais inválidas")
        return jsonify({"error": "Credenciais inválidas"}), 401

    token = create_token(row[0], row[1])
    log_event("LOGIN_OK", username=row[0], client_ip=request.remote_addr,
              detail=f"Role: {row[1]}")
    return jsonify({"token": token, "username": row[0], "role": row[1]})

@app.route("/api/logout", methods=["POST"])
@require_auth
def logout():
    log_event("LOGOUT", username=request.current_user, client_ip=request.remote_addr)
    return jsonify({"message": "Logout registrado"})

# ──────────────────────────────────────────
# Rotas — API Protegidas
# ──────────────────────────────────────────
@app.route("/api/status")
@require_auth
def status():
    log_event("ACCESS", username=request.current_user,
              client_ip=request.remote_addr, detail="GET /api/status")
    return jsonify({
        "status": "online",
        "server_ip": VPN_IP,
        "client_ip": request.remote_addr,
        "user": request.current_user,
        "role": request.current_role,
        "timestamp": datetime.datetime.now().isoformat()
    })

@app.route("/api/users")
@require_role("admin", "professor")
def list_users():
    conn = sqlite3.connect(DB)
    rows = conn.execute("SELECT id, username, role, created_at FROM users").fetchall()
    conn.close()
    log_event("ACCESS", username=request.current_user,
              client_ip=request.remote_addr, detail="GET /api/users")
    return jsonify([{"id": r[0], "username": r[1], "role": r[2], "created_at": r[3]} for r in rows])

@app.route("/api/logs")
@require_role("admin")
def audit_logs():
    logs = get_logs(100)
    log_event("ACCESS", username=request.current_user,
              client_ip=request.remote_addr, detail="GET /api/logs")
    return jsonify(logs)

@app.route("/api/logs/summary")
@require_auth
def logs_summary():
    conn = sqlite3.connect(DB)
    total = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    logins_ok = conn.execute("SELECT COUNT(*) FROM audit_log WHERE event='LOGIN_OK'").fetchone()[0]
    logins_fail = conn.execute("SELECT COUNT(*) FROM audit_log WHERE event='LOGIN_FAIL'").fetchone()[0]
    access_denied = conn.execute("SELECT COUNT(*) FROM audit_log WHERE event='ACCESS_DENIED'").fetchone()[0]
    conn.close()
    return jsonify({
        "total_events": total,
        "logins_ok": logins_ok,
        "logins_fail": logins_fail,
        "access_denied": access_denied
    })

@app.route("/api/secret")
@require_role("admin", "professor")
def secret():
    log_event("ACCESS", username=request.current_user,
              client_ip=request.remote_addr, detail="GET /api/secret — dado sensível acessado")
    return jsonify({
        "data": "Dado confidencial da organização — acessível apenas via VPN com autenticação JWT",
        "classification": "RESTRITO",
        "accessed_by": request.current_user,
        "accessed_at": datetime.datetime.now().isoformat()
    })


if __name__ == "__main__":
    init_db()
    log_event("SERVER_START", detail=f"Bind em {VPN_IP}:5000")
    print(f"[*] Acesse: http://{VPN_IP}:5000")
    app.run(host=VPN_IP, port=5000, debug=False)
