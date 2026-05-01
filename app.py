from flask import Flask, request, jsonify, session, send_from_directory
from flask_cors import CORS
import sqlite3
import hashlib
import os
import re
import secrets
from datetime import datetime, timedelta
import functools

app = Flask(__name__, static_folder='.')
app.secret_key = secrets.token_hex(32)
CORS(app, supports_credentials=True, origins=["*"])

DB_PATH = "database.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        avatar_color TEXT NOT NULL DEFAULT '#6366f1',
        created_at TEXT NOT NULL,
        last_login TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        content TEXT,
        color TEXT DEFAULT '#1e1e2e',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )""")
    conn.commit()
    conn.close()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def create_token(user_id):
    token = secrets.token_urlsafe(32)
    expires = (datetime.utcnow() + timedelta(days=7)).isoformat()
    conn = get_db()
    conn.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)", (token, user_id, expires))
    conn.commit()
    conn.close()
    return token

def get_user_from_token(token):
    if not token:
        return None
    conn = get_db()
    row = conn.execute("""
        SELECT u.* FROM users u
        JOIN sessions s ON u.id = s.user_id
        WHERE s.token = ? AND s.expires_at > ?
    """, (token, datetime.utcnow().isoformat())).fetchone()
    conn.close()
    return dict(row) if row else None

def require_auth(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        user = get_user_from_token(token)
        if not user:
            return jsonify({"error": "Unauthorized"}), 401
        request.user = user
        return f(*args, **kwargs)
    return wrapper

COLORS = ['#6366f1','#ec4899','#14b8a6','#f59e0b','#10b981','#3b82f6','#ef4444','#8b5cf6']

@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.json
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not name or len(name) < 2:
        return jsonify({"error": "Name must be at least 2 characters"}), 400
    if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
        return jsonify({"error": "Invalid email address"}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400
    color = COLORS[hash(email) % len(COLORS)]
    try:
        conn = get_db()
        conn.execute("INSERT INTO users (name, email, password_hash, avatar_color, created_at) VALUES (?, ?, ?, ?, ?)",
            (name, email, hash_password(password), color, datetime.utcnow().isoformat()))
        user_id = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()["id"]
        conn.commit()
        conn.close()
        token = create_token(user_id)
        return jsonify({"token": token, "user": {"id": user_id, "name": name, "email": email, "avatar_color": color}}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": "Email already registered"}), 409

@app.route("/api/login", methods=["POST"])
def login():
    data = request.json
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email = ? AND password_hash = ?",
        (email, hash_password(password))).fetchone()
    if not user:
        conn.close()
        return jsonify({"error": "Invalid email or password"}), 401
    conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (datetime.utcnow().isoformat(), user["id"]))
    conn.commit()
    conn.close()
    token = create_token(user["id"])
    return jsonify({"token": token, "user": {"id": user["id"], "name": user["name"], "email": user["email"], "avatar_color": user["avatar_color"]}})

@app.route("/api/logout", methods=["POST"])
@require_auth
def logout():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    conn = get_db()
    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
    conn.commit()
    conn.close()
    return jsonify({"message": "Logged out"})

@app.route("/api/me", methods=["GET"])
@require_auth
def me():
    u = request.user
    return jsonify({"id": u["id"], "name": u["name"], "email": u["email"], "avatar_color": u["avatar_color"], "created_at": u["created_at"]})

@app.route("/api/notes", methods=["GET"])
@require_auth
def get_notes():
    conn = get_db()
    notes = conn.execute("SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC", (request.user["id"],)).fetchall()
    conn.close()
    return jsonify([dict(n) for n in notes])

@app.route("/api/notes", methods=["POST"])
@require_auth
def create_note():
    data = request.json
    now = datetime.utcnow().isoformat()
    conn = get_db()
    cursor = conn.execute("INSERT INTO notes (user_id, title, content, color, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        (request.user["id"], data.get("title", "Untitled"), data.get("content", ""), '#1e1e2e', now, now))
    note = conn.execute("SELECT * FROM notes WHERE id = ?", (cursor.lastrowid,)).fetchone()
    conn.commit()
    conn.close()
    return jsonify(dict(note)), 201

@app.route("/api/notes/<int:note_id>", methods=["PUT"])
@require_auth
def update_note(note_id):
    data = request.json
    now = datetime.utcnow().isoformat()
    conn = get_db()
    conn.execute("UPDATE notes SET title = ?, content = ?, updated_at = ? WHERE id = ? AND user_id = ?",
        (data.get("title"), data.get("content"), now, note_id, request.user["id"]))
    conn.commit()
    note = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    conn.close()
    return jsonify(dict(note))

@app.route("/api/notes/<int:note_id>", methods=["DELETE"])
@require_auth
def delete_note(note_id):
    conn = get_db()
    conn.execute("DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, request.user["id"]))
    conn.commit()
    conn.close()
    return jsonify({"message": "Deleted"})

@app.route("/api/stats", methods=["GET"])
@require_auth
def stats():
    conn = get_db()
    total_notes = conn.execute("SELECT COUNT(*) as c FROM notes WHERE user_id = ?", (request.user["id"],)).fetchone()["c"]
    total_users = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
    conn.close()
    return jsonify({"total_notes": total_notes, "total_users": total_users, "member_since": request.user["created_at"]})

# ═══════════════════════════════════════════════════════════
#  DATABASE VIEWER API
# ═══════════════════════════════════════════════════════════

@app.route("/api/db/info", methods=["GET"])
def db_info():
    conn = get_db()
    tables_raw = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    tables = []
    for t in tables_raw:
        tname = t["name"]
        count = conn.execute(f"SELECT COUNT(*) as c FROM [{tname}]").fetchone()["c"]
        cols  = conn.execute(f"PRAGMA table_info([{tname}])").fetchall()
        fks   = conn.execute(f"PRAGMA foreign_key_list([{tname}])").fetchall()
        idx   = conn.execute(f"PRAGMA index_list([{tname}])").fetchall()
        create_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (tname,)
        ).fetchone()["sql"]
        tables.append({
            "name": tname,
            "row_count": count,
            "columns": [dict(c) for c in cols],
            "foreign_keys": [dict(f) for f in fks],
            "indexes": [dict(i) for i in idx],
            "create_sql": create_sql
        })
    db_size = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
    conn.close()
    return jsonify({"db_path": DB_PATH, "db_size_bytes": db_size, "table_count": len(tables), "tables": tables})

@app.route("/api/db/table/<table_name>", methods=["GET"])
def db_table_data(table_name):
    conn = get_db()
    valid = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table_name,)).fetchone()
    if not valid:
        conn.close()
        return jsonify({"error": "Table not found"}), 404
    page = max(1, int(request.args.get("page", 1)))
    per_page = min(100, int(request.args.get("per_page", 20)))
    offset = (page - 1) * per_page
    sort_col = request.args.get("sort", "")
    sort_dir = "DESC" if request.args.get("dir", "asc").lower() == "desc" else "ASC"
    cols = [c["name"] for c in conn.execute(f"PRAGMA table_info([{table_name}])").fetchall()]
    order_clause = f'ORDER BY [{sort_col}] {sort_dir}' if sort_col in cols else ""
    rows = conn.execute(f"SELECT * FROM [{table_name}] {order_clause} LIMIT ? OFFSET ?", (per_page, offset)).fetchall()
    total = conn.execute(f"SELECT COUNT(*) as c FROM [{table_name}]").fetchone()["c"]
    conn.close()
    return jsonify({"table": table_name, "columns": cols, "rows": [dict(r) for r in rows],
        "total": total, "page": page, "per_page": per_page, "pages": max(1, (total + per_page - 1) // per_page)})

@app.route("/api/db/query", methods=["POST"])
def db_query():
    sql = (request.json.get("sql") or "").strip()
    if not sql:
        return jsonify({"error": "No SQL provided"}), 400
    first_word = sql.split()[0].upper()
    if first_word not in ("SELECT", "WITH", "EXPLAIN", "PRAGMA"):
        return jsonify({"error": "Only SELECT / EXPLAIN / PRAGMA queries are allowed"}), 403
    try:
        conn = get_db()
        start = datetime.utcnow()
        cursor = conn.execute(sql)
        rows = cursor.fetchmany(500)
        elapsed_ms = int((datetime.utcnow() - start).total_seconds() * 1000)
        cols = [d[0] for d in cursor.description] if cursor.description else []
        conn.close()
        return jsonify({"columns": cols, "rows": [dict(zip(cols, r)) for r in rows],
            "row_count": len(rows), "elapsed_ms": elapsed_ms})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/db/schema", methods=["GET"])
def db_schema():
    conn = get_db()
    items = conn.execute(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name"
    ).fetchall()
    conn.close()
    return jsonify([dict(i) for i in items])

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve(path):
    if path and os.path.exists(path):
        return send_from_directory(".", path)
    return send_from_directory(".", "index.html")

if __name__ == "__main__":
    init_db()
    print("🚀 Server running on http://localhost:5000")
    app.run(debug=True, port=5000)