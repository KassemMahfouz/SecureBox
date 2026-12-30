"""SecureBox server: stores ciphertext and wrapped keys only. It never decrypts."""
import base64, os, re, secrets, sqlite3
from functools import wraps
from pathlib import Path
from flask import Flask, abort, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, public_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, name TEXT NOT NULL,
  iv TEXT NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS file_keys(file_id INTEGER, username TEXT, wrapped_key TEXT NOT NULL,
  PRIMARY KEY(file_id, username));
"""
MAX_FILE = 10 * 1024 * 1024  # 10 MB

def b64len(text):
    """Decoded length of a base64 string, or -1 if it is not valid base64."""
    try:
        return len(base64.b64decode(text, validate=True))
    except (ValueError, TypeError):
        return -1

def create_app(db_path=None):
    app = Flask(__name__, static_url_path="")
    Path(app.instance_path).mkdir(exist_ok=True)
    db_path = db_path or os.path.join(app.instance_path, "securebox.db")
    key_file = Path(app.instance_path) / "secret_key"
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32))
    app.config.update(SECRET_KEY=key_file.read_text(), SESSION_COOKIE_SAMESITE="Strict",
                      MAX_CONTENT_LENGTH=MAX_FILE + 64 * 1024)
    with sqlite3.connect(db_path) as con:
        con.executescript(SCHEMA)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(db_path)
        return g.db

    @app.teardown_appcontext
    def close(_):
        if "db" in g:
            g.db.close()

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user" not in session:
                abort(401, "Log in first.")
            return view(*args, **kwargs)
        return wrapped

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(409)
    @app.errorhandler(413)
    def error(e):
        return jsonify(error=e.description), e.code

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
            abort(400, "Invalid request.")
        return data

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.post("/api/register")
    def register():
        d = body()
        user, pw, pub = d.get("username", ""), d.get("password", ""), d.get("public_key", "")
        if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", user):
            abort(400, "Username: 3-20 letters, digits or underscores.")
        if len(pw) < 8:
            abort(400, "Password must have at least 8 characters.")
        if not 300 <= b64len(pub) <= 600:
            abort(400, "Invalid public key.")
        try:
            with db():
                db().execute("INSERT INTO users VALUES(?,?,?)", (user, generate_password_hash(pw), pub))
        except sqlite3.IntegrityError:
            abort(409, "That username is taken.")
        return jsonify(ok=True), 201

    @app.post("/api/login")
    def login():
        d = body()
        row = db().execute("SELECT pw_hash, public_key FROM users WHERE username=?",
                           (d.get("username", ""),)).fetchone()
        if not row or not check_password_hash(row[0], d.get("password", "")):
            abort(401, "Wrong username or password.")
        session.clear()
        session["user"] = d["username"]
        return jsonify(public_key=row[1])

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/users/<name>/key")
    @login_required
    def public_key(name):
        row = db().execute("SELECT public_key FROM users WHERE username=?", (name,)).fetchone()
        if not row:
            abort(404, "No such user.")
        return jsonify(public_key=row[0])

    @app.get("/api/files")
    @login_required
    def list_files():
        rows = db().execute("SELECT f.id, f.name, f.owner FROM files f JOIN file_keys k ON k.file_id=f.id "
                            "WHERE k.username=? ORDER BY f.id DESC", (session["user"],)).fetchall()
        return jsonify([dict(id=i, name=n, owner=o) for i, n, o in rows])

    @app.post("/api/files")
    @login_required
    def upload():
        name, iv = request.form.get("name", ""), request.form.get("iv", "")
        wrapped, blob = request.form.get("wrapped_key", ""), request.files.get("data")
        data = blob.read() if blob else b""
        if not name or len(name) > 200 or b64len(iv) != 12 or b64len(wrapped) != 384:
            abort(400, "Invalid file information.")
        if not 16 <= len(data) <= MAX_FILE + 16:  # 16 bytes = GCM tag
            abort(400, "Invalid file size (limit 10 MB).")
        with db():
            fid = db().execute("INSERT INTO files(owner,name,iv,data) VALUES(?,?,?,?)",
                               (session["user"], name, iv, data)).lastrowid
            db().execute("INSERT INTO file_keys VALUES(?,?,?)", (fid, session["user"], wrapped))
        return jsonify(id=fid), 201

    @app.get("/api/files/<int:fid>")
    @login_required
    def download(fid):
        row = db().execute("SELECT f.name, f.iv, f.data, k.wrapped_key FROM files f JOIN file_keys k "
                           "ON k.file_id=f.id WHERE f.id=? AND k.username=?", (fid, session["user"])).fetchone()
        if not row:
            abort(404, "File not found.")
        return jsonify(name=row[0], iv=row[1], data=base64.b64encode(row[2]).decode(), wrapped_key=row[3])

    @app.post("/api/files/<int:fid>/share")
    @login_required
    def share(fid):
        d = body()
        row = db().execute("SELECT owner FROM files WHERE id=?", (fid,)).fetchone()
        if not row or row[0] != session["user"]:
            abort(403, "Only the owner can share this file.")
        if not db().execute("SELECT 1 FROM users WHERE username=?", (d.get("username", ""),)).fetchone():
            abort(404, "No such user.")
        if b64len(d.get("wrapped_key", "")) != 384:
            abort(400, "Invalid wrapped key.")
        with db():
            db().execute("INSERT OR REPLACE INTO file_keys VALUES(?,?,?)", (fid, d["username"], d["wrapped_key"]))
        return jsonify(ok=True)

    return app

if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
