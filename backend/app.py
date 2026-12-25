import os, sqlite3, secrets, time
from functools import wraps
from flask import Flask, request, session, redirect, url_for, render_template_string, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

APP_SECRET = os.environ.get("SECRET_KEY")
ADMIN_USER = os.environ.get("CAC_ADMIN_USERNAME")
ADMIN_PASS = os.environ.get("CAC_ADMIN_PASSWORD")
if not APP_SECRET or not ADMIN_USER or not ADMIN_PASS:
    raise RuntimeError("Set SECRET_KEY, CAC_ADMIN_USERNAME and CAC_ADMIN_PASSWORD before starting CAC.")

app = Flask(__name__)
app.secret_key = APP_SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
                  PERMANENT_SESSION_LIFETIME=1800)
DB = os.environ.get("DATABASE_PATH", "cac.sqlite3")

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','worker','student')),
          approved INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
          action TEXT NOT NULL CHECK(action IN ('IN','OUT')), created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL,
          course TEXT NOT NULL, amount_usd REAL NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(student_id) REFERENCES users(id));
        """)
        row = c.execute("SELECT id FROM users WHERE username=?", (ADMIN_USER,)).fetchone()
        if not row:
            c.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                      (ADMIN_USER, generate_password_hash(ADMIN_PASS), "admin"))

def csrf():
    if "csrf" not in session: session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

def verify_csrf():
    if request.form.get("csrf") != session.get("csrf"): abort(400, "Invalid request token")

def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapped(*a, **kw):
            if not session.get("uid"): return redirect(url_for("login"))
            if role and session.get("role") != role: abort(403)
            return fn(*a, **kw)
        return wrapped
    return deco

BASE = """<!doctype html><html><head><meta name=viewport content="width=device-width,initial-scale=1">
<title>{{ title }} | CAC</title><style>
body{font:15px Arial;background:#f2f5f9;color:#172536;margin:0}header{background:#10243b;color:white;padding:18px 5%;display:flex;justify-content:space-between}
main{max-width:1100px;margin:28px auto;padding:0 16px}.box{background:white;border:1px solid #dfe6ee;border-radius:12px;padding:20px;margin:14px 0}
h1,h2{color:#10243b}input,select{padding:10px;border:1px solid #ccd6e0;border-radius:7px;margin:5px 0;max-width:100%}
button{background:#1769aa;color:white;border:0;border-radius:7px;padding:10px 15px;cursor:pointer}
table{border-collapse:collapse;width:100%;overflow:auto}td,th{text-align:left;padding:9px;border-bottom:1px solid #e4e9ef}
small,.muted{color:#64748b}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
a{color:#1769aa}.msg{background:#eaf4fb;padding:10px;border-radius:8px;margin:8px 0}
</style></head><body><header><b>COMPUTER AIDED CENTER · CEO PORTAL</b>{% if session.get('uid') %}<a style="color:white" href="/logout">Sign out</a>{% endif %}</header>
<main>{% with messages=get_flashed_messages() %}{% for m in messages %}<div class=msg>{{m}}</div>{% endfor %}{% endwith %}{{ body|safe }}</main></body></html>"""

LOGIN = """<div class=box style="max-width:420px;margin:8vh auto"><h1>CEO / Staff sign in</h1><p class=muted>Authorized CAC accounts only.</p><form method=post><input type=hidden name=csrf value="{{token}}">
<label>Username</label><br><input name=username required autocomplete=username><br><label>Password</label><br><input type=password name=password required autocomplete=current-password><br><button>Sign in</button></form></div>"""

DASH = """<h1>CEO Dashboard</h1><p class=muted>Signed in as {{user}} · Administrative overview</p>
<div class=grid><div class=box><small>Registered students</small><h2>{{students}}</h2></div><div class=box><small>Pending approvals</small><h2>{{pending}}</h2></div><div class=box><small>Workers</small><h2>{{workers}}</h2></div><div class=box><small>Currently signed in</small><h2>{{inside}}</h2></div></div>
<div class=box><h2>Create an account</h2><form method=post action=/users><input type=hidden name=csrf value="{{token}}">
<input name=username placeholder=Username required><input name=password type=password placeholder="Temporary password" required minlength=12>
<select name=role><option value=worker>Worker</option><option value=student>Student</option></select><button>Create account</button></form><small>Give temporary passwords privately. Users should change them through a future password-reset workflow.</small></div>
<div class=box><h2>Student approvals</h2><table><tr><th>Username</th><th>Status</th><th>Action</th></tr>{% for u in student_rows %}<tr><td>{{u.username}}</td><td>{{'Approved' if u.approved else 'Pending'}}</td><td>{% if not u.approved %}<form method=post action=/approve/{{u.id}}><input type=hidden name=csrf value="{{token}}"><button>Approve</button></form>{% else %}—{% endif %}</td></tr>{% endfor %}</table></div>
<div class=box><h2>Worker attendance</h2><table><tr><th>Worker</th><th>Latest event</th><th>Timestamp (server)</th></tr>{% for a in attendance_rows %}<tr><td>{{a.username}}</td><td>{{a.action}}</td><td>{{a.created_at}}</td></tr>{% endfor %}</table></div>
<div class=box><h2>Payment records</h2><p class=muted>Payment gateway is not connected. No real payments are being accepted or recorded yet.</p></div>"""

WORKER = """<h1>Welcome, {{user}}</h1><div class=box><h2>Attendance</h2><p>Record your start and end of work. The server records the timestamp.</p>
<form method=post action=/attendance><input type=hidden name=csrf value="{{token}}"><button name=action value=IN>Sign in for work</button> <button name=action value=OUT>Sign out</button></form></div>
<div class=box><h2>Your attendance history</h2><table><tr><th>Event</th><th>Timestamp</th></tr>{% for a in rows %}<tr><td>{{a.action}}</td><td>{{a.created_at}}</td></tr>{% endfor %}</table></div>"""

@app.get("/")
def home(): return redirect(url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        verify_csrf()
        now = int(time.time())
        attempts = session.get("attempts", [])
        attempts = [t for t in attempts if now-t < 600]
        if len(attempts) >= 8:
            flash("Too many attempts. Wait ten minutes and try again.")
            return redirect(url_for("login"))
        with db() as c:
            u = c.execute("SELECT * FROM users WHERE username=? AND active=1", (request.form["username"].strip(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form["password"]) and (u["role"] != "student" or u["approved"]):
            session.clear(); session["uid"]=u["id"]; session["role"]=u["role"]; session["user"]=u["username"]; session.permanent=True
            return redirect(url_for("dashboard" if u["role"]=="admin" else "worker_home"))
        attempts.append(now); session["attempts"]=attempts
        flash("Invalid credentials or account awaiting approval.")
        return redirect(url_for("login"))
    return render_template_string(BASE, title="Sign in", body=render_template_string(LOGIN, token=csrf()))

@app.get("/dashboard")
@login_required("admin")
def dashboard():
    with db() as c:
        students=c.execute("SELECT COUNT(*) n FROM users WHERE role='student'").fetchone()["n"]
        pending=c.execute("SELECT COUNT(*) n FROM users WHERE role='student' AND approved=0").fetchone()["n"]
        workers=c.execute("SELECT COUNT(*) n FROM users WHERE role='worker' AND active=1").fetchone()["n"]
        latest=c.execute("""SELECT u.username,a.action,a.created_at FROM attendance a JOIN users u ON u.id=a.user_id
          WHERE a.id IN (SELECT MAX(id) FROM attendance GROUP BY user_id) ORDER BY a.id DESC""").fetchall()
        inside=sum(1 for x in latest if x["action"]=="IN")
        sr=c.execute("SELECT id,username,approved FROM users WHERE role='student' ORDER BY id DESC").fetchall()
    return render_template_string(BASE,title="CEO Dashboard",body=render_template_string(DASH,user=session["user"],students=students,pending=pending,workers=workers,inside=inside,student_rows=sr,attendance_rows=latest,token=csrf()))

@app.post("/users")
@login_required("admin")
def create_user():
    verify_csrf(); name=request.form["username"].strip(); password=request.form["password"]; role=request.form["role"]
    if role not in ("worker","student") or len(password)<12 or len(name)<3:
        abort(400,"Use a valid username, role and password of at least 12 characters.")
    try:
        with db() as c: c.execute("INSERT INTO users(username,password_hash,role,approved) VALUES(?,?,?,?)",
            (name,generate_password_hash(password),role,1 if role=="worker" else 0))
        flash("Account created. Student accounts require CEO approval.")
    except sqlite3.IntegrityError: flash("That username already exists.")
    return redirect(url_for("dashboard"))

@app.post("/approve/<int:user_id>")
@login_required("admin")
def approve(user_id):
    verify_csrf()
    with db() as c: c.execute("UPDATE users SET approved=1 WHERE id=? AND role='student'",(user_id,))
    flash("Student approval updated."); return redirect(url_for("dashboard"))

@app.get("/worker")
@login_required()
def worker_home():
    if session["role"] not in ("worker","student"): abort(403)
    with db() as c: rows=c.execute("SELECT action,created_at FROM attendance WHERE user_id=? ORDER BY id DESC LIMIT 50",(session["uid"],)).fetchall()
    return render_template_string(BASE,title="Worker portal",body=render_template_string(WORKER,user=session["user"],rows=rows,token=csrf()))

@app.post("/attendance")
@login_required("worker")
def attendance():
    verify_csrf(); action=request.form.get("action")
    if action not in ("IN","OUT"): abort(400)
    with db() as c:
        last=c.execute("SELECT action FROM attendance WHERE user_id=? ORDER BY id DESC LIMIT 1",(session["uid"],)).fetchone()
        if (action=="IN" and last and last["action"]=="IN") or (action=="OUT" and (not last or last["action"]=="OUT")):
            flash("That attendance action is not valid at this time.")
        else:
            c.execute("INSERT INTO attendance(user_id,action) VALUES(?,?)",(session["uid"],action)); flash("Attendance recorded.")
    return redirect(url_for("worker_home"))

@app.get("/logout")
def logout(): session.clear(); return redirect(url_for("login"))

init_db()
if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
