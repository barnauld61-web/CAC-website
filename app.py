import os
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, request, redirect, url_for, session, flash, render_template_string, abort
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect, generate_csrf
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY", "CHANGE-ME-BEFORE-DEPLOYMENT"), SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///cac.db").replace("postgres://", "postgresql://", 1), SQLALCHEMY_TRACK_MODIFICATIONS=False, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1", PERMANENT_SESSION_LIFETIME=3600)
db = SQLAlchemy(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"], storage_uri="memory://")

class User(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    username=db.Column(db.String(80),unique=True,nullable=False)
    password_hash=db.Column(db.String(255),nullable=False)
    role=db.Column(db.String(20),nullable=False)
    approved=db.Column(db.Boolean,default=False,nullable=False)
    active=db.Column(db.Boolean,default=True,nullable=False)
    created_at=db.Column(db.DateTime,default=lambda:datetime.now(timezone.utc),nullable=False)

class Attendance(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    user_id=db.Column(db.Integer,db.ForeignKey("user.id"),nullable=False)
    action=db.Column(db.String(8),nullable=False)
    recorded_at=db.Column(db.DateTime,default=lambda:datetime.now(timezone.utc),nullable=False)
    remote_addr=db.Column(db.String(64))
    user_agent=db.Column(db.String(255))
    user=db.relationship("User",backref="attendance")

def current_user():
    return db.session.get(User,session.get("uid")) if session.get("uid") else None

def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapped(*args,**kwargs):
            u=current_user()
            if not u or not u.active or not u.approved:
                session.clear()
                return redirect(url_for("login"))
            if role and u.role!=role: abort(403)
            return fn(*args,**kwargs)
        return wrapped
    return deco

def token_field():
    return '<input type="hidden" name="csrf_token" value="'+generate_csrf()+'">'

BASE="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{title}} | CAC</title><style>
*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#172536;font:15px Arial}header{background:#10243b;color:white;padding:18px 5%;display:flex;justify-content:space-between;gap:12px}main{max-width:1100px;margin:30px auto;padding:0 15px}.card{background:white;border:1px solid #e1e8f0;border-radius:12px;padding:20px;margin:14px 0}h1,h2{color:#10243b}a{color:#1769aa}input{width:100%;padding:11px;margin:6px 0 14px;border:1px solid #ccd6e0;border-radius:7px}button{background:#1769aa;color:white;border:0;border-radius:7px;padding:10px 15px;cursor:pointer}.secondary{background:#eaf3fb;color:#1769aa}table{width:100%;border-collapse:collapse;display:block;overflow-x:auto}td,th{text-align:left;padding:10px;border-bottom:1px solid #e5ebf1;white-space:nowrap}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}.muted,small{color:#64748b}.flash{padding:10px;background:#fff3cd;border-radius:7px;margin:8px 0}.inline{display:inline}@media(max-width:600px){header{flex-direction:column}}</style></head><body><header><strong>COMPUTER AIDED CENTER · PORTAL</strong>{% if user %}<span>{{user.username}} · {{user.role}} · <a style="color:white" href="{{url_for('logout')}}">Sign out</a></span>{% endif %}</header><main>{% with messages=get_flashed_messages() %}{% for m in messages %}<div class="flash">{{m}}</div>{% endfor %}{% endwith %}{{body|safe}}</main></body></html>"""
LOGIN="""<div class="card" style="max-width:440px;margin:40px auto"><h1>CAC Portal Login</h1><p class="muted">Authorized accounts only.</p><form method="post">TOKEN<label>Username</label><input name="username" required autocomplete="username"><label>Password</label><input type="password" name="password" required autocomplete="current-password"><button>Sign in</button></form><p><a href="{{url_for('register')}}">Student registration</a></p></div>"""
REGISTER="""<div class="card" style="max-width:480px;margin:30px auto"><h1>Student registration</h1><p>CEO approval is required before sign-in.</p><form method="post">TOKEN<label>Choose username</label><input name="username" minlength="4" maxlength="80" required><label>Password (12+ characters)</label><input type="password" name="password" minlength="12" required><button>Submit registration</button></form><p><a href="{{url_for('login')}}">Back to login</a></p></div>"""
DASH="""<h1>CEO Dashboard</h1><p class="muted">Server timestamps are UTC. IP and device data are diagnostic only.</p><div class="grid"><div class="card"><h2>{{students|length}}</h2>Students</div><div class="card"><h2>{{pending|length}}</h2>Pending approval</div><div class="card"><h2>{{workers|length}}</h2>Workers</div><div class="card"><h2>{{signed_in|length}}</h2>Currently signed in</div></div>
<div class="card"><h2>Student applications</h2>{% if students %}<table><tr><th>Username</th><th>Status</th><th>Action</th></tr>{% for s in students %}<tr><td>{{s.username}}</td><td>{{'Approved' if s.approved else 'Pending'}}</td><td>{% if not s.approved %}<form method="post" action="{{url_for('approve',uid=s.id)}}">TOKEN<button>Approve</button></form>{% else %}—{% endif %}</td></tr>{% endfor %}</table>{% else %}<p>No students yet.</p>{% endif %}</div>
<div class="card"><h2>Create worker account</h2><form method="post" action="{{url_for('create_worker')}}">TOKEN<div class="grid"><div><label>Username</label><input name="username" required minlength="4"></div><div><label>Temporary password (12+ characters)</label><input name="password" type="password" required minlength="12"></div></div><button>Create worker</button></form></div>
<div class="card"><h2>Workers</h2>{% if workers %}<table><tr><th>Username</th><th>Active</th><th>Latest attendance</th><th>Account</th></tr>{% for w in workers %}<tr><td>{{w.username}}</td><td>{{'Yes' if w.active else 'No'}}</td><td>{{latest.get(w.id,'No records')}}</td><td><form method="post" action="{{url_for('toggle_worker',uid=w.id)}}">TOKEN<button class="secondary">{{'Deactivate' if w.active else 'Activate'}}</button></form></td></tr>{% endfor %}</table>{% else %}<p>No workers added.</p>{% endif %}</div>
<div class="card"><h2>Attendance log</h2>{% if logs %}<table><tr><th>Worker</th><th>Action</th><th>Time (UTC)</th><th>Network address</th></tr>{% for a in logs %}<tr><td>{{a.user.username}}</td><td>{{a.action}}</td><td>{{a.recorded_at.strftime('%Y-%m-%d %H:%M:%S')}}</td><td>{{a.remote_addr or 'Not available'}}</td></tr>{% endfor %}</table>{% else %}<p>No attendance records.</p>{% endif %}</div><div class="card"><h2>Course payments</h2><p>Not connected. Flutterwave verification and signed webhooks must be implemented before displaying real payment records.</p></div>"""
WORKER="""<h1>Worker Portal</h1><div class="card"><h2>Attendance</h2><form class="inline" method="post" action="{{url_for('attendance',action='IN')}}">TOKEN<button>Sign in for work</button></form> <form class="inline" method="post" action="{{url_for('attendance',action='OUT')}}">TOKEN<button class="secondary">Sign out from work</button></form></div><div class="card"><h2>My attendance history</h2>{% if logs %}<table><tr><th>Action</th><th>Time (UTC)</th></tr>{% for a in logs %}<tr><td>{{a.action}}</td><td>{{a.recorded_at.strftime('%Y-%m-%d %H:%M:%S')}}</td></tr>{% endfor %}</table>{% else %}<p>No records yet.</p>{% endif %}</div>"""

def page(title,body,user=None):
    body=body.replace("TOKEN",token_field())
    return render_template_string(BASE,title=title,body=body,user=user)

@app.get("/")
def home(): return redirect(url_for("login"))

@app.route("/login",methods=["GET","POST"])
@limiter.limit("5 per minute",methods=["POST"])
def login():
    if request.method=="POST":
        u=User.query.filter_by(username=request.form.get("username","").strip()).first()
        if u and u.active and u.approved and check_password_hash(u.password_hash,request.form.get("password","")):
            session.clear();session["uid"]=u.id;session.permanent=True
            return redirect(url_for("dashboard" if u.role=="ceo" else "worker_portal"))
        flash("Login failed. Check credentials or account approval.")
    return page("Login",LOGIN)

@app.route("/register",methods=["GET","POST"])
@limiter.limit("3 per hour",methods=["POST"])
def register():
    if request.method=="POST":
        name=request.form.get("username","").strip();pw=request.form.get("password","")
        if len(name)<4 or len(pw)<12: flash("Username must be 4+ characters and password 12+ characters.")
        elif User.query.filter_by(username=name).first(): flash("Username already exists.")
        else:
            db.session.add(User(username=name,password_hash=generate_password_hash(pw),role="student",approved=False));db.session.commit()
            flash("Registration submitted. Wait for CEO approval.");return redirect(url_for("login"))
    return page("Student registration",REGISTER)

@app.get("/dashboard")
@login_required("ceo")
def dashboard():
    students=User.query.filter_by(role="student").order_by(User.created_at.desc()).all()
    workers=User.query.filter_by(role="worker").order_by(User.username).all()
    logs=Attendance.query.order_by(Attendance.recorded_at.desc()).limit(150).all()
    latest={};signed_in=[]
    for w in workers:
        last=Attendance.query.filter_by(user_id=w.id).order_by(Attendance.recorded_at.desc()).first()
        latest[w.id]=(last.action+" · "+last.recorded_at.strftime("%Y-%m-%d %H:%M UTC")) if last else "No records"
        if last and last.action=="IN" and w.active:signed_in.append(w)
    return page("CEO Dashboard",render_template_string(DASH,students=students,pending=[s for s in students if not s.approved],workers=workers,logs=logs,latest=latest,signed_in=signed_in),current_user())

@app.post("/admin/approve/<int:uid>")
@login_required("ceo")
def approve(uid):
    u=db.session.get(User,uid)
    if not u or u.role!="student":abort(404)
    u.approved=True;db.session.commit();flash("Student approved.");return redirect(url_for("dashboard"))

@app.post("/admin/workers")
@login_required("ceo")
def create_worker():
    name=request.form.get("username","").strip();pw=request.form.get("password","")
    if len(name)<4 or len(pw)<12:flash("Use a username of 4+ characters and password of 12+ characters.")
    elif User.query.filter_by(username=name).first():flash("Username already exists.")
    else:
        db.session.add(User(username=name,password_hash=generate_password_hash(pw),role="worker",approved=True));db.session.commit();flash("Worker created. Share the temporary password privately.")
    return redirect(url_for("dashboard"))

@app.post("/admin/workers/<int:uid>/toggle")
@login_required("ceo")
def toggle_worker(uid):
    u=db.session.get(User,uid)
    if not u or u.role!="worker":abort(404)
    u.active=not u.active;db.session.commit();flash("Worker account status updated.");return redirect(url_for("dashboard"))

@app.get("/worker")
@login_required("worker")
def worker_portal():
    logs=Attendance.query.filter_by(user_id=current_user().id).order_by(Attendance.recorded_at.desc()).limit(100).all()
    return page("Worker portal",render_template_string(WORKER,logs=logs),current_user())

@app.post("/attendance/<action>")
@login_required("worker")
def attendance(action):
    if action not in ("IN","OUT"):abort(400)
    last=Attendance.query.filter_by(user_id=current_user().id).order_by(Attendance.recorded_at.desc()).first()
    if action=="IN" and last and last.action=="IN":flash("Already signed in.")
    elif action=="OUT" and (not last or last.action!="IN"):flash("You are not signed in.")
    else:
        db.session.add(Attendance(user_id=current_user().id,action=action,remote_addr=request.remote_addr,user_agent=request.user_agent.string[:255]));db.session.commit();flash("Attendance recorded.")
    return redirect(url_for("worker_portal"))

@app.get("/logout")
def logout():session.clear();return redirect(url_for("login"))

@app.cli.command("init-db")
def init_db():db.create_all();print("Database initialized.")

@app.cli.command("create-ceo")
def create_ceo():
    name=os.environ.get("CEO_USERNAME");pw=os.environ.get("CEO_PASSWORD")
    if not name or not pw or len(pw)<16:raise SystemExit("Set CEO_USERNAME and CEO_PASSWORD (16+ characters) as environment variables.")
    db.create_all()
    if User.query.filter_by(role="ceo").first():
        print("CEO account already exists; leaving it unchanged.")
        return
    if User.query.filter_by(username=name).first():raise SystemExit("Username already exists.")
    db.session.add(User(username=name,password_hash=generate_password_hash(pw),role="ceo",approved=True));db.session.commit();print("CEO account created.")

# Render free web services do not support Blueprint pre-deploy commands.
# Initialize the schema when Gunicorn imports this module, and create the CEO
# account once when credentials are configured as Render environment variables.
with app.app_context():
    db.create_all()
    ceo_name=os.environ.get("CEO_USERNAME")
    ceo_password=os.environ.get("CEO_PASSWORD")
    if ceo_name and ceo_password and len(ceo_password)>=16:
        existing_ceo=User.query.filter_by(role="ceo").first()
        if not existing_ceo and not User.query.filter_by(username=ceo_name).first():
            db.session.add(User(username=ceo_name,password_hash=generate_password_hash(ceo_password),role="ceo",approved=True))
            db.session.commit()

if __name__=="__main__":
    app.run()
