#!/usr/bin/env python3
"""
SecurePaper - central admin dashboard + multi-level authentication.

Single-file FastAPI app (JSON API + plain HTML pages).

  python app.py            # start server on http://127.0.0.1:8000
  python app.py code NAME  # print the current TOTP code for a demo user
  python app.py reset      # delete the demo database and start fresh

The HTML dashboard never touches the database: every page loads its data
from the same /api/* endpoints that any other client of the system uses.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Optional

import pyotp
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from ui import PAGES, render_login, render_page

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
HOME = Path(os.environ.get("SECUREPAPER_HOME", Path(__file__).resolve().parent)).resolve()
HOME.mkdir(parents=True, exist_ok=True)
DB_PATH = str(HOME / "securepaper.db")
BACKUP_DIR = HOME / "backups"
BACKUP_DIR.mkdir(exist_ok=True)
CREDS_FILE = HOME / "demo_credentials.json"

THRESHOLD = 3                    # trustee approvals needed to release
APPROVAL_TTL = 24 * 3600         # an approval is valid for 24h
MAX_FAILS = 5                    # failed logins before lockout
LOCK_SECONDS = 15 * 60
PENDING_TTL = 5 * 60             # time allowed between password and MFA step
SESSION_IDLE = 30 * 60
SESSION_ABS = 8 * 3600
HEARTBEAT_FRESH = 5 * 60         # centre is "online" if seen within 5 min
SECURE_COOKIES = os.environ.get("SECUREPAPER_SECURE_COOKIES") == "1"

ROLES = ("central_admin", "trustee", "setter", "centre_admin", "invigilator", "investigator")

PH = PasswordHasher(type=Type.ID)          # Argon2id
DUMMY_HASH = PH.hash("dummy-password-for-timing")


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def now() -> float:
    return time.time()


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def db():
    c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)  # autocommit
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def q(sql, args=()):
    with closing(db()) as c:
        return c.execute(sql, args).fetchall()


def q1(sql, args=()):
    with closing(db()) as c:
        return c.execute(sql, args).fetchone()


def ex(sql, args=()):
    with closing(db()) as c:
        return c.execute(sql, args).lastrowid


def verify_pw(hashed: str, pw: str) -> bool:
    try:
        return PH.verify(hashed, pw)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS centres(
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, city TEXT DEFAULT '',
  key_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', last_heartbeat REAL,
  created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, role TEXT NOT NULL,
  centre_id INTEGER REFERENCES centres(id), totp_secret TEXT NOT NULL, sign_key TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, failed_count INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0, last_totp_counter INTEGER NOT NULL DEFAULT -1,
  created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS papers(
  id INTEGER PRIMARY KEY, setter_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL,
  subject TEXT NOT NULL, content TEXT NOT NULL, release_at REAL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(
  id INTEGER PRIMARY KEY, paper_id INTEGER NOT NULL REFERENCES papers(id),
  trustee_id INTEGER NOT NULL REFERENCES users(id), message TEXT NOT NULL, signature TEXT NOT NULL,
  created_at REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS releases(
  id INTEGER PRIMARY KEY, paper_id INTEGER NOT NULL REFERENCES papers(id),
  centre_id INTEGER NOT NULL REFERENCES centres(id), user_id INTEGER NOT NULL REFERENCES users(id),
  released_at REAL NOT NULL, fingerprint TEXT NOT NULL, UNIQUE(paper_id, centre_id));
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, event TEXT NOT NULL, actor TEXT, role TEXT, ip TEXT,
  outcome TEXT NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS investigations(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '', paper_id INTEGER,
  centre_id INTEGER, status TEXT NOT NULL DEFAULT 'open', notes TEXT DEFAULT '',
  opened_by TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS backups(
  id INTEGER PRIMARY KEY, filename TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  created_by TEXT NOT NULL, created_at REAL NOT NULL, last_verified REAL, verified_ok INTEGER);
"""


# --------------------------------------------------------------------------
# Audit log (hash-chained, tamper-evident, always committed immediately)
# --------------------------------------------------------------------------
_audit_lock = threading.Lock()


def _audit_hash(prev, ts, event, actor, role, ip, outcome, detail):
    return sha256("|".join([prev, repr(ts), event, actor or "", role or "", ip or "", outcome, detail]))


def audit(event, request: Request = None, user: dict = None, actor: str = None,
          outcome: str = "ok", **detail):
    ip = request.client.host if request is not None and request.client else ""
    actor = actor or (user["username"] if user else None)
    role = user["role"] if user else None
    detail_s = json.dumps(detail, sort_keys=True, default=str)
    with _audit_lock, closing(db()) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "0" * 64
        ts = now()
        h = _audit_hash(prev, ts, event, actor, role, ip, outcome, detail_s)
        c.execute("INSERT INTO audit_log(ts,event,actor,role,ip,outcome,detail,prev_hash,hash) "
                  "VALUES (?,?,?,?,?,?,?,?,?)", (ts, event, actor, role, ip, outcome, detail_s, prev, h))
        c.execute("COMMIT")


# --------------------------------------------------------------------------
# Sessions (server side, in memory) and MFA
# --------------------------------------------------------------------------
SESSIONS: dict = {}   # sha256(token) -> {user_id, created, last}   (only exist AFTER mfa)
PENDING: dict = {}    # sha256(token) -> {user_id, created, attempts} (password ok, MFA not yet)


def new_session(user_id: int) -> str:
    tok = secrets.token_urlsafe(32)
    SESSIONS[sha256(tok)] = {"user_id": user_id, "created": now(), "last": now()}
    return tok


def totp_match(secret: str, code: str, last_counter: int):
    """Return the matching TOTP time-step counter (window +-1) or None. Blocks replay."""
    if not (code.isdigit() and len(code) == 6):
        return None
    totp = pyotp.TOTP(secret)
    t = now()
    for off in (-1, 0, 1):
        ts = t + 30 * off
        if hmac.compare_digest(totp.at(ts), code):
            counter = int(ts // 30)
            return counter if counter > last_counter else None
    return None


def register_failure(u) -> bool:
    n = u["failed_count"] + 1
    locked = now() + LOCK_SECONDS if n >= MAX_FAILS else 0
    ex("UPDATE users SET failed_count=?, locked_until=? WHERE id=?", (0 if locked else n, locked, u["id"]))
    return bool(locked)


def current_user(request: Request) -> dict:
    auth = request.headers.get("authorization", "")
    via_cookie = False
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    else:
        token = request.cookies.get("sid", "")
        via_cookie = True
    s = SESSIONS.get(sha256(token)) if token else None
    if not s:
        raise HTTPException(401, "Not authenticated (password and MFA required)")
    t = now()
    if t - s["last"] > SESSION_IDLE or t - s["created"] > SESSION_ABS:
        SESSIONS.pop(sha256(token), None)
        raise HTTPException(401, "Session expired")
    if via_cookie and request.method not in ("GET", "HEAD", "OPTIONS") \
            and request.headers.get("x-requested-with") != "securepaper":
        raise HTTPException(403, "Missing CSRF header")
    u = q1("SELECT * FROM users WHERE id=?", (s["user_id"],))
    if not u or not u["active"]:
        SESSIONS.pop(sha256(token), None)
        raise HTTPException(401, "Account disabled")
    s["last"] = t
    d = dict(u)
    d["_token"] = token
    return d


def require(*roles):
    def dep(request: Request, user: dict = Depends(current_user)):
        if user["role"] not in roles:
            audit("access_denied", request, user, outcome="denied",
                  path=request.url.path, method=request.method, needed=list(roles))
            raise HTTPException(403, f"Role '{user['role']}' is not allowed to do this")
        return user
    return dep


# --------------------------------------------------------------------------
# Threshold approvals (signed, counted on every release)
# --------------------------------------------------------------------------
def approval_message(paper) -> str:
    # Bound to the paper's content hash and release time: changing either voids approvals.
    return f"RELEASE|paper={paper['id']}|sha={sha256(paper['content'])}|release_at={int(paper['release_at'] or 0)}"


def sign(key_hex: str, msg: str) -> str:
    return hmac.new(bytes.fromhex(key_hex), msg.encode(), hashlib.sha256).hexdigest()


def valid_approvals(paper) -> list:
    msg = approval_message(paper)
    rows = q("""SELECT a.*, u.sign_key, u.role, u.active, u.username FROM approvals a
                JOIN users u ON u.id=a.trustee_id WHERE a.paper_id=? AND a.revoked=0""", (paper["id"],))
    seen, out = set(), []
    for r in rows:
        if r["role"] != "trustee" or not r["active"]:
            continue
        if now() - r["created_at"] > APPROVAL_TTL or r["message"] != msg:
            continue
        if not hmac.compare_digest(r["signature"], sign(r["sign_key"], msg)):
            continue
        if r["trustee_id"] in seen:
            continue
        seen.add(r["trustee_id"])
        out.append(r)
    return out


def server_secret() -> str:
    return q1("SELECT v FROM meta WHERE k='server_secret'")["v"]


def fingerprint(paper_id: int, centre_id: int) -> str:
    return hmac.new(bytes.fromhex(server_secret()), f"{paper_id}:{centre_id}".encode(),
                    hashlib.sha256).hexdigest()[:20]


# --------------------------------------------------------------------------
# Database init + demo seed
# --------------------------------------------------------------------------
def create_user(username, role, password=None, centre_id=None):
    password = password or ("Pw-" + secrets.token_urlsafe(12))
    secret = pyotp.random_base32()
    uid = ex("INSERT INTO users(username,pw_hash,role,centre_id,totp_secret,sign_key,created_at) "
             "VALUES (?,?,?,?,?,?,?)",
             (username, PH.hash(password), role, centre_id, secret, secrets.token_hex(32), now()))
    return uid, password, secret


def create_centre(code, name, city, last_hb=None):
    key = "ck_" + secrets.token_urlsafe(18)
    cid = ex("INSERT INTO centres(code,name,city,key_hash,last_heartbeat,created_at) VALUES (?,?,?,?,?,?)",
             (code, name, city, PH.hash(key), last_hb, now()))
    return cid, key


DEMO: dict = {}


def init_db():
    with closing(db()) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
    if not q1("SELECT 1 FROM meta WHERE k='server_secret'"):
        ex("INSERT INTO meta(k,v) VALUES('server_secret', ?)", (secrets.token_hex(32),))
    if q1("SELECT 1 FROM users LIMIT 1"):
        return
    creds = {"users": {}, "centres": {}}
    centres = {}
    for code, name, city, hb in [("BLR-01", "Bengaluru North Centre", "Bengaluru", now()),
                                 ("DEL-01", "Delhi Central Centre", "Delhi", now()),
                                 ("MUM-01", "Mumbai West Centre", "Mumbai", now() - 3600)]:
        cid, key = create_centre(code, name, city, hb)
        centres[code] = cid
        creds["centres"][code] = {"id": cid, "centre_key": key}

    def add(username, role, centre=None):
        uid, pw, sec = create_user(username, role, centre_id=centres.get(centre) if centre else None)
        creds["users"][username] = {"id": uid, "role": role, "password": pw, "totp_secret": sec}
        return uid

    add("admin", "central_admin")
    for i in range(1, 6):
        add(f"trustee{i}", "trustee")
    s1, s2 = add("setter1", "setter"), add("setter2", "setter")
    add("ca_blr", "centre_admin", "BLR-01")
    add("ca_del", "centre_admin", "DEL-01")
    add("ca_mum", "centre_admin", "MUM-01")
    add("invig1", "invigilator", "BLR-01")
    add("investigator1", "investigator")
    ex("INSERT INTO papers(setter_id,title,subject,content,release_at,created_at) VALUES (?,?,?,?,?,?)",
       (s1, "Mathematics - Paper 1", "Mathematics",
        "Q1. Prove that the square root of 2 is irrational.\nQ2. Evaluate the integral of x*e^x dx.", now() + 7200, now()))
    ex("INSERT INTO papers(setter_id,title,subject,content,release_at,created_at) VALUES (?,?,?,?,?,?)",
       (s2, "Physics - Paper 1", "Physics",
        "Q1. Derive the escape velocity from Earth.\nQ2. State and explain Gauss's law.", now() - 60, now()))
    CREDS_FILE.write_text(json.dumps(creds, indent=2))
    try:
        os.chmod(CREDS_FILE, 0o600)
    except OSError:
        pass
    DEMO.update(creds)
    print("\n=== Demo data created. Credentials saved to", CREDS_FILE, "===")
    for n, v in creds["users"].items():
        print(f"  {n:14s} role={v['role']:13s} password={v['password']}")
    print("  (TOTP codes:  python app.py code <username>  -- or add the secret to an authenticator app)\n")


if not (len(sys.argv) > 1 and sys.argv[1] == "reset"):
    init_db()

# --------------------------------------------------------------------------
# App + security headers
# --------------------------------------------------------------------------
app = FastAPI(title="SecurePaper", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'")
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class MfaIn(BaseModel):
    mfa_token: str = Field(min_length=10, max_length=200)
    code: str = Field(min_length=6, max_length=8)


class CentreIn(BaseModel):
    code: str = Field(min_length=2, max_length=20)
    name: str = Field(min_length=2, max_length=100)
    city: str = Field(default="", max_length=60)


class StatusIn(BaseModel):
    status: str


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    role: str
    centre_id: Optional[int] = None
    password: Optional[str] = Field(default=None, min_length=12, max_length=256)


class PaperIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    subject: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=100000)


class ScheduleIn(BaseModel):
    release_at: float


class ApproveIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class ReleaseIn(BaseModel):
    centre_id: int
    centre_key: str = Field(min_length=1, max_length=200)


class InvIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=5000)
    paper_id: Optional[int] = None
    centre_id: Optional[int] = None


class InvStatusIn(BaseModel):
    status: str
    note: str = Field(default="", max_length=2000)


# --------------------------------------------------------------------------
# Auth endpoints
# --------------------------------------------------------------------------
@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    """Step 1 of 2: password. Returns a short-lived mfa_token, NOT a session."""
    u = q1("SELECT * FROM users WHERE username=?", (body.username,))
    if u is None:
        verify_pw(DUMMY_HASH, body.password)  # equalise timing
        audit("login_failed", request, actor=body.username[:64], outcome="fail", reason="unknown_user")
        raise HTTPException(401, "Invalid credentials")
    if not u["active"] or u["locked_until"] > now():
        audit("login_failed", request, actor=u["username"], outcome="fail",
              reason="disabled" if not u["active"] else "locked")
        raise HTTPException(401, "Invalid credentials")
    if not verify_pw(u["pw_hash"], body.password):
        locked = register_failure(u)
        audit("login_failed", request, actor=u["username"], outcome="fail",
              reason="bad_password", account_locked=locked)
        raise HTTPException(401, "Invalid credentials")
    if PH.check_needs_rehash(u["pw_hash"]):
        ex("UPDATE users SET pw_hash=? WHERE id=?", (PH.hash(body.password), u["id"]))
    tok = secrets.token_urlsafe(32)
    PENDING[sha256(tok)] = {"user_id": u["id"], "created": now(), "attempts": 0}
    audit("login_password_ok", request, actor=u["username"], note="awaiting_mfa")
    return {"mfa_required": True, "mfa_token": tok, "expires_in": PENDING_TTL}


@app.post("/api/auth/mfa")
def mfa(body: MfaIn, request: Request, response: Response):
    """Step 2 of 2: TOTP code. Only now is a session issued."""
    key = sha256(body.mfa_token)
    p = PENDING.get(key)
    if not p or now() - p["created"] > PENDING_TTL:
        PENDING.pop(key, None)
        audit("mfa_failed", request, actor="unknown", outcome="fail", reason="bad_or_expired_mfa_token")
        raise HTTPException(401, "MFA session expired - log in again")
    u = q1("SELECT * FROM users WHERE id=?", (p["user_id"],))
    p["attempts"] += 1
    counter = totp_match(u["totp_secret"], body.code.strip(), u["last_totp_counter"]) if u["active"] else None
    if counter is None:
        locked = register_failure(u)
        if p["attempts"] >= 5 or locked:
            PENDING.pop(key, None)
        audit("mfa_failed", request, actor=u["username"], outcome="fail", account_locked=locked)
        raise HTTPException(401, "Invalid MFA code")
    PENDING.pop(key, None)
    ex("UPDATE users SET last_totp_counter=?, failed_count=0, locked_until=0 WHERE id=?", (counter, u["id"]))
    tok = new_session(u["id"])
    audit("login_success", request, actor=u["username"], mfa=True, role=u["role"])
    response.set_cookie("sid", tok, httponly=True, samesite="strict", secure=SECURE_COOKIES, path="/")
    return {"access_token": tok, "token_type": "bearer", "user": _me(u)}


def _me(u):
    centre = q1("SELECT code FROM centres WHERE id=?", (u["centre_id"],)) if u["centre_id"] else None
    return {"id": u["id"], "username": u["username"], "role": u["role"], "centre_id": u["centre_id"],
            "centre_code": centre["code"] if centre else None}


@app.get("/api/auth/me")
def me(user: dict = Depends(current_user)):
    return _me(user)


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, user: dict = Depends(current_user)):
    SESSIONS.pop(sha256(user["_token"]), None)
    audit("logout", request, user)
    response.delete_cookie("sid", path="/")
    return {"ok": True}


# --------------------------------------------------------------------------
# Overview / centres
# --------------------------------------------------------------------------
def centre_state(c) -> str:
    if c["status"] == "suspended":
        return "suspended"
    hb = c["last_heartbeat"]
    return "online" if hb and now() - hb < HEARTBEAT_FRESH else "offline"


def next_release():
    active = [r["id"] for r in q("SELECT id FROM centres WHERE status='active'")]
    for p in q("SELECT * FROM papers WHERE release_at IS NOT NULL ORDER BY release_at"):
        done = {r["centre_id"] for r in q("SELECT centre_id FROM releases WHERE paper_id=?", (p["id"],))}
        if any(cid not in done for cid in active):
            return p, done
    return None, set()


@app.get("/api/overview")
def overview(user: dict = Depends(require("central_admin", "trustee", "investigator"))):
    paper, done = next_release()
    centres = []
    for c in q("SELECT * FROM centres ORDER BY code"):
        centres.append({"id": c["id"], "code": c["code"], "name": c["name"], "city": c["city"],
                        "state": centre_state(c), "last_heartbeat": c["last_heartbeat"],
                        "released": c["id"] in done if paper else None})
    nr = None
    if paper:
        nr = {"paper_id": paper["id"], "title": paper["title"], "subject": paper["subject"],
              "release_at": paper["release_at"], "seconds_remaining": paper["release_at"] - now(),
              "approvals": len(valid_approvals(paper)), "threshold": THRESHOLD}
    counts = {s: sum(1 for c in centres if c["state"] == s) for s in ("online", "offline", "suspended")}
    return {"centres": centres, "counts": counts, "next_release": nr,
            "open_investigations": q1("SELECT COUNT(*) n FROM investigations WHERE status!='closed'")["n"],
            "papers": q1("SELECT COUNT(*) n FROM papers")["n"]}


@app.get("/api/centres")
def list_centres(user: dict = Depends(require("central_admin", "trustee", "investigator", "centre_admin"))):
    rows = q("SELECT * FROM centres ORDER BY code")
    if user["role"] == "centre_admin":
        rows = [r for r in rows if r["id"] == user["centre_id"]]
    return [{"id": c["id"], "code": c["code"], "name": c["name"], "city": c["city"], "status": c["status"],
             "state": centre_state(c), "last_heartbeat": c["last_heartbeat"]} for c in rows]


@app.post("/api/centres")
def add_centre(body: CentreIn, request: Request, user: dict = Depends(require("central_admin"))):
    if q1("SELECT 1 FROM centres WHERE code=?", (body.code,)):
        raise HTTPException(409, "Centre code already exists")
    cid, key = create_centre(body.code, body.name, body.city)
    audit("centre_created", request, user, centre=body.code)
    return {"id": cid, "code": body.code, "centre_key": key,
            "note": "Store this centre key now - it is shown only once."}


@app.post("/api/centres/{centre_id}/status")
def set_centre_status(centre_id: int, body: StatusIn, request: Request,
                      user: dict = Depends(require("central_admin"))):
    if body.status not in ("active", "suspended"):
        raise HTTPException(422, "status must be 'active' or 'suspended'")
    c = q1("SELECT * FROM centres WHERE id=?", (centre_id,))
    if not c:
        raise HTTPException(404, "Centre not found")
    ex("UPDATE centres SET status=? WHERE id=?", (body.status, centre_id))
    audit("centre_status_changed", request, user, centre=c["code"], status=body.status)
    return {"ok": True}


@app.post("/api/centres/{centre_id}/heartbeat")
def heartbeat(centre_id: int, request: Request):
    """Called by a centre terminal; authenticated with the centre key."""
    c = q1("SELECT * FROM centres WHERE id=?", (centre_id,))
    key = request.headers.get("x-centre-key", "")
    if not c or not verify_pw(c["key_hash"], key):
        audit("centre_auth_failed", request, actor=f"centre:{centre_id}", outcome="fail", where="heartbeat")
        raise HTTPException(401, "Invalid centre credentials")
    ex("UPDATE centres SET last_heartbeat=? WHERE id=?", (now(), centre_id))
    return {"ok": True}


# --------------------------------------------------------------------------
# Users / papers
# --------------------------------------------------------------------------
@app.get("/api/users")
def list_users(role: Optional[str] = None, user: dict = Depends(require("central_admin"))):
    rows = q("""SELECT u.id,u.username,u.role,u.active,u.centre_id,c.code centre_code,u.locked_until
                FROM users u LEFT JOIN centres c ON c.id=u.centre_id ORDER BY u.role,u.username""")
    return [dict(r) for r in rows if not role or r["role"] == role]


@app.post("/api/users")
def add_user(body: UserIn, request: Request, user: dict = Depends(require("central_admin"))):
    if body.role not in ROLES:
        raise HTTPException(422, f"role must be one of {list(ROLES)}")
    if body.role in ("centre_admin", "invigilator") and not (
            body.centre_id and q1("SELECT 1 FROM centres WHERE id=?", (body.centre_id,))):
        raise HTTPException(422, "A valid centre_id is required for this role")
    if q1("SELECT 1 FROM users WHERE username=?", (body.username,)):
        raise HTTPException(409, "Username already exists")
    uid, pw, secret = create_user(body.username, body.role, body.password,
                                  body.centre_id if body.role in ("centre_admin", "invigilator") else None)
    audit("user_created", request, user, new_user=body.username, new_role=body.role)
    return {"id": uid, "username": body.username, "role": body.role, "password": pw,
            "totp_secret": secret,
            "totp_uri": pyotp.TOTP(secret).provisioning_uri(name=body.username, issuer_name="SecurePaper"),
            "note": "Shown once. Give these to the user over a secure channel."}


def paper_row(p, with_approvals=False):
    setter = q1("SELECT username FROM users WHERE id=?", (p["setter_id"],))
    d = {"id": p["id"], "title": p["title"], "subject": p["subject"], "setter": setter["username"],
         "release_at": p["release_at"], "created_at": p["created_at"]}
    if with_approvals:
        d["approvals"] = len(valid_approvals(p))
    return d


@app.get("/api/papers")
def list_papers(user: dict = Depends(require("setter", "central_admin", "trustee"))):
    """Setters only ever receive their own papers. Others get metadata, never content."""
    if user["role"] == "setter":
        rows = q("SELECT * FROM papers WHERE setter_id=? ORDER BY id", (user["id"],))
    else:
        rows = q("SELECT * FROM papers ORDER BY id")
    return [paper_row(p, user["role"] != "setter") for p in rows]


@app.post("/api/papers")
def add_paper(body: PaperIn, request: Request, user: dict = Depends(require("setter"))):
    pid = ex("INSERT INTO papers(setter_id,title,subject,content,created_at) VALUES (?,?,?,?,?)",
             (user["id"], body.title, body.subject, body.content, now()))
    audit("paper_created", request, user, paper_id=pid)
    return {"id": pid}


@app.get("/api/papers/{paper_id}")
def get_paper(paper_id: int, request: Request, user: dict = Depends(require("setter"))):
    p = q1("SELECT * FROM papers WHERE id=?", (paper_id,))
    if not p or p["setter_id"] != user["id"]:
        if p:
            audit("access_denied", request, user, outcome="denied", paper_id=paper_id, reason="not_owner")
        raise HTTPException(404, "Paper not found")
    audit("paper_viewed", request, user, paper_id=paper_id)
    return {**paper_row(p), "content": p["content"]}


@app.post("/api/papers/{paper_id}/schedule")
def schedule_paper(paper_id: int, body: ScheduleIn, request: Request,
                   user: dict = Depends(require("central_admin"))):
    p = q1("SELECT * FROM papers WHERE id=?", (paper_id,))
    if not p:
        raise HTTPException(404, "Paper not found")
    ex("UPDATE papers SET release_at=? WHERE id=?", (body.release_at, paper_id))
    audit("paper_scheduled", request, user, paper_id=paper_id, release_at=body.release_at,
          note="existing approvals are void after a reschedule")
    return {"ok": True}


# --------------------------------------------------------------------------
# Release control
# --------------------------------------------------------------------------
@app.get("/api/release/papers")
def release_papers(user: dict = Depends(require("central_admin", "trustee", "centre_admin"))):
    return [{"id": p["id"], "title": p["title"], "subject": p["subject"], "release_at": p["release_at"]}
            for p in q("SELECT * FROM papers WHERE release_at IS NOT NULL ORDER BY release_at")]


@app.get("/api/release/{paper_id}/status")
def release_status(paper_id: int, user: dict = Depends(require("central_admin", "trustee", "centre_admin"))):
    p = q1("SELECT * FROM papers WHERE id=?", (paper_id,))
    if not p:
        raise HTTPException(404, "Paper not found")
    va = valid_approvals(p)
    done = {r["centre_id"] for r in q("SELECT centre_id FROM releases WHERE paper_id=?", (paper_id,))}
    centres = [{"id": c["id"], "code": c["code"], "name": c["name"], "status": c["status"],
                "released": c["id"] in done} for c in q("SELECT * FROM centres ORDER BY code")
               if user["role"] != "centre_admin" or c["id"] == user["centre_id"]]
    mine = any(a["trustee_id"] == user["id"] for a in va)
    return {"paper": {"id": p["id"], "title": p["title"], "subject": p["subject"], "release_at": p["release_at"]},
            "threshold": THRESHOLD, "valid_approvals": len(va), "i_approved": mine,
            "approvals": [{"trustee": a["username"], "at": a["created_at"]} for a in va],
            "time_reached": bool(p["release_at"] and p["release_at"] <= now()),
            "seconds_remaining": (p["release_at"] - now()) if p["release_at"] else None,
            "centres": centres}


@app.post("/api/release/{paper_id}/approve")
def approve(paper_id: int, body: ApproveIn, request: Request, user: dict = Depends(require("trustee"))):
    p = q1("SELECT * FROM papers WHERE id=?", (paper_id,))
    if not p:
        raise HTTPException(404, "Paper not found")
    if not p["release_at"]:
        raise HTTPException(409, "Paper has no release time yet")
    if not verify_pw(user["pw_hash"], body.password):   # step-up: re-confirm identity
        audit("approval_failed", request, user, outcome="fail", paper_id=paper_id, reason="bad_password")
        raise HTTPException(403, "Password confirmation failed")
    if any(a["trustee_id"] == user["id"] for a in valid_approvals(p)):
        raise HTTPException(409, "You have already approved this release")
    msg = approval_message(p)
    ex("INSERT INTO approvals(paper_id,trustee_id,message,signature,created_at) VALUES (?,?,?,?,?)",
       (paper_id, user["id"], msg, sign(user["sign_key"], msg), now()))
    n = len(valid_approvals(p))
    audit("release_approved", request, user, paper_id=paper_id, valid_approvals=n, threshold=THRESHOLD)
    return {"ok": True, "valid_approvals": n, "threshold": THRESHOLD}


@app.post("/api/release/{paper_id}/execute")
def execute_release(paper_id: int, body: ReleaseIn, request: Request,
                    user: dict = Depends(require("central_admin", "centre_admin"))):
    """Release a paper to ONE centre. Checks, in order: role (dependency), centre scope,
    centre credentials, release time, threshold approvals (re-counted & re-verified now)."""
    def deny(reason, code=403, **extra):
        audit("release_denied", request, user, outcome="denied", paper_id=paper_id,
              centre_id=body.centre_id, reason=reason, **extra)
        raise HTTPException(code, f"Release denied: {reason}")

    p = q1("SELECT * FROM papers WHERE id=?", (paper_id,))
    c = q1("SELECT * FROM centres WHERE id=?", (body.centre_id,))
    if not p or not c:
        raise HTTPException(404, "Paper or centre not found")
    if user["role"] == "centre_admin" and user["centre_id"] != c["id"]:
        deny("centre_admin may only release to their own centre")
    if c["status"] != "active":
        deny("centre is suspended")
    if not verify_pw(c["key_hash"], body.centre_key):
        audit("centre_auth_failed", request, user, outcome="fail", where="release", centre=c["code"])
        deny("centre credentials invalid")
    if not p["release_at"] or p["release_at"] > now():
        deny("release time not reached", 409)
    n = len(valid_approvals(p))
    if n < THRESHOLD:
        deny(f"only {n} of {THRESHOLD} valid trustee approvals", valid_approvals=n)
    fp = fingerprint(p["id"], c["id"])
    try:
        ex("INSERT INTO releases(paper_id,centre_id,user_id,released_at,fingerprint) VALUES (?,?,?,?,?)",
           (p["id"], c["id"], user["id"], now(), fp))
    except sqlite3.IntegrityError:
        deny("already released to this centre", 409)
    audit("release_executed", request, user, paper_id=p["id"], centre=c["code"], fingerprint=fp,
          valid_approvals=n)
    return {"paper": p["title"], "centre": c["code"], "fingerprint": fp,
            "content": f"{p['content']}\n\n-- {c['code']} / ref {fp} --"}


@app.get("/api/releases")
def list_releases(user: dict = Depends(require("central_admin", "trustee", "investigator"))):
    rows = q("""SELECT r.id, p.title paper, c.code centre, u.username released_by, r.released_at, r.fingerprint
                FROM releases r JOIN papers p ON p.id=r.paper_id JOIN centres c ON c.id=r.centre_id
                JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT 100""")
    return [dict(r) for r in rows]


# --------------------------------------------------------------------------
# Audit log
# --------------------------------------------------------------------------
@app.get("/api/audit")
def get_audit(limit: int = 100, event: str = "",
              user: dict = Depends(require("central_admin", "trustee", "investigator"))):
    limit = max(1, min(limit, 500))
    rows = q("SELECT id,ts,event,actor,role,ip,outcome,detail FROM audit_log WHERE event LIKE ? "
             "ORDER BY id DESC LIMIT ?", (f"%{event}%", limit))
    return [dict(r) for r in rows]


@app.get("/api/audit/verify")
def verify_audit(request: Request, user: dict = Depends(require("central_admin", "investigator"))):
    prev, count = "0" * 64, 0
    for r in q("SELECT * FROM audit_log ORDER BY id"):
        h = _audit_hash(prev, r["ts"], r["event"], r["actor"], r["role"], r["ip"], r["outcome"], r["detail"])
        if r["prev_hash"] != prev or r["hash"] != h:
            audit("audit_chain_broken", request, user, outcome="fail", at_id=r["id"])
            return {"ok": False, "entries": count, "broken_at": r["id"]}
        prev, count = r["hash"], count + 1
    return {"ok": True, "entries": count, "broken_at": None}


# --------------------------------------------------------------------------
# Leak investigations
# --------------------------------------------------------------------------
@app.get("/api/investigations/trace")
def trace(fingerprint: str, request: Request, user: dict = Depends(require("investigator", "central_admin"))):
    fp = fingerprint.strip().lower()
    if len(fp) < 8:
        raise HTTPException(422, "Provide at least 8 characters of the fingerprint")
    r = q1("""SELECT r.fingerprint, r.released_at, p.title paper, c.code centre, c.name centre_name,
              u.username released_by FROM releases r JOIN papers p ON p.id=r.paper_id
              JOIN centres c ON c.id=r.centre_id JOIN users u ON u.id=r.user_id
              WHERE r.fingerprint LIKE ?""", (fp + "%",))
    audit("leak_trace", request, user, query=fp, found=bool(r))
    if not r:
        raise HTTPException(404, "No release matches that fingerprint")
    return dict(r)


@app.get("/api/investigations")
def list_investigations(user: dict = Depends(require("investigator", "central_admin"))):
    return [dict(r) for r in q("SELECT * FROM investigations ORDER BY id DESC")]


@app.post("/api/investigations")
def open_investigation(body: InvIn, request: Request, user: dict = Depends(require("investigator", "central_admin"))):
    iid = ex("INSERT INTO investigations(title,description,paper_id,centre_id,opened_by,created_at,updated_at) "
             "VALUES (?,?,?,?,?,?,?)",
             (body.title, body.description, body.paper_id, body.centre_id, user["username"], now(), now()))
    audit("investigation_opened", request, user, investigation_id=iid)
    return {"id": iid}


@app.post("/api/investigations/{inv_id}/status")
def update_investigation(inv_id: int, body: InvStatusIn, request: Request,
                         user: dict = Depends(require("investigator", "central_admin"))):
    if body.status not in ("open", "investigating", "closed"):
        raise HTTPException(422, "status must be open, investigating or closed")
    i = q1("SELECT * FROM investigations WHERE id=?", (inv_id,))
    if not i:
        raise HTTPException(404, "Investigation not found")
    notes = (i["notes"] + "\n" if i["notes"] else "") + (f"[{user['username']}] {body.note}" if body.note else "")
    ex("UPDATE investigations SET status=?, notes=?, updated_at=? WHERE id=?", (body.status, notes, now(), inv_id))
    audit("investigation_updated", request, user, investigation_id=inv_id, status=body.status)
    return {"ok": True}


# --------------------------------------------------------------------------
# Backups
# --------------------------------------------------------------------------
def _file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@app.get("/api/backups")
def list_backups(user: dict = Depends(require("central_admin"))):
    return [dict(r) for r in q("SELECT * FROM backups ORDER BY id DESC")]


@app.post("/api/backups")
def make_backup(request: Request, user: dict = Depends(require("central_admin"))):
    name = time.strftime("securepaper-%Y%m%d-%H%M%S-") + secrets.token_hex(2) + ".db"
    path = BACKUP_DIR / name
    with closing(db()) as src, closing(sqlite3.connect(path)) as dst:
        src.backup(dst)           # consistent online snapshot
    sha, size = _file_sha(path), path.stat().st_size
    bid = ex("INSERT INTO backups(filename,sha256,size,created_by,created_at) VALUES (?,?,?,?,?)",
             (name, sha, size, user["username"], now()))
    audit("backup_created", request, user, file=name, sha256=sha)
    return {"id": bid, "filename": name, "sha256": sha, "size": size}


@app.post("/api/backups/{backup_id}/verify")
def verify_backup(backup_id: int, request: Request, user: dict = Depends(require("central_admin"))):
    b = q1("SELECT * FROM backups WHERE id=?", (backup_id,))
    if not b:
        raise HTTPException(404, "Backup not found")
    path = BACKUP_DIR / b["filename"]
    ok, why = False, "file missing"
    if path.exists():
        if _file_sha(path) != b["sha256"]:
            why = "checksum mismatch"
        else:
            try:
                with closing(sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)) as c:
                    res = c.execute("PRAGMA integrity_check").fetchone()[0]
                ok, why = res == "ok", "ok" if res == "ok" else res
            except sqlite3.Error as e:
                why = str(e)
    ex("UPDATE backups SET last_verified=?, verified_ok=? WHERE id=?", (now(), int(ok), backup_id))
    audit("backup_verified", request, user, outcome="ok" if ok else "fail", file=b["filename"], result=why)
    return {"ok": ok, "result": why}


# --------------------------------------------------------------------------
# HTML pages (static shells; all data comes from /api/*)
# --------------------------------------------------------------------------
@app.get("/login", response_class=HTMLResponse)
def login_page():
    return render_login()


def _make_page(path):
    def handler():
        return render_page(path)
    return handler


for _path in PAGES:
    app.add_api_route(_path, _make_page(_path), methods=["GET"], response_class=HTMLResponse,
                      include_in_schema=False)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "run":
        import uvicorn
        host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8000"))
        print(f"\nSecurePaper dashboard: http://{host}:{port}/login\n")
        uvicorn.run(app, host=host, port=port)
    elif cmd == "code" and len(sys.argv) > 2:
        row = q1("SELECT totp_secret FROM users WHERE username=?", (sys.argv[2],))
        print(pyotp.TOTP(row["totp_secret"]).now() if row else "no such user")
    elif cmd == "reset":
        for f in [DB_PATH, DB_PATH + "-wal", DB_PATH + "-shm", str(CREDS_FILE)]:
            if os.path.exists(f):
                os.remove(f)
        print("Database and demo credentials removed. Start the app again to re-seed.")
    else:
        print(__doc__)
