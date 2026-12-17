import os, re, sqlite3, time, secrets, ipaddress, logging
from pathlib import Path
from typing import Literal
import httpx
from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, field_validator

APP_VERSION = os.getenv("APP_VERSION", "0.10.0-beta")
APP_CHANNEL = os.getenv("APP_CHANNEL", "beta")
BASE_DOMAIN = os.getenv("BASE_DOMAIN", "ntando.opik.net").strip(".").lower()
ADMIN_KEY = os.getenv("ADMIN_KEY", "")
MAX_PER_EMAIL = int(os.getenv("MAX_PER_EMAIL", "3"))
# Extra endings that all live inside the same DNS zone, e.g. name.mods.ntando.opik.net.
# "" (the plain ending) is always offered and stays the default.
SUFFIXES = [x.strip().lower() for x in os.getenv("SUFFIXES", "mods,zim,dev,app,ai,shop,store,studio,blog,portfolio,cloud,tech,games,music,art,bots,web,hub,live,tv,kids,pro,tools,farm,io,co,xyz,site,online,club,fun,space,life,world,zone,team,social,news,media,vip,gg,lol,one,link,page,wiki,design,agency,works,network,digital,systems,email,host,codes,fyi").split(",") if x.strip()]
# Extra base domains served alongside BASE_DOMAIN. Their DNS is managed through DNSHE.
EXTRA_DOMAINS = [d.strip().strip(".").lower() for d in os.getenv("EXTRA_DOMAINS", "ntando.bot.cd,ntando.bbroot.com").split(",") if d.strip()]
DOMAINS = [BASE_DOMAIN] + [d for d in EXTRA_DOMAINS if d != BASE_DOMAIN]
DNSHE_API_KEY = os.getenv("DNSHE_API_KEY", "")
DNSHE_API_SECRET = os.getenv("DNSHE_API_SECRET", "")
DNSHE = "https://api005.dnshe.com/index.php"
_DNSHE_IDS: dict = {}
CLAIMS_PER_IP_HOUR = int(os.getenv("CLAIMS_PER_IP_HOUR", "5"))
CF_API_TOKEN = os.getenv("CF_API_TOKEN", "")
CF_ZONE_ID = os.getenv("CF_ZONE_ID", "")
DYNU_API_KEY = os.getenv("DYNU_API_KEY", "")
DYNU_DOMAIN_ID = os.getenv("DYNU_DOMAIN_ID", "")
DYNU = "https://api.dynu.com/v2"
DATA_DIR = Path(os.getenv("DATA_DIR", "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB = DATA_DIR / "claims.db"

RESERVED = {
    "www", "mail", "smtp", "imap", "pop", "ftp", "ns", "ns1", "ns2", "api", "admin", "root",
    "login", "signin", "signup", "account", "accounts", "secure", "security", "support", "help",
    "billing", "pay", "payment", "payments", "bank", "paypal", "wallet", "verify", "update",
    "status", "docs", "blog", "cdn", "static", "assets", "dev", "test", "staging", "app",
    "dashboard", "console", "ntando", "opik", "localhost", "email", "webmail", "autoconfig",
}
RESERVED |= set(SUFFIXES)
NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,28}[a-z0-9])$")
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

def domain_of(key: str) -> str:
    """Claims on the primary domain are stored as `name[.ending]`; claims on an extra domain as the full hostname."""
    for d in DOMAINS[1:]:
        if key.endswith("." + d):
            return d
    return BASE_DOMAIN


def host_of(key: str) -> str:
    return key if domain_of(key) != BASE_DOMAIN else f"{key}.{BASE_DOMAIN}"


def rel_of(key: str) -> str:
    d = domain_of(key)
    return key.removesuffix("." + d) if d != BASE_DOMAIN else key


def norm(name: str) -> str:
    return name.strip().lower().rstrip(".").removesuffix("." + BASE_DOMAIN)


def make_key(label: str, suffix: str = "", domain: str = "") -> str:
    key = f"{label}.{suffix}" if suffix else label
    return f"{key}.{domain}" if domain and domain != BASE_DOMAIN else key


STATIC = Path(__file__).parent / "static"
log = logging.getLogger("ntando")
STARTED = time.time()
app = FastAPI(title="Ntando Subdomains", version=APP_VERSION, docs_url="/docs")


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    """Return a readable string instead of pydantic's raw error list."""
    errs = exc.errors()
    if not errs:
        return JSONResponse({"detail": "Invalid request."}, status_code=422)
    e = errs[0]
    field = str(e["loc"][-1]) if e.get("loc") else "request"
    msg = str(e.get("msg", "Invalid value")).removeprefix("Value error, ")
    if e.get("type") == "missing":
        msg = "this field is required"
    elif e.get("type") == "json_invalid":
        return JSONResponse({"detail": "Request body must be valid JSON."}, status_code=422)
    elif field == "email":
        msg = "enter a valid email address"
    return JSONResponse({"detail": f"{field}: {msg}"}, status_code=422)


@app.exception_handler(Exception)
async def db_down_handler(request: Request, exc: Exception):
    """A database outage should read as a temporary 503, not a raw 500."""
    try:
        from pymongo.errors import PyMongoError
        db_errors = (PyMongoError, sqlite3.Error)
    except Exception:
        db_errors = (sqlite3.Error,)
    log.exception("Unhandled error on %s", request.url.path)
    if isinstance(exc, db_errors):
        return JSONResponse({"detail": "The database is temporarily unavailable. Please try again in a minute."}, status_code=503)
    return JSONResponse({"detail": "Internal server error."}, status_code=500)


MONGODB_URI = os.getenv("MONGODB_URI", "")
FIELDS = ("name", "type", "target", "email", "ip", "created", "status", "cf_id", "manage_token")


class SqliteStore:
    def __init__(self):
        self.c = sqlite3.connect(DB, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.c.execute(
            """CREATE TABLE IF NOT EXISTS claims(
            name TEXT PRIMARY KEY, type TEXT NOT NULL, target TEXT NOT NULL,
            email TEXT NOT NULL, ip TEXT NOT NULL, created INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'active', cf_id TEXT, manage_token TEXT NOT NULL)"""
        )
        self.c.execute("CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, pw TEXT NOT NULL, created INTEGER NOT NULL)")
        self.c.execute("CREATE TABLE IF NOT EXISTS links(name TEXT PRIMARY KEY, email TEXT NOT NULL)")
        self.c.execute("CREATE TABLE IF NOT EXISTS txts(name TEXT NOT NULL, label TEXT NOT NULL, value TEXT NOT NULL, ref TEXT, PRIMARY KEY(name,label))")
        self.kind = "sqlite"

    def txt_list(self, name):
        return [dict(r) for r in self.c.execute("SELECT label,value,ref FROM txts WHERE name=? ORDER BY label", (name,))]

    def txt_set(self, name, label, value, ref):
        with self.c:
            self.c.execute("INSERT OR REPLACE INTO txts(name,label,value,ref) VALUES(?,?,?,?)", (name, label, value, ref))

    def txt_del(self, name, label=None):
        with self.c:
            if label is None:
                self.c.execute("DELETE FROM txts WHERE name=?", (name,))
            else:
                self.c.execute("DELETE FROM txts WHERE name=? AND label=?", (name, label))

    def user_get(self, email):
        r = self.c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        return dict(r) if r else None

    def user_add(self, email, pw):
        try:
            with self.c:
                self.c.execute("INSERT INTO users(email,pw,created) VALUES(?,?,?)", (email, pw, int(time.time())))
        except sqlite3.IntegrityError:
            return False
        return True

    def link_set(self, name, email):
        with self.c:
            self.c.execute("INSERT OR REPLACE INTO links(name,email) VALUES(?,?)", (name, email))

    def link_owner(self, name):
        r = self.c.execute("SELECT email FROM links WHERE name=?", (name,)).fetchone()
        return r[0] if r else None

    def links_for(self, email):
        return [r[0] for r in self.c.execute("SELECT name FROM links WHERE email=?", (email,))]

    def link_del(self, name):
        with self.c:
            self.c.execute("DELETE FROM links WHERE name=?", (name,))

    def user_set_pw(self, email, pw):
        with self.c:
            self.c.execute("UPDATE users SET pw=? WHERE email=?", (pw, email))

    def user_del(self, email):
        with self.c:
            self.c.execute("DELETE FROM users WHERE email=?", (email,))
            self.c.execute("DELETE FROM links WHERE email=?", (email,))

    def get(self, name):
        r = self.c.execute("SELECT * FROM claims WHERE name=?", (name,)).fetchone()
        return dict(r) if r else None

    def count_ip(self, ip, since):
        return self.c.execute("SELECT COUNT(*) FROM claims WHERE ip=? AND created>?", (ip, since)).fetchone()[0]

    def count_email(self, email):
        return self.c.execute("SELECT COUNT(*) FROM claims WHERE email=? AND status='active'", (email,)).fetchone()[0]

    def insert(self, d):
        try:
            with self.c:
                self.c.execute(
                    "INSERT INTO claims(name,type,target,email,ip,created,status,cf_id,manage_token) VALUES(?,?,?,?,?,?,?,?,?)",
                    tuple(d[k] for k in FIELDS))
        except sqlite3.IntegrityError:
            return False
        return True

    def delete(self, name):
        with self.c:
            self.c.execute("DELETE FROM claims WHERE name=?", (name,))

    def all(self):
        return [dict(r) for r in self.c.execute("SELECT * FROM claims ORDER BY created DESC")]

    def count(self):
        return self.c.execute("SELECT COUNT(*) FROM claims WHERE status='active'").fetchone()[0]

    def set_token(self, name, token):
        with self.c:
            self.c.execute("UPDATE claims SET manage_token=? WHERE name=?", (token, name))

    def update(self, name, **f):
        with self.c:
            self.c.execute("UPDATE claims SET type=?, target=?, cf_id=? WHERE name=?", (f["type"], f["target"], f["cf_id"], name))


class MongoStore:
    def __init__(self, uri):
        from pymongo import MongoClient, ASCENDING
        self.col = MongoClient(uri, serverSelectionTimeoutMS=8000)[os.getenv("MONGODB_DB", "ntando_subdomains")]["claims"]
        self.col.create_index([("name", ASCENDING)], unique=True)
        self.col.create_index("ip")
        self.col.create_index("email")
        self.kind = "mongodb"
        db_ = self.col.database
        self.users, self.links = db_["users"], db_["links"]
        self.users.create_index("email", unique=True)
        self.links.create_index("name", unique=True)
        self.links.create_index("email")
        self.txts = db_["txts"]
        self.txts.create_index([("name", ASCENDING), ("label", ASCENDING)], unique=True)

    def txt_list(self, name):
        return list(self.txts.find({"name": name}, {"_id": 0, "label": 1, "value": 1, "ref": 1}).sort("label", 1))

    def txt_set(self, name, label, value, ref):
        self.txts.update_one({"name": name, "label": label}, {"$set": {"value": value, "ref": ref}}, upsert=True)

    def txt_del(self, name, label=None):
        self.txts.delete_many({"name": name} if label is None else {"name": name, "label": label})

    def user_get(self, email):
        return self.users.find_one({"email": email}, {"_id": 0})

    def user_add(self, email, pw):
        from pymongo.errors import DuplicateKeyError
        try:
            self.users.insert_one({"email": email, "pw": pw, "created": int(time.time())})
        except DuplicateKeyError:
            return False
        return True

    def link_set(self, name, email):
        self.links.update_one({"name": name}, {"$set": {"email": email}}, upsert=True)

    def link_owner(self, name):
        r = self.links.find_one({"name": name})
        return r["email"] if r else None

    def links_for(self, email):
        return [r["name"] for r in self.links.find({"email": email})]

    def link_del(self, name):
        self.links.delete_one({"name": name})

    def user_set_pw(self, email, pw):
        self.users.update_one({"email": email}, {"$set": {"pw": pw}})

    def user_del(self, email):
        self.users.delete_one({"email": email})
        self.links.delete_many({"email": email})

    def get(self, name):
        return self.col.find_one({"name": name}, {"_id": 0})

    def count_ip(self, ip, since):
        return self.col.count_documents({"ip": ip, "created": {"$gt": since}})

    def count_email(self, email):
        return self.col.count_documents({"email": email, "status": "active"})

    def insert(self, d):
        from pymongo.errors import DuplicateKeyError
        try:
            self.col.insert_one(dict(d))
        except DuplicateKeyError:
            return False
        return True

    def delete(self, name):
        self.col.delete_one({"name": name})

    def all(self):
        return list(self.col.find({}, {"_id": 0}).sort("created", -1))

    def count(self):
        return self.col.count_documents({"status": "active"})

    def set_token(self, name, token):
        self.col.update_one({"name": name}, {"$set": {"manage_token": token}})

    def update(self, name, **f):
        self.col.update_one({"name": name}, {"$set": {"type": f["type"], "target": f["target"], "cf_id": f["cf_id"]}})


_store = None


def db():
    global _store
    if _store is None:
        _store = MongoStore(MONGODB_URI) if MONGODB_URI else SqliteStore()
    return _store


import base64, hashlib, hmac, json as _json

SECRET = (os.getenv("SECRET_KEY") or ADMIN_KEY or secrets.token_hex(32)).encode()
SESSION_DAYS = 30
_ATTEMPTS: dict = {}


def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    return salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()


def check_pw(pw: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32).hex()
        return hmac.compare_digest(calc, h)
    except Exception:
        return False


def make_session(email: str) -> str:
    payload = base64.urlsafe_b64encode(_json.dumps({"e": email, "x": int(time.time()) + SESSION_DAYS * 86400}).encode()).decode()
    return payload + "." + hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()


def current_user(req: Request, cookie: str = "session") -> str | None:
    tok = req.cookies.get(cookie, "")
    try:
        payload, sig = tok.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()):
            return None
        d = _json.loads(base64.urlsafe_b64decode(payload))
        return d["e"] if d["x"] > time.time() else None
    except Exception:
        return None


def throttle(kind: str, ip: str, limit: int, window: int):
    now = time.time()
    k = (kind, ip)
    _ATTEMPTS[k] = [t for t in _ATTEMPTS.get(k, []) if t > now - window]
    if len(_ATTEMPTS[k]) >= limit:
        raise HTTPException(429, "Too many attempts. Try again later.")
    _ATTEMPTS[k].append(now)


def set_session(resp: JSONResponse, req: Request, email: str):
    https = req.headers.get("x-forwarded-proto", req.url.scheme) == "https"
    resp.set_cookie("session", make_session(email), max_age=SESSION_DAYS * 86400, httponly=True, secure=https, samesite="lax", path="/")


ADMIN_USER = os.getenv("ADMIN_USER", "")
ADMIN_PASS = os.getenv("ADMIN_PASS", "")


class AdminLogin(BaseModel):
    username: str
    password: str


@app.post("/api/admin/login")
def admin_login(body: AdminLogin, req: Request):
    throttle("adminlogin", client_ip(req), 8, 900)
    ok = bool(ADMIN_USER and ADMIN_PASS) and secrets.compare_digest(body.username.encode(), ADMIN_USER.encode()) \
        and secrets.compare_digest(body.password.encode(), ADMIN_PASS.encode())
    if not ok:
        raise HTTPException(401, "Wrong username or password.")
    resp = JSONResponse({"ok": True})
    https = req.headers.get("x-forwarded-proto", req.url.scheme) == "https"
    resp.set_cookie("admin_session", make_session("__admin__"), max_age=7 * 86400, httponly=True, secure=https, samesite="strict", path="/")
    return resp


@app.post("/api/admin/logout")
def admin_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie("admin_session", path="/")
    return resp


@app.middleware("http")
async def admin_cookie_auth(request: Request, call_next):
    """A valid admin session cookie is treated like the admin key on /api/admin/* routes."""
    if request.url.path.startswith("/api/admin/") and ADMIN_KEY and current_user(request, "admin_session") == "__admin__":
        hdrs = [(k, v) for k, v in request.scope["headers"] if k != b"x-admin-key"]
        hdrs.append((b"x-admin-key", ADMIN_KEY.encode()))
        request.scope["headers"] = hdrs
    return await call_next(request)


class Auth(BaseModel):
    email: EmailStr
    password: str

    @field_validator("password")
    @classmethod
    def v_pw(cls, v):
        if len(v) < 8:
            raise ValueError("password must be at least 8 characters")
        if len(v) > 128:
            raise ValueError("password is too long")
        return v


@app.post("/api/signup", status_code=201)
def signup(body: Auth, req: Request):
    throttle("signup", client_ip(req), 5, 3600)
    email = body.email.lower()
    if not db().user_add(email, hash_pw(body.password)):
        raise HTTPException(409, "An account with this email already exists. Log in instead.")
    resp = JSONResponse({"email": email})
    set_session(resp, req, email)
    return resp


@app.post("/api/login")
def login(body: Auth, req: Request):
    throttle("login", client_ip(req), 10, 600)
    email = body.email.lower()
    u = db().user_get(email)
    if not u or not check_pw(body.password, u["pw"]):
        raise HTTPException(401, "Wrong email or password.")
    resp = JSONResponse({"email": email})
    set_session(resp, req, email)
    return resp


@app.post("/api/logout")
def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie("session", path="/")
    return resp


@app.get("/api/me")
def me(req: Request):
    email = current_user(req)
    if not email or not db().user_get(email):
        return {"email": None, "names": []}
    names = []
    for n in db().links_for(email):
        r = db().get(n)
        if r:
            names.append({"name": n, "hostname": host_of(n), "type": r["type"], "target": r["target"]})
    return {"email": email, "names": names}


@app.get("/api/me/export")
def export_mine(req: Request):
    """Everything the logged-in user owns, as JSON (no tokens)."""
    email = current_user(req)
    if not email or not db().user_get(email):
        raise HTTPException(401, "Log in first.")
    names = []
    for n in db().links_for(email):
        r = db().get(n)
        if r:
            names.append({"hostname": host_of(n), "type": r["type"], "target": r["target"], "status": r.get("status"),
                          "created": r.get("created"),
                          "txt": [{"hostname": (f"{t['label']}." if t["label"] else "") + host_of(n), "value": t["value"]}
                                  for t in db().txt_list(n)]})
    return JSONResponse({"email": email, "names": names},
                        headers={"Content-Disposition": 'attachment; filename="ntando-names.json"'})


class PwChange(BaseModel):
    current: str
    new: str

    @field_validator("new")
    @classmethod
    def v_new(cls, v):
        if not 8 <= len(v) <= 128:
            raise ValueError("password must be 8 to 128 characters")
        return v


@app.post("/api/me/password")
def change_password(body: PwChange, req: Request):
    email = current_user(req)
    u = db().user_get(email) if email else None
    if not u:
        raise HTTPException(401, "Log in first.")
    throttle("pwchange", client_ip(req), 10, 900)
    if not check_pw(body.current, u["pw"]):
        raise HTTPException(401, "Current password is wrong.")
    db().user_set_pw(email, hash_pw(body.new))
    return {"ok": True}


class PwOnly(BaseModel):
    password: str


@app.post("/api/me/delete")
def delete_account(body: PwOnly, req: Request):
    email = current_user(req)
    u = db().user_get(email) if email else None
    if not u:
        raise HTTPException(401, "Log in first.")
    throttle("accdel", client_ip(req), 10, 900)
    if not check_pw(body.password, u["pw"]):
        raise HTTPException(401, "Password is wrong.")
    db().user_del(email)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie("session", path="/")
    return resp


_WORDS_A = ["swift", "bright", "cosmic", "pixel", "turbo", "lunar", "neon", "rapid", "cool", "mighty", "lucky", "sunny", "crisp", "bold", "nimble", "zesty"]
_WORDS_B = ["fox", "panda", "rocket", "forge", "wave", "spark", "orbit", "bytes", "crew", "labs", "nest", "pulse", "craft", "lion", "comet", "hub"]


@app.get("/api/random")
def random_names(suffix: str = "", domain: str = ""):
    import random
    suffix = suffix.strip().strip(".").lower()
    domain = domain.strip().strip(".").lower()
    if (suffix and suffix not in SUFFIXES) or (domain and domain not in DOMAINS):
        return {"names": []}
    if domain == BASE_DOMAIN:
        domain = ""
    out = []
    for _ in range(40):
        n = f"{random.choice(_WORDS_A)}-{random.choice(_WORDS_B)}"
        if random.random() < .4:
            n += str(random.randint(2, 99))
        if not check_name(n) and not db().get(make_key(n, suffix, domain)) and n not in out:
            out.append(n)
        if len(out) == 5:
            break
    return {"names": out}


@app.get("/sitemap.xml", include_in_schema=False)
def sitemap(req: Request):
    base = f"{req.headers.get('x-forwarded-proto', req.url.scheme)}://{req.headers.get('host', req.url.netloc)}"
    urls = "".join(f"<url><loc>{base}{p}</loc></url>" for p in ("/", "/status", "/changelog"))
    return Response(f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>', media_type="application/xml")


class Link(BaseModel):
    name: str
    token: str


@app.post("/api/me/link")
def link_name(body: Link, req: Request):
    email = current_user(req)
    if not email:
        raise HTTPException(401, "Log in first.")
    name = norm(body.name)
    row = db().get(name)
    if not row or not secrets.compare_digest(row["manage_token"], body.token.strip()):
        raise HTTPException(404, "Not found or wrong token.")
    db().link_set(name, email)
    return {"linked": host_of(name)}


def can_manage(row, name, token, user):
    if token and secrets.compare_digest(row["manage_token"], token):
        return True
    return bool(user and db().link_owner(name) == user)


class Claim(BaseModel):
    name: str
    type: Literal["CNAME", "A", "AAAA"] = "CNAME"
    target: str
    email: EmailStr
    suffix: str = ""
    domain: str = ""

    @field_validator("domain")
    @classmethod
    def v_domain(cls, v):
        v = (v or "").strip().strip(".").lower()
        if v and v not in DOMAINS:
            raise ValueError("unknown domain")
        return "" if v == BASE_DOMAIN else v

    @field_validator("name")
    @classmethod
    def v_name(cls, v):
        return v.strip().lower()

    @field_validator("suffix")
    @classmethod
    def v_suffix(cls, v):
        v = (v or "").strip().strip(".").lower()
        if v and v not in SUFFIXES:
            raise ValueError("unknown ending")
        return v

    @field_validator("target")
    @classmethod
    def v_target(cls, v):
        return v.strip().lower().rstrip(".")


def check_name(name: str) -> str | None:
    if not NAME_RE.match(name) or "--" in name:
        return "Use 3-30 letters, numbers or single hyphens; no leading/trailing hyphen."
    if name in RESERVED:
        return "That name is reserved."
    return None


BLOCKED_TARGETS = [x.strip().lower() for x in os.getenv("BLOCKED_TARGETS", "bit.ly,tinyurl.com,t.co,goo.gl,is.gd,cutt.ly").split(",") if x.strip()]


def check_target(t: str, target: str) -> str | None:
    if any(target == b or target.endswith("." + b) for b in BLOCKED_TARGETS):
        return "That target is not allowed."
    if t == "AAAA":
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return "AAAA record target must be an IPv6 address."
        if ip.version != 6 or not ip.is_global:
            return "AAAA record must point to a public IPv6 address."
        return None
    if t == "A":
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return "A record target must be an IPv4 address."
        if ip.version != 4 or not ip.is_global:
            return "A record must point to a public IPv4 address."
        return None
    if not HOST_RE.match(target):
        return "CNAME target must be a valid hostname."
    if any(target == d or target.endswith("." + d) for d in DOMAINS):
        return "CNAME cannot point back into this domain."
    return None


def client_ip(req: Request) -> str:
    xff = req.headers.get("x-forwarded-for")
    return xff.split(",")[0].strip() if xff else (req.client.host if req.client else "?")


async def dynu_domain_id(c: httpx.AsyncClient) -> str:
    global DYNU_DOMAIN_ID
    if DYNU_DOMAIN_ID:
        return DYNU_DOMAIN_ID
    r = await c.get(f"{DYNU}/dns", headers={"API-Key": DYNU_API_KEY, "Accept": "application/json"})
    try:
        domains = r.json().get("domains", [])
    except ValueError:
        raise HTTPException(502, "DNS provider returned an invalid response.")
    for d in domains:
        if d.get("name", "").lower() == BASE_DOMAIN:
            DYNU_DOMAIN_ID = str(d["id"])
            return DYNU_DOMAIN_ID
    raise HTTPException(502, "DNS provider: domain not found in the Dynu account.")


async def dynu_create(name: str, rtype: str, target: str, prefix: str = "") -> str:
    async with httpx.AsyncClient(timeout=15) as c:
        did = await dynu_domain_id(c)
        body = {"nodeName": f"{prefix}.{name}" if prefix else name, "recordType": rtype, "ttl": 300, "state": True}
        if rtype == "TXT":
            body["textData"] = target
        else:
            body["host" if rtype == "CNAME" else ("ipv6Address" if rtype == "AAAA" else "ipv4Address")] = target
        r = await c.post(f"{DYNU}/dns/{did}/record", json=body,
                         headers={"API-Key": DYNU_API_KEY, "Accept": "application/json"})
    try:
        j = r.json() if r.content else {}
    except ValueError:
        j = {}
    if r.status_code != 200 or not j.get("id"):
        log.warning("Dynu rejected record: %s %s", r.status_code, r.text[:200])
        raise HTTPException(502, "DNS provider rejected the record.")
    return f"dynu:{did}:{j['id']}"


async def dynu_delete(ref: str):
    _, did, rid = ref.split(":")
    async with httpx.AsyncClient(timeout=15) as c:
        await c.delete(f"{DYNU}/dns/{did}/record/{rid}", headers={"API-Key": DYNU_API_KEY})


def _acct_suffix(domain: str) -> str:
    return re.sub(r"[^A-Z0-9]", "_", domain.upper())


def _dnshe_creds(domain: str = "", suffix: str = ""):
    """Per-domain DNSHE credentials (DNSHE_API_KEY__<DOMAIN>, DNSHE_API_SECRET__<DOMAIN>, dots as underscores)
    win over the shared DNSHE_API_KEY / DNSHE_API_SECRET. Returns (key, secret, suffix_or_empty)."""
    sfx = suffix or (_acct_suffix(domain) if domain else "")
    if sfx:
        k, sec = os.getenv(f"DNSHE_API_KEY__{sfx}", ""), os.getenv(f"DNSHE_API_SECRET__{sfx}", "")
        if k and sec:
            return k, sec, sfx
    return DNSHE_API_KEY, DNSHE_API_SECRET, ""


def _dnshe_headers(domain: str = "", suffix: str = ""):
    k, sec, _ = _dnshe_creds(domain, suffix)
    return {"X-API-Key": k, "X-API-Secret": sec}


async def dnshe_subdomain_id(c: httpx.AsyncClient, domain: str) -> int:
    if domain in _DNSHE_IDS:
        return _DNSHE_IDS[domain]
    env = os.getenv("DNSHE_SUBDOMAIN_ID", "")
    if env and len(EXTRA_DOMAINS) == 1:
        _DNSHE_IDS[domain] = int(env)
        return _DNSHE_IDS[domain]
    r = await c.get(DNSHE, params={"m": "domain_hub", "endpoint": "subdomains", "action": "list", "per_page": 500,
                                   "fields": "id,full_domain"}, headers=_dnshe_headers(domain))
    try:
        rows = r.json().get("subdomains", [])
    except ValueError:
        raise HTTPException(502, "DNS provider returned an invalid response.")
    for row in rows:
        if str(row.get("full_domain", "")).lower() == domain:
            _DNSHE_IDS[domain] = int(row["id"])
            return _DNSHE_IDS[domain]
    raise HTTPException(502, "DNS provider: domain not found in the DNSHE account.")


async def dnshe_create(key: str, rtype: str, target: str, prefix: str = "") -> str:
    rel = f"{prefix}.{rel_of(key)}" if prefix else rel_of(key)
    async with httpx.AsyncClient(timeout=20) as c:
        sid = await dnshe_subdomain_id(c, domain_of(key))
        r = await c.post(DNSHE, params={"m": "domain_hub", "endpoint": "dns_records", "action": "create"}, headers=_dnshe_headers(domain_of(key)),
                         json={"subdomain_id": sid, "type": rtype, "name": rel, "content": target, "ttl": 600})
    try:
        j = r.json()
    except ValueError:
        j = {}
    if not j.get("success") or not j.get("id"):
        log.warning("DNSHE rejected record: %s %s", r.status_code, r.text[:200])
        raise HTTPException(502, "DNS provider rejected the record.")
    sfx = _dnshe_creds(domain_of(key))[2]
    return f"dnshe:{sfx}:{j['id']}" if sfx else f"dnshe:{j['id']}"


async def dnshe_delete(ref: str):
    parts = ref.split(":")  # "dnshe:<id>" (shared account) or "dnshe:<ACCOUNT>:<id>" (per-domain account)
    sfx = parts[1] if len(parts) == 3 else ""
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(DNSHE, params={"m": "domain_hub", "endpoint": "dns_records", "action": "delete"}, headers=_dnshe_headers(suffix=sfx),
                         json={"id": int(parts[-1])})
    if r.status_code >= 400:
        log.warning("DNSHE delete failed: %s %s", r.status_code, r.text[:200])


def auto_dns_for(domain: str) -> bool:
    if domain == BASE_DOMAIN:
        return bool(DYNU_API_KEY or (CF_API_TOKEN and CF_ZONE_ID))
    k, sec, _ = _dnshe_creds(domain)
    return bool(k and sec)


async def cf_create(name: str, rtype: str, target: str, prefix: str = "") -> str | None:
    try:
        if domain_of(name) != BASE_DOMAIN:
            return await dnshe_create(name, rtype, target, prefix) if auto_dns_for(domain_of(name)) else None
        if DYNU_API_KEY:
            return await dynu_create(name, rtype, target, prefix)
        if not (CF_API_TOKEN and CF_ZONE_ID):
            return None
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.post(
                f"https://api.cloudflare.com/client/v4/zones/{CF_ZONE_ID}/dns_records",
                headers={"Authorization": f"Bearer {CF_API_TOKEN}"},
                json={"type": rtype, "name": f"{prefix + '.' if prefix else ''}{name}.{BASE_DOMAIN}", "content": target, "ttl": 300, "proxied": False},
            )
        try:
            j = r.json()
        except ValueError:
            j = {}
        if not j.get("success"):
            raise HTTPException(502, "DNS provider rejected the record.")
        return j["result"]["id"]
    except httpx.HTTPError:
        log.exception("DNS provider unreachable")
        raise HTTPException(502, "DNS provider is unreachable. Try again shortly.")


async def cf_delete(cf_id: str | None):
    """Best effort: a DNS provider outage must not make a name impossible to release."""
    try:
        if cf_id and cf_id.startswith("dnshe:"):
            return await dnshe_delete(cf_id)
        if cf_id and cf_id.startswith("dynu:"):
            return await dynu_delete(cf_id)
        if not (cf_id and CF_API_TOKEN and CF_ZONE_ID):
            return
        async with httpx.AsyncClient(timeout=15) as c:
            await c.delete(
                f"https://api.cloudflare.com/client/v4/zones/{CF_ZONE_ID}/dns_records/{cf_id}",
                headers={"Authorization": f"Bearer {CF_API_TOKEN}"},
            )
    except Exception:
        log.exception("Failed to delete DNS record %s", cf_id)


def admin(key: str | None):
    if not ADMIN_KEY or not key or not secrets.compare_digest(key, ADMIN_KEY):
        raise HTTPException(401, "Invalid admin key.")


@app.get("/health")
def health():
    """Liveness only: stays up even if the database is down, so Render does not restart the service."""
    return {"status": "ok"}


@app.get("/health/db")
def health_db():
    """Readiness: actually touches the database."""
    try:
        return {"status": "ok", "db": db().kind, "claimed": db().count()}
    except Exception:
        log.exception("Database health check failed")
        return JSONResponse({"status": "down", "db": "unreachable"}, status_code=503)


@app.get("/api/config")
def config():
    return {"version": APP_VERSION, "channel": APP_CHANNEL, "base_domain": BASE_DOMAIN, "auto_dns": auto_dns_for(BASE_DOMAIN), "suffixes": SUFFIXES,
            "domains": [{"name": d, "auto_dns": auto_dns_for(d)} for d in DOMAINS]}


@app.get("/api/check")
def check(name: str, suffix: str = "", domain: str = ""):
    name = name.strip().lower()
    suffix = suffix.strip().strip(".").lower()
    domain = domain.strip().strip(".").lower()
    if domain and domain not in DOMAINS:
        return {"name": name, "available": False, "reason": "Unknown domain."}
    if domain == BASE_DOMAIN:
        domain = ""
    if suffix and suffix not in SUFFIXES:
        return {"name": name, "available": False, "reason": "Unknown ending."}
    err = check_name(name)
    if err:
        return {"name": name, "available": False, "reason": err}
    key = make_key(name, suffix, domain)
    taken = db().get(key)
    out = {"name": name, "available": not taken, "reason": "Already taken." if taken else None,
           "hostname": host_of(key)}
    if taken:
        alts = []
        for cand in (f"{name}-hq", f"my-{name}", f"{name}-online", f"get-{name}", f"{name}-app"):
            if len(cand) <= 30 and not check_name(cand) and not db().get(make_key(cand, suffix, domain)):
                alts.append(cand)
            if len(alts) == 3:
                break
        out["suggestions"] = alts
    return out


class Report(BaseModel):
    name: str
    reason: str
    contact: str = ""


_REPORTS = []


@app.post("/api/report", status_code=201)
def report(body: Report, req: Request):
    name = norm(body.name)
    if not db().get(name):
        raise HTTPException(404, "That name has not been claimed.")
    rec = {"name": name, "reason": body.reason.strip()[:500], "contact": body.contact.strip()[:120],
           "ip": client_ip(req), "created": int(time.time())}
    log.warning("ABUSE REPORT %s", rec)
    try:
        if hasattr(db(), "col"):
            db().col.database["reports"].insert_one(dict(rec))
        else:
            _REPORTS.append(rec)
    except Exception:
        log.exception("Could not store report")
    return {"received": True}


@app.get("/api/admin/stats")
def admin_stats(x_admin_key: str | None = Header(None)):
    admin(x_admin_key)
    rows = db().all()
    now = int(time.time())
    by_domain, by_type = {}, {}
    for r in rows:
        d = domain_of(r["name"])
        by_domain[d] = by_domain.get(d, 0) + 1
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
    return {"total": len(rows), "last_24h": sum(1 for r in rows if r["created"] > now - 86400),
            "last_7d": sum(1 for r in rows if r["created"] > now - 7 * 86400),
            "by_domain": by_domain, "by_type": by_type, "unique_emails": len({r["email"] for r in rows})}


@app.get("/api/admin/export.csv")
def admin_export(x_admin_key: str | None = Header(None)):
    admin(x_admin_key)
    import csv, io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["hostname", "type", "target", "email", "ip", "created", "status"])
    for r in db().all():
        w.writerow([host_of(r["name"]), r["type"], r["target"], r["email"], r["ip"], r["created"], r["status"]])
    return Response(buf.getvalue(), media_type="text/csv")


@app.get("/admin", include_in_schema=False)
def admin_page():
    return FileResponse(STATIC / "admin.html", headers={"X-Robots-Tag": "noindex"})


@app.get("/api/admin/reports")
def admin_reports(x_admin_key: str | None = Header(None)):
    admin(x_admin_key)
    if hasattr(db(), "col"):
        return list(db().col.database["reports"].find({}, {"_id": 0}).sort("created", -1).limit(200))
    return _REPORTS


@app.get("/robots.txt", include_in_schema=False)
def robots():
    return Response("User-agent: *\nAllow: /\nDisallow: /admin\nSitemap: /sitemap.xml\n", media_type="text/plain")


@app.get("/api/system")
def system():
    """Public snapshot for the status page: version, uptime, database state and per-domain DNS automation."""
    try:
        claimed, db_ok = db().count(), True
    except Exception:
        claimed, db_ok = None, False
    return {"version": APP_VERSION, "channel": APP_CHANNEL, "uptime_seconds": int(time.time() - STARTED),
            "database": "ok" if db_ok else "down", "claimed": claimed, "per_email_limit": MAX_PER_EMAIL,
            "domains": [{"name": d, "auto_dns": auto_dns_for(d)} for d in DOMAINS]}


class Feedback(BaseModel):
    message: str
    contact: str = ""

    @field_validator("message")
    @classmethod
    def _msg(cls, v):
        v = v.strip()
        if len(v) < 5:
            raise ValueError("Tell us a little more (at least 5 characters).")
        return v[:1000]


_FEEDBACK = []


@app.post("/api/feedback", status_code=201)
def feedback(body: Feedback, req: Request):
    ip = client_ip(req)
    throttle("feedback", ip, 5, 3600)
    rec = {"message": body.message, "contact": body.contact.strip()[:120], "version": APP_VERSION,
           "ip": ip, "created": int(time.time())}
    log.info("BETA FEEDBACK %s", rec)
    try:
        if hasattr(db(), "col"):
            db().col.database["feedback"].insert_one(dict(rec))
        else:
            _FEEDBACK.append(rec)
    except Exception:
        log.exception("Could not store feedback")
    return {"received": True}


@app.get("/api/admin/feedback")
def admin_feedback(x_admin_key: str | None = Header(None)):
    admin(x_admin_key)
    if hasattr(db(), "col"):
        return list(db().col.database["feedback"].find({}, {"_id": 0, "ip": 0}).sort("created", -1).limit(200))
    return [{k: v for k, v in r.items() if k != "ip"} for r in reversed(_FEEDBACK)]


@app.get("/status", include_in_schema=False)
def status_page():
    return FileResponse(STATIC / "status.html", headers={"Cache-Control": "no-cache, must-revalidate"})


@app.get("/changelog", include_in_schema=False)
def changelog_page():
    return FileResponse(STATIC / "changelog.html", headers={"Cache-Control": "no-cache, must-revalidate"})


@app.get("/api/stats")
def stats():
    try:
        return {"claimed": db().count()}
    except Exception:
        return {"claimed": None}


@app.get("/api/status")
async def status(name: str):
    """Is the DNS record for a claimed name live yet? Public, read-only."""
    name = norm(name)
    row = db().get(name)
    if not row:
        raise HTTPException(404, "That name has not been claimed.")
    host = host_of(name)
    rtype = row["type"]
    try:
        async with httpx.AsyncClient(timeout=8) as c:
            r = await c.get("https://dns.google/resolve", params={"name": host, "type": rtype})
        answers = [a["data"].rstrip(".") for a in r.json().get("Answer", []) if a.get("type") in (1, 5, 28)]
    except Exception:
        raise HTTPException(502, "Could not check DNS right now. Try again shortly.")
    return {"hostname": host, "type": rtype, "target": row["target"], "live": bool(answers), "records": answers}


class Update(BaseModel):
    type: Literal["CNAME", "A", "AAAA"] = "CNAME"
    target: str

    @field_validator("target")
    @classmethod
    def v_target(cls, v):
        return v.strip().lower().rstrip(".")


@app.put("/api/claim/{name}")
async def update_claim(name: str, body: Update, req: Request, x_manage_token: str | None = Header(None)):
    name = norm(name)
    row = db().get(name)
    if not row or not can_manage(row, name, x_manage_token, current_user(req)):
        raise HTTPException(404, "Not found or wrong token.")
    err = check_target(body.type, body.target)
    if err:
        raise HTTPException(422, err)
    new_id = None
    if row.get("cf_id"):
        # A name can hold only one record, so remove the old one first and restore it if the new one fails.
        await cf_delete(row["cf_id"])
        try:
            new_id = await cf_create(name, body.type, body.target)
        except HTTPException:
            try:
                restored = await cf_create(name, row["type"], row["target"])
                db().update(name, type=row["type"], target=row["target"], cf_id=restored)
            except Exception:
                log.exception("Could not restore record for %s", name)
            raise
    try:
        db().update(name, type=body.type, target=body.target, cf_id=new_id)
    except Exception:
        log.exception("Failed to update claim %s", name)
        raise HTTPException(503, "Could not save the change. Try again shortly.")
    return {"hostname": host_of(name), "type": body.type, "target": body.target}


MAX_TXT_PER_NAME = int(os.getenv("MAX_TXT_PER_NAME", "5"))
TXT_LABEL_RE = re.compile(r"^_[a-z0-9](?:[a-z0-9._-]{0,48}[a-z0-9])?$")


class Txt(BaseModel):
    label: str = ""
    value: str

    @field_validator("label")
    @classmethod
    def v_label(cls, v):
        v = (v or "").strip().lower().strip(".")
        if v in ("@",):
            v = ""
        if v and (not TXT_LABEL_RE.match(v) or ".." in v):
            raise ValueError("label must start with an underscore, like _verify (or leave it empty for the name itself)")
        return v

    @field_validator("value")
    @classmethod
    def v_value(cls, v):
        v = v.strip()
        if not v or len(v) > 255 or any(ord(ch) < 32 or ord(ch) > 126 for ch in v) or '"' in v or "\\" in v:
            raise ValueError("value must be 1-255 printable characters without quotes")
        return v


def _txt_row(name, row_, can):
    row = db().get(name)
    if not row or not can_manage(row, name, row_, can):
        raise HTTPException(404, "Not found or wrong token.")
    return row


@app.get("/api/claim/{name}/txt")
async def txt_list(name: str, req: Request, x_manage_token: str | None = Header(None), check: bool = False):
    name = norm(name)
    _txt_row(name, x_manage_token, current_user(req))
    out = []
    for t in db().txt_list(name):
        host = (f"{t['label']}." if t["label"] else "") + host_of(name)
        item = {"label": t["label"], "hostname": host, "value": t["value"]}
        if check:
            # Is the record visible in public DNS yet? None means the lookup itself failed.
            try:
                async with httpx.AsyncClient(timeout=8) as c:
                    r = await c.get("https://dns.google/resolve", params={"name": host, "type": "TXT"})
                seen = [a["data"].strip('"') for a in r.json().get("Answer", []) if a.get("type") == 16]
                item["live"] = t["value"] in seen
            except Exception:
                item["live"] = None
        out.append(item)
    return out


@app.post("/api/claim/{name}/txt", status_code=201)
async def txt_add(name: str, body: Txt, req: Request, x_manage_token: str | None = Header(None)):
    name = norm(name)
    throttle("txt", client_ip(req), 20, 3600)
    _txt_row(name, x_manage_token, current_user(req))
    existing = db().txt_list(name)
    old = next((t for t in existing if t["label"] == body.label), None)
    if not old and len(existing) >= MAX_TXT_PER_NAME:
        raise HTTPException(429, f"Limit of {MAX_TXT_PER_NAME} TXT records per name.")
    if not auto_dns_for(domain_of(name)):
        raise HTTPException(503, "Automatic DNS is not enabled for this domain.")
    if old:
        await cf_delete(old.get("ref"))
    ref = await cf_create(name, "TXT", body.value, body.label)
    db().txt_set(name, body.label, body.value, ref)
    return {"hostname": (f"{body.label}." if body.label else "") + host_of(name), "type": "TXT", "value": body.value}


@app.post("/api/claim/{name}/rotate-token")
def rotate_token(name: str, req: Request, x_manage_token: str | None = Header(None)):
    """Issue a fresh manage token and invalidate the old one (use this if a token was ever shared or leaked)."""
    name = norm(name)
    throttle("rotate", client_ip(req), 10, 3600)
    _txt_row(name, x_manage_token, current_user(req))
    new = secrets.token_urlsafe(24)
    db().set_token(name, new)
    return {"hostname": host_of(name), "manage_token": new}


@app.delete("/api/claim/{name}/txt")
async def txt_delete(name: str, label: str, req: Request, x_manage_token: str | None = Header(None)):
    name = norm(name)
    _txt_row(name, x_manage_token, current_user(req))
    label = label.strip().lower().strip(".")
    row = next((t for t in db().txt_list(name) if t["label"] == label), None)
    if not row:
        raise HTTPException(404, "No such TXT record.")
    await cf_delete(row.get("ref"))
    db().txt_del(name, label)
    return {"deleted": (f"{label}." if label else "") + host_of(name)}


@app.post("/api/claim", status_code=201)
async def claim(body: Claim, req: Request):
    err = check_name(body.name) or check_target(body.type, body.target)
    if err:
        raise HTTPException(422, err)
    label = body.name
    key = make_key(label, body.suffix, body.domain)
    ip = client_ip(req)
    now = int(time.time())
    user = current_user(req)
    if user and db().user_get(user):
        body.email = user
    st = db()
    if st.get(key):
        raise HTTPException(409, "Already taken.")
    if st.count_ip(ip, now - 3600) >= CLAIMS_PER_IP_HOUR:
        raise HTTPException(429, "Too many claims from this address. Try again later.")
    if st.count_email(body.email.lower()) >= MAX_PER_EMAIL:
        raise HTTPException(429, f"Limit of {MAX_PER_EMAIL} subdomains per email.")
    cf_id = await cf_create(key, body.type, body.target)
    token = secrets.token_urlsafe(24)
    try:
        ok = st.insert(dict(name=key, type=body.type, target=body.target, email=body.email.lower(),
                            ip=ip, created=now, status="active", cf_id=cf_id, manage_token=token))
    except Exception:
        log.exception("Failed to store claim %s", body.name)
        await cf_delete(cf_id)
        raise HTTPException(503, "Could not save your claim. Try again shortly.")
    if not ok:
        await cf_delete(cf_id)
        raise HTTPException(409, "Already taken.")
    if user and db().user_get(user):
        db().link_set(key, user)
    return {
        "hostname": host_of(key), "type": body.type, "target": body.target,
        "dns_created": bool(cf_id),
        "manage_token": token,
        "note": "Keep manage_token: it is the only way to release this name. "
                + ("DNS is live within a few minutes." if cf_id else "DNS is added manually by the admin; expect a delay."),
    }


@app.delete("/api/claim/{name}")
async def release(name: str, req: Request, x_manage_token: str | None = Header(None)):
    name = norm(name)
    row = db().get(name)
    if not row or not can_manage(row, name, x_manage_token, current_user(req)):
        raise HTTPException(404, "Not found or wrong token.")
    await cf_delete(row.get("cf_id"))
    for t in db().txt_list(name):
        await cf_delete(t.get("ref"))
    db().txt_del(name)
    db().delete(name)
    db().link_del(name)
    return {"released": name}


@app.get("/api/admin/claims")
def admin_list(x_admin_key: str | None = Header(None)):
    admin(x_admin_key)
    return [{k: r.get(k) for k in FIELDS if k != "manage_token"} | {"hostname": host_of(r['name'])}
            | {"txt": [{"label": t["label"], "value": t["value"]} for t in db().txt_list(r["name"])]} for r in db().all()]


@app.delete("/api/admin/claims/{name}")
async def admin_delete(name: str, x_admin_key: str | None = Header(None)):
    admin(x_admin_key)
    name = norm(name)
    row = db().get(name)
    if not row:
        raise HTTPException(404, "Not found.")
    await cf_delete(row.get("cf_id"))
    for t in db().txt_list(name):
        await cf_delete(t.get("ref"))
    db().txt_del(name)
    db().delete(name)
    db().link_del(name)
    return {"removed": name}




@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache, must-revalidate"})


app.mount("/static", StaticFiles(directory=STATIC), name="static")
