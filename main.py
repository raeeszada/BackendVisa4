import base64, hashlib, hmac, json, os, re, secrets, time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import bcrypt, httpx, jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import DateTime, ForeignKey, String, Text, create_engine, delete, func, select
from sqlalchemy.pool import NullPool
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

load_dotenv()
BASE = Path(__file__).parent
JWT_SECRET = os.environ.get("JWT_SECRET", "")
if len(JWT_SECRET) < 32:
    raise RuntimeError("Set JWT_SECRET in backend/.env (32+ random characters).")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()
ADMIN_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "").strip().encode()
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
ORIGINS = {o.strip() for o in os.environ.get("FRONTEND_ORIGIN", "https://frontend-visa41.vercel.app").split(",") if o.strip()}
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
PROD = os.environ.get("ENV", "dev") == "prod"
PROXY_SECRET = os.environ.get("PROXY_SECRET", "")


def db_url(raw: str) -> str:  # Neon/Vercel give postgres:// or postgresql://, SQLAlchemy needs the psycopg driver name
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://"):]
    if raw.startswith("postgresql://"):
        raw = "postgresql+psycopg://" + raw[len("postgresql://"):]
    return raw


DB_URL = db_url(os.environ.get("DATABASE_URL", f"sqlite:///{BASE / 'visa.db'}"))
IS_SQLITE = DB_URL.startswith("sqlite")
if PROD and IS_SQLITE:
    raise RuntimeError("ENV=prod needs DATABASE_URL (your Postgres / Neon connection string).")
ADMIN_MIN, USER_DAYS = 30, 7
STATUSES = ["Received", "Documents verified", "Processing", "Approved", "Rejected"]

# ---------- database ----------
if IS_SQLITE:
    engine = create_engine(DB_URL, connect_args={"check_same_thread": False})
else:  # serverless: no long-lived pool (Neon's pooler handles connections)
    engine = create_engine(DB_URL, poolclass=NullPool, connect_args={"prepare_threshold": None})
SessionLocal = sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def now():
    return datetime.now(timezone.utc)


def iso(d: datetime) -> str:
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).isoformat()


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    provider: Mapped[str] = mapped_column(String(10))
    email_verified: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Application(Base):
    __tablename__ = "applications"
    id: Mapped[int] = mapped_column(primary_key=True)
    ref: Mapped[str] = mapped_column(String(12), unique=True, index=True)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(254), index=True)
    dob: Mapped[str] = mapped_column(String(10))
    passport_no: Mapped[str] = mapped_column(String(12))
    passport_expiry: Mapped[str] = mapped_column(String(10))
    nationality: Mapped[str] = mapped_column(String(80))
    country: Mapped[str] = mapped_column(String(80))
    country_slug: Mapped[str] = mapped_column(String(80))
    visa: Mapped[str] = mapped_column(String(80))
    fee: Mapped[int] = mapped_column()
    arrival: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(30), default="Received")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Message(Base):
    __tablename__ = "messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(254))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    actor: Mapped[str] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(60))
    detail: Mapped[str] = mapped_column(String(300))
    ip: Mapped[str] = mapped_column(String(60))


class RateHit(Base):  # attempt counters live in the database so they work across serverless instances
    __tablename__ = "rate_hits"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(120), index=True)
    at: Mapped[float] = mapped_column(index=True)


class AdminAccount(Base):
    __tablename__ = "admin_account"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254))
    password_hash: Mapped[str] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(default=1)  # goes up on every change, which logs out older admin sessions
    seed_key: Mapped[str] = mapped_column(String(400))


class Eligibility(Base):  # leads from the eligibility check, so the team can contact them
    __tablename__ = "eligibility"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    phone: Mapped[str] = mapped_column(String(30))
    mode: Mapped[str] = mapped_column(String(10))
    destination: Mapped[str] = mapped_column(String(80))
    score: Mapped[int] = mapped_column()
    band: Mapped[str] = mapped_column(String(20))
    answers: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


Base.metadata.create_all(engine)


def sync_admin():
    """The admin in .env is only the starting point. Once it is in the database, changes made in the dashboard win.
    If ADMIN_EMAIL / ADMIN_PASSWORD_HASH in .env are changed later (python setup_env.py), the database is reset to them."""
    if not ADMIN_EMAIL or not ADMIN_HASH:
        return
    h = ADMIN_HASH.decode()
    key = f"{ADMIN_EMAIL}|{h}"
    with SessionLocal() as s:
        row = s.get(AdminAccount, 1)
        if not row:
            s.add(AdminAccount(id=1, email=ADMIN_EMAIL, password_hash=h, version=1, seed_key=key))
        elif row.seed_key != key:
            row.email, row.password_hash, row.seed_key, row.version = ADMIN_EMAIL, h, key, row.version + 1
        s.commit()


sync_admin()


def db():
    with SessionLocal() as s:
        yield s


# ---------- security helpers ----------
def pre(pw: str) -> bytes:  # pre-hash so bcrypt's 72-byte limit never truncates a long password
    return base64.b64encode(hashlib.sha256(pw.encode()).digest())


def hash_pw(pw: str) -> str:
    return bcrypt.hashpw(pre(pw), bcrypt.gensalt(12)).decode()


def check_pw(pw: str, h) -> bool:
    try:
        return bcrypt.checkpw(pre(pw), h if isinstance(h, bytes) else h.encode())
    except ValueError:
        return False


DUMMY = hash_pw("not-a-real-password")


def make_jwt(sub: str, role: str, minutes: int) -> str:
    return jwt.encode({"sub": sub, "role": role, "exp": now() + timedelta(minutes=minutes)}, JWT_SECRET, algorithm="HS256")


def read_jwt(token: str, role: str) -> Optional[dict]:
    try:
        d = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    return d if d.get("role") == role else None


def put_cookie(resp: Response, name: str, token: str, minutes: int, strict: bool):
    resp.set_cookie(name, token, max_age=minutes * 60, httponly=True, secure=PROD, samesite="strict" if strict else "lax", path="/")


def from_proxy(request: Request) -> bool:
    return bool(PROXY_SECRET) and hmac.compare_digest(request.headers.get("x-proxy-secret", "").encode(), PROXY_SECRET.encode())


def client_ip(request: Request) -> str:
    if from_proxy(request):  # our Next.js server vouches for the visitor's real IP
        ip = request.headers.get("x-client-ip", "").strip()
        if ip:
            return ip[:60]
    if TRUST_PROXY:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()[:60]
    return request.client.host if request.client else "?"


def hits(s: Session, key: str, secs: int) -> int:
    return s.scalar(select(func.count()).select_from(RateHit).where(RateHit.key == key, RateHit.at > time.time() - secs)) or 0


def add_hit(s: Session, key: str):
    s.execute(delete(RateHit).where(RateHit.at < time.time() - 86400))  # tidy old rows
    s.add(RateHit(key=key, at=time.time()))
    s.commit()


def clear_hits(s: Session, key: str):
    s.execute(delete(RateHit).where(RateHit.key == key))
    s.commit()


def clear_all_hits():
    with SessionLocal() as s:
        s.execute(delete(RateHit))
        s.commit()


def throttle(s: Session, key: str, n: int, secs: int):  # counts every call
    if hits(s, key, secs) >= n:
        raise HTTPException(429, "Too many requests. Please wait a little and try again.")
    add_hit(s, key)


def audit(s: Session, actor: str, action: str, detail: str, request: Request):
    s.add(Audit(actor=actor[:254], action=action, detail=detail[:300], ip=client_ip(request)))
    s.commit()


def current_user(request: Request, s: Session = Depends(db)) -> Optional[User]:
    d = read_jwt(request.cookies.get("vp_session", ""), "user")
    return s.get(User, int(d["sub"])) if d else None


def require_user(u: Optional[User] = Depends(current_user)) -> User:
    if not u:
        raise HTTPException(401, "Please log in.")
    return u


def require_admin(request: Request, response: Response, s: Session = Depends(db)) -> str:
    row = s.get(AdminAccount, 1)
    tag = f"{row.email}|{row.version}" if row else ""
    d = read_jwt(request.cookies.get("vp_admin", ""), "admin")
    if not row or not d or not hmac.compare_digest(str(d.get("sub")).encode(), tag.encode()):
        raise HTTPException(401, "Not authorised.")
    put_cookie(response, "vp_admin", make_jwt(tag, "admin", ADMIN_MIN), ADMIN_MIN, True)  # sliding 30-minute session
    return row.email


def user_out(u: User) -> dict:
    return {"name": u.name, "email": u.email, "provider": u.provider}


# ---------- app ----------
app = FastAPI(title="VisaPortal API", docs_url=None if PROD else "/docs", redoc_url=None, openapi_url=None if PROD else "/openapi.json")


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if PROXY_SECRET and path.startswith("/api/") and path != "/api/health" and not from_proxy(request):
        return JSONResponse({"detail": "Forbidden."}, status_code=403)  # the API only answers through our website
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin and origin not in ORIGINS:
            return JSONResponse({"detail": "Forbidden origin."}, status_code=403)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/api/health")
def health():
    return {"ok": True}


# ---------- user accounts ----------
class Signup(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class Login(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class GoogleIn(BaseModel):
    access_token: str = Field(min_length=10, max_length=4096)


def start_session(resp: Response, u: User):
    put_cookie(resp, "vp_session", make_jwt(str(u.id), "user", USER_DAYS * 24 * 60), USER_DAYS * 24 * 60, False)


@app.post("/api/auth/signup")
def signup(body: Signup, request: Request, response: Response, s: Session = Depends(db)):
    throttle(s, "signup:" + client_ip(request), 10, 3600)
    email = body.email.lower()
    if s.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists. Please log in.")
    u = User(name=body.name.strip(), email=email, password_hash=hash_pw(body.password), provider="email", email_verified=False)
    s.add(u)
    s.commit()
    start_session(response, u)
    return {"user": user_out(u)}


@app.post("/api/auth/login")
def login(body: Login, request: Request, response: Response, s: Session = Depends(db)):
    key = "login:" + client_ip(request)
    if hits(s, key, 900) >= 10:
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    u = s.scalar(select(User).where(User.email == body.email.lower()))
    ok = check_pw(body.password, u.password_hash if u and u.password_hash else DUMMY)
    if not (u and u.password_hash and ok):
        add_hit(s, key)
        raise HTTPException(401, "Invalid email or password.")
    start_session(response, u)
    return {"user": user_out(u)}


@app.post("/api/auth/google")
async def google_login(body: GoogleIn, request: Request, response: Response, s: Session = Depends(db)):
    if not GOOGLE_CLIENT_ID:
        raise HTTPException(503, "Google sign-in is not set up on the server.")
    throttle(s, "google:" + client_ip(request), 20, 900)
    try:
        async with httpx.AsyncClient(timeout=8) as c:
            ti = await c.get("https://oauth2.googleapis.com/tokeninfo", params={"access_token": body.access_token})
            ui = await c.get("https://www.googleapis.com/oauth2/v3/userinfo", headers={"Authorization": f"Bearer {body.access_token}"})
    except httpx.HTTPError:
        raise HTTPException(502, "Could not reach Google. Please try again.")
    if ti.status_code != 200 or ui.status_code != 200:
        raise HTTPException(401, "Google sign-in failed.")
    t, info = ti.json(), ui.json()
    email = str(t.get("email", "")).lower()
    if t.get("aud") != GOOGLE_CLIENT_ID or not email or str(t.get("email_verified")).lower() != "true":
        raise HTTPException(401, "Google sign-in failed.")
    u = s.scalar(select(User).where(User.email == email))
    if not u:  # first time with Google: the account is created automatically
        u = User(name=(info.get("name") or email.split("@")[0])[:100], email=email, provider="google", email_verified=True)
        s.add(u)
    else:  # Google proves ownership: drop any password someone may have pre-registered for this email
        u.email_verified, u.password_hash = True, None
        u.provider = "google"
    s.commit()
    start_session(response, u)
    return {"user": user_out(u)}


@app.post("/api/auth/logout")
def logout(response: Response):
    response.delete_cookie("vp_session", path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def me(u: Optional[User] = Depends(current_user)):
    return {"user": user_out(u) if u else None}


# ---------- applications ----------
EMAIL_RX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@app.post("/api/applications")
async def create_application(
    request: Request,
    name: str = Form(..., min_length=2, max_length=100), email: str = Form(..., max_length=254),
    dob: str = Form(...), passport_no: str = Form(...), passport_expiry: str = Form(...), nationality: str = Form(..., min_length=2, max_length=80),
    country: str = Form(..., min_length=2, max_length=80), country_slug: str = Form(..., max_length=80), visa: str = Form(..., max_length=80),
    fee: int = Form(..., ge=0, le=100000), arrival: str = Form(...),
    user: Optional[User] = Depends(current_user), s: Session = Depends(db),
):
    throttle(s, "apply:" + client_ip(request), 10, 3600)
    email = email.strip().lower()
    passport_no = passport_no.strip().upper()
    if not EMAIL_RX.match(email):
        raise HTTPException(422, "Please enter a valid email.")
    if not re.fullmatch(r"[A-Z0-9]{6,9}", passport_no):
        raise HTTPException(422, "Passport number must be 6 to 9 letters or digits.")
    try:
        d_dob, d_exp, d_arr = date.fromisoformat(dob), date.fromisoformat(passport_expiry), date.fromisoformat(arrival)
    except ValueError:
        raise HTTPException(422, "Please enter valid dates.")
    today = date.today()
    if not (date(1900, 1, 1) <= d_dob < today):
        raise HTTPException(422, "Please enter a valid date of birth.")
    if d_exp <= today + timedelta(days=180):
        raise HTTPException(422, "Your passport must be valid for at least 6 more months.")
    if d_arr < today:
        raise HTTPException(422, "Arrival date must be in the future.")

    ref = ""
    for _ in range(10):
        ref = f"VP-{secrets.randbelow(900000) + 100000}"
        if not s.scalar(select(Application.id).where(Application.ref == ref)):
            break
    a = Application(ref=ref, user_id=user.id if user else None, name=name.strip(), email=email, dob=dob, passport_no=passport_no, passport_expiry=passport_expiry,
                    nationality=nationality.strip(), country=country.strip(), country_slug=country_slug.strip(), visa=visa.strip(), fee=fee, arrival=arrival)
    s.add(a)
    s.commit()
    return {"ref": ref}


@app.get("/api/track")
def track(request: Request, ref: str, email: str, s: Session = Depends(db)):
    throttle(s, "track:" + client_ip(request), 15, 60)
    a = s.scalar(select(Application).where(Application.ref == ref.strip().upper()))
    if not a or not hmac.compare_digest(a.email.encode(), email.strip().lower().encode()):
        raise HTTPException(404, "No application found for this reference and email.")
    return {"ref": a.ref, "name": a.name, "country": a.country, "visa": a.visa, "status": a.status}


@app.get("/api/me/applications")
def my_applications(u: User = Depends(require_user), s: Session = Depends(db)):
    rows = s.scalars(select(Application).order_by(Application.created_at.desc())).all()
    # Guest applications are matched by email only when the email is verified (Google). Otherwise only applications made while logged in.
    mine = [a for a in rows if a.user_id == u.id or (u.email_verified and a.email == u.email)]
    return [{"ref": a.ref, "country": a.country, "visa": a.visa, "fee": a.fee, "status": a.status, "createdAt": iso(a.created_at)} for a in mine]


class ContactIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    message: str = Field(min_length=10, max_length=3000)


@app.post("/api/contact")
def contact(body: ContactIn, request: Request, s: Session = Depends(db)):
    throttle(s, "contact:" + client_ip(request), 5, 3600)
    s.add(Message(name=body.name.strip(), email=body.email.lower(), body=body.message.strip()))
    s.commit()
    return {"ok": True}


# ---------- eligibility check ----------
POINTS = {
    "passport": {"gt12": 10, "6to12": 2, "lt6": -20},
    "history": {"none": -5, "some": 5, "strong": 12},
    "refusals": {"none": 8, "once": -10, "multiple": -22},
    "work": {"employed": 8, "business": 6, "student": 0, "other": -8},
    "income": {"low": -8, "mid": 2, "high": 8, "vhigh": 12},
    "funds": {"yes": 10, "no": -12},
    "timing": {"soon": -3, "mid": 0, "later": 0, "unsure": 0},
    "purpose": {"tourism": 2, "business": 2, "study": 0, "work": -3, "family": 3},
}


def score_eligibility(a: dict) -> dict:
    score = 50 + sum(m.get(a.get(k, ""), 0) for k, m in POINTS.items())
    score = max(5, min(98, score))
    band = "Strong" if score >= 70 else "Moderate" if score >= 45 else "Needs work"
    tips = []
    if a.get("passport") == "lt6":
        tips.append("Renew your passport first. Most countries need at least 6 months of validity.")
    if a.get("passport") == "6to12":
        tips.append("Check the passport validity rule for your destination, some need more than 6 months.")
    if a.get("refusals") in ("once", "multiple"):
        tips.append("Prepare a clear explanation for your earlier refusal and fix the reasons behind it.")
    if a.get("funds") == "no":
        tips.append("Collect the last six months of bank statements before applying.")
    if a.get("income") == "low":
        tips.append("Show extra proof of funds or a sponsor to support your application.")
    if a.get("history") == "none":
        tips.append("As a first-time applicant, keep a clear itinerary and strong ties to your home country.")
    if a.get("work") == "other":
        tips.append("Show strong ties to your home country, such as family or property.")
    if not tips:
        tips.append("Your profile looks good. Keep your documents ready and apply early.")
    return {"score": score, "band": band, "tips": tips[:4]}


class EligibilityIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    phone: str = Field(pattern=r"^\+?[0-9 ()-]{7,20}$")
    mode: str = Field(default="chat", pattern="^(chat|voice)$")
    answers: dict[str, str]


@app.post("/api/eligibility")
def eligibility(body: EligibilityIn, request: Request, s: Session = Depends(db)):
    throttle(s, "elig:" + client_ip(request), 10, 3600)
    if len(body.answers) > 15 or any(len(v) > 100 for v in body.answers.values()):
        raise HTTPException(422, "Invalid answers.")
    result = score_eligibility(body.answers)
    s.add(Eligibility(name=body.name.strip(), phone=body.phone.strip(), mode=body.mode, destination=body.answers.get("destination", "")[:80],
                      score=result["score"], band=result["band"], answers=json.dumps(body.answers)))
    s.commit()
    return result


# ---------- admin (single admin from .env) ----------
class AdminLogin(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


@app.post("/api/admin/login")
def admin_login(body: AdminLogin, request: Request, response: Response, s: Session = Depends(db)):
    row = s.get(AdminAccount, 1)
    if not row:
        raise HTTPException(503, "Admin is not configured on the server.")
    key = "admin:" + client_ip(request)
    if hits(s, key, 900) >= 5:
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    email_ok = hmac.compare_digest(body.email.strip().lower().encode(), row.email.encode())
    pass_ok = check_pw(body.password, row.password_hash)  # always evaluated
    if not (email_ok and pass_ok):
        add_hit(s, key)
        audit(s, "-", "admin_login_failed", body.email.strip()[:100], request)
        time.sleep(0.7)
        raise HTTPException(401, "Invalid email or password.")
    clear_hits(s, key)
    put_cookie(response, "vp_admin", make_jwt(f"{row.email}|{row.version}", "admin", ADMIN_MIN), ADMIN_MIN, True)
    audit(s, row.email, "admin_login", "", request)
    return {"ok": True}


@app.post("/api/admin/logout")
def admin_logout(response: Response):
    response.delete_cookie("vp_admin", path="/")
    return {"ok": True}


@app.get("/api/admin/me")
def admin_me(admin: str = Depends(require_admin)):
    return {"email": admin}


class AdminAccountIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_email: Optional[str] = Field(default=None, max_length=254)
    new_password: Optional[str] = Field(default=None, max_length=128)


@app.patch("/api/admin/account")
def admin_change_account(body: AdminAccountIn, request: Request, response: Response, s: Session = Depends(db), admin: str = Depends(require_admin)):
    key = "admin-acct:" + client_ip(request)
    if hits(s, key, 900) >= 5:
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    row = s.get(AdminAccount, 1)
    if not check_pw(body.current_password, row.password_hash):
        add_hit(s, key)
        audit(s, admin, "admin_account_denied", "wrong current password", request)
        raise HTTPException(403, "Current password is incorrect.")
    changes = []
    if body.new_email and body.new_email.strip().lower() != row.email:
        e = body.new_email.strip().lower()
        if not EMAIL_RX.match(e):
            raise HTTPException(422, "Please enter a valid email.")
        row.email = e
        changes.append("email")
    if body.new_password:
        if len(body.new_password) < 12:
            raise HTTPException(422, "The new password must be at least 12 characters.")
        row.password_hash = hash_pw(body.new_password)
        changes.append("password")
    if not changes:
        raise HTTPException(422, "Nothing to change.")
    row.version += 1
    s.commit()
    audit(s, row.email, "admin_account_changed", " + ".join(changes), request)
    put_cookie(response, "vp_admin", make_jwt(f"{row.email}|{row.version}", "admin", ADMIN_MIN), ADMIN_MIN, True)  # keep this session logged in
    return {"ok": True}


def row(a: Application) -> dict:
    return {"ref": a.ref, "name": a.name, "email": a.email, "country": a.country, "countrySlug": a.country_slug, "visa": a.visa, "fee": a.fee,
            "arrival": a.arrival, "status": a.status, "createdAt": iso(a.created_at)}


@app.get("/api/admin/applications")
def admin_list(_: str = Depends(require_admin), s: Session = Depends(db)):
    return [row(a) for a in s.scalars(select(Application).order_by(Application.created_at.desc()).limit(1000)).all()]


@app.get("/api/admin/applications/{ref}")
def admin_detail(ref: str, _: str = Depends(require_admin), s: Session = Depends(db)):
    a = s.scalar(select(Application).where(Application.ref == ref.upper()))
    if not a:
        raise HTTPException(404, "Not found.")
    return {**row(a), "dob": a.dob, "passportNo": a.passport_no, "passportExpiry": a.passport_expiry, "nationality": a.nationality}


class StatusIn(BaseModel):
    status: str


@app.patch("/api/admin/applications/{ref}/status")
def admin_status(ref: str, body: StatusIn, request: Request, admin: str = Depends(require_admin), s: Session = Depends(db)):
    if body.status not in STATUSES:
        raise HTTPException(422, "Unknown status.")
    a = s.scalar(select(Application).where(Application.ref == ref.upper()))
    if not a:
        raise HTTPException(404, "Not found.")
    old, a.status = a.status, body.status
    s.commit()
    audit(s, admin, "status_change", f"{a.ref}: {old} -> {body.status}", request)
    return {"ok": True}


@app.get("/api/admin/messages")
def admin_messages(_: str = Depends(require_admin), s: Session = Depends(db)):
    return [{"id": m.id, "name": m.name, "email": m.email, "message": m.body, "createdAt": iso(m.created_at)} for m in s.scalars(select(Message).order_by(Message.created_at.desc()).limit(200)).all()]
<<<<<<< HEAD


@app.get("/api/admin/eligibility")
def admin_eligibility(_: str = Depends(require_admin), s: Session = Depends(db)):
    rows = s.scalars(select(Eligibility).order_by(Eligibility.created_at.desc()).limit(500)).all()
    return [{"id": r.id, "name": r.name, "phone": r.phone, "destination": r.destination, "score": r.score, "band": r.band,
             "mode": r.mode, "answers": json.loads(r.answers), "createdAt": iso(r.created_at)} for r in rows]
=======
>>>>>>> 72981e22beddc7dc20a108dc5fa104013ae1aabf
