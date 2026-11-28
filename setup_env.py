"""Run:  python setup_env.py
Creates (or updates) backend/.env with the admin email, admin password (stored only as a hash),
a login-signing secret and the Google Client ID. Safe to run again: it keeps what you do not change."""
import base64, getpass, hashlib, re, secrets
from pathlib import Path

import bcrypt

HERE = Path(__file__).parent
ENV, EXAMPLE = HERE / ".env", HERE / ".env.example"


def parse(path: Path) -> dict:
    out = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\s*([A-Z_]+)\s*=\s*(.*)$", line)
            if m:
                v = m.group(2).strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                out[m.group(1)] = v
    return out


ex, cur = parse(EXAMPLE), parse(ENV)
cfg = {k: (cur.get(k) or ex.get(k) or "") for k in set(ex) | set(cur)}

print("\n--- VisaPortal backend setup ---\n")
while True:
    default = cfg.get("ADMIN_EMAIL", "")
    email = input(f"Admin email{f' [{default}]' if default else ''}: ").strip().lower() or default
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        break
    print("Please enter a valid email.")

pw_hash = cfg.get("ADMIN_PASSWORD_HASH", "")
while True:
    hint = " (press Enter to keep the current one)" if pw_hash else ""
    pw = getpass.getpass(f"Admin password, 12+ characters{hint} - typing stays invisible: ")
    if not pw and pw_hash:
        break
    if len(pw) < 12:
        print("Too short. Use at least 12 characters.")
        continue
    if pw != getpass.getpass("Repeat the password: "):
        print("The two passwords do not match. Try again.")
        continue
    pre = base64.b64encode(hashlib.sha256(pw.encode()).digest())
    pw_hash = bcrypt.hashpw(pre, bcrypt.gensalt(12)).decode()
    break

gdef = cfg.get("GOOGLE_CLIENT_ID", "")
gid = input(f"Google Client ID (optional){f' [{gdef}]' if gdef else ''}: ").strip() or gdef
jwt_secret = cfg.get("JWT_SECRET", "")
if len(jwt_secret) < 32:
    jwt_secret = secrets.token_hex(32)

lines = [
    "# Created by setup_env.py. Keep this file private. Never commit or share it.",
    f"JWT_SECRET={jwt_secret}",
    f"ADMIN_EMAIL={email}",
    f"ADMIN_PASSWORD_HASH='{pw_hash}'",
    f"GOOGLE_CLIENT_ID={gid}",
    f"FRONTEND_ORIGIN={cfg.get('FRONTEND_ORIGIN') or 'http://localhost:3000'}",
    f"TRUST_PROXY={cfg.get('TRUST_PROXY') or '1'}",
    f"ENV={cfg.get('ENV') or 'dev'}",
]
if cfg.get("DATABASE_URL"):
    lines.append(f"DATABASE_URL={cfg['DATABASE_URL']}")
ENV.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"\nSaved to {ENV}\nAdmin email: {email}\nNow run:  uvicorn main:app --host 127.0.0.1 --port 8000")
