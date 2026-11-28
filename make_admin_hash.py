"""Run:  python make_admin_hash.py   -> prints the value for ADMIN_PASSWORD_HASH in .env"""
import base64, getpass, hashlib, bcrypt

pw = getpass.getpass("Choose the admin password (12+ characters): ")
if len(pw) < 12:
    raise SystemExit("Too short. Use at least 12 characters.")
if pw != getpass.getpass("Repeat the password: "):
    raise SystemExit("Passwords do not match.")
pre = base64.b64encode(hashlib.sha256(pw.encode()).digest())
print("\nPut this line in backend/.env (keep the single quotes):\n")
print("ADMIN_PASSWORD_HASH='" + bcrypt.hashpw(pre, bcrypt.gensalt(12)).decode() + "'")
