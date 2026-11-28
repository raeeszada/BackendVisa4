"""Quick self-test:  python test_smoke.py   (uses a temporary database, does not touch your real data)"""
import base64, hashlib, os, shutil, tempfile
tmp = tempfile.mkdtemp()
os.environ.update(JWT_SECRET="x" * 40, ADMIN_EMAIL="admin@test.com", DATABASE_URL=f"sqlite:///{tmp}/t.db", FRONTEND_ORIGIN="http://localhost:3000", GOOGLE_CLIENT_ID="")
import bcrypt
PW = "Correct-Horse-Battery"
os.environ["ADMIN_PASSWORD_HASH"] = bcrypt.hashpw(base64.b64encode(hashlib.sha256(PW.encode()).digest()), bcrypt.gensalt(4)).decode()
from fastapi.testclient import TestClient
import main

c = TestClient(main.app)
J = {"Origin": "http://localhost:3000"}
def ok(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg); assert cond, msg

ok(c.get("/api/auth/me").json()["user"] is None, "me is empty when logged out")
r = c.post("/api/auth/signup", json={"name": "Ali Khan", "email": "Ali@Example.com", "password": "longpassword1"}, headers=J)
ok(r.status_code == 200 and r.json()["user"]["email"] == "ali@example.com", "signup creates account")
ok(c.get("/api/auth/me").json()["user"]["name"] == "Ali Khan", "session cookie works")
ok(c.post("/api/auth/signup", json={"name": "Ali", "email": "ali@example.com", "password": "longpassword1"}, headers=J).status_code == 409, "duplicate email rejected")
c.post("/api/auth/logout", headers=J)
ok(c.post("/api/auth/login", json={"email": "ali@example.com", "password": "wrong-password"}, headers=J).status_code == 401, "wrong password rejected")
ok(c.post("/api/auth/login", json={"email": "ali@example.com", "password": "longpassword1"}, headers=J).status_code == 200, "login works")
ok(c.post("/api/auth/google", json={"access_token": "x" * 20}, headers=J).status_code == 503, "google disabled without client id")
ok(c.post("/api/auth/login", json={"email": "a@b.com", "password": "x"}, headers={"Origin": "http://evil.com"}).status_code == 403, "bad Origin blocked (CSRF)")

form = dict(name="Sara Malik", email="sara@example.com", dob="1995-04-02", passport_no="ab1234567", passport_expiry="2032-01-01", nationality="Pakistani",
            country="France", country_slug="france", visa="Tourist visa", fee="90", arrival="2099-01-01")
guest = TestClient(main.app)
r = guest.post("/api/applications", data=form, headers=J)
ok(r.status_code == 200 and r.json()["ref"].startswith("VP-"), "guest can apply without logging in")
ref = r.json()["ref"]
ok(guest.post("/api/applications", data={**form, "passport_expiry": "2026-12-01"}, headers=J).status_code == 422, "passport expiring soon rejected")
ok(guest.get("/api/track", params={"ref": ref, "email": "sara@example.com"}).json()["status"] == "Received", "track with ref + email")
ok(guest.get("/api/track", params={"ref": ref, "email": "other@example.com"}).status_code == 404, "track with wrong email rejected")
ok(guest.post("/api/contact", json={"name": "Sara", "email": "s@e.com", "message": "Hello, I have a question."}, headers=J).status_code == 200, "contact message saved")

ok(guest.get("/api/admin/applications").status_code == 401, "admin list needs login")
for _ in range(5):
    ok(guest.post("/api/admin/login", json={"email": "admin@test.com", "password": "nope"}, headers=J).status_code == 401, "admin wrong password rejected")
ok(guest.post("/api/admin/login", json={"email": "admin@test.com", "password": PW}, headers=J).status_code == 429, "admin locked after 5 failures")
main._hits.clear()
r = guest.post("/api/admin/login", json={"email": "admin@test.com", "password": PW}, headers=J)
ok(r.status_code == 200, "admin logs in with the right password")
ok(any(a["ref"] == ref for a in guest.get("/api/admin/applications").json()), "admin sees the application")
d = guest.get(f"/api/admin/applications/{ref}").json()
ok(d["passportNo"] == "AB1234567", "admin sees the full details")
ok(guest.patch(f"/api/admin/applications/{ref}/status", json={"status": "Approved"}, headers=J).status_code == 200, "admin changes status")
ok(guest.get("/api/track", params={"ref": ref, "email": "sara@example.com"}).json()["status"] == "Approved", "user sees new status")
ok(len(guest.get("/api/admin/messages").json()) == 1, "admin sees contact messages")
ok(c.get("/api/admin/applications").status_code == 401, "a normal user is not admin")
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED")
