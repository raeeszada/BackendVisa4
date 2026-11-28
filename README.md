# VisaPortal backend (FastAPI + SQLite)

## First-time setup (Windows PowerShell, inside the `backend` folder)
    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    python make_admin_hash.py        # prints ADMIN_PASSWORD_HASH
    Copy-Item .env.example .env      # then fill in .env (JWT_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD_HASH)
    python test_smoke.py             # optional self-test, should end with ALL TESTS PASSED

## Run
    .venv\Scripts\Activate.ps1
    uvicorn main:app --host 127.0.0.1 --port 8000

Keep it bound to 127.0.0.1: only the Next.js server talks to it (Next forwards /api/* here).
API docs (dev only): http://127.0.0.1:8000/docs
