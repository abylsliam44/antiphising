# Backend (FastAPI)

Run locally:
```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8005
```

Health: http://localhost:8005/health
Docs: http://localhost:8005/docs
