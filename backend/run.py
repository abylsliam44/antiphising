import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
if BASE not in sys.path:
    sys.path.insert(0, BASE)

from app.main import app  # backend/app

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.run:app", host="0.0.0.0", port=8005, reload=False)
