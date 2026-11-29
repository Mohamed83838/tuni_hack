"""Start the CIRA platform:  python run.py   then open http://localhost:8000"""
import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run("cira.app:app", host=os.getenv("CIRA_HOST", "127.0.0.1"), port=int(os.getenv("CIRA_PORT", "8000")))
