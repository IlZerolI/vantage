@echo off
start "Vantage backend" cmd /k "cd /d %~dp0backend && .venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
cd /d %~dp0frontend
npm run dev
