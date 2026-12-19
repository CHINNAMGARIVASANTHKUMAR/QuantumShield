@echo off
if not exist .venv python -m venv .venv
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python selfcheck.py
if errorlevel 1 (echo Self-check failed. Send the output above to get help. & pause & exit /b 1)
python -m pytest -q
start http://127.0.0.1:5000/
python app.py
