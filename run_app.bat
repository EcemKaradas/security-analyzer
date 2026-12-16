@echo off
rem Double-click this file to start the Security Analyzer web app (Windows).
cd /d "%~dp0"
if not exist "%USERPROFILE%\.streamlit" mkdir "%USERPROFILE%\.streamlit"
if not exist "%USERPROFILE%\.streamlit\credentials.toml" (
  > "%USERPROFILE%\.streamlit\credentials.toml" echo [general]
  >> "%USERPROFILE%\.streamlit\credentials.toml" echo email = ""
)
python -m pip install -q -r requirements.txt
python -m streamlit run app.py
pause
