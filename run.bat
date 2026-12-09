@echo off
title GHOST TEXT - Launcher
cd /d "%~dp0"

echo ========================================================
echo        GHOST TEXT // COVERT DEFENSE FRAMEWORK
echo ========================================================
echo Starting Streamlit Cybersecurity Dashboard...
echo.

set "PY_EXE=C:\Users\%USERNAME%\AppData\Local\Programs\Python\Python312\python.exe"
if exist "%PY_EXE%" (
    "%PY_EXE%" -m streamlit run app.py
    goto end
)

python -m streamlit run app.py 2>nul
if %errorlevel% neq 0 (
    py -3 -m streamlit run app.py 2>nul
)

:end
pause
