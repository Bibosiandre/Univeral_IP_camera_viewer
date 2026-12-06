@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" main.py
) else (
    echo Run build_windows.bat once to install dependencies, or install requirements with pip.
    pause
)
