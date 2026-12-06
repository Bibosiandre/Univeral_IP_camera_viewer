@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul

echo =============================================
echo   Universal IP Camera Viewer v2.3.3
 echo  Windows EXE - NO VLC
 echo =============================================
echo.

where py >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python Launcher py.exe not found.
    echo Install Python 3.12 x64 from python.org with Python Launcher enabled.
    goto :error
)
if not exist ".venv\Scripts\python.exe" (
    py -3.12 -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Python 3.12 x64 required for build.
        goto :error
    )
)
".venv\Scripts\python.exe" -c "import sys; assert sys.version_info >= (3,12)"
if errorlevel 1 goto :error
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto :error
".venv\Scripts\python.exe" -m pip install -r requirements.txt -r requirements-build.txt
if errorlevel 1 goto :error
".venv\Scripts\python.exe" build_windows.py
if errorlevel 1 goto :error

echo.
echo [OK] dist\UniversalIPCameraViewer.exe
echo Copy only this EXE to any compatible Windows 10/11 x64 PC.
pause
exit /b 0

:error
echo.
echo [ERROR] Build failed. See log above.
pause
exit /b 1
