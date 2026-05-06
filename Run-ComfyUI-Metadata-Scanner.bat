@echo off
setlocal

cd /d "%~dp0"

echo Running ComfyUI metadata scanner...
echo.

where py >nul 2>nul
if %errorlevel%==0 (
    py -3 comfyui_metadata_scanner.py
) else (
    python comfyui_metadata_scanner.py
)

echo.
echo Finished. Press any key to close.
pause >nul
