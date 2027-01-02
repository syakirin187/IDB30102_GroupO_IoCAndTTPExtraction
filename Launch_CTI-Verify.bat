@echo off
setlocal
pushd "%~dp0"

if not exist ".\.venv\Scripts\cti-verify.exe" (
    echo [CTI-Verify] Virtual environment not initialized.
    echo.
    echo Please set up the environment first:
    echo   1. python -m venv .venv
    echo   2. .\.venv\Scripts\pip.exe install --index-url https://download.pytorch.org/whl/cpu torch
    echo   3. .\.venv\Scripts\pip.exe install -e .
    echo   4. .\.venv\Scripts\cti-verify.exe fetch
    echo.
    pause
    popd
    exit /b 1
)

if exist ".\.venv\Scripts\pythonw.exe" (
    ".\.venv\Scripts\python.exe" -c "import webview" >nul 2>&1
    if not errorlevel 1 (
        start "" ".\.venv\Scripts\pythonw.exe" -m cti_verify.cli app %*
        popd
        exit /b 0
    )
)

echo Launching CTI-Verify Desktop Console...
".\.venv\Scripts\cti-verify.exe" app %*
set "EXIT_CODE=%errorlevel%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo [CTI-Verify] Exited with error code %EXIT_CODE%.
    pause
)
popd
exit /b %EXIT_CODE%
