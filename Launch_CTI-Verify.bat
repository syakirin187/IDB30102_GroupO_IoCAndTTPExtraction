@echo off
setlocal
pushd "%~dp0"

if not exist ".\.venv\Scripts\cti-verify.exe" (
    echo [CTI-Verify] Virtual environment not initialized.
    echo.
    echo Please set up the environment first:
    echo   python -m venv .venv
    echo   .\.venv\Scripts\pip.exe install -r requirements.txt
    echo   .\.venv\Scripts\pip.exe install -e ".[desktop]"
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
