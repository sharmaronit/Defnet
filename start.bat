@echo off
setlocal

set "PROJECT_ROOT=%~dp0"
set "WEB_DIR=%PROJECT_ROOT%web"
set "PYTHON_EXE=%PROJECT_ROOT%.runtime-python310\python.exe"
set "VITE_CLI=%WEB_DIR%\node_modules\vite\bin\vite.js"
set "SECRETS_FILE=%PROJECT_ROOT%.defendnet-secrets.cmd"

if not exist "%PYTHON_EXE%" (
  echo [DefendNet] Missing backend runtime: "%PYTHON_EXE%"
  echo Restore the workspace-local Python 3.10 runtime before starting DefendNet.
  pause
  exit /b 1
)

if not exist "%VITE_CLI%" (
  echo [DefendNet] Missing frontend dependencies: "%VITE_CLI%"
  echo Install the web dependencies before starting DefendNet.
  pause
  exit /b 1
)

where node >nul 2>nul
if errorlevel 1 (
  echo [DefendNet] Node.js is not available on PATH.
  pause
  exit /b 1
)

if not exist "%SECRETS_FILE%" (
  echo [DefendNet] Generating local API credentials...
  powershell -NoProfile -Command "$ingest=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N'); $response=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N'); $lines=@(('set DEFENDNET_TELEMETRY_INGEST_API_KEY='+$ingest),('set DEFENDNET_RESPONSE_API_KEY='+$response)); Set-Content -LiteralPath '%SECRETS_FILE%' -Encoding Ascii -Value $lines"
  if errorlevel 1 (
    echo [DefendNet] Could not generate local API credentials.
    pause
    exit /b 1
  )
)
call "%SECRETS_FILE%"

echo [DefendNet] Starting backend at http://0.0.0.0:8010 ...
netstat -ano | findstr /R /C:":8010 .*LISTENING" >nul
if errorlevel 1 (
  start "DefendNet Backend" /D "%WEB_DIR%" cmd /k ""%PYTHON_EXE%" -m uvicorn backend.server:app --host 0.0.0.0 --port 8010 --reload"
) else (
  echo [DefendNet] Backend is already running on port 8010.
)

echo [DefendNet] Starting frontend at http://127.0.0.1:5173 ...
netstat -ano | findstr /R /C:":5173 .*LISTENING" >nul
if errorlevel 1 (
  start "DefendNet Frontend" /D "%WEB_DIR%" cmd /k "node node_modules\vite\bin\vite.js --host 127.0.0.1 --port 5173"
) else (
  echo [DefendNet] Frontend is already running on port 5173.
)

echo.
echo DefendNet is starting in two command windows.
echo Frontend: http://127.0.0.1:5173/
echo Backend:  http://127.0.0.1:8010/api/health
echo Response authorization key: %DEFENDNET_RESPONSE_API_KEY%
echo Credentials are stored locally in: %SECRETS_FILE%
endlocal
