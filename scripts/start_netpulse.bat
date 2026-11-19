@echo off
setlocal
cd /d "%~dp0.."

:: 1. Start backend if port 8000 is not already listening
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"
if %errorlevel%==0 (
    echo Backend is already listening on port 8000.
) else (
    echo Starting NetPulse Backend (127.0.0.1:8000)...
    if "%NETPULSE_PYTHON%"=="" set "NETPULSE_PYTHON=python"
    start "NetPulse API" cmd /k ""%NETPULSE_PYTHON%" -m uvicorn api:app --host 127.0.0.1 --port 8000"
    echo Waiting for backend readiness...
    powershell -NoProfile -Command "for ($i=0; $i -lt 20; $i++) { try { $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health/ready' -TimeoutSec 2; if ($r.ready) { Write-Host 'Backend ready.'; exit 0 } } catch {}; Start-Sleep -Milliseconds 500 }; Write-Host 'Warning: Backend did not respond in time.'; exit 0"
)

:: 2. Print LAN URLs
echo.
echo LAN IPv4 addresses:
powershell -NoProfile -Command "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.PrefixOrigin -ne 'WellKnown' } | ForEach-Object { Write-Host ('  http://' + $_.IPAddress + ':5173') }"
echo.

:: 3. Check if port 5173 is already in use (e.g. local-only Vite)
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 5173 -State Listen -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"
if %errorlevel%==0 (
    echo Port 5173 is already in use. Stop the existing Vite process first if you want to expose it with --host.
    pause
    exit /b 1
)

echo Starting NetPulse Frontend (0.0.0.0:5173)...
call npm --prefix frontend run dev -- --host
