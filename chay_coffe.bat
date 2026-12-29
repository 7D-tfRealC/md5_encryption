@echo off
setlocal
title Coffe - Demo bam mat khau MD5
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    py -m coffe
    goto :end
)

where python >nul 2>nul
if %errorlevel%==0 (
    python -m coffe
    goto :end
)

echo [LOI] Khong tim thay Python tren may nay.
echo Hay cai Python 3.10 tro len tu https://www.python.org/downloads/
echo Khi cai, nho tich chon "Add python.exe to PATH", roi bam dup file nay lai.

:end
echo.
echo Nhan phim bat ky de dong cua so nay.
pause >nul
endlocal
