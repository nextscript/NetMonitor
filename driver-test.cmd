@echo off
rem Prueft die Bandbreitensteuerung mit dem echten Treiber (als Administrator starten)
cd /d "%~dp0"
set "PATH=C:\Qt\6.10.3\msvc2022_64\bin;%PATH%"
set NM_DRIVER=1
if not defined NM_TESTS set NM_TESTS=driverFull
build\tests.exe %NM_TESTS% -o build\driver.txt,txt
echo fertig %errorlevel% > build\driver.done
