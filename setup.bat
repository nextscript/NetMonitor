@echo off
rem Baut die App und daraus dist\NetMonitor-Setup.exe
setlocal
cd /d "%~dp0"
call "%~dp0package.bat" || exit /b 1
python setup\list.py dist\NetMonitor build\files.nsh || exit /b 1
"C:\Program Files (x86)\NSIS\makensis.exe" /V2 /DLIST=..\build\files.nsh /DTASK=NetMonitor setup\setup.nsi || exit /b 1
echo Fertig: dist\NetMonitor-Setup.exe
