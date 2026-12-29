@echo off
rem Baut NetMonitor und legt die fertige App in dist\NetMonitor ab
setlocal
cd /d "%~dp0"
call "%~dp0build.bat" NetMonitor || exit /b 1
if not defined QT_DIR set "QT_DIR=C:\Qt\6.10.3\msvc2022_64"
if not exist dist\NetMonitor\data mkdir dist\NetMonitor\data
copy /y build\NetMonitor.exe dist\NetMonitor\ >nul || exit /b 1
rem DNS-Dienst: Go ohne cgo, mit festen Versionen aus go.mod und go.sum
where go >nul 2>nul || (echo Go fehlt: https://go.dev/dl & exit /b 1)
pushd dns & set "CGO_ENABLED=0" & set "GOOS=windows" & set "GOARCH=amd64" & set "GOMAXPROCS=4"
go build -p 4 -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o ..\dist\NetMonitor\netmonitor-dns.exe . || (popd & exit /b 1)
popd
if not exist dist\NetMonitor\windivert mkdir dist\NetMonitor\windivert
for %%W in (WinDivert.dll WinDivert64.sys LICENSE) do copy /y third_party\windivert\%%W dist\NetMonitor\windivert\ >nul || exit /b 1
xcopy /y /d /q data dist\NetMonitor\data >nul
if not exist dist\NetMonitor\lang mkdir dist\NetMonitor\lang
copy /y lang\* dist\NetMonitor\lang\ >nul || exit /b 1
"%QT_DIR%\bin\windeployqt.exe" --release --no-translations --no-opengl-sw --no-system-d3d-compiler --no-compiler-runtime dist\NetMonitor\NetMonitor.exe >nul || exit /b 1
for %%P in (qsqlibase qsqlmimer qsqloci qsqlodbc qsqlpsql) do if exist dist\NetMonitor\sqldrivers\%%P.dll del dist\NetMonitor\sqldrivers\%%P.dll
if not defined VCREDIST set "VCREDIST=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Redist\MSVC"
for /d %%D in ("%VCREDIST%\14.*") do if exist "%%D\x64\Microsoft.VC143.CRT" copy /y "%%D\x64\Microsoft.VC143.CRT\*.dll" dist\NetMonitor\ >nul
if not exist dist\NetMonitor\vcruntime140_1.dll echo C++-Laufzeit fehlt, VCREDIST pruefen & exit /b 1
echo Fertig: dist\NetMonitor\NetMonitor.exe
