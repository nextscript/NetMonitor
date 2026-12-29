@echo off
rem Baut NetMonitor. Zusatzziele: build.bat tests NetMonitorDev
setlocal
cd /d "%~dp0"
if not defined QT_DIR set "QT_DIR=C:\Qt\6.10.3\msvc2022_64"
if not defined VCVARS set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%" >nul || exit /b 1
if not exist build\build.ninja cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_COMPILER=cl -DCMAKE_CXX_COMPILER=cl -DCMAKE_PREFIX_PATH="%QT_DIR%" || exit /b 1
if "%~1"=="" (cmake --build build --parallel 4) else (cmake --build build --parallel 4 --target %*)
