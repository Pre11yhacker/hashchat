@echo off
rem Builds hashchat.exe (if needed) and the C++ test runner into %LOCALAPPDATA%\hashchat,
rem then runs all tests. Requires MSVC (Visual Studio Build Tools, C++ workload).
setlocal EnableExtensions
set "ROOT=%~dp0"
set "CACHE=%LOCALAPPDATA%\hashchat"
set "TESTS=%CACHE%\hashchat_tests.exe"
set "HASHCHAT_EXE=%CACHE%\hashchat.exe"

call "%ROOT%hashchat.cmd" --version >nul
if errorlevel 1 exit /b 1

if exist "%TESTS%" del /q "%TESTS%" >nul 2>&1
call :build
if errorlevel 1 exit /b 1
"%TESTS%" %*
exit /b %ERRORLEVEL%

:build
echo Building tests (C++20, MSVC)...
if defined VSCMD_VER goto compile
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto try_cl
set "VSINST="
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINST=%%I"
if not defined VSINST goto try_cl
if exist "%VSINST%\VC\Auxiliary\Build\vcvars64.bat" call "%VSINST%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
:try_cl
where cl >nul 2>&1
if errorlevel 1 (
  echo Error: MSVC compiler ^(cl.exe^) not found. Install Visual Studio Build Tools with the C++ workload.
  exit /b 1
)
:compile
cl /nologo /std:c++20 /utf-8 /EHsc /O2 /MT /W3 /wd4244 /D_CRT_SECURE_NO_WARNINGS /I"%ROOT%vendor" /Fe:"%TESTS%" /Fo:"%CACHE%\\" "%ROOT%tests\tests.cpp" "%ROOT%vendor\monocypher.c" /link /SUBSYSTEM:CONSOLE
if errorlevel 1 exit /b 1
exit /b 0
