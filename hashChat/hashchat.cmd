@echo off
rem hashChat launcher: runs like a script without shipping an .exe.
rem On first run (or after source changes) it compiles hashchat.cpp + vendor\monocypher.c
rem with MSVC into %LOCALAPPDATA%\hashchat\hashchat.exe and then runs it.
setlocal EnableExtensions
set "ROOT=%~dp0"
set "CACHE=%LOCALAPPDATA%\hashchat"
set "OUT=%CACHE%\hashchat.exe"
set "STAMP=%CACHE%\hashchat.stamp"
set "SRC1=%ROOT%hashchat.cpp"
set "SRC2=%ROOT%vendor\monocypher.c"
set "SRC3=%ROOT%vendor\monocypher.h"

if not exist "%CACHE%" mkdir "%CACHE%"
set "NEWSTAMP="
for %%F in ("%SRC1%" "%SRC2%" "%SRC3%") do call set "NEWSTAMP=%%NEWSTAMP%%%%~tF:%%~zF;"
set "OLDSTAMP="
if exist "%STAMP%" set /p OLDSTAMP=<"%STAMP%"
if exist "%OUT%" if "%OLDSTAMP%"=="%NEWSTAMP%" goto run

call :build
if errorlevel 1 exit /b 1
>"%STAMP%" echo(%NEWSTAMP%

:run
"%OUT%" %*
exit /b %ERRORLEVEL%

:build
echo Building hashchat (C++20, MSVC)...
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
if exist "%OUT%" del /q "%OUT%" >nul 2>&1
cl /nologo /std:c++20 /utf-8 /EHsc /O2 /MT /W3 /wd4244 /DNDEBUG /D_CRT_SECURE_NO_WARNINGS /I"%ROOT%vendor" /Fe:"%OUT%" /Fo:"%CACHE%\\" "%SRC1%" "%SRC2%" /link /SUBSYSTEM:CONSOLE
if errorlevel 1 (
  echo Build failed.
  exit /b 1
)
exit /b 0
