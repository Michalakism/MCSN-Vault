@echo off
setlocal

where cl >nul 2>nul
if %errorlevel% equ 0 goto :found_cl

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo Could not find vswhere.exe. Run from a Visual Studio x64 Developer Command Prompt.
    exit /b 1
)
set "VSINSTALL="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
if not defined VSINSTALL (
    echo Could not locate a Visual Studio installation with C++ build tools.
    exit /b 1
)
call "%VSINSTALL%\VC\Auxiliary\Build\vcvarsall.bat" x64
if %errorlevel% neq 0 (
    echo Failed to set up build environment
    exit /b 1
)

:found_cl

set "SRC=%~dp0"
if "%SRC:~-1%"=="\" set "SRC=%SRC:~0,-1%"
set "OUT=%SRC%\bin\Release"
set "OBJ=%SRC%\obj"

if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"

echo Compiling resources...
rc /nologo /fo "%OBJ%\MCSN Passwords.res" "%SRC%\MCSN Passwords.rc"
if %errorlevel% neq 0 (
    echo Resource compile FAILED
    exit /b 1
)

echo Compiling...
cl /nologo /EHsc /O2 /W3 /MT /guard:cf /Gy /Oi /DUNICODE /D_UNICODE /DNDEBUG /DWIN32_LEAN_AND_MEAN ^
    /I"%SRC%\argon2\include" ^
    /Fo"%OBJ%\\" ^
    "%SRC%\MCSN Passwords.cpp" ^
    "%SRC%\vault.cpp" ^
    "%SRC%\kdbx_export.cpp" ^
    "%SRC%\password_generator.cpp" ^
    "%SRC%\argon2\src\argon2.c" ^
    "%SRC%\argon2\src\core.c" ^
    "%SRC%\argon2\src\encoding.c" ^
    "%SRC%\argon2\src\opt.c" ^
    "%SRC%\argon2\src\thread.c" ^
    "%SRC%\argon2\src\blake2\blake2b.c" ^
    "%OBJ%\MCSN Passwords.res" ^
    /link /OUT:"%OUT%\MCSN Vault.exe" ^
    /SUBSYSTEM:WINDOWS /OPT:REF /OPT:ICF ^
    /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF ^
    /DEPENDENTLOADFLAG:0x800 ^
    /MANIFEST:EMBED /MANIFESTINPUT:"%SRC%\app.manifest" ^
    user32.lib gdi32.lib comdlg32.lib shell32.lib advapi32.lib crypt32.lib bcrypt.lib gdiplus.lib ole32.lib wtsapi32.lib

if %errorlevel% neq 0 (
    echo Build FAILED
    exit /b 1
)

echo Build SUCCESS
