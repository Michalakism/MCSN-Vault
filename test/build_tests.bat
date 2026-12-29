@echo off
setlocal
set SRC=%~dp0..
set OUT=%~dp0
set OBJ=%~dp0obj

if not exist "%OBJ%" mkdir "%OBJ%"

cl /nologo /EHsc /O2 /W3 /MD /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN ^
   /I"%SRC%\argon2\include" /Fo"%OBJ%\\" ^
   "%SRC%\vault.cpp" ^
   "%SRC%\kdbx_export.cpp" ^
   "%SRC%\password_generator.cpp" ^
   "%SRC%\argon2\src\argon2.c" ^
   "%SRC%\argon2\src\core.c" ^
   "%SRC%\argon2\src\encoding.c" ^
   "%SRC%\argon2\src\opt.c" ^
   "%SRC%\argon2\src\thread.c" ^
   "%SRC%\argon2\src\blake2\blake2b.c" ^
   "%~dp0core_tests.cpp" ^
   /link /OUT:"%OUT%core_tests.exe" user32.lib advapi32.lib crypt32.lib bcrypt.lib shell32.lib ole32.lib

if errorlevel 1 exit /b 1
echo Build OK
endlocal
