@echo off
REM Build the PEN-300 Module 04 lab artifacts (all 64-bit).
REM
REM Run from an "x64 Native Tools Command Prompt for VS 2022" so cl.exe targets
REM 64-bit (VS 2022 Build Tools, free, "Desktop development with C++"). nasm must
REM be on PATH (winget install NASM.NASM, pin 2.16.x) for the shellcode.
REM
REM Usage:
REM    build.bat                 -> build victim.exe, benign.dll, inject.exe
REM    build.bat payload         -> also assemble msgbox_x64.asm -> msgbox.bin and
REM                                 check it with extract.py
REM
REM Which injector it builds: inject_skeleton.c if present (your work), else
REM ..\answers\inject.c (the reference). Edit the line below to force one.

setlocal
where cl >nul 2>nul
if errorlevel 1 (
    echo [!] cl.exe not found. Open an "x64 Native Tools Command Prompt for VS 2022".
    exit /b 1
)

echo [*] Building victim.exe (benign injection target)...
cl /nologo /Zi victim.c /Fe:victim.exe
if errorlevel 1 ( echo [!] victim build failed & exit /b 1 )

echo [*] Building benign.dll (DllMain MessageBox payload)...
cl /nologo /LD /Zi benign_dll.c /Fe:benign.dll user32.lib
if errorlevel 1 ( echo [!] benign.dll build failed & exit /b 1 )

set INJSRC=inject_skeleton.c
if not exist inject_skeleton.c set INJSRC=..\answers\inject.c
echo [*] Building inject.exe from %INJSRC% ...
cl /nologo /Zi "%INJSRC%" /Fe:inject.exe
if errorlevel 1 ( echo [!] injector build failed & exit /b 1 )
echo [+] victim.exe, benign.dll, inject.exe built.

if not "%~1"=="payload" goto :done

where nasm >nul 2>nul
if errorlevel 1 ( echo [!] nasm not found on PATH. & exit /b 1 )
echo [*] Assembling msgbox_x64.asm -> msgbox.bin ...
echo [*] (If hand-assembly misbehaves, see the honesty note in msgbox_x64.asm:
echo [*]  msfvenom windows/x64/messagebox produces an equivalent BENIGN msgbox.bin.)
nasm -f bin msgbox_x64.asm -o msgbox.bin
if errorlevel 1 ( echo [!] nasm failed - use the msfvenom benign fallback & exit /b 1 )
where python >nul 2>nul
if not errorlevel 1 python extract.py msgbox.bin

:done
echo.
echo [+] Done. Start the target:   victim.exe --alertable
echo [+] then inject, e.g.:        inject.exe dll ^<pid^> %CD%\benign.dll
endlocal
