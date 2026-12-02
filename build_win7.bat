@echo off
setlocal

where x86_64-w64-mingw32-g++ >nul 2>&1
if errorlevel 1 goto msvc

x86_64-w64-mingw32-windres -Ires -ires\resource.rc -ores\resource_x64.o
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ ^
  -o wannasmile_x64.exe src\main.cpp src\aes.cpp src\bigint.cpp src\recover.cpp src\procdump.cpp src\grab.cpp src\clean.cpp src\smart.cpp src\gui.cpp res\resource_x64.o ^
  -lpsapi -ladvapi32 -luser32 -lshell32 -lole32 -lcomctl32

i686-w64-mingw32-windres -Ires -ires\resource.rc -ores\resource_x86.o
i686-w64-mingw32-g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ ^
  -o wannasmile_x86.exe src\main.cpp src\aes.cpp src\bigint.cpp src\recover.cpp src\procdump.cpp src\grab.cpp src\clean.cpp src\smart.cpp src\gui.cpp res\resource_x86.o ^
  -lpsapi -ladvapi32 -luser32 -lshell32 -lole32 -lcomctl32

x86_64-w64-mingw32-windres -Ires -ires\scan.rc -ores\scan_x64.o
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ ^
  -o wannascan_x64.exe src\scan.cpp src\aes.cpp src\bigint.cpp src\recover.cpp res\scan_x64.o ^
  -lpsapi -ladvapi32 -luser32

i686-w64-mingw32-windres -Ires -ires\scan.rc -ores\scan_x86.o
i686-w64-mingw32-g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ ^
  -o wannascan_x86.exe src\scan.cpp src\aes.cpp src\bigint.cpp src\recover.cpp res\scan_x86.o ^
  -lpsapi -ladvapi32 -luser32

x86_64-w64-mingw32-windres -Ires -ires\testcrypt.rc -ores\testcrypt_x64.o
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ ^
  -o wtestcrypt_x64.exe src\wtestcrypt.cpp src\bigint.cpp res\testcrypt_x64.o -ladvapi32

i686-w64-mingw32-windres -Ires -ires\testcrypt.rc -ores\testcrypt_x86.o
i686-w64-mingw32-g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ ^
  -o wtestcrypt_x86.exe src\wtestcrypt.cpp src\bigint.cpp res\testcrypt_x86.o -ladvapi32

goto done

:msvc
cl /nologo /std:c++17 /O2 /EHsc /utf-8 /DUNICODE /D_UNICODE ^
  src\main.cpp src\aes.cpp src\bigint.cpp src\recover.cpp src\procdump.cpp src\grab.cpp ^
  /Fe:wannasmile.exe /link psapi.lib advapi32.lib user32.lib
if errorlevel 1 goto done
del *.obj >nul 2>&1

:done
echo.
echo built binaries are in this folder
pause
