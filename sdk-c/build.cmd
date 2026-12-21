@echo off
rem Builds the DPLS C SDK on Windows and runs its self-test:
rem   build\dpls-c.exe   command-line tool (same commands as the Java SDK)
rem   build\dpls.dll     the SDK as a DLL, with build\dpls.lib (import library)
rem Compiler, first found: %CC% (gcc/clang style), Zig in ..\.toolchain\zig, zig, gcc, clang, cl (MSVC).
rem
rem SQLCipher products (dpls_open_protected_sqlite and the "query" command) need SQLite3 Multiple Ciphers, the engine
rem the Node SDK uses. Set SQLITE3MC_DIR to the folder holding its amalgamation (sqlite3.c, sqlite3.h). Default: the
rem copy in ..\node_modules\better-sqlite3-multiple-ciphers, when present. SQLITE3MC_DIR=none builds without it.
rem The compiled amalgamation is kept as build\sqlite3mc.o (it takes minutes) and rebuilt when the flags or
rem SQLITE3MC_DIR change (build\sqlite3mc.stamp). With SQLite included, dpls.dll also exports the sqlite3_* functions.
setlocal
cd /d "%~dp0"
set "SRC=src\dpls.c src\cbor.c src\crypto.c src\platform.c"
set "LIBS=-lbcrypt -lcrypt32 -lncrypt -lws2_32"
rem SQLITE_TEMP_STORE=3: temporary tables and sort spills stay in memory (only the database file is encrypted).
rem The FTS/RTREE/JSON/math modules match the Node SDK's build, so the same product databases open everywhere.
set "SQLFLAGS=-DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_DEPRECATED -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=1 -DSQLITE_TEMP_STORE=3 -DSQLITE_USER_AUTHENTICATION=0 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_ENABLE_MATH_FUNCTIONS"
rem SQLite3 Multiple Ciphers uses AES-NI when the CPU has it (checked at run time); GCC needs these flags on x64.
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set "SQLFLAGS=%SQLFLAGS% -maes -msse4.2"
set "SQLDEF="
set "SQLOBJ="
if not exist build mkdir build

if not defined SQLITE3MC_DIR if exist "..\node_modules\better-sqlite3-multiple-ciphers\deps\sqlite3\sqlite3.c" set "SQLITE3MC_DIR=..\node_modules\better-sqlite3-multiple-ciphers\deps\sqlite3"
if /i "%SQLITE3MC_DIR%"=="none" set "SQLITE3MC_DIR="
if not defined SQLITE3MC_DIR goto compiler
if not exist "%SQLITE3MC_DIR%\sqlite3.c" (echo SQLITE3MC_DIR has no sqlite3.c: %SQLITE3MC_DIR% 1>&2 & exit /b 1)
echo With SQLite3 Multiple Ciphers from %SQLITE3MC_DIR%
set SQLDEF=-DDPLS_WITH_SQLITE -I"%SQLITE3MC_DIR%"

:compiler
if defined CC (set "COMPILER=%CC%" & goto gnu)
if exist "..\.toolchain\zig\Scripts\python.exe" (set "COMPILER=..\.toolchain\zig\Scripts\python.exe -m ziglang cc" & goto gnu)
where zig >nul 2>nul && (set "COMPILER=zig cc" & goto gnu)
where gcc >nul 2>nul && (set "COMPILER=gcc" & goto gnu)
where clang >nul 2>nul && (set "COMPILER=clang" & goto gnu)
where cl >nul 2>nul && goto msvc
echo No C compiler found. Install Zig (see README.md), MinGW-w64, LLVM or Visual Studio Build Tools, or set CC. 1>&2
exit /b 1

:gnu
echo Using %COMPILER%
if not defined SQLITE3MC_DIR goto gnulink
set "SQLOBJ=build\sqlite3mc.o"
set "WANT=%SQLFLAGS% %SQLITE3MC_DIR%"
set "HAVE="
if exist build\sqlite3mc.stamp set /p HAVE=<build\sqlite3mc.stamp
if exist build\sqlite3mc.o if "%HAVE%"=="%WANT%" goto gnulink
echo Compiling SQLite3 Multiple Ciphers (several minutes) ...
%COMPILER% -O2 -c %SQLFLAGS% "-DSQLITE_API=__declspec(dllexport)" -I"%SQLITE3MC_DIR%" -o build\sqlite3mc.tmp.o "%SQLITE3MC_DIR%\sqlite3.c" || exit /b 1
move /y build\sqlite3mc.tmp.o build\sqlite3mc.o >nul || exit /b 1
>build\sqlite3mc.stamp echo(%WANT%
:gnulink
%COMPILER% -std=c99 -O2 -s -Wall -Wextra %SQLDEF% -Iinclude -Isrc -o build\dpls-c.exe src\main.c %SRC% %SQLOBJ% %LIBS% -lshell32 || exit /b 1
%COMPILER% -std=c99 -O2 -s -Wall -Wextra -DDPLS_BUILD_DLL %SQLDEF% -shared -Iinclude -Isrc -o build\dpls.dll %SRC% %SQLOBJ% %LIBS% -Wl,--out-implib,build\dpls.lib || exit /b 1
goto test

:msvc
echo Using MSVC cl
set "MSQL="
if defined SQLITE3MC_DIR set MSQL=/DDPLS_WITH_SQLITE /I"%SQLITE3MC_DIR%" %SQLFLAGS:-D=/D% "/DSQLITE_API=__declspec(dllexport)" "%SQLITE3MC_DIR%\sqlite3.c"
cl /nologo /O2 /W3 /Iinclude /Isrc /Fobuild\ /Febuild\dpls-c.exe src\main.c %SRC% %MSQL% bcrypt.lib crypt32.lib ncrypt.lib ws2_32.lib shell32.lib || exit /b 1
cl /nologo /O2 /W3 /LD /DDPLS_BUILD_DLL /Iinclude /Isrc /Fobuild\ /Febuild\dpls.dll %SRC% %MSQL% bcrypt.lib crypt32.lib ncrypt.lib ws2_32.lib || exit /b 1

:test
build\dpls-c.exe selftest || exit /b 1
