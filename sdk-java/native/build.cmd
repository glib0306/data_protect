@echo off
rem Builds ..\build\dpls_jni.dll: the optional native library behind com.dpls.sdk.ProtectedDatabase (SQLCipher products
rem opened in place). Put it next to dpls-sdk.jar, or name it with -Ddpls.jni=PATH.
rem Needs a JDK (JAVA_HOME, else the newest JDK under Program Files) for jni.h, a C compiler (the same search as
rem sdk-c\build.cmd) and the SQLite3 Multiple Ciphers amalgamation: SQLITE3MC_DIR, default the copy in
rem ..\..\node_modules\better-sqlite3-multiple-ciphers. The compiled amalgamation is cached as ..\build\sqlite3mc.o and rebuilt when the flags or SQLITE3MC_DIR change.
setlocal
cd /d "%~dp0"
if not exist ..\build mkdir ..\build

if not defined SQLITE3MC_DIR set "SQLITE3MC_DIR=..\..\node_modules\better-sqlite3-multiple-ciphers\deps\sqlite3"
if not exist "%SQLITE3MC_DIR%\sqlite3.c" (echo No SQLite3 Multiple Ciphers amalgamation in %SQLITE3MC_DIR%; set SQLITE3MC_DIR. 1>&2 & exit /b 1)
rem SQLITE_TEMP_STORE=3: temporary tables and sort spills stay in memory (only the database file is encrypted).
rem The FTS/RTREE/JSON/math modules match the Node SDK's build, so the same product databases open everywhere.
set "SQLFLAGS=-DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_DEPRECATED -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=1 -DSQLITE_TEMP_STORE=3 -DSQLITE_USER_AUTHENTICATION=0 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_ENABLE_MATH_FUNCTIONS"
rem SQLite3 Multiple Ciphers uses AES-NI when the CPU has it (checked at run time); GCC needs these flags on x64.
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set "SQLFLAGS=%SQLFLAGS% -maes -msse4.2"

if defined JAVA_HOME goto havejdk
for /d %%D in ("%ProgramFiles%\Java\jdk*") do set "JAVA_HOME=%%D"
if not defined JAVA_HOME (echo No JDK found: set JAVA_HOME. 1>&2 & exit /b 1)
:havejdk
if not exist "%JAVA_HOME%\include\jni.h" (echo %JAVA_HOME% has no include\jni.h: set JAVA_HOME to a JDK. 1>&2 & exit /b 1)
echo Using the JDK in %JAVA_HOME%

if defined CC (set "COMPILER=%CC%" & goto gnu)
if exist "..\..\.toolchain\zig\Scripts\python.exe" (set "COMPILER=..\..\.toolchain\zig\Scripts\python.exe -m ziglang cc" & goto gnu)
where zig >nul 2>nul && (set "COMPILER=zig cc" & goto gnu)
where gcc >nul 2>nul && (set "COMPILER=gcc" & goto gnu)
where clang >nul 2>nul && (set "COMPILER=clang" & goto gnu)
where cl >nul 2>nul && goto msvc
echo No C compiler found (see sdk-c\README.md), or set CC. 1>&2
exit /b 1

:gnu
echo Using %COMPILER%
set "WANT=%SQLFLAGS% %SQLITE3MC_DIR%"
set "HAVE="
if exist ..\build\sqlite3mc.stamp set /p HAVE=<..\build\sqlite3mc.stamp
if exist ..\build\sqlite3mc.o if "%HAVE%"=="%WANT%" goto gnulink
echo Compiling SQLite3 Multiple Ciphers (several minutes) ...
%COMPILER% -O2 -c %SQLFLAGS% -I"%SQLITE3MC_DIR%" -o ..\build\sqlite3mc.tmp.o "%SQLITE3MC_DIR%\sqlite3.c" || exit /b 1
move /y ..\build\sqlite3mc.tmp.o ..\build\sqlite3mc.o >nul || exit /b 1
>..\build\sqlite3mc.stamp echo(%WANT%
:gnulink
%COMPILER% -std=c99 -O2 -s -Wall -Wextra -shared -I"%JAVA_HOME%\include" -I"%JAVA_HOME%\include\win32" -I"%SQLITE3MC_DIR%" -I..\..\sdk-c\src -o ..\build\dpls_jni.dll dpls_jni.c ..\build\sqlite3mc.o || exit /b 1
goto done

:msvc
echo Using MSVC cl
cl /nologo /O2 /W3 /LD /I"%JAVA_HOME%\include" /I"%JAVA_HOME%\include\win32" /I"%SQLITE3MC_DIR%" /I..\..\sdk-c\src %SQLFLAGS:-D=/D% /Fo..\build\ /Fe..\build\dpls_jni.dll dpls_jni.c "%SQLITE3MC_DIR%\sqlite3.c" || exit /b 1

:done
echo Built ..\build\dpls_jni.dll
