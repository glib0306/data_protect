@echo off
rem Builds build\dpls-sdk.jar with any JDK 8 or later (no Maven/Gradle needed, nothing is downloaded).
setlocal
if defined JAVA_HOME (set "JBIN=%JAVA_HOME%\bin\") else (set "JBIN=")
if exist build\classes rmdir /s /q build\classes
mkdir build\classes
dir /s /b src\main\java\*.java > build\sources.txt
"%JBIN%javac" -encoding UTF-8 -source 1.8 -target 1.8 -d build\classes @build\sources.txt || exit /b 1
echo Main-Class: com.dpls.sdk.Main> build\manifest.txt
"%JBIN%jar" cfm build\dpls-sdk.jar build\manifest.txt -C build\classes . || exit /b 1
"%JBIN%java" -jar build\dpls-sdk.jar selftest
