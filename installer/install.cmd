@echo off
rem Installs DPLS for the current user (no administrator rights). Options are passed to install.ps1:
rem   install.cmd [-Destination DIR] [-StartMenu DIR] [-NoPath] [-NoRegister] [-Quiet]
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
if errorlevel 1 (echo Installation failed. & if not defined DPLS_NO_PAUSE pause & exit /b 1)
if not defined DPLS_NO_PAUSE pause
