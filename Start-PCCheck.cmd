@echo off
rem FiveM PC Check launcher: starts PCCheck.ps1 (asks for Administrator).
rem After the check both this file and PCCheck.ps1 delete themselves; only the report stays on the Desktop.
title FiveM PC Check
if not exist "%~dp0PCCheck.ps1" (
  echo PCCheck.ps1 lipseste langa acest fisier.
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0PCCheck.ps1" -Launcher "%~f0"
