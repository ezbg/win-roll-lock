@echo off
REM Double-click this file. A .ps1 opens in Notepad when double-clicked, this launcher runs it.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall.ps1" %*
