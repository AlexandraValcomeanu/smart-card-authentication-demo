@echo off
cd /d "%~dp0"
java -jar SmartCardDemo.jar
if errorlevel 1 pause
