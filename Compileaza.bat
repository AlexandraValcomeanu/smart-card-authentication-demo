@echo off
cd /d "%~dp0"
if not exist build mkdir build
javac -encoding UTF-8 --release 17 -d build src\SmartCardDemo.java
if errorlevel 1 goto error
jar --create --file SmartCardDemo.jar --main-class SmartCardDemo -C build . -C resources .
if errorlevel 1 goto error
java -jar SmartCardDemo.jar --self-test
pause
exit /b
:error
echo Compilarea a esuat. Verifica instalarea JDK 17 sau mai nou.
pause
