@echo off
setlocal
set "JAR_PATH=%~dp0target\sentinel-log-1.0.0.jar"
if not exist "%JAR_PATH%" (
    echo [ERROR] No se encuentra el JAR. Ejecuta mvn package primero.
    exit /b 1
)
java -jar "%JAR_PATH%" %*
exit /b %ERRORLEVEL%
