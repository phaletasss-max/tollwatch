@echo off
title SOC nivel 1 - cerrar esta ventana lo detiene
cd /d "%~dp0"
rem 1) WSL, si la distro predeterminada tiene Python. 2) Python de Windows.
where wsl.exe >nul 2>nul && wsl.exe -e sh -c "command -v python3" >nul 2>nul && goto wsl
set "PY="
py -3 -c "import sys" >nul 2>nul && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>nul && set "PY=python"
if not defined PY goto nada
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
%PY% -c "import yaml" >nul 2>nul || call :instalar
%PY% -m soc_l1 --abrir %*
goto fin

:wsl
wsl.exe --cd "%~dp0." -- sh ./soc.sh --abrir %*
goto fin

:instalar
echo Instalando PyYAML en .venv...
%PY% -m venv .venv && .venv\Scripts\python.exe -m pip install -q -r requirements.txt
set "PY=.venv\Scripts\python.exe"
exit /b

:nada
echo Hace falta Python 3.9 o posterior, o WSL con una distribucion que lo tenga.
echo Para instalarlo sin admin, ejecuta esto y volve a abrir SOC.cmd:
echo   winget install -e --id Python.Python.3.13 --scope user
echo o descargalo de https://www.python.org/downloads/

:fin
pause
