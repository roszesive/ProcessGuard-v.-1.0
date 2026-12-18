@echo off
chcp 65001 >nul
title ProcessGuard - сборка EXE
echo ==========================================
echo   ProcessGuard - сборка Windows EXE
echo ==========================================
where py >nul 2>nul
if errorlevel 1 (
  echo Не найден Python Launcher. Установите Python 3.11 или 3.12 с python.org
  pause
  exit /b 1
)
py -3 -m pip install --upgrade pip
py -3 -m pip install -r requirements.txt pyinstaller
if errorlevel 1 (
  echo Не удалось установить зависимости.
  pause
  exit /b 1
)
py -3 -m PyInstaller --noconfirm --clean --onefile --windowed --name ProcessGuard processguard.py
if errorlevel 1 (
  echo Сборка завершилась с ошибкой.
  pause
  exit /b 1
)
echo.
echo ГОТОВО! EXE находится в папке dist\ProcessGuard.exe
pause
