@echo off
setlocal
cd /d "%~dp0"
if not exist .venv (
  py -m venv .venv
  if errorlevel 1 goto error
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
if errorlevel 1 goto error
pip install -r requirements.txt
if errorlevel 1 goto error
python train_model.py
if errorlevel 1 goto error
python app.py
goto end
:error
echo.
echo Setup failed. Check the error above and confirm Python 3.10+ is installed.
pause
:end
endlocal
