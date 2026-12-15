@echo off
chcp 65001 >nul
setlocal

rem ============================================================
rem OPSTcontroller 唯一构建入口（对应更改 8：收敛构建配置）
rem
rem 用法: build.bat [输出目录]
rem   输出目录缺省: %USERPROFILE%\Desktop\OPSTcontroller_Release
rem   PyInstaller 产物落在: <输出目录>\dist_tp\OPSTcontroller\
rem
rem 说明:
rem   - spec 必须传绝对路径，否则 PyInstaller 报 "Spec file not found"
rem   - 本脚本只负责构建；发布组装 / 打 zip 由 release.py 完成
rem ============================================================

set "ROOT=%~dp0"
set "OUTDIR=%~1"
if "%OUTDIR%"=="" set "OUTDIR=%USERPROFILE%\Desktop\OPSTcontroller_Release"

rem 切到脚本目录，保证 spec 内相对入口（extension_protector.py）可解析
cd /d "%ROOT%"

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo [build] 脚本目录: %ROOT%
echo [build] 输出目录: %OUTDIR%
echo [build] 产物位置: %OUTDIR%\dist_tp\OPSTcontroller\
echo.

"%ROOT%.venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --distpath "%OUTDIR%\dist_tp" "%ROOT%OPSTcontroller.spec"
if errorlevel 1 goto :fail

echo.
echo [build] 构建完成: %OUTDIR%\dist_tp\OPSTcontroller\
exit /b 0

:fail
echo.
echo [build] 构建失败，请检查上方日志。
exit /b 1
