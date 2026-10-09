@echo off
rem Command-line build for both projects.  Usage: Build.cmd [Debug|Release]
setlocal EnableExtensions

set "ROOT=%~dp0"
set "MSBUILD=C:\Program Files\Microsoft Visual Studio\18\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe"
set "CONFIG=%~1"
if "%CONFIG%"=="" set "CONFIG=Debug"

if not exist "%MSBUILD%" (
	echo [Build] MSBuild not found at "%MSBUILD%".
	exit /b 1
)

if not exist "%ROOT%ThirdParty\musa\Musa.Runtime\build\native\Config\Musa.Runtime.Config.props" (
	echo [Build] Musa packages missing, fetching...
	powershell -ExecutionPolicy Bypass -NoProfile -File "%ROOT%tools\fetch-musa.ps1"
	if errorlevel 1 (
		echo [Build] fetch-musa.ps1 failed.
		exit /b 1
	)
)

echo [Build] Configuration=%CONFIG% Platform=x64
"%MSBUILD%" "%ROOT%TestACString.sln" /p:Configuration=%CONFIG% /p:Platform=x64 /m /v:m
exit /b %ERRORLEVEL%
