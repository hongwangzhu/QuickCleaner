@echo off
setlocal
set "CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "WPF=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF"
set "ROOT=%~dp0"

"%CSC%" /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 ^
  /out:"%ROOT%QuickCleaner.exe" ^
  /win32manifest:"%ROOT%app.manifest" ^
  /win32icon:"%ROOT%app.ico" ^
  /r:"%WPF%\PresentationCore.dll" ^
  /r:"%WPF%\PresentationFramework.dll" ^
  /r:"%WPF%\WindowsBase.dll" ^
  /r:System.Xaml.dll ^
  /r:System.Management.dll ^
  /r:System.ServiceProcess.dll ^
  /r:System.Web.Extensions.dll ^
  "%ROOT%Program.cs"

exit /b %errorlevel%
