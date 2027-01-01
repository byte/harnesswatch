@echo off
setlocal
rem Stock Visual Studio x64 tools and Windows SDK. No downloads or installation.
if not defined VSCMD_VER (
    for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%i\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64
)
if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" (
    echo Run in an x64 Native Tools Command Prompt for Visual Studio. 1>&2
    exit /b 1
)
if not exist .build mkdir .build
cl /nologo /std:c17 /W4 /WX /O2 /MT /Fo.build\windowsguard.obj /Fe.build\windowsguard.exe windowsguard.c fwpuclnt.lib ws2_32.lib || exit /b 1
cl /nologo /std:c17 /W4 /WX /O2 /MT /DWINDOWS_GUARD_PROBE /Fo.build\windowsguard-probe.obj /Fe.build\windowsguard-probe.exe windowsguard.c ws2_32.lib || exit /b 1
