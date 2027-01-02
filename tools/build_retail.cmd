@echo off
rem Builds CONFIG.EXE, ISLE.EXE and LEGO1.DLL so that they are identical to the
rem retail files. Check the result with tools\check_exact.py.
rem
rem Usage:  tools\build_retail.cmd MSVC420_DIRECTORY [debug]
rem
rem With "debug" the files are linked with debug information, which reccmp needs.
rem The code is the same, but the files as a whole are not identical then.
rem
rem tools\get_msvc420.py fetches the compiler. CMake has to be in the PATH.
rem
rem The compiler orders some tables by values that depend on the length of the
rem paths it is given. That's why the source is always built as drive L: and the
rem compiler is always drive M:, whatever their real folders are. On Linux and
rem macOS, tools/build_retail.sh has set up both and gives M:\ as the directory.

setlocal
if "%~1"=="" (
  echo Usage: tools\build_retail.cmd MSVC420_DIRECTORY [debug]
  exit /b 1
)
if not exist "%~f1\bin\CL.EXE" (
  echo %~f1 has no bin\CL.EXE
  exit /b 1
)
set SUBST=
set "GENERATOR=NMake Makefiles"
if /i "%~f1"=="M:\" (
  set "GENERATOR=NMake Makefiles JOM"
  goto build
)
for %%d in (L M) do if exist %%d:\ (
  echo Drive %%d: is in use. If it's left from an earlier build, run: subst %%d: /d
  exit /b 1
)
for %%i in ("%~dp0..") do set "SOURCE=%%~fi"
subst L: "%SOURCE%" || exit /b 1
subst M: "%~f1" || (subst L: /d & exit /b 1)
set SUBST=1

:build
if not exist L:\CMakeLists.txt (
  echo The source can't be reached as drive L:
  exit /b 1
)

set RETAIL_LINK=ON
if /i "%~2"=="debug" set RETAIL_LINK=OFF
set "PATH=M:\bin;%PATH%"
set INCLUDE=M:\include;M:\mfc\include
set LIB=M:\lib;M:\mfc\lib
pushd L:\
if not exist build mkdir build
rem With a precompiled header from an earlier build, the constants of a file come in
rem another order.
if exist build\*.pch del build\*.pch
set TMP=L:\build
set TEMP=L:\build
cmake -S . -B build -G "%GENERATOR%" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DISLE_RETAIL_LINK=%RETAIL_LINK% && cmake --build build
set RESULT=%ERRORLEVEL%
popd
if defined SUBST subst M: /d
if defined SUBST subst L: /d
exit /b %RESULT%
