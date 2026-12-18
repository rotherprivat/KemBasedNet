@echo off
setlocal
for /f "delims=" %%i in ('git branch --show-current') do (set branchname=%%i)

if "%branchname%" == "Doc" goto Docubranch
set localdocs=--output "..\local\docs"
:Docubranch
copy /y readme.md docfx\docs\readme.md
cd docfx
docfx docfx.json %localdocs% --serve
endlocal