@echo off
title SwarmersDPI - Test / Log
cd /d "%~dp0.."
echo Once tepsideki SwarmersDPI simgesinden Cikis yapin!
echo.
echo SwarmersDPI debug modunda 3 dakika calisacak.
echo Bu sirada engelli siteleri / uygulamalari acip deneyin.
echo Bitince "test_log.txt" dosyasini gelistiriciye gonderin.
echo.
start "" /wait "%cd%\SwarmersDPI.exe" --debug --sure 180 --log "%cd%\test_log.txt"
echo Bitti. Log: %cd%\test_log.txt
pause
