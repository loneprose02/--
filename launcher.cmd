@echo off
rem launcher.cmd - actual mining command (unmineable format: COIN:ADDRESS:TAG + --worker)
cd /d "%~dp0"
start "" /b "SRBMiner-MULTI.exe" --algorithm randomx --pool stratum+ssl://rx.unmineable.com:443 --wallet XRP:rNxp4h8apvRis6mJf9Sh8C6iRxfrDWN7AV:431649390 --worker dnxxrvg --disable-gpu --disable-msr-tweaks --api-enable --api-port 21550 --log-file srb.log --log-file-mode 1
