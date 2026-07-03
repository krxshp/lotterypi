@echo off
cd /d "C:\Users\Krish\Downloads\bitcoin lottery miner"
"C:\Users\Krish\AppData\Local\Programs\Python\Python314\python.exe" -m pip install -q -r lottery_pi_app\requirements.txt
"C:\Users\Krish\AppData\Local\Programs\Python\Python314\python.exe" lottery_pi_app\main.py
