@echo off
setlocal
echo === Building AegisMCP02 Portable Executable ===
pip install -r requirements.txt pyinstaller
python scripts/make_icon.py
pyinstaller --noconfirm AegisMCP02.spec
echo AegisMCP02.exe built in dist/
