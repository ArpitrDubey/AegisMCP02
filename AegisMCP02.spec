# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hidden_imports = [
    "winreg",
    "psutil",
    "uvicorn",
    "pystray",
    "win32api",
    "win32con",
    "win32gui",
    "qrcode",
    "cryptography",
    "PIL",
    "yaml",
    "joblib",
    "sklearn",
]
hidden_imports += collect_submodules("uvicorn")
hidden_imports += collect_submodules("fastapi")
hidden_imports += collect_submodules("starlette")
hidden_imports += collect_submodules("websockets")
hidden_imports += collect_submodules("pystray")

a = Analysis(
    ["desktop_app.py"],
    pathex=["."],
    binaries=[],
    datas=[
        ("frontend", "frontend"),
        ("corpus", "corpus"),
        ("config.yaml", "."),
        ("policy.yaml", "."),
        ("backend/detection/rules.yaml", "backend/detection"),
        ("backend/models", "backend/models"),
        ("aegismcp02.ico", "."),
    ],
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="AegisMCP02",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="aegismcp02.ico",
)
