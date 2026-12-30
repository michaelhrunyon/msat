# PyInstaller spec for MSAT (macOS .app bundle).
# Build on the Mac with:  ./build_app.sh
# Produces dist/MSAT.app — a one-folder, windowed (no console) app
# bundling the Qt (PySide6) front end, the primary interface since
# v2.0.0. The Tk front end is not part of the bundle.

import os
import sys

# The bundle version comes from the app itself, so it can never
# drift from APP_VERSION again (the Tk-era spec hardcoded the
# version and was still saying 1.8.16 at the v2.0.0 merge).
sys.path.insert(0, os.path.join(SPECPATH, 'src'))
from msat.constants import APP_VERSION  # noqa: E402

block_cipher = None

a = Analysis(
    ['src/qt_main.py'],
    pathex=['src'],
    binaries=[],
    datas=[],
    hiddenimports=[
        'winrm',
        'winrm.protocol',
        'ldap3',
        'ldap3.core',
        'requests_ntlm',
        'xmltodict',
        'PySide6.QtCore',
        'PySide6.QtGui',
        'PySide6.QtWidgets',
    ],
    hookspath=[],
    runtime_hooks=[],
    # The bundle is the Qt front end only; nothing in its import
    # graph touches Tk, and excluding it keeps the bundle lean.
    excludes=['tkinter'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='MSAT',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    # No UPX: compressing Qt's plugin dylibs with UPX is a known
    # macOS failure mode, and the size saving is not worth a
    # bundle that crashes on launch.
    upx=False,
    console=False,  # windowed app — no terminal window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='MSAT',
)
app = BUNDLE(
    coll,
    name='MSAT.app',
    icon='msat.icns',
    bundle_identifier='com.runyon.msat',
    info_plist={
        'CFBundleName': 'MSAT',
        'CFBundleDisplayName': 'MSAT — macOS Server Administration Tools',
        'CFBundleShortVersionString': APP_VERSION,
        'CFBundleVersion': APP_VERSION,
        'NSHighResolutionCapable': 'True',
    },
)
