"""Build a standalone Windows EXE, bundling PyAV/FFmpeg and Qt, plus encrypted JSON support."""
from __future__ import annotations

import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    if os.name != 'nt':
        raise SystemExit('Windows EXE можно собрать только на Windows: запустите build_windows.bat.')
    if struct.calcsize('P') * 8 != 64:
        raise SystemExit('Нужна 64-разрядная версия Python.')
    if sys.version_info < (3, 12):
        raise SystemExit('Для PyAV нужен Python 3.12 или новее.')

    try:
        import av
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
    except ImportError as exc:
        raise SystemExit(f'Не установлена обязательная библиотека: {exc}. Запустите build_windows.bat.') from exc

    print('Сборка Universal IP Camera Viewer — без VLC.')
    print('PyAV:', av.__version__)
    ico = ROOT / 'assets' / 'camera.ico'
    png = ROOT / 'assets' / 'camera.png'
    if not ico.is_file() or not png.is_file():
        raise SystemExit('Не найдены assets/camera.ico или assets/camera.png.')
    args = [
        sys.executable, '-m', 'PyInstaller',
        '--noconfirm', '--clean', '--onefile', '--windowed', '--noupx',
        '--name', 'UniversalIPCameraViewer',
        '--icon', str(ico),
        '--add-data', f'{png}{os.pathsep}assets',
        '--distpath', str(ROOT / 'dist'),
        '--workpath', str(ROOT / 'build'),
        '--specpath', str(ROOT),
        '--collect-all', 'av',
        str(ROOT / 'main.py'),
    ]
    subprocess.run(args, cwd=ROOT, check=True)
    output = ROOT / 'dist' / 'UniversalIPCameraViewer.exe'
    if not output.is_file() or output.stat().st_size == 0:
        raise SystemExit('PyInstaller не создал итоговый EXE.')
    print(f'\nГотово: {output} ({output.stat().st_size / 1024**2:.1f} МиБ)')
    print('EXE включает Python, FFmpeg/PyAV и Qt; VLC и отдельные кодеки не требуются.')
    print('Перед использованием проверьте работу на реальных камерах и лицензии зависимостей.')


if __name__ == '__main__':
    main()
