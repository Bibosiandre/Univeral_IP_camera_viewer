from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


def test_icon_assets_are_valid():
    png = ROOT / 'assets' / 'camera.png'
    ico = ROOT / 'assets' / 'camera.ico'
    assert png.is_file() and ico.is_file()
    raw_png = png.read_bytes()
    assert raw_png[:8] == b'\x89PNG\r\n\x1a\n'
    assert struct.unpack('>II', raw_png[16:24]) == (512, 512)
    raw_ico = ico.read_bytes()
    reserved, kind, entries = struct.unpack_from('<HHH', raw_ico)
    assert (reserved, kind) == (0, 1)
    sizes = set()
    for index in range(entries):
        w, h, _, _, planes, depth, content_length, offset = struct.unpack_from('<BBBBHHII', raw_ico, 6 + index * 16)
        sizes.add((w or 256, h or 256))
        assert content_length and offset + content_length <= len(raw_ico)
    assert (16, 16) in sizes and (256, 256) in sizes


def test_builder_passes_icon_to_pyinstaller():
    script = (ROOT / 'build_windows.py').read_text(encoding='utf-8')
    assert "'--icon', str(ico)" in script
    assert "'--add-data', f'{png}{os.pathsep}assets'" in script


def test_ui_guards_missing_host_before_catalog_lookup():
    source = (ROOT / 'camera_viewer' / 'ui.py').read_text(encoding='utf-8')
    assert 'if self.catalog and self._credentials_host:' in source
    assert "'Укажите IP камеры'" in source
    assert 'app.setWindowIcon(QIcon(str(application_icon_path())))' in source
