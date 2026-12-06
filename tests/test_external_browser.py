"""Regression: the UI must not instantiate an embedded WebEngine profile."""
from pathlib import Path

UI = (Path(__file__).resolve().parents[1] / 'camera_viewer' / 'ui.py').read_text(encoding='utf-8')


def test_external_browser_replaces_embedded_webengine():
    assert 'QWebEngineView(' not in UI
    assert 'QWebEngineProfile(' not in UI
    assert 'QDesktopServices.openUrl(QUrl(url))' in UI
    assert 'Веб-интерфейс' not in UI  # tabs no longer contain it


def test_ui_contains_required_controls():
    for text in ('Поиск подсети', 'Сохранённые камеры', 'Импорт JSON', 'Экспорт JSON',
                 'Открыть в браузере', 'Сохранить логин и пароль', 'HELP_TEXT'):
        assert text in UI
