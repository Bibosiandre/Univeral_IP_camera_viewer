import json
from pathlib import Path
import pytest

from camera_viewer.catalog import (
    CameraCatalog, encrypt_export_secrets, decrypt_export_secrets, normalize_host
)


def fake_catalog(tmp_path):
    # Test fake is deliberately NOT cryptographic; Windows production uses DPAPI.
    return CameraCatalog(tmp_path/'saved.json', protector=lambda s: 'test_' + s[::-1],
                         unprotector=lambda s: s.removeprefix('test_')[::-1])


def test_save_load_rename_local_secrets_not_plaintext(tmp_path):
    store = fake_catalog(tmp_path)
    store.upsert('192.168.1.23', 'Цех 5 / проходная', 'operator', 'abc-hard-pass', store_password=True)
    text = (tmp_path/'saved.json').read_text(encoding='utf-8')
    assert 'abc-hard-pass' not in text
    assert 'Цех 5' in text
    assert store.credentials('192.168.1.23') == ('operator', 'abc-hard-pass')
    store.upsert('192.168.1.23', 'Цех 7')
    assert len(store.cameras) == 1
    assert store.get('192.168.1.23').name == 'Цех 7'
    assert store.credentials('192.168.1.23')[1] == 'abc-hard-pass'


def test_json_export_without_passwords(tmp_path):
    store = fake_catalog(tmp_path)
    store.upsert('10.1.5.3', 'Camera', username='cam', password='secret1', store_password=True)
    output = tmp_path/'export.json'
    assert store.export_to(output) == 1
    data = json.loads(output.read_text(encoding='utf-8'))
    assert data['cameras'][0]['username'] == 'cam'
    assert 'secret' not in str(data).lower()
    assert 'encrypted_credentials' not in data


def test_password_protected_export_and_import_dedup(tmp_path):
    origin = fake_catalog(tmp_path/'origin')
    origin.upsert('192.168.1.2', 'Камера 2', username='admin', password='secret_2', store_password=True)
    origin.upsert('192.168.1.3', 'Камера 3', username='user', password='secret_3', store_password=True)
    dest = fake_catalog(tmp_path/'dest')
    dest.upsert('192.168.1.2', 'Уже существует', username='old', password='KEEP', store_password=True)
    path = tmp_path/'portable.json'
    origin.export_to(path, include_passwords=True, passphrase='long exchange password')
    raw = path.read_text(encoding='utf-8')
    assert 'secret_2' not in raw and 'secret_3' not in raw
    with pytest.raises(ValueError):
        dest.import_from(path, passphrase='wrong')
    assert len(dest.cameras) == 1  # a failed import does not partially apply
    assert dest.import_from(path, passphrase='long exchange password') == (1, 1)
    assert dest.get('192.168.1.2').name == 'Уже существует'
    assert dest.credentials('192.168.1.2') == ('old', 'KEEP')
    assert dest.credentials('192.168.1.3') == ('user', 'secret_3')
    assert dest.import_from(path, passphrase='long exchange password') == (0, 2)


def test_plain_json_import_duplicate_ip_skips(tmp_path):
    a = fake_catalog(tmp_path/'a')
    b = fake_catalog(tmp_path/'b')
    a.upsert('192.168.1.5', 'А')
    a.upsert('192.168.1.6', 'Б')
    b.upsert('192.168.1.5', 'Не заменять')
    output = tmp_path/'cameras.json'
    a.export_to(output)
    assert b.import_from(output) == (1,1)
    assert b.get('192.168.1.5').name == 'Не заменять'


def test_not_a_valid_import(tmp_path):
    p = tmp_path/'other.json'
    p.write_text('{"foo": []}', encoding='utf-8')
    with pytest.raises(ValueError):
        fake_catalog(tmp_path/'dest').import_from(p)


def test_kdf_aead_wrong_password_rejected():
    block = encrypt_export_secrets({'192.168.1.1':'secret'}, 'secure phrase')
    assert decrypt_export_secrets(block, 'secure phrase') == {'192.168.1.1':'secret'}
    with pytest.raises(ValueError):
        decrypt_export_secrets(block, 'wrong phrase')


def test_host_validation():
    assert normalize_host('192.168.1.3') == '192.168.1.3'
    with pytest.raises(ValueError):
        normalize_host('camera://foo?')


def test_catalog_get_none_reports_validation_error(tmp_path):
    store = fake_catalog(tmp_path)
    with pytest.raises(ValueError, match='IP-адрес'):
        store.get(None)
    with pytest.raises(ValueError, match='IP-адрес'):
        normalize_host(None)
    with pytest.raises(ValueError, match='IP-адрес'):
        normalize_host('')
