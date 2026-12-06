"""Local camera catalogue, Windows DPAPI secrets and password-encrypted JSON exchange.

Local credentials are never written in plaintext. Export without a passphrase
contains no passwords; export WITH passwords uses AES-256-GCM and PBKDF2.
"""
from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import ipaddress
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
import secrets
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

FORMAT = 'universal-ip-camera-viewer-catalogue'
VERSION = 1
MAX_IMPORT_BYTES = 2 * 1024 * 1024
MAX_CAMERAS = 4096
KDF_ROUNDS = 350_000


def normalize_host(value: str) -> str:
    """Canonically identify a camera by IP. This also prevents duplicate spelling."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError('Для сохранения камеры укажите корректный IP-адрес.')
    try:
        return str(ipaddress.ip_address(value.strip().strip('[]')))
    except ValueError as exc:
        raise ValueError('Для сохранения камеры укажите корректный IP-адрес.') from exc


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


class _BLOB(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi(data: bytes, decrypt=False) -> bytes:
    if sys.platform != 'win32':
        raise RuntimeError('Локальное сохранение паролей поддерживается на Windows (DPAPI).')
    crypt32 = ctypes.WinDLL('Crypt32.dll', use_last_error=True)
    kernel32 = ctypes.WinDLL('Kernel32.dll', use_last_error=True)
    name = 'CryptUnprotectData' if decrypt else 'CryptProtectData'
    func = getattr(crypt32, name)
    if decrypt:
        func.argtypes = [ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.POINTER(_BLOB),
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
    else:
        func.argtypes = [ctypes.POINTER(_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_BLOB),
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
    func.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    raw = ctypes.create_string_buffer(data)
    src = _BLOB(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_ubyte)))
    dst = _BLOB()
    if decrypt:
        ok = func(ctypes.byref(src), None, None, None, None, 0, ctypes.byref(dst))
    else:
        ok = func(ctypes.byref(src), 'Universal IP Camera Viewer', None, None, None,
                  0, ctypes.byref(dst))
    if not ok:
        raise OSError(ctypes.get_last_error(), 'Windows DPAPI не смог обработать секрет')
    try:
        return ctypes.string_at(dst.pbData, dst.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(dst.pbData, ctypes.c_void_p))


def local_passwords_supported() -> bool:
    return sys.platform == 'win32'


@dataclass
class CameraRecord:
    host: str
    name: str = ''
    username: str = ''
    secret: str = ''  # DPAPI protected, local-user-specific; never exported as-is
    web_port: int = 80
    rtsp_port: int = 554

    def public(self) -> dict:
        return {'ip': self.host, 'name': self.name, 'username': self.username,
                'web_port': self.web_port, 'rtsp_port': self.rtsp_port}


def _validated_record(raw: dict, *, allow_secret=False) -> CameraRecord:
    if not isinstance(raw, dict):
        raise ValueError('Некорректная запись камеры в JSON.')
    host = normalize_host(raw.get('ip', raw.get('host', '')))
    name = raw.get('name') or host
    username = raw.get('username') or ''
    if not isinstance(name, str) or len(name) > 120:
        raise ValueError('Имя камеры слишком длинное.')
    if not isinstance(username, str) or len(username) > 200:
        raise ValueError('Некорректный логин камеры.')
    web_port = int(raw.get('web_port', 80))
    rtsp_port = int(raw.get('rtsp_port', 554))
    if not (1 <= web_port <= 65535 and 1 <= rtsp_port <= 65535):
        raise ValueError('Порт камеры вне диапазона 1–65535.')
    secret = raw.get('secret', '') if allow_secret else ''
    if not isinstance(secret, str) or len(secret) > 8192:
        raise ValueError('Некорректная запись зашифрованного пароля.')
    return CameraRecord(host, name.strip() or host, username, secret, web_port, rtsp_port)


def _derive_key(passphrase: str, salt: bytes, iterations: int = KDF_ROUNDS) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError('Укажите пароль шифрования архива камер.')
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                      iterations=iterations).derive(passphrase.encode('utf-8'))


def encrypt_export_secrets(values: dict[str, str], passphrase: str) -> dict:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    clear = json.dumps(values, ensure_ascii=False, sort_keys=True).encode('utf-8')
    cipher = AESGCM(_derive_key(passphrase, salt)).encrypt(nonce, clear, FORMAT.encode())
    return {'algorithm': 'AES-256-GCM', 'kdf': 'PBKDF2-SHA256', 'iterations': KDF_ROUNDS,
            'salt': _b64(salt), 'nonce': _b64(nonce), 'ciphertext': _b64(cipher)}


def decrypt_export_secrets(block: dict, passphrase: str) -> dict[str, str]:
    try:
        if (block['algorithm'], block['kdf']) != ('AES-256-GCM', 'PBKDF2-SHA256'):
            raise ValueError('Неподдерживаемый формат шифрования.')
        rounds = int(block['iterations'])
        if not 100_000 <= rounds <= 2_000_000:
            raise ValueError('Недопустимое число итераций.')
        salt, nonce, ciphertext = map(_unb64, (block['salt'], block['nonce'], block['ciphertext']))
        if len(salt) != 16 or len(nonce) != 12 or len(ciphertext) > MAX_IMPORT_BYTES:
            raise ValueError('Некорректный зашифрованный раздел.')
        plain = AESGCM(_derive_key(passphrase, salt, rounds)).decrypt(
            nonce, ciphertext, FORMAT.encode())
        parsed = json.loads(plain)
        if not isinstance(parsed, dict) or any(not isinstance(v, str) for v in parsed.values()):
            raise ValueError('Некорректное содержимое зашифрованного раздела.')
        return parsed
    except (KeyError, TypeError, InvalidTag, ValueError, json.JSONDecodeError) as exc:
        raise ValueError('Не удалось расшифровать пароли: неверная фраза или повреждённый JSON.') from exc


def default_catalog_path() -> Path:
    base = Path(os.environ.get('APPDATA') or (Path.home() / '.config'))
    return base / 'UniversalIPCameraViewer' / 'cameras.json'


class CameraCatalog:
    def __init__(self, path: Path | None = None, protector=None, unprotector=None):
        self.path = Path(path) if path else default_catalog_path()
        self.secret_storage_available = local_passwords_supported() or protector is not None
        self.protect = protector or (lambda txt: _b64(_dpapi(txt.encode('utf-8'))))
        self.unprotect = unprotector or (lambda txt: _dpapi(_unb64(txt), decrypt=True).decode('utf-8'))
        self.cameras: dict[str, CameraRecord] = {}
        self.load()

    def load(self):
        if not self.path.is_file():
            return
        if self.path.stat().st_size > MAX_IMPORT_BYTES:
            raise ValueError('Файл камер слишком большой.')
        data = json.loads(self.path.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or data.get('format') != FORMAT or data.get('version') != VERSION:
            raise ValueError('Неверный формат локального каталога камер.')
        for raw in data.get('cameras', []):
            record = _validated_record(raw, allow_secret=True)
            self.cameras[record.host] = record

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        content = json.dumps({'format': FORMAT, 'version': VERSION,
                              'cameras': [asdict(c) for c in self.sorted_cameras()]},
                             indent=2, ensure_ascii=False)
        fd, tmp = tempfile.mkstemp(prefix='.cameras_', suffix='.tmp', dir=self.path.parent)
        try:
            if os.name != 'nt':
                os.chmod(tmp, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as file:
                file.write(content)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def sorted_cameras(self) -> list[CameraRecord]:
        return sorted(self.cameras.values(), key=lambda c: (c.name.casefold(), c.host))

    def get(self, host: str) -> CameraRecord | None:
        return self.cameras.get(normalize_host(host))

    def upsert(self, host: str, name: str | None = None, username: str | None = None,
               password: str | None = None, store_password=False, web_port: int | None = None,
               rtsp_port: int | None = None) -> CameraRecord:
        host = normalize_host(host)
        old = self.cameras.get(host)
        record = CameraRecord(**asdict(old)) if old else CameraRecord(host=host, name=host)
        if name is not None:
            if len(name) > 120:
                raise ValueError('Имя слишком длинное.')
            record.name = name.strip() or host
        if username is not None:
            record.username = username[:200]
        if web_port is not None:
            record.web_port = web_port
        if rtsp_port is not None:
            record.rtsp_port = rtsp_port
        if store_password:
            if not self.secret_storage_available:
                # Avoid silent plaintext fallback on non-Windows hosts.
                raise RuntimeError('Сохранение паролей доступно только на Windows.')
            record.secret = self.protect(password or '')
        self.cameras[host] = record
        self.save()
        return record

    def credentials(self, host: str) -> tuple[str, str | None]:
        entry = self.get(host)
        if not entry:
            return '', None
        if not entry.secret:
            return entry.username, None
        return entry.username, self.unprotect(entry.secret)

    def delete(self, host: str):
        self.cameras.pop(normalize_host(host), None)
        self.save()

    def export_to(self, file_path: Path, include_passwords=False, passphrase='') -> int:
        records = self.sorted_cameras()
        exported = {'format': FORMAT, 'version': VERSION,
                    'cameras': [camera.public() for camera in records]}
        if include_passwords:
            # Only successful decryptions enter the encrypted section.
            passwords = {}
            for cam in records:
                if cam.secret:
                    passwords[cam.host] = self.unprotect(cam.secret)
            exported['encrypted_credentials'] = encrypt_export_secrets(passwords, passphrase)
        Path(file_path).write_text(json.dumps(exported, indent=2, ensure_ascii=False), encoding='utf-8')
        return len(records)

    def preview_import(self, file_path: Path) -> tuple[list[CameraRecord], dict[str, str], bool]:
        file_path = Path(file_path)
        if file_path.stat().st_size > MAX_IMPORT_BYTES:
            raise ValueError('JSON-файл превышает допустимый размер (2 МиБ).')
        data = json.loads(file_path.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or data.get('format') != FORMAT or data.get('version') != VERSION:
            raise ValueError('Это не экспорт Universal IP Camera Viewer.')
        entries = data.get('cameras')
        if not isinstance(entries, list) or len(entries) > MAX_CAMERAS:
            raise ValueError('Некорректное количество камер в JSON.')
        distinct: dict[str, CameraRecord] = {}
        for raw in entries:
            record = _validated_record(raw)
            distinct.setdefault(record.host, record)
        return list(distinct.values()), data.get('encrypted_credentials', {}), 'encrypted_credentials' in data

    def import_from(self, file_path: Path, passphrase: str = '') -> tuple[int, int]:
        entries, encrypted, has_secrets = self.preview_import(file_path)
        secrets_from_file = decrypt_export_secrets(encrypted, passphrase) if has_secrets else {}
        if has_secrets and any(host not in {rec.host for rec in entries} for host in secrets_from_file):
            raise ValueError('Зашифрованный раздел содержит неизвестные IP.')
        new_records = [rec for rec in entries if rec.host not in self.cameras]
        # Prepare secrets *before* mutating the live catalogue (atomic failure).
        for rec in new_records:
            if rec.host in secrets_from_file:
                if not self.secret_storage_available:
                    raise RuntimeError('Импорт паролей доступен только на Windows (DPAPI).')
                rec.secret = self.protect(secrets_from_file[rec.host])
        self.cameras.update({r.host: r for r in new_records})
        if new_records:
            self.save()
        return len(new_records), len(entries) - len(new_records)
