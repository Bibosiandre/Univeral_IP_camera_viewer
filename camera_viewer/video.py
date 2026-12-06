"""Video decoding via PyAV's bundled FFmpeg libraries; no VLC or external player.

A background Python thread decodes and signals RGB video frames to the Qt UI.
All Qt widget updates happen on the UI thread. The daemon worker stops on request
or a bounded network read timeout, so a hung camera cannot block window closing.
"""
from __future__ import annotations

import threading
import time
from urllib.parse import urlsplit
from typing import Callable

from .network import credentials_url, display_url


def options_for_stream(url: str, transport: str = 'tcp', verify_tls: bool = True) -> dict[str, str]:
    """Conservative options: maximize old-camera compatibility over latency."""
    scheme = urlsplit(url).scheme.lower()
    opts: dict[str, str] = {}
    if scheme in ('rtsp', 'rtsps'):
        opts['rtsp_transport'] = (transport.lower() if transport.lower() in ('tcp', 'udp', 'http') else 'tcp')
        opts['max_delay'] = '700000'
    if scheme in ('https', 'rtsps'):
        opts['tls_verify'] = '1' if verify_tls else '0'
    if scheme in ('http', 'https'):
        opts['user_agent'] = 'UniversalIPCameraViewer/2.0'
    return opts


def redact_error(error: BaseException, url: str, username: str, password: str) -> str:
    """Ensure camera secrets are not included in the user-facing error log."""
    message = f'{type(error).__name__}: {error}'
    embedded = credentials_url(url, username, password)
    message = message.replace(embedded, display_url(url)).replace(url, display_url(url))
    for secret in (username, password):
        if secret:
            message = message.replace(secret, '***')
    # Other FFmpeg messages can contain variations of URL credentials.
    import re
    message = re.sub(r'(?i)(rtsps?|https?)://[^\s/@]+@', r'\1://***@', message)
    return message[:230]


def is_authentication_error(message: str) -> bool:
    """Never reconnect automatically to a protected camera after an auth error."""
    lowered = message.lower()
    return any(token in lowered for token in (
        '401', '403', 'unauthorized', 'forbidden', 'authentication failed',
        'authorization failed', 'access denied', 'invalid credentials',
        'account locked', 'user is locked', 'illegal login', 'too many failed',
    ))


class VideoWorker(threading.Thread):
    """Decode frames independently. Qt signals (callbacks) can be emitted safely.

    The caller supplies `on_frame(bytes, width, height, row_stride)` and
    `on_status(str)` and `on_error(str)` callbacks. Caller must discard signals
    from previously stopped generations.
    """

    def __init__(self, url: str, username: str, password: str, transport: str,
                 verify_tls: bool, on_frame: Callable[[bytes, int, int, int], None],
                 on_status: Callable[[str], None], on_error: Callable[[str], None],
                 max_fps: int = 15, auth_algorithm: str = ''):
        super().__init__(name='CameraFFmpegDecoder', daemon=True)
        self.url = url
        self.username = username
        self.password = password
        self.transport = transport
        self.verify_tls = verify_tls
        self.on_frame = on_frame
        self.on_status = on_status
        self.on_error = on_error
        self.max_fps = max(1, min(max_fps, 30))
        self.stop_flag = threading.Event()
        self.auth_algorithm = auth_algorithm.upper()
        self.gateway = None

    def stop(self):
        self.stop_flag.set()
        if self.gateway is not None:
            self.gateway.stop()

    def run(self):
        import av  # Imported inside thread so Qt UI can explain a missing package.
        attempts = 0
        while not self.stop_flag.is_set():
            container = None
            gateway = None
            try:
                self.on_status('Подключение к видеопотоку...')
                uri = credentials_url(self.url, self.username, self.password)
                options = options_for_stream(self.url, self.transport, self.verify_tls)
                algorithm = self.auth_algorithm
                if self.username and not algorithm and urlsplit(self.url).scheme.lower() == 'rtsp':
                    # Manual URL / ONVIF discovery: preflight only one DESCRIBE.
                    # Never let FFmpeg blindly retry a rejected password.
                    from .network import Candidate, probe_rtsp
                    check = probe_rtsp(Candidate(self.url, 'video', 'Ручное подключение'),
                                       self.username, self.password, timeout=3.0)
                    if not check.success:
                        if check.auth_required:
                            if check.auth_attempted:
                                raise PermissionError('RTSP 401/403: ' + check.reason)
                            raise RuntimeError('RTSP: ' + check.reason + '; пароль не был отклонён')
                        raise ConnectionError('RTSP предварительная проверка: ' + check.reason)
                    algorithm = check.candidate.auth_algorithm
                if algorithm.startswith('SHA-256') and self.username:
                    from .rtsp_gateway import DigestRTSPGateway
                    gateway = DigestRTSPGateway(self.url, self.username, self.password)
                    self.gateway = gateway
                    uri = gateway.start()
                    options['rtsp_transport'] = 'tcp'
                    self.on_status('RTSP SHA-256: защищённое подключение через локальный адаптер...')
                container = av.open(
                    uri, mode='r', options=options,
                    timeout=(8.0, 4.0),
                )
                video = next((s for s in container.streams if s.type == 'video'), None)
                if video is None:
                    raise ValueError('В потоке отсутствует видеодорожка')
                attempts = 0
                last_frame = 0.0
                frame_count = 0
                self.on_status('▶ Воспроизведение')
                for frame in container.decode(video=video.index):
                    if self.stop_flag.is_set():
                        break
                    current = time.monotonic()
                    # Decode all frames to keep live input drained; only display up to max_fps.
                    if current - last_frame < 1.0 / self.max_fps:
                        continue
                    # Protect UI from abnormally huge / corrupted frame metadata.
                    if not (0 < frame.width <= 8192 and 0 < frame.height <= 8192):
                        raise ValueError('Неподдерживаемый размер кадра')
                    rgb = frame.reformat(format='rgb24')
                    plane = rgb.planes[0]
                    self.on_frame(bytes(plane), rgb.width, rgb.height, plane.line_size)
                    frame_count += 1
                    last_frame = current
                if not self.stop_flag.is_set():
                    raise ConnectionError('Поток завершился или камера закрыла соединение')
            except Exception as exc:
                if not self.stop_flag.is_set():
                    attempts += 1
                    message = redact_error(exc, self.url, self.username, self.password)
                    # Treat every authenticated connection failure conservatively.
                    # Automatic retries can trigger Hikvision's illegal-login lock.
                    if gateway and gateway.problem:
                        message += ' (RTSP-адаптер: ' + gateway.problem + ')'
                    if is_authentication_error(message):
                        self.on_error(f'{message}. Авторизация отклонена: автоматический повтор отключён.')
                        break
                    if self.username or attempts >= 3:
                        self.on_error(f'{message}. Автоповтор отключён для защищённой камеры.'
                                      if self.username else f'{message}. Достигнут предел переподключений (3).')
                        break
                    self.on_error(f'{message}. Попытка переподключения {attempts}/3 через 2 с.')
            finally:
                if gateway is not None:
                    gateway.stop()
                    self.gateway = None
                if container is not None:
                    try:
                        container.close()
                    except Exception:
                        pass
            if self.stop_flag.wait(2.0):
                break
        self.on_status('Остановлено')
