"""Small, read-only network probes for standards-based IP camera streams."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from urllib.parse import quote, urlsplit, urlunsplit, parse_qsl, urlencode

import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth

# Manufacturer presets: common RTSP endpoints, not guaranteed for every firmware.
# The first three are the factory priority; all brands are also searched.
VENDOR_PATHS: dict[str, tuple[str, ...]] = {
    'ActiveCam / TRASSIR': (
        '/live/main', '/live/sub', '/live/ch00_0', '/live/ch00_1',
        '/h264/ch1/main/av_stream', '/h264/ch1/sub/av_stream',
    ),
    'Hikvision / HiWatch': (
        '/Streaming/Channels/101', '/Streaming/Channels/102',
        '/Streaming/channels/101', '/Streaming/channels/102',
        '/h264/ch1/main/av_stream', '/h264/ch1/sub/av_stream',
    ),
    'AXIS': (
        '/axis-media/media.amp', '/axis-media/media.amp?videocodec=h264',
        '/mpeg4/media.amp', '/onvif-media/media.amp',
    ),
    'Dahua / Amcrest / OEM': (
        '/cam/realmonitor?channel=1&subtype=0',
        '/cam/realmonitor?channel=1&subtype=1',
        '/live', '/h264',
    ),
    'Uniview / UNV': ('/media/video1', '/media/video2', '/video1', '/video2'),
    'Reolink': (
        '/Preview_01_main', '/Preview_01_sub',
        '/h264Preview_01_main', '/h264Preview_01_sub',
    ),
    'Hanwha / Wisenet / Samsung': (
        '/profile1/media.smp', '/profile2/media.smp', '/profile3/media.smp',
    ),
    'Vivotek': ('/live.sdp', '/live1.sdp', '/live2.sdp'),
    'Foscam': ('/videoMain', '/videoSub', '/videostream.asf'),
    'TP-Link / Tapo': ('/stream1', '/stream2'),
    'Milesight': ('/main', '/sub'),
    'Panasonic': ('/MediaInput/h264', '/nphMediaStream', '/cam/realmonitor?channel=1&subtype=0'),
    'Bosch / Sony': ('/video', '/live', '/h264', '/media/video1'),
    'Generic / legacy': (
        '/live', '/live.sdp', '/h264', '/h264.sdp', '/stream1', '/stream2',
        '/11', '/12', '/livestream/11', '/livestream/12',
        '/unicast/c1/s0/live', '/unicast/c1/s1/live', '/ch0_0.h264',
        '/ch0_1.h264', '/video', '/video.mjpg',
    ),
}
PRIORITY_VENDORS = ('ActiveCam / TRASSIR', 'Hikvision / HiWatch', 'AXIS')
RTSP_PATHS = tuple(dict.fromkeys(path for paths in VENDOR_PATHS.values() for path in paths))
HTTP_VIDEO_PATHS = (
    '/video.mjpg', '/video.mjpeg', '/mjpeg', '/mjpg/video.mjpg',
    '/axis-cgi/mjpg/video.cgi', '/videostream.cgi',
    '/cgi-bin/mjpg/video.cgi', '/cgi-bin/hi3510/mjpegstream.cgi',
    '/cgi-bin/video.cgi', '/live.mjpg', '/live.mjpeg',
)
SNAPSHOT_PATHS = (
    '/snapshot.jpg', '/snapshot.cgi', '/image.jpg', '/jpg/image.jpg',
    '/axis-cgi/jpg/image.cgi', '/cgi-bin/snapshot.cgi',
    '/ISAPI/Streaming/channels/101/picture', '/cgi-bin/video.jpg',
    '/onvif-http/snapshot', '/cgi-bin/currentpic.cgi',
)


def vendor_order(preferred: str = 'Автоматически') -> tuple[str, ...]:
    names = list(VENDOR_PATHS)
    if preferred in names:
        names.remove(preferred)
        names.insert(0, preferred)
    return tuple(names)


def phased_candidates(host: str, http_port: int | None = None, rtsp_port: int = 554,
                      scheme: str = 'http', preferred: str = 'Автоматически',
                      extended: bool = True) -> tuple[list[Candidate], list[Candidate]]:
    """Fast priority group, followed by wider scan with alternate ports/HTTP.

    Searches only the explicitly supplied host; no password guessing or network scan.
    """
    base = address_for_url(host)
    default_port = http_port or (443 if scheme == 'https' else 80)
    primary_vendor = preferred if preferred in VENDOR_PATHS else None
    # One high-probability Hikvision endpoint first avoids an authenticated
    # request to a dozen unrelated vendor paths on newer locked-down models.
    fast_brands = tuple(dict.fromkeys(
        ((primary_vendor,) if primary_vendor else ('Hikvision / HiWatch',)) + PRIORITY_VENDORS
    ))
    fast = []
    wider = []
    seen = set()

    def add(bucket, url, kind, source):
        if url not in seen:
            seen.add(url)
            bucket.append(Candidate(url, kind, source))

    for vendor in fast_brands:
        for path in VENDOR_PATHS[vendor]:
            add(fast, f'rtsp://{base}:{rtsp_port}{path}', 'video', vendor)
    if extended:
        for vendor in vendor_order(preferred):
            for path in VENDOR_PATHS[vendor]:
                add(wider, f'rtsp://{base}:{rtsp_port}{path}', 'video', vendor)
        for other_port in (554, 8554, 10554, 88):
            if other_port == rtsp_port:
                continue
            # Alternate ports: high-value brand paths, not the entire giant corpus.
            for vendor in fast_brands:
                for path in VENDOR_PATHS[vendor][:4]:
                    add(wider, f'rtsp://{base}:{other_port}{path}', 'video', vendor + ' (порт)')
        for http_scheme, port in tuple(dict.fromkeys((
            (scheme, default_port), ('http', 80), ('https', 443), ('http', 8080)
        ))):
            prefix = f'{http_scheme}://{base}:{port}'
            for path in HTTP_VIDEO_PATHS:
                add(wider, prefix + path, 'video', 'HTTP / MJPEG')
            for path in SNAPSHOT_PATHS:
                add(wider, prefix + path, 'jpeg', 'JPEG snapshot')
    return fast, wider

@dataclass(frozen=True)
class Candidate:
    url: str
    kind: str  # video or jpeg
    source: str
    auth_algorithm: str = ''  # verified RTSP Digest algorithm; used by the decoder

@dataclass(frozen=True)
class ProbeResult:
    candidate: Candidate
    success: bool
    reason: str
    auth_required: bool = False
    auth_attempted: bool = False  # only true after a credentialed request was refused


def parse_camera_host(value: str) -> tuple[str, str, int | None]:
    """Parse host or HTTP/RTSP URL, without using the embedded username/password."""
    value = value.strip()
    if not value:
        raise ValueError('Введите IP-адрес или имя камеры.')
    if '://' not in value:
        value = 'http://' + value
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in ('http', 'https', 'rtsp', 'rtsps'):
        raise ValueError('Поддерживаются адреса http, https, rtsp и rtsps.')
    if not parsed.hostname:
        raise ValueError('Некорректный адрес камеры.')
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError('Некорректный порт.') from exc
    return parsed.hostname, parsed.scheme.lower(), port


def address_for_url(host: str) -> str:
    if ':' in host and not host.startswith('['):
        return f'[{host}]'
    return host


def credentials_url(url: str, username: str, password: str) -> str:
    """Inject URL-escaped credentials into the authority for the FFmpeg decoder."""
    if not username:
        return url
    p = urlsplit(url)
    host = p.hostname
    if not host:
        return url
    user_info = quote(username, safe='') + ':' + quote(password, safe='') + '@'
    host_port = address_for_url(host) + (f':{p.port}' if p.port else '')
    return urlunsplit((p.scheme, user_info + host_port, p.path, p.query, p.fragment))


def public_url(url: str) -> str:
    """Remove secrets for logs and the on-screen URI field."""
    p = urlsplit(url)
    if not p.hostname:
        return '[некорректный адрес]'
    netloc = address_for_url(p.hostname) + (f':{p.port}' if p.port else '')
    return urlunsplit((p.scheme, netloc, p.path, p.query, ''))


def display_url(url: str) -> str:
    """Public display string: remove credentials and redact likely query tokens."""
    cleaned = public_url(url)
    p = urlsplit(cleaned)
    if not p.query:
        return cleaned
    secret_keys = ('password', 'passwd', 'pwd', 'token', 'auth', 'secret',
                   'key', 'signature', 'session', 'credential', 'access')
    pairs = parse_qsl(p.query, keep_blank_values=True)
    query = urlencode([(key, '***' if any(s in key.lower() for s in secret_keys) else val)
                       for key, val in pairs])
    return urlunsplit((p.scheme, p.netloc, p.path, query, ''))


def _parse_rtsp_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    data = bytearray()
    while b'\r\n\r\n' not in data and len(data) < 32 * 1024:
        block = sock.recv(4096)
        if not block:
            break
        data.extend(block)
    header = bytes(data).split(b'\r\n\r\n', 1)[0].decode('latin-1', errors='replace')
    lines = header.split('\r\n')
    match = re.match(r'RTSP/\d\.\d\s+(\d+)', lines[0]) if lines else None
    if not match:
        raise OSError('Некорректный ответ RTSP')
    headers = {}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            key = k.lower().strip()
            if key == 'www-authenticate' and key in headers:
                headers[key] += '\n' + v.strip()  # preserve dual MD5/SHA-256 challenges
            else:
                headers[key] = v.strip()
    return int(match.group(1)), headers, bytes(data)


def digest_challenges(value: str) -> list[str]:
    """Keep all Digest challenges, including several in the same header.

    A comma inside a quoted qop/realm must not split challenges.
    """
    starts = [m.start() for m in re.finditer(r'(?i)(?<![\w-])Digest\s+', value)]
    found = []
    for start, end in zip(starts, starts[1:] + [len(value)]):
        chunk = value[start:end].strip().rstrip(',').strip()
        # Basic/Bearer may be advertised after Digest in one header. Do not
        # allow a second realm= to overwrite the Digest realm.
        chunk = re.split(r'(?i),\s*(?:Basic|Bearer|Negotiate)\s+', chunk, maxsplit=1)[0]
        if chunk:
            found.append(chunk)
    return found


def digest_algorithm(challenge: str) -> str:
    """Recognize supported RFC 7616 / RFC 2617 Digest algorithms."""
    match = re.search(r'(?i)\balgorithm\s*=\s*(?:"([^"]+)"|([^,\s]+))', challenge)
    value = (match.group(1) or match.group(2)) if match else 'MD5'
    normalized = value.upper().replace('SHA256', 'SHA-256')
    return normalized if normalized in ('MD5', 'MD5-SESS', 'SHA-256', 'SHA-256-SESS') else ''


def select_digest_challenge(header: str) -> str:
    """Prefer SHA-256 when supported; never downgrade a SHA-256-only device."""
    challenges = digest_challenges(header)
    choices = [(digest_algorithm(c), c) for c in challenges]
    for preferred in ('SHA-256', 'SHA-256-SESS', 'MD5', 'MD5-SESS'):
        for algorithm, challenge in choices:
            if algorithm == preferred:
                return challenge
    return ''


def _digest_auth(challenge: str, username: str, password: str, method: str, uri: str,
                 nonce_count: int = 1) -> str | None:
    """Build Digest header for MD5/SHA-256 and -sess, with qop=auth/opaque."""
    if not challenge.lower().startswith('digest '):
        return None
    fields = {k.lower(): (q or bare) for k, q, bare in
              re.findall(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', challenge[7:])}
    realm, nonce = fields.get('realm', ''), fields.get('nonce', '')
    if not nonce or any('\r' in x or '\n' in x for x in (username, realm, nonce)):
        return None
    algorithm = digest_algorithm(challenge)
    if not algorithm:
        return None
    base_hash = hashlib.sha256 if algorithm.startswith('SHA-256') else hashlib.md5
    def h(message):
        return base_hash(message.encode('utf-8')).hexdigest()
    import secrets
    cnonce = secrets.token_hex(12)
    ha1 = h(f'{username}:{realm}:{password}')
    if algorithm.endswith('-SESS'):
        ha1 = h(f'{ha1}:{nonce}:{cnonce}')
    ha2 = h(f'{method}:{uri}')
    qops = [choice.strip().lower() for choice in fields.get('qop', '').split(',')]
    if fields.get('qop') and 'auth' not in qops:
        return None
    parts = [('username', username), ('realm', realm), ('nonce', nonce), ('uri', uri)]
    # Escape quoted strings; never allow header injection from user/realm fields.
    def quoted(v):
        return '"' + v.replace('\\', '\\\\').replace('"', '\\"') + '"'
    items = [f'{k}={quoted(v)}' for k, v in parts]
    if fields.get('qop'):
        nc = f'{nonce_count:08x}'
        result = h(f'{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}')
        items.extend([f'qop=auth', f'nc={nc}', f'cnonce={quoted(cnonce)}'])
    else:
        result = h(f'{ha1}:{nonce}:{ha2}')
    items.extend([f'response={quoted(result)}', f'algorithm={algorithm}'])
    if fields.get('opaque'):
        items.append('opaque=' + quoted(fields['opaque']))
    return 'Digest ' + ', '.join(items)


def _rtsp_send(host: str, port: int, url: str, authorization: str | None,
               timeout: float, connection: socket.socket | None = None, cseq=1):
    """DESCRIBE on a persistent RTSP connection, if provided."""
    headers = (f'DESCRIBE {url} RTSP/1.0\r\nCSeq: {cseq}\r\n'
               f'Accept: application/sdp\r\nUser-Agent: UniversalIPCameraViewer/2.3.3\r\n')
    if authorization:
        headers += f'Authorization: {authorization}\r\n'
    if connection is not None:
        connection.sendall((headers + '\r\n').encode('utf-8'))
        return _parse_rtsp_response(connection)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((headers + '\r\n').encode('utf-8'))
        return _parse_rtsp_response(sock)


def probe_rtsp(candidate: Candidate, username: str, password: str, timeout: float = 1.8) -> ProbeResult:
    parsed = urlsplit(candidate.url)
    host = parsed.hostname or ''
    port = parsed.port or 554
    uri = public_url(candidate.url)
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        status, headers, _ = _rtsp_send(host, port, uri, None, timeout, connection=sock, cseq=1)
        if status == 200:
            return ProbeResult(candidate, True, 'RTSP DESCRIBE OK')
        if status == 401:
            if not username:
                return ProbeResult(candidate, False, 'Требуется логин/пароль', True)
            offered = headers.get('www-authenticate', '')
            challenge = select_digest_challenge(offered)
            if challenge:
                authorization = _digest_auth(challenge, username, password, 'DESCRIBE', uri)
            elif 'digest' in offered.lower():
                return ProbeResult(candidate, False, 'RTSP: неизвестный алгоритм Digest; логин не отправлялся', True)
            elif offered.lower().startswith('basic '):
                token = base64.b64encode(f'{username}:{password}'.encode()).decode()
                authorization = 'Basic ' + token
            else:
                return ProbeResult(candidate, False, 'Неподдерживаемая схема RTSP авторизации', True)
            if not authorization:
                return ProbeResult(candidate, False, 'RTSP: неподдерживаемые параметры Digest', True)
            if 'close' in headers.get('connection', '').lower():
                sock.close()
                sock = socket.create_connection((host, port), timeout=timeout)
                sock.settimeout(timeout)
            status2, _, _ = _rtsp_send(host, port, uri, authorization, timeout, connection=sock, cseq=2)
            if status2 == 200:
                authenticated = replace(candidate, auth_algorithm=digest_algorithm(challenge) if challenge else 'BASIC')
                return ProbeResult(authenticated, True, 'RTSP, авторизация OK')
            # A 404 means "not found"; it is NOT a rejected password.
            return ProbeResult(candidate, False, f'RTSP код {status2}', status2 in (401, 403),
                               status2 in (401, 403))
        if status == 403:
            return ProbeResult(candidate, False, 'RTSP код 403 (доступ запрещён)', True)
        return ProbeResult(candidate, False, f'RTSP код {status}')
    except (socket.timeout, TimeoutError):
        return ProbeResult(candidate, False, 'Тайм-аут')
    except (OSError, ValueError) as exc:
        return ProbeResult(candidate, False, f'{type(exc).__name__}: {str(exc)[:80]}')
    finally:
        if sock is not None:
            sock.close()


def http_session(username: str, password: str) -> requests.Session:
    s = requests.Session()
    s.trust_env = False  # No incidental corporate proxy for private camera addresses.
    s.headers['User-Agent'] = 'UniversalIPCameraViewer/1.0'
    if username:
        s.auth = HTTPDigestAuth(username, password)
    return s


@contextmanager
def http_get(url: str, username: str, password: str, timeout=3, verify_tls=True, stream=False):
    """HTTP response context; keep session alive while reading video/snapshots."""
    with http_session(username, password) as session:
        response = session.get(url, timeout=timeout, verify=verify_tls,
                               stream=stream, allow_redirects=False)
        try:
            challenge = response.headers.get('WWW-Authenticate', '').lower()
            if (response.status_code == 401 and username and
                    'basic' in challenge and 'digest' not in challenge):
                response.close()
                session.auth = HTTPBasicAuth(username, password)
                response = session.get(url, timeout=timeout, verify=verify_tls,
                                       stream=stream, allow_redirects=False)
            yield response
        finally:
            response.close()


def probe_http(candidate: Candidate, username: str, password: str, verify_tls=True, timeout=2.5) -> ProbeResult:
    try:
        with http_get(candidate.url, username, password, timeout=timeout, verify_tls=verify_tls, stream=True) as response:
            if response.status_code in (401, 403):
                return ProbeResult(candidate, False, f'HTTP {response.status_code}: требуется авторизация или доступ запрещён',
                                   True, bool(username))
            if response.status_code != 200:
                return ProbeResult(candidate, False, f'HTTP {response.status_code}')
            ctype = response.headers.get('Content-Type', '').lower()
            if 'multipart/x-mixed-replace' in ctype or 'video/' in ctype or 'application/vnd.apple.mpegurl' in ctype:
                return ProbeResult(Candidate(candidate.url, 'video', candidate.source), True, ctype)
            if 'image/jpeg' in ctype or 'image/jpg' in ctype or 'image/png' in ctype:
                return ProbeResult(Candidate(candidate.url, 'jpeg', candidate.source), True, ctype)
            # Some legacy camera firmwares incorrectly return application/octet-stream.
            if not ctype or 'application/octet-stream' in ctype:
                prefix = response.raw.read(512, decode_content=True)
                if prefix.startswith((b'\xff\xd8', b'\x89PNG')):
                    return ProbeResult(Candidate(candidate.url, 'jpeg', candidate.source), True, 'JPEG/PNG (по сигнатуре)')
                if prefix.startswith(b'--') and b'image/jpeg' in prefix.lower():
                    return ProbeResult(Candidate(candidate.url, 'video', candidate.source), True, 'MJPEG (по сигнатуре)')
                if len(prefix) >= 8 and prefix[4:8] == b'ftyp':
                    return ProbeResult(Candidate(candidate.url, 'video', candidate.source), True, 'MP4 (по сигнатуре)')
            return ProbeResult(candidate, False, f'Не видеопоток ({ctype[:42] or "нет MIME"})')
    except requests.RequestException as exc:
        return ProbeResult(candidate, False, f'{type(exc).__name__}: {str(exc)[:60]}')


def candidate_urls(host: str, http_port: int | None = None, rtsp_ports=(554, 8554), scheme='http') -> list[Candidate]:
    """Legacy helper for tests and integrations; full manufacturer path corpus."""
    base = address_for_url(host)
    candidates = []
    for port in rtsp_ports:
        for vendor, paths in VENDOR_PATHS.items():
            for path in paths:
                candidates.append(Candidate(f'rtsp://{base}:{port}{path}', 'video', vendor))
    hport = http_port or (443 if scheme == 'https' else 80)
    prefix = f'{scheme}://{base}:{hport}'
    for path in HTTP_VIDEO_PATHS:
        candidates.append(Candidate(prefix + path, 'video', 'HTTP / MJPEG'))
    for path in SNAPSHOT_PATHS:
        candidates.append(Candidate(prefix + path, 'jpeg', 'JPEG snapshot'))
    return list({c.url: c for c in reversed(candidates)}.values())[::-1]


def scan_candidates(candidates: list[Candidate], username: str, password: str, verify_tls: bool,
                    on_result=None, stop=None, max_workers=1, timeout_rtsp=1.5) -> list[ProbeResult]:
    """Bounded parallel read-only probe; stops without waiting for the full candidate list."""
    from concurrent.futures import wait, FIRST_COMPLETED
    found: list[ProbeResult] = []
    # Do not fan out authenticated requests. Even one refused attempt may
    # contribute to the Hikvision illegal-login counter.
    max_workers = 1 if username else max(1, min(max_workers, 4))
    pool = ThreadPoolExecutor(max_workers=max_workers)
    it = iter(candidates)
    running = {}

    def schedule():
        if stop is not None and stop.is_set():
            return False
        try:
            c = next(it)
        except StopIteration:
            return False
        if c.url.startswith(('rtsp://', 'rtsps://')):
            fut = pool.submit(probe_rtsp, c, username, password, timeout_rtsp)
        else:
            fut = pool.submit(probe_http, c, username, password, verify_tls, 2.0)
        running[fut] = c
        return True

    try:
        for _ in range(max_workers):
            if not schedule():
                break
        while running and not (stop is not None and stop.is_set()):
            done, _ = wait(running, timeout=0.2, return_when=FIRST_COMPLETED)
            for future in done:
                candidate = running.pop(future)
                try:
                    result = future.result()
                except Exception as exc:
                    result = ProbeResult(candidate, False, f'Ошибка проверки: {type(exc).__name__}')
                if on_result:
                    on_result(result)
                if result.auth_required and stop is not None:
                    stop.set()
                if result.success:
                    found.append(result)
                schedule()
    finally:
        # All inflight probes finish before a different scan can start.
        pool.shutdown(wait=True, cancel_futures=True)
    return found


def is_private_host(host: str) -> bool:
    """Informational check only: no silent network-wide enumeration."""
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback
    except ValueError:
        return False
