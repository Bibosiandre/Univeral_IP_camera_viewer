"""Local-only RTSP/TCP Digest SHA-256 bridge for FFmpeg builds lacking RFC 7616.

Never exposes the camera password to the decoder or a URL. The bridge is
short-lived and accepts only one loopback client. No camera settings change.
A rejected authenticated request is NEVER retried with the same credentials.
"""
from __future__ import annotations

import select
import socket
import threading
from urllib.parse import urlsplit, urlunsplit

from .network import _digest_auth, select_digest_challenge, digest_algorithm


class RTSPGatewayError(OSError):
    pass


class _BufferedSocket:
    """Read one RTSP header+body without swallowing subsequent interleaved RTP."""
    def __init__(self, sock):
        self.sock = sock
        self.pending = b''

    def message(self):
        while b'\r\n\r\n' not in self.pending:
            if len(self.pending) > 64 * 1024:
                raise RTSPGatewayError('RTSP заголовок слишком большой')
            block = self.sock.recv(8192)
            if not block:
                raise RTSPGatewayError('Камера закрыла соединение RTSP')
            self.pending += block
        head, _, rem = self.pending.partition(b'\r\n\r\n')
        length = 0
        for line in head.split(b'\r\n')[1:]:
            if line.lower().startswith(b'content-length:'):
                length = int(line.split(b':', 1)[1].strip())
        if length < 0 or length > 2 * 1024 * 1024:
            raise RTSPGatewayError('RTSP тело слишком большое')
        while len(rem) < length:
            block = self.sock.recv(min(8192, length - len(rem)))
            if not block:
                raise RTSPGatewayError('RTSP: неполное тело')
            rem += block
        self.pending = rem[length:]
        return head + b'\r\n\r\n' + rem[:length]


def _headers(message):
    head = message.split(b'\r\n\r\n', 1)[0].decode('latin-1')
    lines = head.split('\r\n')
    result = {}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            key = k.strip().lower()
            result[key] = result.get(key, '') + ('\n' if key in result else '') + v.strip()
    return lines[0], result


def _rewrite_request(message, local_port: int, remote_url: str, authorization: str | None):
    first, rest = message.split(b'\r\n', 1)
    method, uri, protocol = first.decode('latin-1').split(' ', 2)
    if method not in ('OPTIONS', 'DESCRIBE', 'SETUP', 'PLAY', 'PAUSE', 'GET_PARAMETER', 'TEARDOWN'):
        raise RTSPGatewayError('Неподдерживаемый метод RTSP')
    parsed = urlsplit(uri)
    original = urlsplit(remote_url)
    # Never allow proxy users to redirect authenticated requests elsewhere.
    if uri != '*' and (parsed.hostname not in ('127.0.0.1', 'localhost') or parsed.port != local_port):
        raise RTSPGatewayError('Неверный адрес локального RTSP-шлюза')
    remote_target = '*' if uri == '*' else urlunsplit((original.scheme, original.netloc, parsed.path, parsed.query, ''))
    body = rest
    body = b'\r\n'.join(line for line in body.split(b'\r\n')
                         if not line.lower().startswith((b'authorization:', b'proxy-authorization:')))
    prefix = f'{method} {remote_target} {protocol}\r\n'.encode('latin-1')
    if authorization:
        prefix += f'Authorization: {authorization}\r\n'.encode('utf-8')
    return prefix + body, method, remote_target


def _rewrite_response(message: bytes, remote_url: str, local_url: str) -> bytes:
    """Rewrite SDP absolute control URLs and Content-Base so SETUP uses loopback."""
    header, _, payload = message.partition(b'\r\n\r\n')
    remote = urlsplit(remote_url)
    local = urlsplit(local_url)
    remote_base = f'{remote.scheme}://{remote.netloc}'.encode('ascii')
    local_base = f'{local.scheme}://{local.netloc}'.encode('ascii')
    # Only rewrite camera's own URI; retain track/control and stream paths.
    header = header.replace(remote_base, local_base)
    payload = payload.replace(remote_base, local_base)
    lines = [line for line in header.split(b'\r\n') if not line.lower().startswith(b'content-length:')]
    if payload or b'content-length:' in header.lower():
        lines.append(b'Content-Length: ' + str(len(payload)).encode())
    return b'\r\n'.join(lines) + b'\r\n\r\n' + payload


class DigestRTSPGateway:
    """One-client TCP proxy; supports SHA-256/MD5 Digest without altering device auth."""
    def __init__(self, remote_url: str, username: str, password: str, timeout=6.0):
        remote = urlsplit(remote_url)
        if remote.scheme != 'rtsp' or not remote.hostname:
            raise ValueError('Локальный Digest-шлюз поддерживает RTSP')
        self.remote_url = remote_url
        self.username = username
        self.password = password
        self.timeout = timeout
        self.stop_flag = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(.5)
        self.port = self.listener.getsockname()[1]
        self.local_url = urlunsplit(('rtsp', f'127.0.0.1:{self.port}', remote.path, remote.query, ''))
        self.thread = threading.Thread(target=self._run, name='CameraRTSPDigestGateway', daemon=True)
        self.connections = []
        self.problem = ''

    def start(self):
        self.thread.start()
        return self.local_url

    def stop(self):
        self.stop_flag.set()
        try:
            self.listener.close()
        except OSError:
            pass
        for sock in list(self.connections):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if self.thread.is_alive() and threading.current_thread() is not self.thread:
            self.thread.join(timeout=1.0)

    def _run(self):
        client = None
        upstream = None
        try:
            while not self.stop_flag.is_set():
                try:
                    client, _ = self.listener.accept()
                    break
                except socket.timeout:
                    pass
            if client is None:
                return
            self.connections.append(client)
            remote = urlsplit(self.remote_url)
            upstream = socket.create_connection((remote.hostname, remote.port or 554), self.timeout)
            self.connections.append(upstream)
            client.settimeout(self.timeout)
            upstream.settimeout(self.timeout)
            creader, sreader = _BufferedSocket(client), _BufferedSocket(upstream)
            challenge = ''
            nc = 0
            while not self.stop_flag.is_set():
                message = creader.message()
                first, _ = _headers(message)
                method = first.split(' ', 1)[0]
                # Authorization is generated for each distinct RTSP method/URI.
                # For the first request we obtain a challenge without credentials.
                def send(chosen):
                    nonlocal nc
                    target = _rewrite_request(message, self.port, self.remote_url, None)[2]
                    auth = None
                    if chosen:
                        nc += 1
                        auth = _digest_auth(chosen, self.username, self.password, method, target, nc)
                        if not auth:
                            raise RTSPGatewayError('RTSP Digest не поддерживается камерой')
                    outgoing, _, _ = _rewrite_request(message, self.port, self.remote_url, auth)
                    upstream.sendall(outgoing)
                    return sreader.message()

                response = send(challenge)
                status, hdr = _headers(response)
                if status.startswith('RTSP/1.0 401'):
                    offered = hdr.get('www-authenticate', '')
                    next_challenge = select_digest_challenge(offered)
                    # No second credential attempt unless the server rotated
                    # the nonce explicitly with stale=true.
                    stale = 'stale=true' in offered.lower().replace('"', '')
                    if not next_challenge or (challenge and not stale):
                        client.sendall(_rewrite_response(response, self.remote_url, self.local_url))
                        return
                    challenge = next_challenge
                    nc = 0
                    response = send(challenge)
                    status, _ = _headers(response)
                client.sendall(_rewrite_response(response, self.remote_url, self.local_url))
                if status.startswith(('RTSP/1.0 401', 'RTSP/1.0 403')):
                    return
                if method == 'PLAY' and ' 200 ' in status:
                    # FFmpeg uses RTP/AVP/TCP; relay binary interleaved RTP as-is.
                    if sreader.pending:
                        client.sendall(sreader.pending)
                    if creader.pending:
                        upstream.sendall(creader.pending)
                    for sock in (client, upstream):
                        sock.settimeout(None)
                    self._relay(client, upstream, challenge, nc)
                    return
                if method == 'TEARDOWN':
                    return
        except (OSError, ValueError) as exc:
            self.problem = f'{type(exc).__name__}: {str(exc)[:110]}'
        finally:
            for sock in (upstream, client):
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def _relay(self, client, upstream, challenge: str, nonce_count: int):
        """Relay RTP and authorize FFmpeg's RTSP keepalive/TEARDOWN requests.

        GET_PARAMETER/OPTIONS may be sent minutes after PLAY. Forwarding them
        without Digest causes a later 401 and prematurely ends live view.
        """
        pending = bytearray()
        while not self.stop_flag.is_set():
            try:
                ready, _, _ = select.select([client, upstream], [], [], .5)
                for sock in ready:
                    block = sock.recv(64 * 1024)
                    if not block:
                        return
                    if sock is upstream:
                        client.sendall(block)
                        continue
                    pending.extend(block)
                    if len(pending) > 1024 * 1024:
                        raise RTSPGatewayError('Большой буфер RTSP управления')
                    while pending:
                        if pending[0] == 36:  # RTP interleaved: $ channel 16-bit-length
                            if len(pending) < 4:
                                break
                            length = 4 + int.from_bytes(pending[2:4], 'big')
                            if len(pending) < length:
                                break
                            upstream.sendall(bytes(pending[:length]))
                            del pending[:length]
                            continue
                        boundary = pending.find(b'\r\n\r\n')
                        if boundary < 0:
                            break
                        header = bytes(pending[:boundary])
                        length = 0
                        for line in header.split(b'\r\n')[1:]:
                            if line.lower().startswith(b'content-length:'):
                                length = int(line.split(b':', 1)[1].strip())
                        full_len = boundary + 4 + length
                        if length > 1024 * 1024 or len(pending) < full_len:
                            if length > 1024 * 1024:
                                raise RTSPGatewayError('RTSP тело слишком большое')
                            break
                        message = bytes(pending[:full_len])
                        del pending[:full_len]
                        first, _ = _headers(message)
                        method = first.split(' ', 1)[0]
                        remote_uri = _rewrite_request(message, self.port, self.remote_url, None)[2]
                        nonce_count += 1
                        auth = _digest_auth(challenge, self.username, self.password,
                                            method, remote_uri, nonce_count)
                        if not auth:
                            raise RTSPGatewayError('Не удалось подписать RTSP запрос')
                        outgoing, _, _ = _rewrite_request(message, self.port, self.remote_url, auth)
                        upstream.sendall(outgoing)
            except (OSError, ValueError) as exc:
                self.problem = f'{type(exc).__name__}: {str(exc)[:110]}'
                return
