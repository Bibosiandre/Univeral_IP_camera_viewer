"""Offline RTSP SHA-256 and loopback playback adapter contract tests."""
import hashlib
import re
import socket
import threading
from types import SimpleNamespace
import sys

import pytest
from camera_viewer import network, video
from camera_viewer.network import Candidate
from camera_viewer.rtsp_gateway import DigestRTSPGateway


def test_digest_sha256_rfc7616_known_components(monkeypatch):
    monkeypatch.setattr('secrets.token_hex', lambda _: 'ff99aa77')
    challenge = 'Digest realm="CAM", nonce="test", algorithm=SHA-256, qop="auth,auth-int", opaque="q"'
    uri = 'rtsp://192.0.2.1:554/Streaming/Channels/101'
    header = network._digest_auth(challenge, 'testuser', 'P@ss!', 'DESCRIBE', uri)
    ha1 = hashlib.sha256(b'testuser:CAM:P@ss!').hexdigest()
    ha2 = hashlib.sha256(('DESCRIBE:' + uri).encode()).hexdigest()
    expected = hashlib.sha256((ha1 + ':test:00000001:ff99aa77:auth:' + ha2).encode()).hexdigest()
    assert f'response="{expected}"' in header
    assert 'algorithm=SHA-256' in header and 'qop=auth' in header
    assert 'opaque="q"' in header
    assert 'P@ss!' not in header


def test_dual_digest_headers_choose_sha256():
    challenge = ('Digest realm="cam", nonce="1", algorithm=MD5, qop="auth"\n'
                 'Digest realm="cam", nonce="2", algorithm="SHA-256", qop="auth"')
    assert network.digest_algorithm(network.select_digest_challenge(challenge)) == 'SHA-256'
    assert 'nonce="2"' in network.select_digest_challenge(challenge)


def test_mixed_digest_basic_challenge_does_not_override_realm():
    value = 'Digest realm="rtsp-real", nonce="abc", algorithm=SHA-256, Basic realm="other"'
    chosen = network.select_digest_challenge(value)
    auth = network._digest_auth(chosen, 'admin', 'password', 'DESCRIBE', 'rtsp://ip/path')
    assert 'realm="rtsp-real"' in auth
    assert 'realm="other"' not in auth


def test_probe_sha256_propagates_algorithm(monkeypatch):
    calls = []
    def fake(host, port, uri, auth, timeout, **kwargs):
        calls.append(auth)
        if auth is None:
            return 401, {'www-authenticate': 'Digest realm="cam", nonce="1", algorithm=SHA-256'}, b''
        return 200, {}, b''
    monkeypatch.setattr(network, '_rtsp_send', fake)
    monkeypatch.setattr(network.socket, 'create_connection', lambda *a, **k: _DummySocket())
    result = network.probe_rtsp(Candidate('rtsp://192.0.2.1:554/Streaming/Channels/101', 'video', 'Hik'), 'admin', 'Pass#@')
    assert result.success and result.candidate.auth_algorithm == 'SHA-256'
    assert len(calls) == 2


def test_unknown_algorithm_does_not_send_password(monkeypatch):
    calls = []
    def fake(host, port, uri, auth, timeout, **kwargs):
        calls.append(auth)
        return 401, {'www-authenticate': 'Digest realm="cam", nonce="1", algorithm=SHA-512-256'}, b''
    monkeypatch.setattr(network, '_rtsp_send', fake)
    monkeypatch.setattr(network.socket, 'create_connection', lambda *a, **k: _DummySocket())
    result = network.probe_rtsp(Candidate('rtsp://192.0.2.1:554/Streaming/Channels/101', 'video', 'Hik'), 'admin', 'Pass!')
    assert result.auth_required and not result.success and calls == [None]


def _read_rtsp(sock):
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError('RTSP socket closed')
        data += chunk
    head, _, payload = data.partition(b'\r\n\r\n')
    lengths = re.findall(rb'(?im)^Content-Length:\s*(\d+)', head)
    needed = int(lengths[-1]) if lengths else 0
    while len(payload) < needed:
        payload += sock.recv(4096)
    return head + b'\r\n\r\n' + payload


def test_rtsp_gateway_authenticates_once_and_relays_stream():
    listen = socket.socket()
    listen.bind(('127.0.0.1', 0))
    listen.listen(1)
    port = listen.getsockname()[1]
    remote_url = f'rtsp://127.0.0.1:{port}/Streaming/Channels/101'
    problems = []
    events = []
    def server():
        try:
            conn, _ = listen.accept()
            with conn:
                conn.settimeout(4)
                challenge = ('Digest realm="camera", nonce="abc", algorithm=SHA-256, '
                             'qop="auth", opaque="x"')
                for method in ('DESCRIBE', 'DESCRIBE', 'SETUP', 'PLAY', 'GET_PARAMETER'):
                    msg = _read_rtsp(conn)
                    headers = msg.decode('latin-1')
                    assert headers.startswith(method + ' rtsp://127.0.0.1:' + str(port))
                    events.append(headers)
                    if len(events) == 1:
                        assert 'Authorization:' not in headers
                        conn.sendall(('RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n'
                                      f'WWW-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n').encode())
                    else:
                        assert 'Authorization: Digest ' in headers and 'algorithm=SHA-256' in headers
                        if method == 'DESCRIBE':
                            sdp = (f'v=0\r\na=control:rtsp://127.0.0.1:{port}/Streaming/Channels/101/trackID=0\r\n').encode()
                            conn.sendall((f'RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Base: '
                                          f'{remote_url}/\r\nContent-Length: {len(sdp)}\r\n\r\n').encode() + sdp)
                        elif method == 'SETUP':
                            conn.sendall(b'RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: abcd\r\nContent-Length: 0\r\n\r\n')
                        elif method == 'PLAY':
                            conn.sendall(b'RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: abcd\r\nContent-Length: 0\r\n\r\n'
                                         b'$\x00\x00\x04RTP!')
                        else:
                            conn.sendall(b'RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: abcd\r\nContent-Length: 0\r\n\r\n')
        except Exception as exc:
            problems.append(exc)
        finally:
            listen.close()

    th = threading.Thread(target=server, daemon=True)
    th.start()
    bridge = DigestRTSPGateway(remote_url, 'admin', 'P@ss!')
    local = bridge.start()
    try:
        client = socket.create_connection(('127.0.0.1', bridge.port), 3)
        client.settimeout(4)
        with client:
            client.sendall((f'DESCRIBE {local} RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n').encode())
            describe = _read_rtsp(client)
            assert b'200 OK' in describe and f'127.0.0.1:{bridge.port}'.encode() in describe
            assert f'127.0.0.1:{port}'.encode() not in describe
            client.sendall((f'SETUP {local}/trackID=0 RTSP/1.0\r\nCSeq: 2\r\n'
                            'Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n').encode())
            assert b'200 OK' in _read_rtsp(client)
            client.sendall((f'PLAY {local} RTSP/1.0\r\nCSeq: 3\r\nSession: abcd\r\n\r\n').encode())
            played = _read_rtsp(client)
            if b'RTP!' not in played:
                played += client.recv(12)
            assert b'200 OK' in played and b'RTP!' in played
            client.sendall((f'GET_PARAMETER {local} RTSP/1.0\r\nCSeq: 4\r\nSession: abcd\r\n\r\n').encode())
            assert b'200 OK' in _read_rtsp(client)
    finally:
        bridge.stop()
        th.join(timeout=5)
    assert len(events) == 5 and 'Authorization: Digest ' in events[4] and not problems, problems


def test_video_authenticated_failures_never_auto_repeat(monkeypatch):
    attempts = []
    errors = []
    def fake_open(*a, **k):
        attempts.append(a)
        raise RuntimeError('Connection timeout')
    monkeypatch.setitem(sys.modules, 'av', SimpleNamespace(open=fake_open))
    worker = video.VideoWorker('rtsp://192.0.2.4/x', 'admin', 'good', 'tcp', True,
                               lambda *_: None, lambda *_: None, errors.append, auth_algorithm='MD5')
    worker.run()
    assert len(attempts) == 1 and len(errors) == 1


class _DummySocket:
    def settimeout(self, *_):
        pass
    def close(self):
        pass
