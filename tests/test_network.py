import base64
import socket
import threading
from contextlib import closing

import pytest

from camera_viewer.network import (
    Candidate, _digest_auth, candidate_urls, credentials_url,
    parse_camera_host, probe_rtsp, public_url
)


def test_credentials_escaping():
    u = credentials_url('rtsp://192.0.2.11:554/Streaming/Channels/101?x=1', 'a@b', 'p:#?/@')
    assert u.startswith('rtsp://a%40b:p%3A%23%3F%2F%40@')
    assert public_url(u) == 'rtsp://192.0.2.11:554/Streaming/Channels/101?x=1'


def test_parse_camera_host():
    assert parse_camera_host('192.168.0.5') == ('192.168.0.5', 'http', None)
    assert parse_camera_host('https://host.example:8443/cam') == ('host.example', 'https', 8443)
    assert parse_camera_host('[::1]:554') == ('::1', 'http', 554)
    with pytest.raises(ValueError):
        parse_camera_host('ftp://host')


def test_candidates():
    urls = candidate_urls('192.0.2.9', http_port=8080, rtsp_ports=(554,))
    assert any(u.url == 'rtsp://192.0.2.9:554/Streaming/Channels/101' for u in urls)
    assert any(u.url == 'http://192.0.2.9:8080/snapshot.jpg' for u in urls)
    assert any(u.url.endswith('/axis-cgi/mjpg/video.cgi') for u in urls)


def test_digest_header():
    auth = _digest_auth('Digest realm="IP Camera", nonce="z9", qop="auth"',
                        'admin', 'secret', 'DESCRIBE', 'rtsp://host/live')
    assert auth.startswith('Digest username="admin"')
    assert 'response=' in auth
    assert 'qop=auth' in auth
    assert _digest_auth('Digest realm="x", nonce="z", qop="auth-int"', 'a', 'b', 'DESCRIBE', '/x') is None


def test_rtsp_mock_basic_auth():
    with closing(socket.socket()) as server:
        server.bind(('127.0.0.1', 0))
        server.listen(3)
        port = server.getsockname()[1]
        received = []

        def serve():
            conn, _ = server.accept()
            with conn:
                for _ in range(2):
                    data = conn.recv(4000)
                    received.append(data)
                    if b'Authorization: Basic ' in data:
                        response = b'RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\n\r\n'
                    else:
                        response = b'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm="cam"\r\n\r\n'
                    conn.sendall(response)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        c = Candidate(f'rtsp://127.0.0.1:{port}/live', 'video', 'Mock')
        result = probe_rtsp(c, 'admin', 'secret')
        thread.join(timeout=1)
        assert result.success
        assert b'Authorization: Basic ' + base64.b64encode(b'admin:secret') in received[1]


def test_display_url_redacts_tokens():
    from camera_viewer.network import display_url
    url = 'rtsp://admin:secret@192.168.1.2/live?channel=1&token=TOPSECRET&password=BBB'
    result = display_url(url)
    assert 'admin' not in result
    assert 'TOPSECRET' not in result
    assert 'BBB' not in result
    assert 'channel=1' in result


def test_rtsp_mock_digest_auth():
    with closing(socket.socket()) as server:
        server.bind(('127.0.0.1', 0))
        server.listen(3)
        port = server.getsockname()[1]
        received = []

        def serve():
            conn, _ = server.accept()
            with conn:
                for _ in range(2):
                    data = conn.recv(4000)
                    received.append(data)
                    if b'Authorization: Digest ' in data:
                        resp = b'RTSP/1.0 200 OK\r\nCSeq: 2\r\n\r\n'
                    else:
                        resp = b'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Digest realm="cam", nonce="abc", qop="auth"\r\n\r\n'
                    conn.sendall(resp)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        c = Candidate(f'rtsp://127.0.0.1:{port}/live', 'video', 'Mock')
        result = probe_rtsp(c, 'user', 'password')
        thread.join(timeout=1)
        assert result.success
        assert b'Authorization: Digest username="user"' in received[1]
