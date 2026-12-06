"""Regression tests: no credential spray or reconnect storm after auth denial."""
from threading import Event
from types import SimpleNamespace
import sys
import pytest

from camera_viewer import network, onvif, video
from camera_viewer.network import Candidate, ProbeResult


def test_failed_password_aborts_discovery_without_parallel_login(monkeypatch):
    attempted = []
    stop = Event()

    def denied(c, user, password, timeout=1.5):
        attempted.append(c.url)
        return ProbeResult(c, False, 'RTSP 401', True)

    monkeypatch.setattr(network, 'probe_rtsp', denied)
    candidates = [Candidate(f'rtsp://192.0.2.1:554/{n}', 'video', 'Hikvision') for n in range(50)]
    found = network.scan_candidates(candidates, 'admin', 'wrong', True,
                                    stop=stop, max_workers=12)
    assert len(attempted) == 1, 'No more than one authenticated candidate may be tried after 401'
    assert stop.is_set()
    assert not found


def test_valid_password_can_identify_stream_and_stop_after_401_elsewhere(monkeypatch):
    attempted = []
    stop = Event()

    def response(c, user, password, timeout=1.5):
        attempted.append(c.url)
        if len(attempted) == 1:
            return ProbeResult(c, True, 'OK')
        return ProbeResult(c, False, 'RTSP 401', True)

    monkeypatch.setattr(network, 'probe_rtsp', response)
    candidates = [Candidate(f'rtsp://192.0.2.1:554/{n}', 'video', 'cam') for n in range(50)]
    found = network.scan_candidates(candidates, 'admin', 'right', True, stop=stop, max_workers=12)
    assert len(attempted) == 2
    assert len(found) == 1


def test_rtsp_sha256_authentication_attempt_is_bounded(monkeypatch):
    attempts = []

    def fake_send(host, port, url, auth, timeout, **kwargs):
        attempts.append(auth)
        return 401, {'www-authenticate': 'Digest realm="hik", nonce="abc", algorithm=SHA-256'}, b''

    monkeypatch.setattr(network, '_rtsp_send', fake_send)
    monkeypatch.setattr(network.socket, 'create_connection', lambda *a, **k: _DummySocket())
    res = network.probe_rtsp(Candidate('rtsp://192.0.2.1:554/Streaming/Channels/101', 'video', 'Hik'),
                             'admin', 'correct')
    assert res.auth_required and not res.success
    assert len(attempts) == 2, 'One anonymous challenge and only one authenticated SHA-256 request'
    assert attempts[0] is None and 'algorithm=SHA-256' in attempts[1]


def test_rtsp_wrong_password_only_one_authenticated_send(monkeypatch):
    attempts = []

    def fake_send(host, port, url, auth, timeout, **kwargs):
        attempts.append(auth)
        return 401, {'www-authenticate': 'Digest realm="cam", nonce="nonce", qop="auth"'}, b''

    monkeypatch.setattr(network, '_rtsp_send', fake_send)
    monkeypatch.setattr(network.socket, 'create_connection', lambda *a, **k: _DummySocket())
    res = network.probe_rtsp(Candidate('rtsp://192.0.2.2:554/Streaming/Channels/101', 'video', 'Hik'),
                             'admin', 'wrong')
    assert res.auth_required and not res.success
    assert len(attempts) == 2  # unauthenticated challenge + 1 attempt with credentials
    assert attempts[0] is None and attempts[1].startswith('Digest ')


def test_onvif_http_401_does_not_fallback_from_digest_to_basic(monkeypatch):
    response = SimpleNamespace(status_code=401, headers={'WWW-Authenticate': 'Digest realm="camera"'},
                               close=lambda: None)
    calls = []

    class FakeSession:
        def __init__(self):
            self.auth = None
            self.trust_env = True
        def post(self, *a, **kw):
            calls.append(1)
            return response
        def close(self):
            pass

    monkeypatch.setattr(onvif.requests, 'Session', FakeSession)
    with pytest.raises(onvif.OnvifError, match='401'):
        onvif._soap('http://192.0.2.1/onvif/device_service', 'GetCapabilities', '<test/>',
                    'admin', 'wrong', True)
    assert len(calls) == 1


def test_video_worker_never_reconnects_on_401(monkeypatch):
    opens = []
    errors = []
    states = []

    def fake_open(*args, **kwargs):
        opens.append(args)
        raise RuntimeError('401 Unauthorized')

    monkeypatch.setitem(sys.modules, 'av', SimpleNamespace(open=fake_open))
    worker = video.VideoWorker('rtsp://192.0.2.4/Streaming/Channels/101', 'admin', 'bad',
                               'tcp', True, lambda *_: None, states.append, errors.append, auth_algorithm='MD5')
    worker.run()
    assert len(opens) == 1
    assert len(errors) == 1
    assert 'автоматический повтор отключён' in errors[0]
    assert 'bad' not in errors[0]


def test_non_auth_video_errors_max_three_attempts(monkeypatch):
    calls = []
    def fake_open(*a, **kw):
        calls.append(1)
        raise RuntimeError('connection timeout')
    monkeypatch.setitem(sys.modules, 'av', SimpleNamespace(open=fake_open))
    worker = video.VideoWorker('rtsp://192.0.2.4/live', '', '', 'tcp', True,
                               lambda *_: None, lambda *_: None, lambda *_: None)
    monkeypatch.setattr(worker.stop_flag, 'wait', lambda timeout: False)
    worker.run()
    assert len(calls) == 3


def test_onvif_500_auth_fault_does_not_retry_with_soap11(monkeypatch):
    data = (b'<Envelope><Fault><Code><Subcode>ter:NotAuthorized</Subcode></Code>'
            b'</Fault></Envelope>')
    response = SimpleNamespace(status_code=500, headers={}, content=data, close=lambda: None)
    calls = []
    class FakeSession:
        def __init__(self):
            self.auth = None
            self.trust_env = True
        def post(self, *a, **kw):
            calls.append(kw.get('data'))
            return response
        def close(self):
            pass
    monkeypatch.setattr(onvif.requests, 'Session', FakeSession)
    with pytest.raises(onvif.OnvifError, match='NotAuthorized'):
        onvif._soap('http://192.0.2.1/onvif/device_service', 'GetCapabilities',
                    '<test/>', 'admin', 'wrong', True)
    assert len(calls) == 1


class _DummySocket:
    def settimeout(self, *_):
        pass
    def close(self):
        pass
