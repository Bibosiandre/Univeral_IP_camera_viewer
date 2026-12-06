"""Offline auth-challenge tests; no camera or GUI needed."""
from threading import Event

from camera_viewer import onvif
from camera_viewer.network import Candidate, probe_rtsp


def test_onvif_http_401_prompts_only_after_actual_challenge(monkeypatch):
    stop = Event()
    prompts = []

    def fake_soap(*args, **kwargs):
        raise onvif.OnvifError('ONVIF HTTP 401')

    def request_login():
        prompts.append('auth')
        stop.set()

    monkeypatch.setattr(onvif, '_soap', fake_soap)
    streams = onvif.discover_streams('192.0.2.4', [80, 8080], '', '', True,
                                     stop=stop, on_auth_required=request_login)
    assert not streams
    assert prompts == ['auth']


def test_onvif_unreachable_does_not_prompt(monkeypatch):
    prompts = []

    def fake_soap(*args, **kwargs):
        raise onvif.OnvifError('ONVIF сеть: ConnectTimeout')

    monkeypatch.setattr(onvif, '_soap', fake_soap)
    streams = onvif.discover_streams('192.0.2.4', [80], '', '', True,
                                     on_auth_required=lambda: prompts.append('auth'))
    assert not streams
    assert not prompts


def test_rtsp_401_no_credentials_is_flagged_for_dialog(monkeypatch):
    from camera_viewer import network

    def fake_rtsp_send(host, port, url, authorization, timeout, **kwargs):
        assert authorization is None
        return 401, {'www-authenticate': 'Digest realm="Camera", nonce="1"'}, b''

    monkeypatch.setattr(network, '_rtsp_send', fake_rtsp_send)
    monkeypatch.setattr(network.socket, 'create_connection', lambda *a, **k: _DummySocket())
    result = probe_rtsp(Candidate('rtsp://192.0.2.4:554/live', 'video', 'Test'), '', '')
    assert result.auth_required
    assert not result.success


class _DummySocket:
    def settimeout(self, *_):
        pass
    def close(self):
        pass
