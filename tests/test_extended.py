"""Offline tests for discovery ordering, non-bruteforce scans, legacy endpoints."""
import threading
from xml.sax.saxutils import escape

from defusedxml import ElementTree as ET

from camera_viewer.network import (
    Candidate, PRIORITY_VENDORS, VENDOR_PATHS, phased_candidates,
    scan_candidates, ProbeResult,
)
from camera_viewer.ws_discovery import parse_discovery_response
from camera_viewer.video import options_for_stream


def test_priorities_and_other_brands_are_both_checked():
    fast, other = phased_candidates('192.168.3.5', 80, 554, extended=True)
    urls_fast = [x.url for x in fast]
    urls_other = [x.url for x in other]
    assert urls_fast[0].endswith('/Streaming/Channels/101')
    assert any(url.endswith('/live/main') for url in urls_fast)
    assert any('/Streaming/Channels/101' in u for u in urls_fast)
    assert any('/axis-media/media.amp' in u for u in urls_fast)
    assert any('/cam/realmonitor' in u for u in urls_other)
    assert any('/Preview_01_main' in u for u in urls_other)
    assert any('/media/video1' in u for u in urls_other)
    assert any(u.startswith('rtsp://192.168.3.5:8554/') for u in urls_other)
    assert any(u.endswith('/snapshot.jpg') for u in urls_other)
    assert not any('192.168.3.6' in u for u in urls_fast + urls_other)
    assert len(urls_fast + urls_other) == len(set(urls_fast + urls_other))


def test_selected_brand_reorders_fast_probe():
    first, later = phased_candidates('192.0.2.6', 8090, 7554, preferred='AXIS')
    assert first[0].source == 'AXIS'
    assert all(x.url.startswith('rtsp://192.0.2.6:7554/') for x in first)
    assert any(x.source == 'Dahua / Amcrest / OEM' for x in later)


def test_quick_only_option():
    first, later = phased_candidates('192.0.2.6', extended=False)
    assert first and not later


def test_ws_discovery_parses_private_onvif_devices():
    body = b'''<Envelope><Body><ProbeMatches><ProbeMatch><XAddrs>
    http://192.168.1.40/onvif/device_service http://203.0.113.4/onvif/device_service
    </XAddrs><Scopes>onvif://www.onvif.org/name/Axis</Scopes></ProbeMatch>
    </ProbeMatches></Body></Envelope>'''
    results = parse_discovery_response(body)
    assert any(d.host == '192.168.1.40' for d in results)
    assert not any(d.host == '203.0.113.4' for d in results)


def test_ws_discovery_invalid_xml_ignored():
    assert parse_discovery_response(b'not xml') == []
    assert parse_discovery_response(b'<!DOCTYPE root><root/>') == []


def test_rtsp_http_tunnel_option():
    assert options_for_stream('rtsp://192.0.2.8/live', 'http')['rtsp_transport'] == 'http'


def test_scan_cancellation_does_not_schedule_all(monkeypatch):
    from camera_viewer import network
    called = []
    stop = threading.Event()

    def fake_probe(c, username, password, timeout=1.5):
        called.append(c.url)
        stop.set()
        return ProbeResult(c, False, 'cancelled')

    monkeypatch.setattr(network, 'probe_rtsp', fake_probe)
    candidates = [Candidate(f'rtsp://192.0.2.1:554/{i}', 'video', 'Test') for i in range(1000)]
    scan_candidates(candidates, '', '', True, stop=stop, max_workers=2)
    assert len(called) <= 2


def test_onvif_snapshot_when_no_rtsp(monkeypatch):
    from camera_viewer import onvif

    def fake_soap(url, action, body, username, password, verify_tls, timeout=3):
        if action.endswith('/GetCapabilities'):
            return ET.fromstring('<Envelope><Capabilities><Media><XAddr>http://192.0.2.5/onvif/media_service</XAddr></Media></Capabilities></Envelope>')
        if action.endswith('/GetProfiles'):
            return ET.fromstring('<Envelope><Profiles token="p1"><Name>jpeg</Name></Profiles></Envelope>')
        if action.endswith('/GetStreamUri'):
            return ET.fromstring('<Envelope><MediaUri><Uri></Uri></MediaUri></Envelope>')
        if action.endswith('/GetSnapshotUri'):
            return ET.fromstring('<Envelope><MediaUri><Uri>http://192.0.2.5/image.jpg</Uri></MediaUri></Envelope>')
        raise AssertionError(action)

    monkeypatch.setattr(onvif, '_soap', fake_soap)
    result = onvif.discover_streams('192.0.2.5', [80], 'x', 'y', True)
    assert len(result) == 1 and result[0].kind == 'jpeg'
