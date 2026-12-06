import base64
from defusedxml import ElementTree as ET

from camera_viewer.onvif import _wsse_header, _soap_envelope, _host_override, MEDIA_NS


def test_wsse_header():
    header = _wsse_header('admin', 'my-pass')
    assert 'PasswordDigest' in header
    assert 'my-pass' not in header
    assert 'wsse:Nonce' in header
    assert 'admin' in header
    assert _wsse_header('', '') == ''


def test_soap_valid_xml():
    document = _soap_envelope('<a:Ping xmlns:a="urn:test"/>', 'user', 'password', '1.2')
    root = ET.fromstring(document)
    assert root.tag.endswith('Envelope')
    assert root.find('.//{urn:test}Ping') is not None


def test_camera_returned_private_host_is_replaced():
    assert _host_override('rtsp://0.0.0.0:554/stream', '192.168.1.44') == 'rtsp://192.168.1.44:554/stream'


def test_media1_discovery_from_fake_onvif(monkeypatch):
    from camera_viewer import onvif

    def fake_soap(url, action, body, username, password, verify_tls, timeout=3.0):
        if action.endswith('/GetCapabilities'):
            return ET.fromstring('''<Envelope><Body><Capabilities><Media>
            <XAddr>http://192.168.1.60/onvif/media_service</XAddr>
            </Media></Capabilities></Body></Envelope>''')
        if action.endswith('/GetProfiles'):
            return ET.fromstring('''<Envelope><Body><GetProfilesResponse>
            <Profiles token="Main"><Name>Main stream</Name></Profiles>
            <Profiles token="Sub"><Name>Sub stream</Name></Profiles>
            </GetProfilesResponse></Body></Envelope>''')
        if action.endswith('/GetStreamUri'):
            suffix = '101' if 'Main' in body else '102'
            return ET.fromstring(f'''<Envelope><Body><GetStreamUriResponse><MediaUri>
            <Uri>rtsp://0.0.0.0:554/Streaming/Channels/{suffix}</Uri>
            </MediaUri></GetStreamUriResponse></Body></Envelope>''')
        raise AssertionError(action)

    monkeypatch.setattr(onvif, '_soap', fake_soap)
    streams = onvif.discover_streams('192.168.1.60', [80], 'admin', 'secret', True)
    assert len(streams) == 2
    assert streams[0].url == 'rtsp://192.168.1.60:554/Streaming/Channels/101'
    assert streams[1].source == 'ONVIF: Sub stream'
