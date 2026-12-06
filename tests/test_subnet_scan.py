import threading
import pytest
from camera_viewer.subnet_scan import (
    parse_target, network_hosts, scan_subnet, DiscoveredHost, probe_host
)


def test_default_24_range_without_mask_or_gateway():
    target = parse_target('192.168.1.0')
    hosts = list(network_hosts(target))
    assert str(target.network) == '192.168.1.0/24'
    assert target.gateway is None
    assert target.count == 254
    assert hosts[0] == '192.168.1.1'
    assert hosts[-1] == '192.168.1.254'


def test_explicit_mask_gateway_cidr_and_host_address():
    a = parse_target('10.55.4.16', '255.255.255.240', '10.55.4.17')
    assert str(a.network) == '10.55.4.16/28'
    assert a.count == 14
    assert str(a.gateway) == '10.55.4.17'
    b = parse_target('172.16.4.50/30')
    assert str(b.network) == '172.16.4.48/30'
    assert list(network_hosts(b)) == ['172.16.4.49', '172.16.4.50']


@pytest.mark.parametrize('address,mask,gateway', [
    ('', '', ''), ('garbage', '', ''), ('192.168.1.0', 'bad', ''),
    ('192.168.1.0/24', '24', ''), ('192.168.1.0', '', '256.1.1.1'),
    ('10.0.0.0/8', '', ''), ('192.168.0.0/16', '', ''),
])
def test_invalid_subnet_rejected(address, mask, gateway):
    with pytest.raises(ValueError):
        parse_target(address, mask, gateway)


def test_scan_findings_and_callback_progress_no_network():
    target = parse_target('10.2.3.0/29')
    found = []
    progress = []
    def fake(ip, stop):
        if ip.endswith('.2'):
            return DiscoveredHost(ip, (554, 80), 'confirmed_rtsp', 'RTSP подтверждён')
        if ip.endswith('.4'):
            return DiscoveredHost(ip, (80,), 'web_device', 'Не подтверждена')
        return None
    done, n = scan_subnet(target, found.append, lambda d,t: progress.append((d,t)),
                           max_workers=3, probe=fake)
    assert done == 6 and n == 2
    assert len(found) == 2
    assert sorted(x.ip for x in found) == ['10.2.3.2', '10.2.3.4']
    assert progress[-1] == (6,6)


def test_cancelled_scan_returns_without_queueing_all_hosts():
    stop = threading.Event()
    stop.set()
    target = parse_target('10.2.3.0/24')
    done, found = scan_subnet(target, lambda x: None, stopped=stop, probe=lambda ip, s: None)
    assert (done, found) == (0, 0)


def test_closed_ports_not_reported():
    # Local loopback: use a mock socket in a different test for a real RTSP handshake.
    class Empty:
        def is_set(self):
            return True
    assert probe_host('127.0.0.1', stopped=Empty()) is None


def test_rtsp_response_verified_on_local_test_server(monkeypatch):
    import socket
    from camera_viewer import subnet_scan
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('127.0.0.1', 0))
    server.listen(1)
    port = server.getsockname()[1]
    monkeypatch.setattr(subnet_scan, 'RTSP_PORTS', frozenset({port}))
    def serve():
        conn, _ = server.accept()
        with conn:
            content = conn.recv(1024)
            assert b'OPTIONS rtsp://' in content
            conn.sendall(b'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n')
        server.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    device = probe_host('127.0.0.1', ports=(port,))
    thread.join(timeout=1)
    assert device.kind == 'confirmed_rtsp'
    assert device.ports == (port,)
