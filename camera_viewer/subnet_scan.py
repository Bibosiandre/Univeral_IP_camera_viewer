"""Explicit, rate-limited TCP camera discovery across routed IPv4 VLANs.

No password guessing, configuration changes, ICMP sweep, multicast routing
assumptions or OS route changes. Hosts with HTTP only remain unverified.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import ipaddress
import socket
import threading
from typing import Callable, Iterable

SCAN_PORTS = (554, 8554, 10554, 80, 443, 8080, 8000, 8899)
EXTRA_PORTS = (81, 88, 37777, 8443, 7447, 9000)
RTSP_PORTS = frozenset((554, 8554, 10554))
MAX_HOSTS = 4096


@dataclass(frozen=True)
class SubnetTarget:
    network: ipaddress.IPv4Network
    gateway: ipaddress.IPv4Address | None

    @property
    def count(self):
        return max(0, self.network.num_addresses - (2 if self.network.prefixlen <= 30 else 0))


@dataclass(frozen=True)
class DiscoveredHost:
    ip: str
    ports: tuple[int, ...]
    kind: str  # confirmed_rtsp, possible_camera, web_device
    hint: str


def parse_target(address: str, mask: str = '', gateway: str = '', max_hosts=MAX_HOSTS) -> SubnetTarget:
    address = address.strip()
    mask = mask.strip()
    if not address:
        raise ValueError('Введите IPv4-адрес или адрес сети, например 192.168.1.0.')
    try:
        if '/' in address:
            if mask:
                raise ValueError('Укажите маску либо в IP/CIDR, либо в поле «Маска».')
            interface = ipaddress.IPv4Interface(address)
            prefix = interface.network.prefixlen
        else:
            ipaddress.IPv4Address(address)
            prefix = 24 if not mask else mask
        network = ipaddress.IPv4Network(f'{address.split("/")[0]}/{prefix}', strict=False)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValueError('Неверный IPv4-адрес или маска. Например: 192.168.1.0 и 255.255.255.0.') from exc
    if network.prefixlen < 16:
        raise ValueError('Для безопасности разрешён поиск сетей не шире /16. Разделите сеть на подсети.')
    target_gateway = None
    if gateway:
        try:
            target_gateway = ipaddress.IPv4Address(gateway.strip())
        except ipaddress.AddressValueError as exc:
            raise ValueError('Неверный IPv4-адрес шлюза.') from exc
    result = SubnetTarget(network, target_gateway)
    if result.count > max_hosts:
        raise ValueError(f'Слишком большая подсеть: {result.count} адресов (лимит {max_hosts}). Укажите более узкую маску.')
    return result


def network_hosts(target: SubnetTarget) -> Iterable[str]:
    for ip in target.network.hosts():
        yield str(ip)


def _probe_rtsp(sock: socket.socket, ip: str, port: int) -> bool:
    try:
        sock.settimeout(0.55)
        sock.sendall(f'OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: UICV\r\n\r\n'.encode('ascii'))
        return sock.recv(384).startswith(b'RTSP/')
    except (OSError, TimeoutError):
        return False


def _probe_http(sock: socket.socket, ip: str) -> str:
    try:
        sock.settimeout(0.5)
        sock.sendall(f'HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n'.encode('ascii'))
        reply = sock.recv(2048).lower()
        if not reply.startswith(b'http/'):
            return ''
        fingerprints = {
            b'axis': 'AXIS', b'hikvision': 'Hikvision', b'hik': 'Hikvision',
            b'dahua': 'Dahua', b'trassir': 'TRASSIR', b'activecam': 'ActiveCam',
            b'onvif': 'ONVIF', b'ip camera': 'IP-камера', b'network camera': 'IP-камера',
            b'vivotek': 'Vivotek', b'uniview': 'Uniview', b'reolink': 'Reolink',
            b'panasonic': 'Panasonic', b'foscam': 'Foscam',
        }
        for marker, brand in fingerprints.items():
            if marker in reply:
                return brand
    except (OSError, TimeoutError):
        pass
    return ''


def probe_host(ip: str, stopped=None, ports=SCAN_PORTS, timeout=0.33) -> DiscoveredHost | None:
    """Small read-only handshakes; never claim an arbitrary HTTP host is a camera."""
    opened = []
    signature = ''
    verified_rtsp = False
    for port in ports:
        if stopped is not None and stopped.is_set():
            return None
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                opened.append(port)
                if port in RTSP_PORTS and _probe_rtsp(sock, ip, port):
                    verified_rtsp = True
                elif port in (80, 81, 88, 8080, 8000, 8899) and not signature:
                    signature = _probe_http(sock, ip)
        except (OSError, TimeoutError):
            continue
    if not opened:
        return None
    if verified_rtsp:
        return DiscoveredHost(ip, tuple(opened), 'confirmed_rtsp', signature or 'RTSP подтверждён')
    if signature:
        return DiscoveredHost(ip, tuple(opened), 'possible_camera', signature)
    if any(port in RTSP_PORTS for port in opened):
        return DiscoveredHost(ip, tuple(opened), 'possible_camera', 'Открыт RTSP-порт (протокол не подтверждён)')
    if any(port in (8000, 37777) for port in opened):
        return DiscoveredHost(ip, tuple(opened), 'possible_camera', 'Возможный SDK-порт камеры')
    return DiscoveredHost(ip, tuple(opened), 'web_device', 'Не подтверждена как камера')


def scan_subnet(target: SubnetTarget, on_result: Callable[[DiscoveredHost], None],
                on_progress: Callable[[int, int], None] | None = None,
                stopped: threading.Event | None = None, max_workers=24,
                probe: Callable | None = None, extended_ports=False) -> tuple[int, int]:
    """Bound concurrency and support cancellation; route selection is up to OS."""
    stop = stopped or threading.Event()
    selected_ports = SCAN_PORTS + EXTRA_PORTS if extended_ports else SCAN_PORTS
    fn = probe or (lambda ip, event: probe_host(ip, event, ports=selected_ports))
    host_list = list(network_hosts(target))
    total = len(host_list)
    done = found = 0
    # Only queue a small number at once to make cancellation responsive.
    with ThreadPoolExecutor(max_workers=max(1, min(32, max_workers))) as pool:
        host_iter = iter(host_list)
        pending = {}

        def submit_next():
            if stop.is_set():
                return
            try:
                ip = next(host_iter)
            except StopIteration:
                return
            pending[pool.submit(fn, ip, stop)] = ip

        from concurrent.futures import wait, FIRST_COMPLETED
        for _ in range(min(max_workers * 2, total)):
            submit_next()
        while pending:
            completed, _ = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
            if stop.is_set():
                for future in pending:
                    future.cancel()
                break
            for future in completed:
                pending.pop(future)
                done += 1
                try:
                    device = future.result()
                except (OSError, ValueError):
                    device = None
                if device:
                    found += 1
                    on_result(device)
                if on_progress:
                    on_progress(done, total)
                submit_next()
    return done, found
