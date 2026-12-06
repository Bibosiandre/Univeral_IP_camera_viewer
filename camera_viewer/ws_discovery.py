"""Read-only ONVIF WS-Discovery multicast probe; invoked only by explicit UI action."""
from __future__ import annotations

import ipaddress
import socket
import time
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from defusedxml import ElementTree as ET

DISCOVERY_IP = '239.255.255.250'
DISCOVERY_PORT = 3702


@dataclass(frozen=True)
class CameraDevice:
    host: str
    endpoint: str
    description: str


def parse_discovery_response(raw: bytes) -> list[CameraDevice]:
    """Restrict to URLs from on-link/routable private cameras, never follow them."""
    try:
        root = ET.fromstring(raw[:65536])
    except (ET.ParseError, ValueError):
        return []
    result: list[CameraDevice] = []
    found: set[str] = set()
    for probe in root.findall('.//{*}ProbeMatch') + root.findall('.//{*}Hello'):
        addresses = probe.find('./{*}XAddrs')
        if addresses is None or not addresses.text:
            continue
        scopes = probe.find('./{*}Scopes')
        desc = scopes.text if scopes is not None and scopes.text else 'ONVIF'
        for entry in addresses.text.split():
            parsed = urlsplit(entry)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                continue
            try:
                ip = ipaddress.ip_address(parsed.hostname)
            except ValueError:
                # Don't follow arbitrary hostnames returned over multicast.
                continue
            private_ranges = (
                '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                '100.64.0.0/10', '169.254.0.0/16',
                'fc00::/7', 'fe80::/10',
            )
            if not any(ip in ipaddress.ip_network(net) for net in private_ranges):
                continue
            if parsed.hostname not in found:
                found.add(parsed.hostname)
                result.append(CameraDevice(parsed.hostname, entry, desc[:140]))
    return result


def discover_lan(timeout: float = 3.0, stopped=None) -> list[CameraDevice]:
    """Send one standards-based multicast UDP probe, receive ONVIF responses."""
    msg_id = uuid.uuid4()
    payload = f'''<?xml version="1.0" encoding="utf-8"?>
    <e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
    xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
    xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
    xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
    <e:Header>
    <w:MessageID>uuid:{msg_id}</w:MessageID>
    <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
    </e:Header>
    <e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>
    </e:Envelope>'''.encode('utf-8')
    matches: dict[str, CameraDevice] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.bind(('', 0))
        sock.settimeout(0.25)
        sock.sendto(payload, (DISCOVERY_IP, DISCOVERY_PORT))
        deadline = time.monotonic() + max(0.1, min(timeout, 10.0))
        while time.monotonic() < deadline:
            if stopped is not None and stopped.is_set():
                break
            try:
                raw, _address = sock.recvfrom(65536)
            except socket.timeout:
                continue
            for device in parse_discovery_response(raw):
                matches[device.host] = device
            if len(matches) >= 200:
                break
    return list(matches.values())
