"""ONVIF Media1/Media2 read-only stream URI discovery via SOAP/WS-Security."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import secrets
import socket
from urllib.parse import urlsplit, urlunsplit
from xml.sax.saxutils import escape

import requests
from defusedxml import ElementTree as ET
from requests.auth import HTTPDigestAuth, HTTPBasicAuth

from .network import Candidate, address_for_url

DEVICE_NS = 'http://www.onvif.org/ver10/device/wsdl'
MEDIA_NS = 'http://www.onvif.org/ver10/media/wsdl'
MEDIA2_NS = 'http://www.onvif.org/ver20/media/wsdl'


class OnvifError(Exception):
    pass


def _wsse_header(username: str, password: str) -> str:
    if not username:
        return ''
    nonce = secrets.token_bytes(16)
    created = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    digest = base64.b64encode(hashlib.sha1(nonce + created.encode('utf-8') + password.encode('utf-8')).digest()).decode()
    b64nonce = base64.b64encode(nonce).decode()
    return (f'<wsse:Security s:mustUnderstand="1" '
            f'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
            f'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
            f'<wsse:UsernameToken><wsse:Username>{escape(username)}</wsse:Username>'
            f'<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{digest}</wsse:Password>'
            f'<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">{b64nonce}</wsse:Nonce>'
            f'<wsu:Created>{created}</wsu:Created></wsse:UsernameToken></wsse:Security>')


def _soap_envelope(body: str, username: str, password: str, version: str) -> bytes:
    ns = 'http://www.w3.org/2003/05/soap-envelope' if version == '1.2' else 'http://schemas.xmlsoap.org/soap/envelope/'
    return (f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope xmlns:s="{ns}"><s:Header>{_wsse_header(username, password)}</s:Header>'
            f'<s:Body>{body}</s:Body></s:Envelope>').encode('utf-8')


def _soap(url: str, action: str, body: str, username: str, password: str, verify_tls: bool,
          timeout: float = 3.0) -> ET.Element:
    session = requests.Session()
    session.trust_env = False
    if username:
        session.auth = HTTPDigestAuth(username, password)
    try:
        for version in ('1.2', '1.1'):
            content_type = ('application/soap+xml; charset=utf-8; action="' + action + '"' if version == '1.2'
                            else 'text/xml; charset=utf-8')
            headers = {'Content-Type': content_type, 'User-Agent': 'UniversalIPCameraViewer/1.0'}
            if version == '1.1':
                headers['SOAPAction'] = f'"{action}"'
            response = session.post(url, data=_soap_envelope(body, username, password, version),
                                    headers=headers, timeout=timeout, verify=verify_tls, allow_redirects=False)
            challenge = response.headers.get('WWW-Authenticate', '').lower()
            if (response.status_code == 401 and username and
                    'basic' in challenge and 'digest' not in challenge):
                # Explicit Basic-only challenge: use that method once.
                session.auth = HTTPBasicAuth(username, password)
                response.close()
                response = session.post(url, data=_soap_envelope(body, username, password, version),
                                        headers=headers, timeout=timeout, verify=verify_tls, allow_redirects=False)
            if response.status_code in (401, 403):
                code = response.status_code
                response.close()
                raise OnvifError(f'ONVIF HTTP {code}')
            # Some devices return an auth failure as HTTP 500 with an ONVIF
            # SOAP Fault. Never resend credentials using SOAP 1.1 in this case.
            if response.status_code == 500:
                fault_text = response.content[:4096].lower()
                if any(marker in fault_text for marker in (
                    b'notauthorized', b'not authorized', b'authenticationfailed',
                    b'invalidsecurity', b'notpermitted', b'locked',
                )):
                    raise OnvifError('ONVIF NotAuthorized (SOAP Fault)')
            if response.status_code in (415, 400, 500) and version == '1.2':
                response.close()
                continue
            if response.status_code != 200:
                raise OnvifError(f'ONVIF HTTP {response.status_code}')
            try:
                root = ET.fromstring(response.content)
            except ET.ParseError as exc:
                raise OnvifError('Неверный XML-ответ ONVIF') from exc
            fault = root.find('.//{*}Fault')
            if fault is not None:
                text = ' '.join(fault.itertext()).strip()
                if version == '1.2' and ('VersionMismatch' in text or 'ActionNotSupported' in text):
                    continue
                raise OnvifError(f'ONVIF SOAP Fault: {text[:160]}')
            return root
    except requests.RequestException as exc:
        raise OnvifError(f'ONVIF сеть: {type(exc).__name__}: {str(exc)[:70]}') from exc
    finally:
        session.close()
    raise OnvifError('ONVIF SOAP не поддерживается')


def _text(root, name: str) -> str:
    el = root.find('.//{*}' + name)
    return el.text.strip() if el is not None and el.text else ''


def _host_override(url: str, original_host: str) -> str:
    """Camera often returns 0.0.0.0 or an unusable internal IP in ONVIF XAddr."""
    parsed = urlsplit(url)
    if not parsed.hostname:
        return url
    # For safety stay on the camera IP the user explicitly provided.
    netloc = address_for_url(original_host) + (f':{parsed.port}' if parsed.port else '')
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ''))


def _get_profiles(media_url: str, ns: str, username: str, password: str, verify_tls: bool) -> list[tuple[str, str]]:
    body = f'<trt:GetProfiles xmlns:trt="{ns}"/>'
    root = _soap(media_url, ns + '/GetProfiles', body, username, password, verify_tls)
    profiles = []
    for p in root.findall('.//{*}Profiles'):
        token = p.get('token') or p.get('Token')
        if token:
            name_el = p.find('./{*}Name')
            name = name_el.text.strip() if name_el is not None and name_el.text else token
            profiles.append((token, name))
    return profiles


def _get_stream(media_url: str, ns: str, token: str, username: str, password: str, verify_tls: bool) -> str:
    if ns == MEDIA_NS:
        body = (f'<trt:GetStreamUri xmlns:trt="{ns}" '
                f'xmlns:tt="http://www.onvif.org/ver10/schema">'
                f'<trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>'
                f'<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup>'
                f'<trt:ProfileToken>{escape(token)}</trt:ProfileToken></trt:GetStreamUri>')
    else:
        body = (f'<tr2:GetStreamUri xmlns:tr2="{ns}"><tr2:Protocol>RTSP</tr2:Protocol>'
                f'<tr2:ProfileToken>{escape(token)}</tr2:ProfileToken></tr2:GetStreamUri>')
    root = _soap(media_url, ns + '/GetStreamUri', body, username, password, verify_tls)
    uri = _text(root, 'Uri')
    if not uri:
        raise OnvifError('ONVIF не вернул RTSP URI')
    return uri


def _get_snapshot(media_url: str, token: str, username: str, password: str,
                  verify_tls: bool) -> str:
    """Optional ONVIF Media1 snapshot endpoint (for legacy cameras without RTSP)."""
    body = (f'<trt:GetSnapshotUri xmlns:trt="{MEDIA_NS}">'
            f'<trt:ProfileToken>{escape(token)}</trt:ProfileToken></trt:GetSnapshotUri>')
    root = _soap(media_url, MEDIA_NS + '/GetSnapshotUri', body,
                 username, password, verify_tls)
    return _text(root, 'Uri')


def discover_streams(host: str, http_ports: list[int], username: str, password: str,
                     verify_tls: bool, scheme: str = 'http', on_log=None, stop=None,
                     on_auth_required=None) -> list[Candidate]:
    """Try provided device endpoint, and Media1/Media2 services, no camera settings changed."""
    results = []
    errors = []

    def note_error(exc):
        message = str(exc)
        errors.append(message)
        if on_auth_required and any(x in message.lower() for x in (
                'http 401', 'http 403', 'notauthorized', 'unauthorized',
                'ter:notenoughpermission', 'forbidden', 'locked')):
            on_auth_required()

    original = address_for_url(host)
    for port in dict.fromkeys(http_ports):
        if stop is not None and stop.is_set():
            break
        device_url = f'{scheme}://{original}:{port}/onvif/device_service'
        body = f'<tds:GetCapabilities xmlns:tds="{DEVICE_NS}"><tds:Category>All</tds:Category></tds:GetCapabilities>'
        try:
            root = _soap(device_url, DEVICE_NS + '/GetCapabilities', body, username, password, verify_tls)
            media_endpoints = []
            for media_name, ns in (('Media', MEDIA_NS), ('Media2', MEDIA2_NS)):
                service = root.find('.//{*}' + media_name)
                if service is not None:
                    xaddr = service.find('./{*}XAddr')
                    if xaddr is not None and xaddr.text:
                        media_endpoints.append((_host_override(xaddr.text.strip(), host), ns))
            if not media_endpoints:
                media_endpoints = [(f'{scheme}://{original}:{port}/onvif/Media', MEDIA_NS),
                                   (f'{scheme}://{original}:{port}/onvif/media_service', MEDIA_NS)]
            for media_url, ns in media_endpoints:
                if stop is not None and stop.is_set():
                    break
                try:
                    profiles = _get_profiles(media_url, ns, username, password, verify_tls)
                    for token, name in profiles[:12]:
                        if stop is not None and stop.is_set():
                            break
                        got_video = False
                        try:
                            uri = _get_stream(media_url, ns, token, username, password, verify_tls)
                            uri = _host_override(uri, host)
                            if uri.startswith(('rtsp://', 'rtsps://', 'http://', 'https://')):
                                results.append(Candidate(uri, 'video', f'ONVIF: {name}'))
                                got_video = True
                        except OnvifError as exc:
                            note_error(exc)
                        if ns == MEDIA_NS and not got_video and not (stop is not None and stop.is_set()):
                            try:
                                snapshot = _get_snapshot(media_url, token, username, password, verify_tls)
                                if snapshot.startswith(('http://', 'https://')):
                                    results.append(Candidate(_host_override(snapshot, host), 'jpeg',
                                                             f'ONVIF snapshot: {name}'))
                            except OnvifError:
                                pass
                except OnvifError as exc:
                    note_error(exc)
            if results:
                break
        except OnvifError as exc:
            note_error(exc)
            if stop is not None and stop.is_set():
                break
    if on_log:
        if results:
            on_log(f'ONVIF: найдено профилей {len(results)}')
        elif errors:
            on_log('ONVIF: не удалось прочитать профили (проверьте ONVIF, порт и права пользователя)')
    return list(dict.fromkeys(results))
