"""WS-Discovery Probe/ProbeMatches: fixed discovery messages, never retrieve device URLs."""
import ipaddress
from urllib.parse import urlsplit, unquote
from xml.etree import ElementTree as ET


def probe(ident, legacy=False):
    discovery = 'http://schemas.xmlsoap.org/ws/2005/04/discovery' if legacy else 'http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01'
    addressing = 'http://schemas.xmlsoap.org/ws/2004/08/addressing' if legacy else 'http://www.w3.org/2005/08/addressing'
    destination = 'urn:schemas-xmlsoap-org:ws:2005:04:discovery' if legacy else 'urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01'
    anonymous = addressing + ('/role/anonymous' if legacy else '/anonymous')
    return (f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="{addressing}" xmlns:d="{discovery}">'
            f'<s:Header><a:MessageID>{ident}</a:MessageID><a:To>{destination}</a:To><a:Action>{discovery}/Probe</a:Action>'
            f'<a:ReplyTo><a:Address>{anonymous}</a:Address></a:ReplyTo></s:Header><s:Body><d:Probe/></s:Body></s:Envelope>').encode()


def parse_reply(data, identifiers):
    if not 20 <= len(data) <= 16384 or b'<!ENTITY' in data.upper() or b'<!DOCTYPE' in data.upper():
        return None
    try:
        root = ET.fromstring(data)
        if root.tag != '{http://www.w3.org/2003/05/soap-envelope}Envelope': return None
        allowed = {'http://schemas.xmlsoap.org/ws/2005/04/discovery', 'http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01'}
        relates = [item.text for item in root.iter() if item.tag.split('}')[-1] == 'RelatesTo']
        if not any(value in identifiers for value in relates):
            return None
        matches = [item for namespace in allowed for item in root.iter('{' + namespace + '}ProbeMatch')]
        if not matches:
            return None
        types, scopes, addresses = [], [], []
        for match in matches[:32]:
            for item in match:
                text = (item.text or '')[:2048]
                name = item.tag.split('}')[-1]
                if name == 'Types': types.extend(text.split())
                if name == 'Scopes': scopes.extend(unquote(value)[:300] for value in text.split())
                if name == 'XAddrs':
                    for value in text.split():
                        try:
                            address = str(ipaddress.ip_address(urlsplit(value).hostname))
                            addresses.append(address)
                        except (ValueError, TypeError):
                            pass
        return {'service': 'ws-discovery', 'types': sorted(set(types))[:32], 'scopes': sorted(set(scopes))[:32],
                'announcedAddresses': sorted(set(addresses))[:32], 'note': '设备声明信息；未抓取 XAddrs URL，未验证其他接口地址'}
    except (ET.ParseError, ValueError):
        return None
