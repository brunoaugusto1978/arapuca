"""Turns log lines from many products into one kind of record.

Text logs go through a single tokenizer. JSON logs are described by data (DIALECTS), so supporting
another product means adding a dictionary, not code.
"""
import ipaddress
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import unquote

LONGEST_LINE = 64 * 1024
LONGEST_URL = 8 * 1024
TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|\[([^\]\s]{1,40} [+-]\d{4})\]|(\S+)')
FRACTION = re.compile(r'\.(\d+)')  # older Pythons accept exactly 3 or 6 digits
HEX_ESCAPE = re.compile(r'\\x([0-9a-fA-F]{2})')


@dataclass(frozen=True)
class Event:
    when: float
    client: str
    method: str
    path: str
    query: str
    status: int            # 0 when the log does not know it
    agent: str
    tls: str = ''
    session: str = ''
    origin: Optional[str] = None  # Sec-Fetch-Site. None: not logged. '': logged, and the client did not send it

    @property
    def refused(self):
        return self.status in (400, 401, 403, 404, 405, 422, 429)


def near(client):
    """The small network around an address. Somebody who splits the work between neighbours is still one visitor."""
    try:
        return str(ipaddress.ip_network((client, 64 if ':' in client else 24), strict=False))
    except ValueError:
        return client


def tidy(path):
    """Canonical spelling, so that //.env, /%2Eenv and /x/../.env are one path."""
    for _ in range(3):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    kept = []
    for part in path.replace('\\', '/').split('/'):
        if part == '..':
            if kept:
                kept.pop()
        elif part and part != '.':
            kept.append(part)
    return '/' + '/'.join(kept).lower()


def split_target(target):
    """(path, query) of a request target, absolute or not. Never mistakes //x for a host."""
    target = target[:LONGEST_URL]
    lowered = target[:8].lower()
    if lowered.startswith(('http://', 'https://')):
        target = '/' + re.sub(r'^[^/?#]*/?', '', target[target.index('//') + 2:], count=1)
    path, _, query = target.partition('#')[0].partition('?')
    return path or '/', query


def moment(value):
    """Epoch seconds, or None if it is not a believable date."""
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)) or re.fullmatch(r'\d{9,14}(\.\d+)?', str(value)):
            t = float(value)
            t = t / 1000 if t > 1e11 else t
        elif re.match(r'\d\d/\w{3}/\d{4}:', value):
            t = datetime.strptime(value, '%d/%b/%Y:%H:%M:%S %z').timestamp()
        else:
            d = datetime.fromisoformat(FRACTION.sub(lambda m: '.' + m[1][:6].ljust(6, '0'), str(value)).replace('Z', '+00:00'))
            t = (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, TypeError, OverflowError, OSError):
        return None
    return t if math.isfinite(t) and 946684800 < t < 4102444800 else None


def number(value):
    try:
        n = int(value)
        return n if 100 <= n <= 599 else 0
    except (ValueError, TypeError, OverflowError):
        return 0


def dig(tree, dotted):
    for key in dotted.split('.'):
        if not isinstance(tree, dict):
            return None
        tree = tree.get(key)
    return tree


# Each field lists where it may be. The first dialect whose "has" exists is used; the last one is generic.
DIALECTS = [
    dict(name='aws-waf', has='httpRequest.clientIp', when=['timestamp'], client=['httpRequest.clientIp'], method=['httpRequest.httpMethod'],
         target=['httpRequest.uri'], query=['httpRequest.args'], status=['responseCodeSent'], tls=['ja4Fingerprint', 'ja3Fingerprint'],
         headers='httpRequest.headers', verdict='action'),
    dict(name='caddy', has='request.uri', when=['ts'], client=['request.client_ip', 'request.remote_ip'], method=['request.method'],
         target=['request.uri'], status=['status'], headers='request.headers'),
    dict(name='traefik', has='RequestPath', when=['StartUTC', 'time'], client=['ClientHost'], method=['RequestMethod'], target=['RequestPath'],
         status=['DownstreamStatus'], agent=['request_User-Agent'], origin='request_Sec-Fetch-Site'),
    dict(name='generic', when=['when', 'ts', 'time', 'timestamp', '@timestamp'], client=['client', 'client_ip', 'remote_addr', 'ip', 'src_ip', 'ClientIP'],
         method=['method', 'request_method', 'ClientRequestMethod'], target=['target', 'uri', 'request_uri', 'url', 'path', 'ClientRequestURI'],
         status=['status', 'EdgeResponseStatus'], agent=['agent', 'user_agent', 'http_user_agent', 'ClientRequestUserAgent'],
         tls=['tls', 'ja4', 'JA4', 'ja3'], session=['session'], origin='sec_fetch_site'),
]


def header_map(raw):
    """Lower-case headers from {name: value or [values]} or [{name, value}]. Repeated ones are joined in order."""
    pairs = []
    if isinstance(raw, dict):
        for k, v in raw.items():
            pairs += [(k, x) for x in v] if isinstance(v, list) else [(k, v)]
    elif isinstance(raw, list):
        pairs = [(x.get('name'), x.get('value')) for x in raw if isinstance(x, dict)]
    out = {}
    for k, v in pairs:
        k = str(k).lower()
        out[k] = f'{out[k]}, {v}' if k in out else str(v)
    return out


class LogReader:
    """Reads lines, counting what it understood. `proxies` are networks allowed to name the real visitor."""

    def __init__(self, proxies=(), header='x-forwarded-for'):
        self.proxies = [ipaddress.ip_network(p, strict=False) for p in proxies]
        self.header = header.lower()
        self.lines = self.unreadable = 0

    def __call__(self, lines):
        for line in lines:
            if not line.strip():
                continue
            self.lines += 1
            event = self.read(line)
            if event:
                yield event
            else:
                self.unreadable += 1

    def read(self, line):
        line = line[:LONGEST_LINE].strip()
        return self._json(line) if line.startswith('{') else self._text(line)

    def visitor(self, peer, header):
        """The address a trusted proxy reports. Read from the right: the left end is whatever the client sent."""
        if not self.proxies:
            return peer
        try:
            if not self._ours(peer):
                return peer
            for hop in reversed(header.split(',')):
                if not self._ours(hop.strip()):
                    return str(ipaddress.ip_address(hop.strip()))
        except ValueError:
            pass
        return peer

    def _ours(self, address):
        a = ipaddress.ip_address(address)
        return any(a in n for n in self.proxies)

    def _json(self, line):
        for attempt in (line, HEX_ESCAPE.sub(r'\\u00\1', line)):  # Apache writes \xhh, which JSON does not allow
            try:
                record = json.loads(attempt)
                break
            except (ValueError, RecursionError):
                record = None
        if not isinstance(record, dict):
            return None
        shape = next(d for d in DIALECTS if 'has' not in d or dig(record, d['has']) is not None)

        def field(name):
            for place in shape.get(name, ()):
                value = dig(record, place)
                if value not in (None, '') and not isinstance(value, (dict, list)):
                    return value
            return ''
        headers, origin = None, None
        if 'headers' in shape:
            headers = header_map(dig(record, shape['headers']))
            origin = headers.get('sec-fetch-site', '')
        elif shape['origin'] in record:
            origin = str(record[shape['origin']] or '')
        when, client, target = moment(field('when')), str(field('client')), str(field('target'))
        if when is None or not client or not target:
            return None
        named = headers.get(self.header, '') if headers is not None else str(record.get(self.header) or record.get(self.header.replace('-', '_')) or '')
        path, query = split_target(target)
        status = number(field('status'))
        if not status and 'verdict' in shape and record.get(shape['verdict']) == 'BLOCK':
            status = 403
        return Event(when, self.visitor(client, named), str(field('method') or 'GET').upper()[:20], path, query or str(field('query'))[:LONGEST_URL], status,
                     headers.get('user-agent', '') if headers is not None else str(field('agent')), str(field('tls')), str(field('session')),
                     '' if origin == '-' else origin)

    def _text(self, line):
        parts = [next(g for g in m.groups() if g is not None) for m in TOKEN.finditer(line)]
        try:
            if len(parts) > 7 and '/' in parts[3] + parts[4]:  # host ident user [date] "request" status size "referer" "agent"
                when, client, request, status, agent = parts[3], parts[0], parts[4], parts[5], parts[8] if len(parts) > 8 else ''
            if len(parts) > 13 and re.fullmatch(r'https?|h2|grpcs?|wss?', parts[0]):  # AWS balancer
                when, client, request, status, agent = parts[1], parts[3].rsplit(':', 1)[0].strip('[]'), parts[12], parts[8], parts[13]
            method, target = request.split(' ')[:2]
        except (UnboundLocalError, ValueError):
            return None
        t = moment(when)
        if t is None:
            return None
        path, query = split_target(target)
        return Event(t, client, method.upper()[:20], path, query, number(status), '' if agent == '-' else agent)
