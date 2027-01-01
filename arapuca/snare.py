"""The bait: a small invented company site whose secrets open nothing but this site.

The company, its product and its service account are drawn from a private key, so no two installations
look alike and there is no default to fingerprint. Secrets change every week and are different for every
small network, so a secret that comes back tells who took it. Neighbours that compare notes see no difference.
Nothing a visitor submits is ever written down, because the visitor may turn out to be a real person.
"""
import asyncio
import base64
import hashlib
import hmac
import html
import ipaddress
import itertools
import json
import os
import random
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus

from .events import near, split_target, tidy
from .signals import DEFAULT_LURES

WEEK = 7 * 86400
SETTINGS = {tidy(x) for x in DEFAULT_LURES if x.startswith('/.env')}
REMEMBER = 12            # weeks in which the shared secrets of versions before 1.0.7 are still recognised
BODY, HEAD = 64 * 1024, 16 * 1024
REASONS = {200: 'OK', 302: 'Found', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 413: 'Payload Too Large'}
FIRST = 'Alder Birch Cobalt Delta Ember Fjord Granite Harbor Iris Juniper Kestrel Lumen Marlin Nordic Onyx Prairie Quartz Rowan Summit Tundra'.split()
SECOND = 'Freight Supply Clinics Foods Textiles Energy Rentals Packaging Travel Ceramics'.split()
PRODUCT = 'Billing Dispatch Inventory Payroll Booking Returns Contracts Fleet'.split()


# What a snare says. Every key picks its own words, or one line of this file would be enough to recognise them all.
WORDS = dict(
    welcome=['Welcome back', 'Sign in', 'Log in to continue', 'Hello again', 'Staff sign-in', 'Your workspace', 'Good to see you', 'Account access'],
    user=['User', 'Username', 'Login name', 'Account', 'User ID', 'Staff name'],
    enter=['Continue', 'Sign in', 'Log in', 'Next', 'Enter', 'Go'],
    wrong=['These details are not correct.', 'Wrong user or password.', 'Sign-in failed.', 'We could not sign you in.', 'Unknown user or password.', 'Check your user and password.', 'Access denied. Try again.', 'Invalid login.'],
    missing=['This page does not exist.', 'Page not found.', 'Nothing here.', 'We could not find that page.', 'The address is wrong or the page was moved.', 'No such page.', 'The requested page was not found.', 'Not available.'],
    folder=['You cannot list this folder.', 'Directory listing is off.', 'You do not have permission to view this folder.', 'Access to this folder is restricted.', 'Listing denied.', 'Forbidden.'],
    copy=['nightly copy', 'last backup', 'latest', 'current snapshot', 'moved to', 'weekly copy', 'see also', 'export'],
    todo=['move to the vault', 'remove before release', 'read this from the environment', 'rotate', 'ask ops for a proper secret', 'temporary', 'clean this up', 'not for production'],
    token=['A valid token is required', 'Unauthorized', 'Missing or invalid token', 'Authentication required', 'Token expired or missing', 'Not authenticated', 'Invalid credentials', 'Access token needed'],
    done=['All jobs finished.', 'No open tasks.', 'Everything is up to date.', 'Last run: no errors.', 'Queue is empty.', 'No alerts.', 'All systems normal.', 'Nothing to review.'],
    docs=['API description', 'API reference', 'Developers', 'OpenAPI file', 'API docs', 'Integration guide', 'For developers', 'Interface'],
)
ROUTES = ['customers', 'documents', 'invoices', 'shipments', 'contracts', 'suppliers', 'payments', 'tickets', 'reports', 'locations', 'assets', 'employees']
NAMES = dict(account=['SERVICE_ACCOUNT', 'SERVICE_USER', 'APP_USER', 'WORKER_USER', 'SYNC_USER', 'JOB_ACCOUNT', 'BACKEND_USER', 'INTERNAL_USER'],
             password=['SERVICE_PASSWORD', 'SERVICE_SECRET', 'APP_PASSWORD', 'WORKER_PASSWORD', 'SYNC_PASSWORD', 'JOB_SECRET', 'BACKEND_PASSWORD', 'INTERNAL_PASSWORD'],
             base=['API_BASE', 'API_PATH', 'API_PREFIX', 'API_ROOT', 'BASE_PATH', 'INTERNAL_API'], docs=['API_DOCS', 'OPENAPI_PATH', 'API_SPEC', 'DOCS_PATH', 'SWAGGER_PATH', 'API_SCHEMA'],
             token=['API_TOKEN', 'ACCESS_TOKEN', 'SERVICE_TOKEN', 'BEARER_TOKEN', 'INTERNAL_TOKEN', 'API_ACCESS_TOKEN', 'AUTH_TOKEN', 'WORKER_TOKEN'], release=['RELEASE', 'VERSION', 'APP_VERSION', 'BUILD', 'RELEASE_TAG', 'APP_RELEASE'])
USUAL = ['NODE_ENV=production', 'APP_ENV=production', 'LOG_LEVEL=info', 'LOG_LEVEL=warn', 'TZ=UTC', 'PORT=3000', 'PORT=8080', 'CACHE_TTL=300', 'CACHE_TTL=900', 'DEBUG=false', 'WORKERS=4', 'WORKERS=2', 'TIMEOUT_MS=5000', 'RETRIES=3', 'METRICS=on', 'FEATURE_EXPORT=true']


class Scene:
    """Everything visible, derived from the key."""

    def __init__(self, key, clock=time.time):
        self.key, self.clock = key, clock
        r = random.Random(self.mac('scene'))
        self.company, self.product = f'{r.choice(FIRST)} {r.choice(SECOND)}', r.choice(PRODUCT)
        self.build = f'{r.randint(2, 9)}.{r.randint(0, 30)}.{r.randint(0, 9)}'
        self.prefix = f'{self.product.lower()}-{r.choice(["sync", "batch", "export", "agent"])}-'
        self.words = {k: self.pick(f'words {k}', options) for k, options in WORDS.items()}
        twin = random.Random(self.mac('names'))
        pair = twin.randrange(len(NAMES['account']))  # the account and its password are called alike
        self.names = {k: options[pair] if k in ('account', 'password') else twin.choice(options) for k, options in NAMES.items()}
        self.usual = list({x.partition('=')[0]: x for x in twin.sample(USUAL, twin.randint(3, 6))}.values())
        self.order = twin.sample(range(20), 20)
        self.routes = ['orders'] + random.Random(self.mac('routes')).sample(ROUTES, 2)
        self.bundle = f'/assets/main.{self.mac("bundle")[:8]}.js'

    def pick(self, name, options):
        return random.Random(self.mac(name)).choice(options)

    def settings(self, now, path):
        """The text of a settings file. An old copy names an older release."""
        major, minor, patch = self.build.split('.')
        old = path.endswith(('.bak', '.old', '.save'))
        values = dict(release=f'{major}.{max(0, int(minor) - 1)}.{patch}' if old else self.build, account=now['account'], password=now['password'], base='/api/v1', docs='/api/openapi.json', token=now['token'])
        lines = self.usual + [f'{self.names[k]}={v}' for k, v in values.items()]
        return '\n'.join(line for _, line in sorted(zip(self.order, lines))) + '\n'

    def mac(self, text):
        return hmac.new(self.key, text.encode('utf-8', 'replace'), hashlib.sha256).hexdigest()

    def secret(self, visitor, week=None):
        """What this visitor is given. Every secret carries, disguised, the mark of who took it, so there is no list to keep or to lose."""
        mark = self.mac(f'visitor {self.week() if week is None else week} {near(visitor)}')[:8]
        return dict(account=self.prefix + mark, password=self.seal('password', mark, 12), token=f'{self.product[:3].lower()}_{self.seal("token", mark, 24)}')

    def seal(self, kind, mark, size):
        proof = self.mac(f'{kind} {mark}')[:size]
        return proof + f'{int(mark, 16) ^ int(self.mac(f"{kind} mask {proof}")[:8], 16):08x}'

    def unseal(self, kind, text, size):
        """The account whose secret this is, or nothing. Only this key can make one that passes."""
        if not re.fullmatch(r'[0-9a-f]{%d}' % (size + 8), text):
            return ''
        mark = f'{int(text[size:], 16) ^ int(self.mac(f"{kind} mask {text[:size]}")[:8], 16):08x}'
        return self.prefix + mark if same(self.mac(f'{kind} {mark}')[:size], text[:size]) else ''

    def shared(self, week):
        """Before 1.0.7 everybody was given the same."""
        m = self.mac(f'week {week}')
        return dict(account=self.prefix + m[:5], password=m[5:25], token=f'{self.product[:3].lower()}_{m[25:57]}')

    def week(self):
        return int(self.clock() // WEEK)

    def recognise(self, account='', password='', token=''):
        """The bait account that owns these credentials, if any."""
        owner = self.unseal('token', token.partition('_')[2], 24) or self.unseal('password', password, 12)
        if owner and (token or same(account, owner)):
            return owner
        for back in range(REMEMBER):
            s = self.shared(self.week() - back)
            if (token and same(token, s['token'])) or (same(account, s['account']) and same(password, s['password'])):
                return s['account']
        return ''

    def carried(self, target, headers, body):
        """(account, how) when a bait password or token is anywhere in the request, whatever the page. Another site can make a browser send
        a form or an address, but not these headers."""
        login = re.match(r'(?i)basic\s+([\w+/=-]{1,4000})$', headers.get('authorization', ''))
        try:
            login = base64.b64decode(login[1] + '===', b'-_' if set('-_') & set(login[1]) else None).decode('utf-8', 'replace') if login else ''
        except ValueError:
            login = ''
        own = '\n'.join([login, *(v for k, v in headers.items() if k in ('authorization', 'cookie') or k.startswith('x-'))])
        sent = f'{target}\n' + body.decode('utf-8', 'replace')
        sent += '\n' + unquote_plus(sent)
        for text, how in ((own, 'token'), (sent, 'form')):
            tries = ((kind, run[0][i:i + size + 8], size) for run in re.finditer(r'(?<![0-9a-f])[0-9a-f]{20,64}(?![0-9a-f])', text)
                     for kind, size in (('token', 24), ('password', 12)) for i in range(len(run[0]) - size - 7))  # something else may be glued to it
            for kind, piece, size in itertools.islice(tries, 3000):  # a visitor must not buy our time with a long body
                owner = self.unseal(kind, piece, size)
                if owner:
                    return owner, how
        for back in range(REMEMBER):
            s = self.shared(self.week() - back)
            for text, how in ((own, 'token'), (sent, 'form')):
                if s['token'] in text or s['password'] in text:
                    return s['account'], how
        return '', ''

    def is_bait_account(self, name):
        return bool(re.fullmatch(re.escape(self.prefix) + r'[0-9a-f]{8}', name)) or any(same(name, self.shared(self.week() - back)['account']) for back in range(REMEMBER))

    def page(self, title, body):
        return (f'<!DOCTYPE html>\n<html lang="en">\n<head><meta charset="utf-8"><title>{html.escape(title)} | {self.company}</title>\n'
                f'<script defer src="{self.bundle}"></script></head>\n<body>\n<header>{self.company} {self.product}</header>\n<main>{body}</main>\n</body>\n</html>\n')


def same(a, b):
    return hmac.compare_digest(a.encode('utf-8', 'replace'), b.encode('utf-8', 'replace'))


def load_key(file):
    file = Path(file)
    if not file.exists():
        with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
            f.write(secrets.token_hex(32))
    return file.read_text().strip().encode()


class Diary:
    """Append-only JSON lines, readable only by the owner, with a size limit and one older file."""

    def __init__(self, file, most=200 << 20):
        self.file, self.most = Path(file), most

    def write(self, **entry):
        if self.file.exists() and self.file.stat().st_size > self.most:
            os.replace(self.file, f'{self.file}.old')
        with os.fdopen(os.open(self.file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), 'w', encoding='utf-8', errors='replace') as f:
            f.write(json.dumps(entry, ensure_ascii=False) + '\n')

    def read(self):
        for file in (Path(f'{self.file}.old'), self.file):
            if file.exists():
                with open(file, encoding='utf-8', errors='replace') as f:
                    for line in f:
                        try:
                            entry = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(entry, dict):
                            yield entry


def trace(diary, account):
    """Who was given this bait account, and who used it."""
    out = {}
    for e in diary.read():
        for role in ('given', 'used', 'tried'):
            if e.get(role) == account:
                who = out.setdefault(e.get('client'), dict(first=e.get('when'), given=0, used=0, tried=0))
                who[role] += 1
    return out


class Snare:
    def __init__(self, scene, diary, proxies=(), delay=(.05, .3), slots=200):
        self.scene, self.diary, self.delay, self.slots = scene, diary, delay, slots
        self.proxies = [ipaddress.ip_network(p, strict=False) for p in proxies]
        self.sessions, self.open = set(), 0

    async def serve(self, host='127.0.0.1', port=8099):
        return await asyncio.start_server(self.connection, host, port, limit=HEAD)

    async def connection(self, reader, writer):
        if self.open >= self.slots:
            writer.close()
            return
        self.open += 1
        try:
            for _ in range(100):  # requests per connection
                if not await self.exchange(reader, writer):
                    break
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError, ValueError):
            pass
        finally:
            self.open -= 1
            writer.close()

    async def exchange(self, reader, writer):
        head = (await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 30)).decode('latin-1').split('\r\n')
        method, target, version = head[0].split(' ')
        headers = {}
        for line in head[1:]:
            name, colon, value = line.partition(':')
            if colon:
                name = name.strip().lower()
                headers[name] = f'{headers[name]}, {value.strip()}' if name in headers else value.strip()
        length = int(headers.get('content-length') or 0)
        if length < 0 or length > BODY or 'transfer-encoding' in headers:
            await self.send(writer, method, 413, 'Payload Too Large', 'text/plain', {}, False)
            return False
        body = await asyncio.wait_for(reader.readexactly(length), 30) if length else b''
        client = self.visitor(writer.get_extra_info('peername')[0], headers.get('x-forwarded-for', ''))
        path, query = split_target(target)
        status, text, kind, extra, notes = self.answer(method, tidy(path), headers, body, client)
        if 'used' not in notes:
            owner, how = self.scene.carried(target, headers, body)
            if owner:
                notes = dict(notes, used=owner, via=how)
        self.diary.write(when=round(self.scene.clock(), 3), client=client, method=method[:20], target=path[:500], parameters=names(parse_qsl(query, max_num_fields=50)) if query else [],
                         status=status, agent=headers.get('user-agent', '')[:300], sec_fetch_site=headers.get('sec-fetch-site', ''), bytes=len(body), **notes)
        await asyncio.sleep(random.uniform(*self.delay))
        keep = version == 'HTTP/1.1' and headers.get('connection', '').lower() != 'close'
        await self.send(writer, method, status, text, kind, extra, keep)
        return keep

    def visitor(self, peer, forwarded):
        try:
            if any(ipaddress.ip_address(peer) in p for p in self.proxies):
                return str(ipaddress.ip_address(forwarded.split(',')[-1].strip()))  # written by our proxy; the rest can be forged
        except ValueError:
            pass
        return peer

    async def send(self, writer, method, status, text, kind, extra, keep):
        data = text.encode()
        lines = [f'HTTP/1.1 {status} {REASONS[status]}', 'Server: nginx', time.strftime('Date: %a, %d %b %Y %H:%M:%S GMT', time.gmtime()), f'Content-Type: {kind}',
                 f'Content-Length: {len(data)}', f'Connection: {"keep-alive" if keep else "close"}', *(f'{k}: {v}' for k, v in extra.items())]
        writer.write(('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1', 'replace'))
        if method == 'HEAD':
            data = b''
        writer.write(data)
        await asyncio.wait_for(writer.drain(), 30)

    def answer(self, method, path, headers, body, visitor):
        """(status, text, content type, headers, notes for the diary)"""
        s, w, now = self.scene, self.scene.words, self.scene.secret(visitor)
        page, plain, js = 'text/html; charset=utf-8', 'text/plain', 'application/json'
        given = dict(bait=path.strip('/'), given=now['account'])
        if path == '/':
            return 302, '', page, {'Location': '/login'}, {}
        if path == '/login' and method == 'POST':
            fields = submitted(body)
            account, password = fields.get('username', fields.get('user', '')), fields.get('password', '')
            owner = s.recognise(account, password)
            notes = dict(parameters_sent=names(fields.items()))
            if owner:
                ticket = secrets.token_urlsafe(24)
                if len(self.sessions) > 10000:
                    self.sessions.clear()
                self.sessions.add(ticket)
                return 302, '', page, {'Location': '/home', 'Set-Cookie': f'sid={ticket}; Path=/; HttpOnly; SameSite=Lax'}, dict(notes, used=owner, via='form')
            if s.is_bait_account(account):
                notes['tried'] = account
            return 401, s.page(w['welcome'], f'<p class="error">{w["wrong"]}</p>'), page, {}, notes
        if path == '/login':
            return 200, s.page(w['welcome'], f'<h1>{w["welcome"]}</h1><form action="/login" method="post"><p>{w["user"]}<br><input name="username" autocomplete="username"></p><p>Password<br><input type="password" name="password"></p><p><button>{w["enter"]}</button></p></form>'), page, {}, {}
        if path == '/robots.txt':
            return 200, 'User-agent: *\n' + ''.join(f'Disallow: {x}\n' for _, x in sorted(zip(s.order, ('/home', '/backup/', '/api/', s.pick('robots', ['/tmp/', '/cgi-bin/', '/internal/', '/export/', '/search']))))), plain, {}, {}
        if path in SETTINGS:
            return 200, s.settings(now, path), plain, {}, given
        if path == '/.git/head':
            return 200, 'ref: refs/heads/main\n', plain, {}, dict(bait='.git/head')
        if path == '/.aws/credentials':
            return 200, (f'[default]\nendpoint_url = https://storage.{s.company.split()[0].lower()}.internal\n'
                         f'aws_access_key_id = {now["account"]}\naws_secret_access_key = {now["password"]}\n'), plain, {}, given
        if path == '/.git/config':
            return 200, ('[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n'
                         f'\turl = https://{now["account"]}:{now["password"]}@git.{s.company.split()[0].lower()}.internal/{s.product.lower()}.git\n'), plain, {}, given
        if path == '/backup':
            return 403, s.page('Forbidden', f'<p>{w["folder"]}</p>') + f'<!-- {w["copy"]}: /backup/{s.mac("folder")[:10]}/settings.json -->\n', page, {}, dict(bait='backup')
        if path == f'/backup/{s.mac("folder")[:10]}/settings.json':  # only somebody who read the refusal gets here
            return 200, json.dumps(dict(service=now['account'], password=now['password'], api=dict(base='/api/v1', token=now['token'])), indent=2) + '\n', js, {}, given
        if path == s.bundle:
            return 200, f'fetch("/api/v1/status").then(r=>r.json()).then(s=>document.title+=" "+s.release);\n//# sourceMappingURL={s.bundle.rsplit("/", 1)[1]}.map\n', 'application/javascript', {}, {}
        if path == s.bundle + '.map':
            source = f'// TODO: {w["todo"]}\nconst service = {{ account: "{now["account"]}", password: "{now["password"]}" }};\n'
            return 200, json.dumps(dict(version=3, sources=['src/service.ts'], sourcesContent=[source], names=[], mappings='AAAA')), js, {}, given
        if path == '/api/openapi.json':
            routes = {f'/{r}': dict(get=dict(summary=f'List {r}', security=[dict(token=[])], responses={'200': dict(description='OK')})) for r in s.routes}
            return 200, json.dumps(dict(openapi='3.0.3', info=dict(title=f'{s.product} API', version=s.build), servers=[dict(url='/api/v1')], paths=routes,
                                        components=dict(securitySchemes=dict(token=dict(type='http', scheme='bearer'))))), js, {}, dict(bait='openapi')
        if path == '/api/v1/status':
            return 200, json.dumps(dict(status='ok', release=s.build)), js, {}, {}
        owner = s.recognise(token=re.sub(r'(?i)^bearer\s+', '', headers.get('authorization', '')) or headers.get('x-api-key', ''))
        cookie = re.search(r'(?:^|;\s*)sid=([\w-]+)', headers.get('cookie', ''))
        inside = bool(owner) or bool(cookie and cookie[1] in self.sessions)
        notes = dict(used=owner, via='token') if owner else {}
        if path in [f'/api/v1/{r}' for r in s.routes]:
            if not inside:
                return 401, json.dumps(dict(error=w['token'])), js, {'WWW-Authenticate': 'Bearer'}, notes
            r = random.Random(s.mac(path))
            rows = [dict(id=r.randint(10000, 99999), name=f'{r.choice(FIRST)} {r.choice(SECOND)}', updated=f'2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}') for _ in range(8)]
            return 200, json.dumps(rows), js, {}, notes
        if path == '/home':
            return (200, s.page('Home', f'<p>{w["done"]}</p><a href="/api/openapi.json">{w["docs"]}</a>'), page, {}, notes) if inside else (302, '', page, {'Location': '/login'}, notes)
        return 404, s.page('Not found', f'<p>{w["missing"]}</p>'), page, {}, notes


def submitted(body):
    """Fields of a form or a JSON object."""
    text = body.decode('utf-8', 'replace')
    try:
        data = json.loads(text)
        return {str(k): v for k, v in data.items() if isinstance(v, str)} if isinstance(data, dict) else {}
    except (ValueError, RecursionError):
        pass
    try:
        return dict(parse_qsl(text, max_num_fields=50))
    except ValueError:
        return {}


def names(pairs):
    """Only plain field names: a visitor can put anything in a name too."""
    return [k for k, _ in list(pairs)[:20] if re.fullmatch(r'[A-Za-z_][\w.\[\]-]{0,30}', k)]


def sigma(scene):
    """A rule for your SIEM: this account exists nowhere else."""
    return f'''title: Bait account used outside the snare
status: stable
description: Accounts starting with this prefix exist only in the Arapuca snare. Whoever uses one read the bait.
logsource:
    product: windows
    service: security
detection:
    logon:
        EventID: [4624, 4625, 4768, 4771, 4776]
        TargetUserName|startswith: '{scene.prefix}'
    condition: logon
level: critical
'''


def run(host, port, key_file, log, proxies):
    async def main():
        scene = Scene(load_key(key_file))
        server = await Snare(scene, Diary(log), proxies).serve(host, port)
        print(f'{scene.company} {scene.product} at http://{host}:{port}, diary in {log}', file=sys.stderr)
        async with server:
            await server.serve_forever()
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
