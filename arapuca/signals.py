"""What each detector looks for.

A detector receives a Visitor and returns Evidence or None. Two questions matter more than points:
which KIND of evidence it is (independent kinds add up, repeated ones do not), and whether a THIRD
PARTY could have caused it. A page can make someone's browser request any URL in any order; it cannot
change that browser's identity. Only unforgeable evidence may lead to automatic quarantine.
"""
import base64
import itertools
import json
import re
import statistics
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote_plus

from .events import LONGEST_URL, tidy

SIGNATURES = json.loads((Path(__file__).parent / 'signatures.json').read_text(encoding='utf-8'))
DEFAULT_LURES = ('/.env', *(f'/.env.{x}' for x in ('bak', 'dev', 'local', 'old', 'production', 'save')), '/.git/config', '/.git/HEAD', '/.aws/credentials')


def any_of(names):
    """Regular expression for whole names. Uses only syntax that every web server engine accepts."""
    return '(?:^|[^a-z])(?:' + '|'.join(re.escape(n).replace('\\-', '-') for n in sorted(names)) + ')(?:[^a-z]|$)'


TOOL_NAME = re.compile(any_of(SIGNATURES['tool_names']), re.I)
IMPOSSIBLE = re.compile('|'.join(re.escape(v) for v in SIGNATURES['impossible_values']), re.I)
FETCHER = re.compile(r'bot\b|crawl|spider|preview|slack|whatsapp|telegram|discord|facebookexternalhit|linkedin|embedly|skype|teams', re.I)
PAGE_PART = re.compile(r'\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|woff2?|webp|avif)$', re.I)
STATIC = re.compile(r'\.(?:css|png|jpe?g|gif|svg|ico|woff2?|webp|avif)$', re.I)
DESCRIPTION = re.compile(r'(?:openapi|swagger)[\w.-]*\.(?:json|ya?ml)$|/api-docs$|\.js\.map$', re.I)
INTERFACE = re.compile(r'/(?:api|rest|graphql|v\d{1,2})(?:/|$)', re.I)
PAYLOAD = re.compile('|'.join((
    r"\.\./\.\./|/etc/(?:passwd|shadow)\b|/proc/self/environ|\bwin\.ini\b|php://(?:filter|input)|auto_prepend_file|invokefunction",  # files that are not of the site
    r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|/latest/meta-data\b|\bgopher://|=https?://(?:0x7f|0177\.|\d{8,10}(?:[:/]|$))",  # the cloud behind the server
    r"\$\{jndi:|\$\{(?:lower|upper|env|::-)|\{\{\d{1,6}\*\d{1,6}\}\}|[$#]\{\d{1,6}\*\d{1,6}\}|<%=\s{0,3}\d{1,6}\s{0,3}\*|\bconstructor\.constructor\(|__(?:globals|subclasses)__|<\?php\b",  # templates and Log4Shell
    r"\bunion[\s/*]{1,12}(?:all[\s/*]{1,12})?select[\s/*]{1,12}(?:null|\d|\*|char\(|concat|0x|@@|\w{1,40}\s{0,3},|\w{1,40}[\s/*]{1,12}from\b|\w{1,40}\()|'(?:\s|/\*[^*/]{0,20}\*/){0,4}(?:or|and)(?:\s|/\*[^*/]{0,20}\*/){1,4}'?\d{1,6}'?\s{0,4}=|'\s{0,4}\|\|\s{0,4}'[^']{0,20}'\s{0,4}=|\bload_file\(|\binto\s{1,4}(?:out|dump)file\b|'\s{0,4}or\s{1,4}'[^']{0,20}'\s{0,4}="
    r"|\b(?:pg_)?sleep\(\d|\bbenchmark\(\d|waitfor\s{1,4}delay|information_schema|xp_cmdshell|\b(?:extractvalue|updatexml)\(|(?:pass\w{0,10}|pwd|token)\[\$(?:ne|gt|regex|nin)\]|\"\$where\"\s{0,3}:",  # databases
    r"<script\b|<\w{1,12}[^<>]{0,80}[\s/\"']on[a-z]{3,15}\s{0,3}=|\bjavascript:[a-z]{1,20}\(|\\u003c\s{0,3}(?:script|img|svg)\b|[\r\n]\s{0,3}(?:set-cookie|location|content-(?:type|length)|x-[a-z-]{1,30})\s{0,3}:",  # another person's browser
    r"<!ENTITY\s|<!DOCTYPE\s[^<>]{1,200}\sSYSTEM\s|(?<![\w+/])rO0AB[XQ][\w+/]|\bO:\d{1,4}:\"[\w\\]{1,100}\":\d{1,4}:\{|!!python/object|\bclass\.module\.classloader\b|\bjava\.lang\.(?:runtime|processbuilder)\b|\bcall_user_func(?:_array)?\b",  # objects and documents that do harm when they are opened
    r"(?:[;|`]|&&|\$\()\s{0,3}(?:cat|wget|curl|whoami|uname|bash|powershell|nc)(?:[\s)`]|$)|\$\(id\)|`\s{0,3}id\s{0,3}`|=cmd\||[?&](?:cmd|exec|command)=(?:id|whoami|uname|cat|ls|dir|wget|curl)\b",  # commands
)), re.I)
# Services that tell an attacker when a server calls out. What stands before the name is the attacker's own.
CALLBACK = re.compile(r'(?<![\w.-])((?:[a-z0-9_-]{1,63}\.){1,5})(oast\.(?:pro|live|site|online|fun|me)|interact\.sh|oastify\.com|burpcollaborator\.net|dnslog\.cn|ceye\.io|eyes\.sh)\b', re.I)
LOGIN = re.compile(r'/(?:[\w-]{0,30}(?:login|logon|signin|sign-in)[\w-]{0,30}(?:\.\w{2,5})?|auth|authenticate|sessions?|oauth/token|token|entrar)/?$', re.I)
QUOTES = ''' '"`|+\\();#-'''
RACED = re.compile(r'/(?:graphql|rpc|collect|beacon|events?|logs?|metrics|telemetry|track\w{0,5}|batch|upload\w{0,3}|files?|images?|photos?)(?:/|$)', re.I)  # programs send many of these at once
CRAWLERS = {k: re.compile(v, re.I) for k, v in dict(google=r'googlebot|google-inspectiontool|googleother', bing=r'bingbot', openai=r'gptbot|chatgpt-user|oai-searchbot', anthropic=r'claudebot|claude-user', yandex=r'yandexbot',
                                                     baidu=r'baiduspider', apple=r'applebot', duckduckgo=r'duckduckbot', perplexity=r'perplexitybot', amazon=r'amazonbot').items()}
IN_PATH, IN_QUERY = re.compile(r'(?<=/)\d{1,9}(?=/|$)'), re.compile(r'(?:^|[?&])(\w{0,20}(?:id|user|account|order|invoice|doc))=(\d{1,9})(?=&|$)', re.I)
# Paths that belong to one product. Pictures, styles and scripts are left out: an old page in somebody's cache still asks for them.
PRODUCTS = {
    'WordPress': r'/wp-|/xmlrpc\.php', 'Joomla': r'/administrator(?:/|$)', 'Drupal': r'/sites/default/', 'OpenCart': r'/admin/controller/', 'PHP': r'\.php\d?(?:/|$)',
    'ASP': r'\.aspx?$', 'Java': r'\.jspx?$|/manager/html$|/actuator(?:/|$)|/solr/', 'a database panel': r'/(?:phpmyadmin|pma|adminer)(?:/|$)', 'CGI': r'/cgi-bin/',
    'hidden files': r'/\.(?!well-known(?:/|$))[a-z]', 'forgotten copies': r'\.(?:sql|bak|old|save|swp)$'}
ANY_PRODUCT = re.compile('|'.join(PRODUCTS.values()), re.I)
PRODUCTS = {k: re.compile(v, re.I) for k, v in PRODUCTS.items()}
# Folder names people guess when they look for something left behind
GUESS = re.compile(r'/(?:(?:wp|site|web|www|blog|shop)?[-_]?(?:old|new|bak|backup|bkp|bk|bac|bc|copy|test|demo|dev|staging|tmp|temp)[-_]?(?:wp|site|web|www)?'
                   r'|wp|wordpress|www|web|site|sitio|sito|cms|joomla|drupal|blog|shop|store|main|v?20[0-3]\d)/?$')
TOKEN = re.compile(r'\b(eyJ[\w-]{5,600})\.[\w-]*\.?')
VERSION = re.compile(r'(Chrome|Firefox)/(\d{1,4})')
SOFTWARE = {'curl': r'^curl/', 'wget': r'^wget/', 'python': r'python-requests|python-urllib|python-httpx|aiohttp', 'go': r'^go-http-client', 'ffuf': r'fuzz faster',
            'sqlmap': r'sqlmap', 'nuclei': r'nuclei', 'nmap': r'nmap scripting', 'node': r'^node|axios|undici', 'headless': r'headlesschrome'}
SOFTWARE = {k: re.compile(v, re.I) for k, v in SOFTWARE.items()}


@dataclass(frozen=True)
class Evidence:
    signal: str
    kind: str
    detail: str
    strong: bool = False
    forgeable: bool = True
    notable: bool = False  # worth showing by itself, but no reason to call anybody hostile
    decisive: bool = False  # enough by itself: nobody innocent does this


class Visitor:
    """Everything one address did, in order, with the views the detectors share."""

    def __init__(self, client, events, lures=(), origin_is_reliable=False, reported=(), installed=(), uses=()):
        self.client, self.events = client, sorted(events, key=lambda e: e.when)
        self.lures, self.origin_is_reliable, self.reported, self.installed = lures, origin_is_reliable, reported, installed
        self.uses = [u for u in uses if self.events[-1].when - u['when'] <= 86400]  # an address may belong to somebody else by now
        self.agents = {e.agent for e in self.events}
        self.paths = {e.path for e in self.events}
        self.loads_assets = any(STATIC.search(e.path) and not is_script(e.agent) for e in self.events)  # a script that reads a style sheet is not a person
        self.texts = [(e, unquote_plus(unquote_plus(f'{e.path}?{e.query}'))[:LONGEST_URL]) for e in self.events]

    def software(self, agent):
        return next((n for n, rx in SOFTWARE.items() if rx.search(agent)), 'browser' if is_browser(agent) else None)

    @property
    def shared(self):
        """Several people seem to use this address."""
        return len({a for a in self.agents if is_browser(a)}) >= 5 or len({e.session for e in self.events if e.session}) >= 5

    @property
    def has_person(self):
        """Somebody also browses from this address: one browser fetched a page AND the parts that a page needs."""
        parts = defaultdict(set)
        for e in self.events:
            honest = is_browser(e.agent) and not FETCHER.search(e.agent) and not TOOL_NAME.search(e.agent)
            if honest and e.origin != '' and 200 <= e.status < 400:  # origin '': a browser of today would have sent it
                parts[e.agent].add(e.path if PAGE_PART.search(e.path) else 'page')
        return any('page' in p and len(p) >= 3 for p in parts.values())

    def bursts(self, gap):
        groups = [[self.events[0]]]
        for before, now in zip(self.events, self.events[1:]):
            if now.when - before.when >= gap:
                groups.append([])
            groups[-1].append(now)
        return groups


def is_browser(agent):
    return agent.lower().startswith('mozilla/')


def is_script(agent):
    """Certainly not somebody's browser, nor a service that opens links other people post."""
    return bool(agent) and not is_browser(agent) and not FETCHER.search(agent)


def must_send_origin(agent):
    """Claims to be a browser that always sends Sec-Fetch-Site over HTTPS."""
    m = VERSION.search(agent) if is_browser(agent) and not FETCHER.search(agent) else None
    return bool(m) and int(m[2]) >= (80 if m[1] == 'Chrome' else 90)


def product(path):
    if ANY_PRODUCT.search(path) and not PAGE_PART.search(path):
        return next(n for n, rx in PRODUCTS.items() if rx.search(path))


DETECTORS = []


def detector(f):
    DETECTORS.append(f)
    return f


@detector
def declared_tool(v):
    for a in v.agents:
        if TOOL_NAME.search(a):
            return Evidence('declared_tool', 'identity', a[:120], strong=True, forgeable=False)


@detector
def lure_touched(v):
    hits = [e for e in v.events if tidy(e.path) in v.lures]
    if hits:
        proof = next((e for e in hits if is_script(e.agent)), None)
        return Evidence('lure_touched', 'lure', (proof or hits[0]).path[:120], strong=True, forgeable=proof is None)


@detector
def collects_lures(v):
    """One lure can be an accident, or a trick played on somebody. Five different ones are a list."""
    recent = {}
    for e in v.events:
        if tidy(e.path) in v.lures:
            recent = {k: x for k, x in recent.items() if e.when - x[0] <= 600}
            recent[tidy(e.path)] = (e.when, is_script(e.agent))
            if len(recent) >= 5:
                by_script = sum(s for _, s in recent.values()) >= 5
                return Evidence('collects_lures', 'lure', f'{len(recent)} different ones within {e.when - min(t for t, _ in recent.values()):.0f} s', strong=True, forgeable=not by_script, decisive=True)


@detector
def bait_used(v):
    """Used a password or token that exists only in the snare. A page can submit the login form for its visitor, but it cannot
    send a token, nor post from the snare's own page."""
    if v.uses:
        proof = next((u for u in v.uses if u.get('via') == 'token' or u.get('sec_fetch_site') == 'same-origin' or is_script(str(u.get('agent', '')))), None)
        return Evidence('bait_used', 'bait', f'{(proof or v.uses[0])["used"]}'[:120], strong=True, forgeable=proof is None, decisive=proof is not None)


@detector
def impossible_value(v):
    hits = [(e, m[0]) for e, text in v.texts for m in [IMPOSSIBLE.search(text)] if m]
    if hits:
        proof = next((h for h in hits if is_script(h[0].agent)), None)
        return Evidence('impossible_value', 'probe', (proof or hits[0])[1], strong=True, forgeable=proof is None)


@detector
def borrowed_browser(v):
    claims = [e for e in v.events if e.origin is not None and must_send_origin(e.agent)]
    if v.origin_is_reliable and len(claims) >= 10 and not any(e.origin for e in v.events):
        return Evidence('borrowed_browser', 'identity', f'{len(claims)} requests claim a modern browser and none has Sec-Fetch-Site', forgeable=False)


@detector
def borrowed_crawler(v):
    """Says it is a search engine or an AI service, and also something else. Those companies do not share addresses with anybody.
    People who test their own pages do this too, so it never counts as proof."""
    claims = {a: {n for n, rx in CRAWLERS.items() if rx.search(a)} for a in v.agents}
    crawlers = {n for found in claims.values() if len(found) == 1 for n in found}
    others = {a for a, found in claims.items() if not found and is_browser(a) and not FETCHER.search(a)}
    if len(crawlers) >= 2 or (crawlers and len(others) >= 2):
        return Evidence('borrowed_crawler', 'identity', f'says it is {", ".join(sorted(crawlers))}' + (f' and {len(others)} browsers' if others else ''))


@detector
def one_handshake_many_names(v):
    names = defaultdict(set)
    for e in v.events:
        if e.tls and v.software(e.agent):
            names[e.tls].add(v.software(e.agent))
    for tls, found in names.items():
        if len(found) >= 3:
            return Evidence('one_handshake_many_names', 'identity', f'{tls[:40]} says it is {", ".join(sorted(found))}', forgeable=False)


@detector
def toolbox(v):
    recent = []
    for e in v.events:
        kind = v.software(e.agent)
        if kind in (None, 'browser'):
            continue
        recent = [(t, k) for t, k in recent if e.when - t <= 3600 and k != kind] + [(e.when, kind)]
        if len(recent) >= 3:
            return Evidence('toolbox', 'tools', ', '.join(sorted(k for _, k in recent)) + ' within an hour')


@detector
def thinking_rhythm(v):
    """Bursts of uneven size separated by even pauses: a model reads, thinks, and acts again."""
    groups = v.bursts(5)
    sizes = [len(g) for g in groups]
    if v.loads_assets or len(groups) < 8 or len(set(sizes)) < 3 or not 2 <= statistics.mean(sizes) <= 25:
        return None
    pauses = [b[0].when - a[-1].when for a, b in zip(groups, groups[1:])]
    middle = statistics.median(pauses)
    spread = statistics.median(abs(p - middle) for p in pauses) / middle
    if middle <= 150 and spread <= .15:
        return Evidence('thinking_rhythm', 'tempo', f'{len(groups)} bursts, pauses of about {middle:.0f} s')


@detector
def refused_sweep(v):
    refused = {e.path for e in v.events if e.refused}
    pages = {p for p in refused if not PAGE_PART.search(p)}  # an old page can ask for many pictures that are gone
    asked = {p for p in v.paths if not PAGE_PART.search(p)}
    alone = not v.loads_assets and len(refused) >= .4 * len(v.paths)
    if len(v.paths) >= 25 and (alone or len(pages) >= max(50, .8 * len(asked))):  # one style sheet does not excuse a hundred refusals
        return Evidence('refused_sweep', 'sweep', f'{len(refused)} of {len(v.paths)} paths refused')


@detector
def foreign_software(v):
    """Asks for one thing after another of products that this site does not have."""
    browsing = {e.agent for e in v.events if e.status < 400 and STATIC.search(e.path) and not is_script(e.agent)}
    recent = {}
    for e in v.events:
        name = product(e.path) if e.refused and not FETCHER.search(e.agent) and tidy(e.path) not in v.lures else None
        if not name or name in v.installed:
            continue
        recent = {p: x for p, x in recent.items() if e.when - x[0] <= 600}
        recent[tidy(e.path)] = (e.when, name)
        found = sorted({n for _, n in recent.values()})
        hidden = sum(n == 'hidden files' for _, n in recent.values())  # nobody has an old link to /.git or /.svn
        if len(recent) >= 20 or hidden >= 5 or (e.agent not in browsing and (len(recent) >= 5 or len(found) >= 3)):
            return Evidence('foreign_software', 'sweep', f'{len(recent)} paths of {", ".join(found)} within {e.when - min(t for t, _ in recent.values()):.0f} s, none exists here', notable=True)


@detector
def guessed_names(v):
    """Tries one folder name after another, however slowly."""
    tried = defaultdict(set)
    for e in v.events:
        if e.refused and not FETCHER.search(e.agent) and GUESS.search(tidy(e.path)):
            tried[e.agent].add(tidy(e.path).strip('/'))
            if len(tried[e.agent]) >= 8:
                return Evidence('guessed_names', 'sweep', f'{", ".join(sorted(tried[e.agent]))[:100]}: none exists here', notable=True)


@detector
def reads_the_manual(v):
    """Downloads the API description, then calls what it describes."""
    since, called = None, set()
    for e in v.events:
        if DESCRIPTION.search(e.path) and e.status < 400:
            since, called = e.when, set()
        elif since is not None and e.when - since <= 300 and INTERFACE.search(e.path):
            called.add(e.path)
            if len(called) >= 3:
                return Evidence('reads_the_manual', 'sequence', f'{len(called)} routes called within {e.when - since:.0f} s of the description')


@detector
def checks_its_work(v):
    written, checked = {}, 0
    for e in v.events:
        if e.method in ('PUT', 'POST', 'PATCH') and 200 <= e.status < 300:
            written[e.path] = e.when
        elif e.method == 'GET' and e.path in written and e.when - written.pop(e.path) <= 3:
            checked += 1
    if checked >= 3:
        return Evidence('checks_its_work', 'sequence', f'{checked} writes read back within 3 s')


@detector
def unsigned_token(v):
    for e, text in v.texts:
        for m in TOKEN.finditer(text):
            try:
                head = json.loads(base64.urlsafe_b64decode(m[1] + '=' * (-len(m[1]) % 4)))
                if isinstance(head['alg'], str) and head['alg'].lower() == 'none':
                    return Evidence('unsigned_token', 'payload', e.path[:120])
            except (ValueError, KeyError, TypeError, RecursionError):
                continue


@detector
def attack_payload(v):
    """Text that only makes sense as an attack. One can be in a link that somebody was tricked into opening, many are work."""
    hits = [(e, m[0].lower()) for e, text in v.texts for m in [PAYLOAD.search(text)] if m]
    if hits:
        many = lambda found: len({(e.path, e.query) for e, _ in found}) >= 5 and len({t for _, t in found}) >= 3
        by_script = [h for h in hits if is_script(h[0].agent)]
        proof = many(by_script)
        e, text = (by_script or hits)[0]
        return Evidence('attack_payload', 'payload', f'{e.path[:80]}: {text[:40]}' + (f', and {len(hits) - 1} more' if len(hits) > 1 else ''),
                        strong=many(hits), forgeable=not proof, notable=True, decisive=many(hits))


def callbacks(events, texts):
    """{address: first request} of the attacker's own addresses. Interactsh changes the end of its name for every request, so only the start counts."""
    out = {}
    for e, text in texts:
        for m in itertools.islice(CALLBACK.finditer(f'{text}\n{e.agent}'), 20):
            own = m[1].rstrip('.').rpartition('.')[2].lower()
            if own in ('www', 'app', 'docs', 'api', 'blog'):
                continue
            own = own[:20] if len(own) == 33 else own
            out.setdefault(f'{own}.{m[2].lower()}', e)
    return out


@detector
def callback_address(v):
    """Asks the server to call an address that reports back. Whoever tests their own site does this too, so a person decides."""
    found = callbacks(v.events, v.texts)
    if found:
        address, e = next(iter(found.items()))
        return Evidence('callback_address', 'payload', f'{e.path[:80]}: {address[:80]}', notable=True)


@detector
def quote_test(v):
    """The same value with one quote, then two, then another sign: how somebody finds out whether a database reads it."""
    tried = defaultdict(dict)
    for e in v.events:
        for name, value in [('', e.path.rpartition('/')[2])] + [x.partition('=')[::2] for x in e.query.split('&')[:50]]:
            if len(value) > 300:
                continue
            value = unquote_plus(value)
            base = value.rstrip(QUOTES)
            end = value[len(base):].strip()
            if not base or not end or len(end) > 12:
                continue
            key = e.path if name else e.path.rsplit('/', 1)[0], name, base, e.agent
            tried[key] = {x: t for x, t in tried[key].items() if e.when - t <= 600}
            tried[key][end] = e.when
            if len(tried[key]) > 20:
                del tried[key][min(tried[key], key=tried[key].get)]
            ends = sorted(tried[key])
            typing = all(b.startswith(a) for a, b in zip(ends, ends[1:]))  # a search box that asks at every key
            if len(ends) >= 3 and not typing and sum("'" in x or '"' in x for x in ends) >= 2:
                return Evidence('quote_test', 'payload', f'{e.path[:80]} {name[:20]}: the same value ending in {" ".join(ends)[:40]}', notable=True)


@detector
def races(v):
    """Many identical orders in one second, to be served twice. Some programs do it by mistake, so it only adds to other evidence."""
    recent = defaultdict(list)
    for e in v.events:
        if e.method in ('POST', 'PUT', 'PATCH') and not RACED.search(e.path):
            key = e.method, e.path, e.query, e.agent
            recent[key] = [t for t in recent[key] if e.when - t <= 1] + [e.when]
            if len(recent[key]) >= 15:
                return Evidence('races', 'race', f'{len(recent[key])} identical {e.method} {e.path[:80]} within a second')


@detector
def failed_logins(v):
    """Password after password. An application with an old password does the same, so it is never enough alone."""
    recent = defaultdict(list)
    for e in v.events:
        if e.method == 'POST' and e.status in (401, 403, 429) and LOGIN.search(e.path):
            key = e.path, e.agent
            recent[key] = [t for t in recent[key] if e.when - t <= 600] + [e.when]
            if len(recent[key]) >= 20:
                return Evidence('failed_logins', 'guessing', f'{len(recent[key])} refused at {e.path[:80]} within {e.when - recent[key][0]:.0f} s', notable=True)


@detector
def counts_through_numbers(v):
    """The same address with one number after another: other people's orders, users or invoices."""
    seen = defaultdict(dict)
    for e in v.events:
        found, asked = IN_PATH.findall(e.path), IN_QUERY.findall(e.query)
        if len(found) + len(asked) != 1 or FETCHER.search(e.agent):  # maps ask for three numbers at a time
            continue
        key = (IN_PATH.sub('#', e.path), e.agent) if found else (e.path, asked[0][0], e.agent)
        numbers = seen[key]
        numbers[found[0] if found else asked[0][1]] = e.when
        if len(numbers) >= 100:
            for n in [n for n, t in numbers.items() if e.when - t > 600]:
                del numbers[n]
            if len(numbers) >= 100:
                return Evidence('counts_through_numbers', 'counting', f'{len(numbers)} numbers at {key[0][:80]} within {e.when - min(numbers.values()):.0f} s', notable=True)


@detector
def reported_address(v):
    if v.client in v.reported:
        return Evidence('reported_address', 'reputation', 'listed in a feed: addresses change hands, so this never decides alone')
