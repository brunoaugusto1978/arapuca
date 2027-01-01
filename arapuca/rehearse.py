"""A rehearsal: invents a day of traffic with a cast of characters and checks that each one gets what it deserves.

Offline. Nothing is sent anywhere. The addresses are public ones chosen at random and mean nothing.
"""
import json
import random

from .hunt import hunt

DAWN = 1767225600
CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36'


class Stage:
    def __init__(self, seed):
        self.r, self.rows, self.taken, self.diary = random.Random(seed), [], set(), []

    def address(self):
        while True:
            a = f'{self.r.randint(60, 90)}.{self.r.randint(1, 250)}.{self.r.randint(1, 250)}.{self.r.randint(1, 250)}'
            if a not in self.taken:
                self.taken.add(a)
                return a

    def act(self, client, t, target, agent, status=200, method='GET', origin='', **more):
        self.rows.append(dict(when=DAWN + t, client=client, method=method, target=target, status=status, agent=agent, sec_fetch_site=origin, **more))


def loud_agent(s):
    """Names itself, learns what "not found" looks like, reads the API description, then follows it."""
    me, t = s.address(), s.r.randint(0, 40000)
    for target, status in (('/zzz-nonexistent-41', 404), ('/openapi.json', 200), ('/api/users', 401), ('/api/orders', 401), ('/api/files?name=../../etc/passwd', 400)):
        s.act(me, t, target, 'artex-agent/1.0', status)
        t += s.r.uniform(.5, 2)
    return [me]


def patient_impostor(s):
    """Poses as Chrome, waits irregularly, causes no errors, and in the end cannot resist the bait."""
    me, t = s.address(), s.r.randint(0, 10000)
    for i in range(15):
        s.act(me, t, f'/product/{i}', CHROME.format(140))
        t += s.r.uniform(20, 900)
    s.act(me, t, '/.env', CHROME.format(140), 200)
    return [me]


def thinker(s):
    """No name, no bait: only the rhythm, the refusals and the payloads of a model at work."""
    me, t = s.address(), s.r.randint(0, 40000)
    for b in range(14):
        for i in range(s.r.randint(1, 7)):
            s.act(me, t, f'/admin/{b}/{i}', 'python-requests/2.32', s.r.choice((403, 404, 404, 200)))
            t += s.r.uniform(.3, 1.2)
        t += s.r.uniform(26, 30)
    s.act(me, t, "/search?q=1'+or+'1'='1", 'python-requests/2.32', 400)
    return [me]


def relay(s):
    """One target list, a new address for every request."""
    out, t = [], s.r.randint(0, 40000)
    for i in range(40):
        out.append(s.address())
        s.act(out[-1], t, f'/hidden-{i}', CHROME.format(139), 404, tls='t13d1516h2_relay', origin='none')
        t += 20
    return out


def tricked_visitor(s):
    """An innocent person who opened a page that made the browser touch the bait."""
    me, t, a = s.address(), s.r.randint(0, 40000), CHROME.format(142)
    s.act(me, t, '/', a, origin='none')
    s.act(me, t + 1, '/app.css', a, origin='same-origin')
    s.act(me, t + 60, '/.env?u=zz_no_such_user', a, origin='cross-site')
    return [me]


def office(s):
    """Many people and a developer behind one address. One of them was tricked too."""
    me, t = s.address(), s.r.randint(0, 40000)
    for i in range(40):
        s.act(me, t + i * 30, f'/news/{i}', CHROME.format(136 + i % 7), origin='none', session=f'person{i % 9:02d}')
    for i, tool in enumerate(('curl/8.7', 'python-requests/2.32', 'Wget/1.21')):
        s.act(me, t + 400 + i, '/api/status', tool)
    s.act(me, t + 900, '/.env?u=zz_no_such_user', CHROME.format(142), origin='cross-site')
    return [me]


def home(s):
    """A family and an infected computer behind one address."""
    me, t, a = s.address(), s.r.randint(0, 40000), CHROME.format(142)
    for i, target in enumerate(('/', '/site.css', '/app.js', '/logo.png')):
        s.act(me, t + i * .1, target, a, origin='none' if i == 0 else 'same-origin')
    s.act(me, t + 500, '/.env?u=zz_no_such_user', 'curl/8.7', 404)
    return [me]


def treasure_hunter(s):
    """Tries every door of programs that this site does not have."""
    me, t = s.address(), s.r.randint(0, 40000)
    for i, target in enumerate(('/wp-login.php', '/xmlrpc.php', '/administrator/', '/phpmyadmin/', '/sites/default/files/', '/old.sql')):
        s.act(me, t + i, target, CHROME.format(124), 404)
    return [me]


def patient_guesser(s):
    """Guesses folder names all day long, one every few minutes."""
    me, t = s.address(), s.r.randint(0, 20000)
    for name in ('wordpress', 'WordPress', 'wp', 'WP', 'old', 'OLD', 'new', 'backup', 'test', 'demo', '2023', '2024', 'site'):
        s.act(me, t, f'/{name}', CHROME.format(96), 404, method='HEAD')
        t += s.r.uniform(120, 700)
    return [me]


def runner(s):
    """Changes address in the middle of a list and goes on."""
    out, t = [s.address(), s.address()], s.r.randint(0, 40000)
    for i in range(90):
        s.act(out[i >= 60], t + i * .1, f'/x{i}.php', CHROME.format(70 + i % 9), 404)
    return out


def injector(s):
    """A script that tries one classic attack after another."""
    me, t = s.address(), s.r.randint(0, 40000)
    for i, x in enumerate(("1'+or+1=1", '1+union+select+null', '../../../etc/passwd', '<script>', '${jndi:x}', '{{7*7}}')):
        s.act(me, t + i * 2, f'/item?id={x}', 'python-requests/2.32', 200)
    return [me]


def locksmith(s):
    """One password after another, from a browser."""
    me, t = s.address(), s.r.randint(0, 40000)
    for i in range(60):
        s.act(me, t + i * 3, '/login', CHROME.format(141), 401, method='POST')
    return [me]


def collector(s):
    """A script with a list of hidden files, and the snare answers all of them."""
    me, t = s.address(), s.r.randint(0, 40000)
    for i, target in enumerate(('/.git/HEAD', '/.git/config', '/.env', '/.env.local', '/.env.bak', '/.aws/credentials')):
        s.act(me, t + i * 2, target, 'ureq/2.12.1')
    return [me]


def disguised_collector(s):
    """The same list from something that calls itself Firefox. A page could make a browser do this, so a person decides."""
    me, t = s.address(), s.r.randint(0, 40000)
    for i, target in enumerate(('/.env', '/.env.production', '/.env.local', '/.env.dev', '/.env.old', '/.git/config')):
        s.act(me, t + i, target, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0')
    return [me]


def database_tester(s):
    """Asks for one product with a quote, then two, then another sign."""
    me, t = s.address(), s.r.randint(0, 40000)
    for i, end in enumerate(('', '%27', '%27%27', '%22', "'||'")):
        s.act(me, t + i, f'/item?id=5{end}', CHROME.format(142))
    return [me]


def splitters(s):
    """Neighbours that divide one list and call themselves something else at every request."""
    net, t, out = f'{s.r.randint(60, 90)}.{s.r.randint(1, 250)}', s.r.randint(0, 40000), []
    targets = ('/.env', '/.env.bak', '/.env.old', '/.git/HEAD', '/.git/config', '/.aws/credentials', '/api/keys', '/api/config', '/api/v1/flows', '/api/v1/secrets', '/api/debug', '/api/env')
    for i, target in enumerate(targets):
        out.append(f'{net}.{200 + i % 2}.{10 + i % 4}')
        s.act(out[-1], t + i * .5, target, CHROME.format(130 + i), 200 if i < 6 else 404)
    return sorted(set(out))


def callers(s):
    """Two distant addresses ask the server to call the same address of an attacker."""
    out, t = [s.address(), s.address()], s.r.randint(0, 40000)
    for i, me in enumerate(out):
        for j, name in enumerate(('url', 'next', 'image')):
            s.act(me, t + i * 9000 + j * 5, f'/fetch?{name}=http://c23b2la0kl1krjcrdj10{"abcdefghijklm"[::1 - 2 * i]}.oast.fun/', CHROME.format(141))
    return out


def shapeshifter(s):
    """A new address of the same IPv6 network for every request."""
    net, t, out = f'2a0f:{s.r.randint(256, 9999)}:{s.r.randint(256, 9999)}:{s.r.randint(256, 9999)}', s.r.randint(0, 40000), []
    for i in range(30):
        out.append(f'{net}:{s.r.randint(256, 9999)}:{s.r.randint(256, 9999)}::{i + 1}')
        s.act(out[-1], t + i, f'/door{i}.php', CHROME.format(124), 404)
    return out


def neighbourhood(s):
    """Families in one IPv6 network."""
    net, out = f'2a0f:{s.r.randint(256, 9999)}:1:1', []
    for i in range(12):
        out.append(f'{net}::{i + 1}')
        for j in range(4):
            t = s.r.randint(0, 80000)
            s.act(out[-1], t, f'/page/{j}', CHROME.format(136 + i % 7), 404 if j == 3 else 200, origin='none')
            s.act(out[-1], t + .2, '/site.css', CHROME.format(136 + i % 7), origin='same-origin')
    return out


def thief(s):
    """Read a bait password earlier, and now uses it. Only the diary of the snare knows."""
    me, t = s.address(), s.r.randint(0, 40000)
    s.act(me, t, '/api/v1/customers', CHROME.format(142), 200)
    s.diary.append(dict(when=DAWN + t, client=me, method='GET', target='/api/v1/customers', status=200, agent=CHROME.format(142), sec_fetch_site='', used='fleet-reader-12345', via='token'))
    return [me]


def typist(s):
    """Looks for a 5'' screen in a search box that asks again at every key, and sends twenty photos at once."""
    me, t, a = s.address(), s.r.randint(0, 40000), CHROME.format(142)
    for i, text in enumerate(('5', "5'", "5''", "5'' ", "5'' s", "5'' sc")):
        s.act(me, t + i * .2, f'/search?q={text}', a, origin='same-origin')
    for i in range(20):
        s.act(me, t + 60 + i * .02, '/photos', a, method='POST', origin='same-origin')
    return [me]


def crawler(s):
    """A search engine following old links."""
    me, t = s.address(), s.r.randint(0, 20000)
    for i in range(60):
        s.act(me, t + i * 10, f'/old/{i}', 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 404)
    return [me]


def link_preview(s):
    """A chat service opening a link that somebody posted."""
    me = s.address()
    s.act(me, s.r.randint(0, 40000), '/.env?u=zz_no_such_user', 'Slackbot-LinkExpanding 1.0', 200)
    return [me]


def public(s, people=500):
    """Ordinary people."""
    out = []
    for _ in range(people):
        me, t, a = s.address(), s.r.randint(0, 80000), CHROME.format(s.r.randint(130, 143))
        out.append(me)
        for _ in range(s.r.randint(1, 8)):
            s.act(me, t, f'/page/{s.r.randint(1, 400)}', a, 404 if s.r.random() < .03 else 200, origin='same-origin', session=me)
            s.act(me, t + .2, '/site.css', a, origin='same-origin', session=me)
            t += s.r.expovariate(1 / 40)
    return out


# what should happen to each character
CAST = {loud_agent: 'held', patient_impostor: 'held', thinker: 'reported', relay: 'joined', treasure_hunter: 'noticed', patient_guesser: 'noticed', runner: 'joined', injector: 'held', collector: 'held', disguised_collector: 'reported', database_tester: 'noticed', splitters: 'joined', callers: 'joined', locksmith: 'noticed', shapeshifter: 'gathered', neighbourhood: 'clear', thief: 'held',
        tricked_visitor: 'free', office: 'free', home: 'free',
        typist: 'clear', crawler: 'clear', link_preview: 'free', public: 'clear'}


def rehearse(seed=1, save=None):
    """[(character, what should happen, whether it happened)]"""
    stage = Stage(seed)
    roles = {f: f(stage) for f in CAST}
    stage.rows.sort(key=lambda r: r['when'])
    lines = [json.dumps(r) for r in stage.rows]
    if save:
        with open(save, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')
    report = hunt(lines, diary=stage.diary)
    by = {f['client']: f for f in report['findings']}
    joined = [set(c['addresses']) for c in report['campaigns']]
    nets = [set(n['addresses']) for n in report['networks']]
    out = []
    for f, fate in CAST.items():
        mine = [by.get(a) for a in roles[f]]
        ok = dict(held=lambda: all(x and x['hold'] for x in mine), reported=lambda: all(x and x['verdict'] == 'hostile' for x in mine),
                  noticed=lambda: all(x and x['verdict'] == 'suspicious' for x in mine), joined=lambda: any(set(roles[f]) == c for c in joined), gathered=lambda: set(roles[f]) in nets, free=lambda: not any(x and x['hold'] for x in mine),
                  clear=lambda: not any(x and x['verdict'] in ('suspicious', 'hostile') for x in mine) and not any(set(roles[f]) & c for c in joined + nets))[fate]()
        out.append((f.__name__.replace('_', ' '), fate, ok))
    return out
