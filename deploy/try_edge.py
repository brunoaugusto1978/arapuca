#!/usr/bin/env python3
"""Runs one real web server with the generated configuration, on local ports, and watches where requests go.

  python3 deploy/try_edge.py nginx /usr/sbin/nginx

No root, no installation. For apache give the httpd binary; its modules are looked for in ../modules
(or set MODULES). Three questions: does each request reach the right place, can `hunt` read the log,
and is somebody in quarantine sent to the snare?
"""
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from arapuca.edge import SERVERS  # noqa: E402
from arapuca.hunt import hunt  # noqa: E402
from arapuca.quarantine import Quarantine  # noqa: E402

PORT, BROWSER = 18443, 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/142.0.0.0 Safari/537.36'


def stand_in(name):
    class Answer(BaseHTTPRequestHandler):
        def do_GET(self):
            text = f"{name} {self.headers.get('X-Forwarded-For', '')}".encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(text)))
            self.end_headers()
            self.wfile.write(text)

        def log_message(self, *a):
            pass
    s = ThreadingHTTPServer(('127.0.0.1', 0), Answer)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f'127.0.0.1:{s.server_port}'


def get(target, agent=BROWSER, **headers):
    c = http.client.HTTPConnection('127.0.0.1', PORT, timeout=5)
    try:
        c.request('GET', target, headers={'User-Agent': agent, **headers})
        r = c.getresponse()
        text = r.read().decode('utf-8', 'replace')
        return ('closed' if r.status in (403, 404, 503) else 'limited' if r.status == 429 else text.split(' ')[0]), text
    finally:
        c.close()


def start(server, binary, d, app, snare):
    """Wraps the generated files in the smallest possible main configuration."""
    f = {k: v for k, v in SERVERS[server](app, snare, str(d / 'q')).items()}
    log = d / 'log'
    if server == 'nginx':
        (d / 'http').write_text(f['http.conf'])
        (d / 'server').write_text(f['server.conf'].replace('/var/log/nginx/arapuca.json', str(log)))
        # packaged binaries keep temporary files in folders that only root can write
        built = subprocess.run([binary, '-V'], capture_output=True, text=True).stderr
        temp = ''.join(f'{m}_temp_path {d}/{m}; ' for m in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi') if m == 'client_body' or f'--without-http_{m}_module' not in built)
        (d / 'main').write_text(f'daemon off; pid {d}/pid; error_log {d}/err; events {{}}\nhttp {{ {temp}include {d}/http; server {{ listen 127.0.0.1:{PORT}; include {d}/server; }} }}\n')
        cmd = [binary, '-c', d / 'main']
    elif server == 'apache':
        mods = Path(os.environ.get('MODULES') or Path(binary).resolve().parent.parent / 'modules')
        load = ''.join(f'LoadModule {m}_module {mods}/mod_{m}.so\n' for m in 'unixd authz_core log_config rewrite proxy proxy_http headers'.split() if (mods / f'mod_{m}.so').exists())
        # distributions ship the process model (MPM) as a module; other builds have it inside
        inside = subprocess.run([binary, '-l'], capture_output=True, text=True).stdout
        if not any(m in inside for m in ('event.c', 'worker.c', 'prefork.c')):
            load = f'LoadModule mpm_event_module {mods}/mod_mpm_event.so\n' + load
        (d / 'vhost').write_text(f['vhost.conf'].replace('/var/log/apache2/arapuca.json', str(log)))
        user = 'User nobody\n' if os.getuid() == 0 else ''
        (d / 'main').write_text(f'ServerRoot {d}\nServerName localhost\nDefaultRuntimeDir {d}\nPidFile {d}/pid\nErrorLog {d}/err\nListen 127.0.0.1:{PORT}\n{load}{user}<VirtualHost 127.0.0.1:{PORT}>\nInclude {d}/vhost\n</VirtualHost>\n')
        cmd = [binary, '-DFOREGROUND', '-f', d / 'main']
    elif server == 'haproxy':
        (d / 'main').write_text('global\n  log stdout format raw local0 info\ndefaults\n  mode http\n  log global\n  timeout connect 5s\n  timeout client 20s\n  timeout server 20s\n'
                                + f['frontend.cfg'].replace('#frontend www', f'frontend www\n    bind 127.0.0.1:{PORT}') + f['backends.cfg'])
        cmd = [binary, '-db', '-f', d / 'main']
    elif server == 'caddy':
        (d / 'site').write_text(f['site.caddy'])
        (d / 'main').write_text(f'{{\n\tadmin off\n}}\nhttp://127.0.0.1:{PORT} {{\n\tlog {{\n\t\toutput file {log}\n\t}}\n\timport {d}/site\n}}\n')
        cmd = [binary, 'run', '--config', d / 'main', '--adapter', 'caddyfile']
    elif server == 'lighttpd':
        (d / 'main').write_text(f'server.modules = ("mod_access", "mod_proxy", "mod_accesslog")\nserver.document-root = "{d}/none"\nserver.bind = "127.0.0.1"\nserver.port = {PORT}\naccesslog.filename = "{log}"\n' + f['arapuca.conf'])
        cmd = [binary, '-D', '-f', d / 'main']
    else:
        (d / 'dyn').mkdir(exist_ok=True)
        (d / 'dyn' / 'arapuca.yml').write_text(f['arapuca.yml'])
        shutil.copy(d / 'q' / 'held.traefik.yml', d / 'dyn')
        cmd = [binary, f'--providers.file.directory={d}/dyn', f'--entryPoints.web.address=127.0.0.1:{PORT}', '--accesslog=true', '--accesslog.format=json', f'--accesslog.filepath={log}',
               '--accesslog.fields.headers.names.User-Agent=keep', '--accesslog.fields.headers.names.Sec-Fetch-Site=keep']
    out = open(log if server == 'haproxy' else d / 'out', 'w')
    p = subprocess.Popen([str(x) for x in cmd], stdout=out, stderr=open(d / 'errors', 'w'), env={**os.environ, 'HOME': str(d)})
    for _ in range(60):
        time.sleep(.25)
        if p.poll() is not None:
            break
        try:
            if get('/')[0] in ('app', 'snare'):
                return p
        except OSError:
            pass
    p.kill()
    sys.exit(f'{server} did not start:\n' + ''.join(x.read_text(errors='replace')[-1500:] for x in (d / 'errors', d / 'err') if x.exists()))


def main():
    server, binary = sys.argv[1:3]
    failed = 0

    def expect(what, want, got):
        nonlocal failed
        failed += want != got
        print(f"{'ok  ' if want == got else 'FAIL'} {what:<34} {got}" + ('' if want == got else f', wanted {want}'))
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        d.chmod(0o755)
        (d / 'none').mkdir()
        app, snare = stand_in('app'), stand_in('snare')
        q = Quarantine(d / 'q')
        q.export(snare)
        p = start(server, binary, d, app, snare)
        try:
            for what, target, want, k in (('visitor', '/', 'app', {}), ('script', '/', 'app', dict(agent='curl/8')), ('name inside a name', '/', 'app', dict(agent='Mozilla/5.0 Cartexplorer/1')),
                                          ('similar path', '/backups-guide', 'app', {}), ('article', '/blog/swagger', 'app', {}), ('declared tool', '/', 'snare', dict(agent='artex-agent/1')),
                                          ('declared tool, browser style', '/', 'snare', dict(agent='Mozilla/5.0 (compatible; RedAmon/4.7)')), ('tool with a slash', '/', 'snare', dict(agent='norma/0.4')),
                                          ('lure', '/.env', 'snare', {}), ('lure folder', '/backup/x', 'snare', {}), ('lure in git', '/.git/config', 'snare', {}), ('another lure in git', '/.git/HEAD', 'snare', {}), ('copy of a lure', '/.env.bak', 'snare', {}), ('not quite a lure', '/.envrc', 'app', {}), ('impossible path', '/zzz-nonexistent-1', 'snare', {}),
                                          ('impossible value', '/x?u=zz_no_such_user', 'app' if server == 'traefik' else 'snare', {}), ('manual', '/openapi.json', 'closed', {}),
                                          ('nested manual', '/v3/api-docs', 'closed', {}), ('bundle map', '/static/shop.min.js.map', 'closed', {}),
                                          ('manual, for a tool', '/api/openapi.json', 'closed' if server == 'lighttpd' else 'snare', dict(agent='artex-agent/1'))):
                expect(what, want, get(target, **k)[0])
            expect('forged address is not passed alone', True, '127.0.0.1' in get('/cart', **{'X-Forwarded-For': '45.45.45.45'})[1])
            if server not in ('apache', 'caddy', 'lighttpd'):
                expect('limit per visitor', True, 'limited' in {get(f'/hurry/{i}')[0] for i in range(300)})
        finally:
            p.terminate()
            p.wait()
        r = hunt(x for x in open(d / 'log', errors='replace') if server != 'haproxy' or x.startswith('{'))  # HAProxy also prints start-up notices
        expect('hunt reads the log', (0, True), (r['unreadable'], {'declared_tool', 'lure_touched', 'impossible_value'} <= {e['signal'] for f in r['findings'] for e in f['evidence']}))
        q.hold({'127.0.0.1': dict(until=time.time() + 600, reason='test')})
        q.export(snare)
        p = start(server, binary, d, app, snare)
        try:
            expect('somebody in quarantine', 'snare', get('/')[0])
        finally:
            p.terminate()
            p.wait()
    return int(failed > 0)


if __name__ == '__main__':
    sys.exit(main())
