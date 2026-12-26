"""Who is held, until when, and why. SQLite gives atomic changes, locking and a journal for free."""
import ipaddress
import json
import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

from .hunt import is_public

DAY = 86400
TABLES = '''CREATE TABLE IF NOT EXISTS held (client TEXT PRIMARY KEY, until REAL NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS journal (at REAL NOT NULL, action TEXT NOT NULL, client TEXT NOT NULL, detail TEXT NOT NULL);'''


class Quarantine:
    def __init__(self, folder, clock=time.time):
        self.folder, self.clock = Path(folder), clock
        self.folder.mkdir(parents=True, exist_ok=True)
        self.file = self.folder / 'quarantine.db'

    def _open(self):
        db = sqlite3.connect(self.file, timeout=30, isolation_level=None)
        try:
            db.executescript(TABLES)
            os.chmod(self.file, 0o600)
        except BaseException:
            db.close()
            raise
        return db

    def held(self):
        with closing(self._open()) as db:
            return {c: dict(until=u, reason=r) for c, u, r in db.execute('SELECT client, until, reason FROM held WHERE until > ? ORDER BY client', (self.clock(),))}

    def journal(self):
        with closing(self._open()) as db:
            return [dict(at=a, action=b, client=c, detail=d) for a, b, c, d in db.execute('SELECT * FROM journal ORDER BY rowid')]

    def plan(self, findings, allow=(), minutes=60, internal=False):
        """(to hold, left alone with the reason). Anything unclear is left alone."""
        nets, now = [ipaddress.ip_network(a, strict=False) for a in allow], self.clock()
        chosen, left = {}, {}
        for f in findings:
            client = str(f.get('client'))[:60]
            if f.get('verdict') != 'hostile':
                continue
            try:
                address = ipaddress.ip_address(client)
                seen = min(datetime.fromisoformat(f['last']).timestamp(), now)
            except (KeyError, TypeError, ValueError):
                left[client] = 'no valid address or time'
                continue
            until = seen + min(minutes * 60, DAY)  # from the last request, so old logs hold nobody
            if f.get('hold') is not True:
                left[client] = str(f.get('needs_person') or 'needs a person')
            elif any(address in n for n in nets):
                left[client] = 'allowed'
            elif not internal and not is_public(client):
                left[client] = 'internal address'
            elif until <= now:
                left[client] = 'seen too long ago'
            else:
                chosen[str(address)] = dict(until=until, reason=', '.join(e['signal'] for e in f.get('evidence', [])))
        return chosen, left

    def hold(self, chosen, at_once=50, at_most=500):
        """Adds everybody or nobody. Returns the new addresses, or None when a limit was passed."""
        with closing(self._open()) as db:
            db.execute('BEGIN IMMEDIATE')
            now = self.clock()
            known = {c for c, in db.execute('SELECT client FROM held WHERE until > ?', (now,))}
            new = [c for c in chosen if c not in known]
            if len(new) > at_once or len(known) + len(new) > at_most:
                db.execute('ROLLBACK')
                return None
            for c, h in chosen.items():
                db.execute('INSERT INTO held VALUES (?, ?, ?) ON CONFLICT(client) DO UPDATE SET until = max(until, excluded.until), reason = excluded.reason', (c, h['until'], h['reason']))
            db.executemany("INSERT INTO journal VALUES (?, 'hold', ?, ?)", [(now, c, chosen[c]['reason']) for c in new])
            db.execute('COMMIT')
            return new

    def release(self, clients=(), everyone=False, allow=()):
        """Lets go of the expired, the allowed and the named."""
        nets = [ipaddress.ip_network(a, strict=False) for a in allow]
        names = {str(ipaddress.ip_address(c)) for c in clients}
        with closing(self._open()) as db:
            db.execute('BEGIN IMMEDIATE')
            now, gone = self.clock(), {}
            for c, until in db.execute('SELECT client, until FROM held').fetchall():
                why = 'expired' if until <= now else 'released' if everyone or c in names else 'allowed' if any(ipaddress.ip_address(c) in n for n in nets) else ''
                if why:
                    gone[c] = why
                    db.execute('DELETE FROM held WHERE client = ?', (c,))
                    db.execute("INSERT INTO journal VALUES (?, 'release', ?, ?)", (now, c, why))
            db.execute('COMMIT')
            return gone

    def export(self, decoy='127.0.0.1:8099'):
        """Writes one list per product. An unchanged list keeps its date, so a watcher reloads only when needed."""
        held, written = self.held(), []
        for name, build in EXPORTS.items():
            file, text = self.folder / name, build(held, decoy, self.clock())
            if not file.exists() or file.read_text(encoding='utf-8') != text:
                draft = file.with_name(name + '.new')
                draft.write_text(text, encoding='utf-8')
                os.replace(draft, file)
                written.append(name)
        return written


def nftables(held, _, now):
    def group(version):
        members = ', '.join(f"{c} timeout {max(1, round(h['until'] - now))}s" for c, h in held.items() if ipaddress.ip_address(c).version == version)
        return f' elements = {{ {members} }};' if members else ''
    # declaring, deleting and declaring again replaces the table in one step
    return f'''table inet arapuca
delete table inet arapuca
table inet arapuca {{
\tset four {{ type ipv4_addr; flags timeout;{group(4)} }}
\tset six {{ type ipv6_addr; flags timeout;{group(6)} }}
\tchain incoming {{
\t\ttype filter hook input priority -5;
\t\tip saddr @four counter drop
\t\tip6 saddr @six counter drop
\t}}
}}
'''


def lighttpd(held, decoy, _):
    host, port = decoy.rsplit(':', 1)
    return ''.join(f'$HTTP["remoteip"] == "{c}" {{ proxy.server = ("" => (("host" => "{host}", "port" => {port}))) }}\n' for c in held) or '# nobody\n'


def aws(version, size):
    return lambda held, *_: json.dumps([f'{c}/{size}' for c in held if ipaddress.ip_address(c).version == version]) + '\n'


def traefik(held, *_):
    if not held:
        return '# nobody\n'
    rule = ' || '.join(f'ClientIP(`{c}`)' for c in held)
    return json.dumps({'http': {'routers': {'arapuca-held': {'rule': rule, 'priority': 9000, 'service': 'arapuca-decoy'}}}}, indent=1) + '\n'


EXPORTS = {
    'held.txt': lambda held, *_: ''.join(f'{c}\n' for c in held),
    'held.map': lambda held, *_: ''.join(f'{c} 1;\n' for c in held),
    'held.caddy': lambda held, decoy, _: f"@held client_ip {' '.join(held)}\nhandle @held {{\n\treverse_proxy {decoy}\n}}\n" if held else '# nobody\n',
    'held.lighttpd': lighttpd,
    'held.traefik.yml': traefik,
    'held.nft': nftables,
    'held.aws-ipv4.json': aws(4, 32),
    'held.aws-ipv6.json': aws(6, 128),
    'held.cloudflare.json': lambda held, *_: json.dumps([{'ip': c, 'comment': 'arapuca'} for c in held]) + '\n',
}
