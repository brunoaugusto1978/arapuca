"""Who is held, until when, and why. SQLite gives atomic changes, locking and a journal for free.

Every decision is kept too, also the decision not to hold: the rules in force, the evidence, the action, why, and who took it. Each entry
carries a mark made from itself and from the one before, so an entry that was changed or removed in the middle is noticed.
"""
import getpass
import hashlib
import ipaddress
import json
import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .hunt import is_public

DAY = 86400
TABLES = '''CREATE TABLE IF NOT EXISTS held (client TEXT PRIMARY KEY, until REAL NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS journal (at REAL NOT NULL, action TEXT NOT NULL, client TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (n INTEGER PRIMARY KEY, client TEXT NOT NULL, entry TEXT NOT NULL, mark TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS of_client ON decisions (client, n);'''
START = '0' * 64


def account():
    """The account of the machine, because a name in an option can be anybody's."""
    try:
        return getpass.getuser()
    except (KeyError, OSError, ImportError):
        return ''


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

    # decisions

    def _decide(self, db, action, client, why, finding=None, judged=None, by='', note=''):
        """Inside the transaction of the action itself, so neither exists without the other. The same decision is not written twice in a row."""
        finding, judged = finding or {}, judged or {}
        entry = dict(action=action, client=client, why=why, verdict=finding.get('verdict', ''), evidence=[dict(signal=e['signal'], detail=str(e.get('detail', ''))[:200]) for e in finding.get('evidence', [])],
                     last=finding.get('last', ''), rules=judged, by=by or 'automatic', account=account(), note=note)
        last = db.execute('SELECT entry FROM decisions WHERE client = ? ORDER BY n DESC LIMIT 1', (client,)).fetchone()
        if last and not by:
            last = json.loads(last[0])
            same = all(last[k] == entry[k] for k in ('why', 'rules')) and [e['signal'] for e in last['evidence']] == [e['signal'] for e in entry['evidence']]
            if (last['action'] == action and same) or (action == 'not held' and last['action'] == 'left alone' and last['rules'] == judged and [e['signal'] for e in last['evidence']] == [e['signal'] for e in entry['evidence']]):
                return
        n, before = db.execute('SELECT n, mark FROM decisions ORDER BY n DESC LIMIT 1').fetchone() or (0, START)
        text = json.dumps(dict(n=n + 1, at=datetime.fromtimestamp(self.clock(), timezone.utc).isoformat(timespec='seconds'), **entry), sort_keys=True)
        db.execute('INSERT INTO decisions VALUES (?, ?, ?, ?)', (n + 1, client, text, seal(before, text)))

    def note(self, action, reasons, findings=(), judged=None, by='', note=''):
        """Writes down what was decided without changing who is held. reasons: {address: why}"""
        about = {str(f.get('client')): f for f in findings}
        with closing(self._open()) as db:
            db.execute('BEGIN IMMEDIATE')
            for client, why in reasons.items():
                self._decide(db, action, client, why, about.get(client), judged, by, note)
            db.execute('COMMIT')

    def decisions(self, client=None):
        with closing(self._open()) as db:
            return [dict(json.loads(e), mark=m) for e, m in db.execute('SELECT entry, mark FROM decisions WHERE ? IS NULL OR client = ? ORDER BY n', (client, client))]

    def check(self, expect=''):
        """(how many, last mark, what is wrong). Whoever can write here can also rebuild the chain: keep the last mark somewhere else and pass it as expect."""
        before, count, found = START, 0, not expect
        with closing(self._open()) as db:
            for n, client, text, mark in db.execute('SELECT n, client, entry, mark FROM decisions ORDER BY n'):
                count += 1
                if n != count:
                    return count, before, f'entry {count} is missing'
                try:
                    entry = json.loads(text)
                    whole = mark == seal(before, text) and entry['n'] == n and entry['client'] == client
                except (ValueError, KeyError, TypeError):
                    whole = False
                if not whole:
                    return count, before, f'entry {n} was changed'
                before = mark
                found = found or mark == expect or (len(expect) >= 12 and mark.startswith(expect))
        return count, before, '' if found else 'the mark you kept is not here: entries were removed or rebuilt'

    def plan(self, findings, allow=(), minutes=60, internal=False, approved=()):
        """(to hold, left alone with the reason). Anything unclear is left alone. A person may approve what a machine may not decide."""
        nets, now = [ipaddress.ip_network(a, strict=False) for a in allow], self.clock()
        chosen, left = {}, {}
        for f in findings:
            client = str(f.get('client'))[:60]
            yes = client in approved
            if f.get('verdict') != 'hostile' and not yes:
                continue
            try:
                address = ipaddress.ip_address(client)
                seen = min(datetime.fromisoformat(f['last']).timestamp(), now)
            except (KeyError, TypeError, ValueError):
                left[client] = 'no valid address or time'
                continue
            until = seen + min(minutes * 60, DAY)  # from the last request, so old logs hold nobody
            if f.get('hold') is not True and not yes:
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

    def hold(self, chosen, at_once=50, at_most=500, findings=(), judged=None, by='', note=''):
        """Adds everybody or nobody. Returns the new addresses, or None when a limit was passed."""
        with closing(self._open()) as db:
            db.execute('BEGIN IMMEDIATE')
            now = self.clock()
            known = {c for c, in db.execute('SELECT client FROM held WHERE until > ?', (now,))}
            new = [c for c in chosen if c not in known]
            if len(new) > at_once or len(known) + len(new) > at_most:
                self._decide(db, 'not held', '*', f'limit passed: {len(new)} new, {len(known)} already held', judged=judged)
                db.execute('COMMIT')
                return None
            about = {str(f.get('client')): f for f in findings}
            for c, h in chosen.items():
                db.execute('INSERT INTO held VALUES (?, ?, ?) ON CONFLICT(client) DO UPDATE SET until = max(until, excluded.until), reason = excluded.reason', (c, h['until'], h['reason']))
            db.executemany("INSERT INTO journal VALUES (?, 'hold', ?, ?)", [(now, c, chosen[c]['reason']) for c in new])
            for c in chosen if by else new:  # what a person approves is written even if the address was already held
                self._decide(db, 'held', c, chosen[c]['reason'], about.get(c), judged, by, note)
            db.execute('COMMIT')
            return new

    def release(self, clients=(), everyone=False, allow=(), by='', note=''):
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
                    self._decide(db, 'released', c, why, by=by if why == 'released' else '', note=note if why == 'released' else '')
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


def seal(before, text):
    return hashlib.sha256(f'{before}\n{text}'.encode()).hexdigest()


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
