"""Command line. Exit codes are listed in docs/guide.md."""
import argparse
import json
import sys
from pathlib import Path

from . import __version__

MARK = {'hostile': '[HOSTILE]', 'suspicious': '[SUSPICIOUS]', 'watch': '[WATCH]'}


def lines_of(files):
    for name in files:
        if name == '-':
            yield from sys.stdin
        else:
            with open(name, encoding='utf-8', errors='replace') as f:
                yield from f


def listed(file):
    """One entry per line; # starts a comment."""
    return [x for x in (line.split('#')[0].strip() for line in Path(file).read_text(encoding='utf-8').splitlines()) if x] if file else []


def report_for(a):
    from .hunt import hunt
    from .signals import DEFAULT_LURES
    from .snare import Diary
    if a.diary:
        Path(a.diary).stat()  # a wrong name must not look like a quiet snare
    return hunt(lines_of(a.logs), a.lure or DEFAULT_LURES, a.proxy, a.header, a.ignore, [x for f in a.feed for x in listed(f)], Diary(a.diary).read() if a.diary else ())


def cmd_measure(a):
    from .hunt import measure
    m = measure(report_for(a), a.most)
    print(json.dumps(m, indent=2))
    return 0 if m['ready'] else 1


def cmd_hunt(a):
    r = report_for(a)
    if a.json:
        print(json.dumps(r, indent=1, ensure_ascii=False))
    else:
        print(f"{r['lines']} lines, {r['visitors']} visitors, {r['unreadable']} unreadable")
        for f in r['findings']:
            if f['verdict'] == 'watch' and not a.all:
                continue
            print(f"\n{MARK[f['verdict']]} {f['client']}  {f['requests']} requests, {f['first']} to {f['last']}")
            for e in f['evidence']:
                print(f"    {e['signal']}: {e['detail']!a}")
            if f['verdict'] == 'hostile':
                print('    quarantine: ' + ('allowed' if f['hold'] else f"needs a person, {f['needs_person']}"))
        for n in r['networks']:
            print(f"\n{MARK[n['verdict']]} network {n['network']}  {len(n['addresses'])} addresses, {n['requests']} requests, {n['first']} to {n['last']}")
            for e in n['evidence']:
                print(f"    {e['signal']}: {e['detail']!a}")
            print('    quarantine: needs a person, ' + ('several people seem to share this network' if n['shared'] else 'somebody else may live in this network'))
        for c in r['campaigns']:
            print(f"\n[CAMPAIGN] {len(c['addresses'])} addresses in {c['networks']} networks: {'; '.join(c['reasons'])}\n    {', '.join(c['addresses'][:6])}{' ...' if len(c['addresses']) > 6 else ''}")
    if not a.json:
        for t in r['same_tool']:
            print(f"\n[SAME TOOL] {len(t['addresses'])} addresses tried {'the same' if t['exact'] else 'almost the same list, with these in common:'} {t['targets']} paths, perhaps not one person\n    {', '.join(t['addresses'][:6])}{' ...' if len(t['addresses']) > 6 else ''}")
    for w in r['warnings']:
        print('WARNING: ' + w, file=sys.stderr)
    if r['lines'] and r['unreadable'] > r['lines'] / 2:
        return 2
    return int(any(f['verdict'] == 'hostile' for f in r['findings'] + r['networks']) or bool(r['campaigns']))


def cmd_study(a):
    from .signals import DEFAULT_LURES
    from .snare import Diary
    from .study import study
    if a.diary:
        Path(a.diary).stat()
    decided = []
    if a.folder:
        from .quarantine import Quarantine
        (Path(a.folder) / 'quarantine.db').stat()
        decided = Quarantine(a.folder).decisions(a.who) if a.who else []
    text = study([lines_of([x]) for x in a.logs], a.who, a.lure or DEFAULT_LURES, a.proxy, a.header, list(Diary(a.diary).read()) if a.diary else [], a.language, a.full, a.publish, decided)
    print(text)
    return 0


def cmd_score(a):
    from .score import score
    from .snare import Diary
    Path(a.diary).stat()
    r = score(Diary(a.diary).read())
    if a.json:
        print(json.dumps(r, indent=2))
        return 0
    print(f"{'bait':<34} {'answered':>8} {'networks':>8} {'used':>5}  typical wait")
    for b in r['baits']:
        wait = '' if b['wait'] is None else f"{b['wait']:.0f} s"
        print(f"{ascii(b['bait'])[1:-1][:34]:<34} {b['answered']:>8} {b['networks']:>8} {b['used']:>5}  {wait}")
    if r['unknown']:
        print(f"\n{r['unknown']} passwords came back that were given to everybody, or to nobody in this diary.")
    return 0


def cmd_hold(a):
    from .quarantine import Quarantine
    report = json.loads(Path(a.report).read_text(encoding='utf-8'))
    q = Quarantine(a.folder)
    allow = a.allow + listed(a.allow_file)
    if (a.approve or a.leave) and not a.by:
        raise ValueError('a decision of a person needs a name: add --by')
    if set(a.approve) & set(a.leave):
        raise ValueError('the same address cannot be approved and left alone')
    findings, judged = report['findings'], report.get('rules')
    for c in a.approve + a.leave:
        if not any(f['client'] == c for f in findings):
            raise ValueError(f'{c!a} is not in this report')
    chosen, left = q.plan([f for f in findings if f['client'] not in a.leave], allow, a.minutes, a.internal, a.approve)
    for c, why in left.items():
        print(f'  {c}: not held, {why}')
    for c, h in chosen.items():
        print(f"+ {c}: {h['reason']}")
    if not a.apply:
        print(f'{len(chosen)} would be held. Nothing was changed: add --apply.')
        return 0
    q.release(allow=allow)
    mine = {c: h for c, h in chosen.items() if c in a.approve}
    new = q.hold({c: h for c, h in chosen.items() if c not in mine}, a.at_once, a.at_most, findings, judged)
    if new is not None and mine:
        more = q.hold(mine, a.at_once, a.at_most, findings, judged, a.by, a.note)
        new = None if more is None else new + more
    q.note('left alone', {c: 'decided by a person' for c in a.leave}, findings, judged, a.by, a.note)
    q.note('not held', {c: why for c, why in left.items() if c in a.approve}, findings, judged, a.by, a.note)
    q.note('not held', {c: why for c, why in left.items() if c not in a.approve}, findings, judged)
    suspects = [f['client'] for f in findings if f['verdict'] == 'suspicious' and f['client'] not in a.approve + a.leave]
    q.note('not held', dict.fromkeys(suspects[:1000], 'only suspicious'), findings, judged)
    q.export(a.snare)
    if new is None:
        print('Nobody was added: a limit was passed. A bad rule, the wrong address in the log, or one attacker on many addresses?', file=sys.stderr)
        return 3
    print(f'{len(new)} new, {len(q.held())} held.')
    return 0


def cmd_release(a):
    from .quarantine import Quarantine
    q = Quarantine(a.folder)
    for c, why in q.release(a.addresses, a.everyone, a.allow + listed(a.allow_file), a.by, a.note).items():
        print(f'- {c}: {why}')
    q.export(a.snare)
    return 0


def cmd_held(a):
    from .quarantine import Quarantine
    q = Quarantine(a.folder)
    print(json.dumps(q.journal() if a.journal else q.held(), indent=1))
    return 0


def cmd_decisions(a):
    from .quarantine import Quarantine
    if not (Path(a.folder) / 'quarantine.db').exists():
        raise ValueError(f'nothing was decided in {a.folder}')
    q = Quarantine(a.folder)
    if a.check or a.expect:
        count, mark, wrong = q.check(a.expect)
        print(f'{count} decisions, last mark {mark}\n' + (f'BROKEN: {wrong}' if wrong else 'whole'))
        return int(bool(wrong))
    found = q.decisions(a.who)
    if a.json:
        print(json.dumps(found, indent=1))
        return 0
    for d in found:
        r = d['rules']
        print(f"#{d['n']} {d['at'][:19].replace('T', ' ')} UTC  {d['action'].upper()} {d['client']!a}" + (f"  {d['verdict']}" if d['verdict'] else '') + f"\n    why: {d['why']!a}\n    by: {d['by']!a}, account {d['account']!a}"
              + (f"\n    note: {d['note']!a}" if d['note'] else '') + (f"\n    rules: {r['version']} {r['mark']}" if r else '') + ''.join(f"\n    {e['signal']}: {e['detail']!a}" for e in d['evidence']))
    return 0


def cmd_snare(a):
    from . import snare
    if a.trace:
        print(json.dumps(snare.trace(snare.Diary(a.log), a.trace), indent=1))
    elif a.sigma:
        print(snare.sigma(snare.Scene(snare.load_key(a.key))), end='')
    else:
        snare.run(a.host, a.port, a.key, a.log, a.proxy)
    return 0


def cmd_edge(a):
    from .edge import SERVERS
    files = SERVERS[a.server](a.app, a.snare, a.folder)
    for name, text in files.items():
        if a.out:
            Path(a.out).mkdir(parents=True, exist_ok=True)
            (Path(a.out) / name).write_text(text, encoding='utf-8')
            print(Path(a.out) / name)
        else:
            print(f'##### {name}\n{text}')
    return 0


def cmd_rehearse(a):
    from .rehearse import rehearse
    result = rehearse(a.seed, a.save)
    for who, fate, ok in result:
        print(f"{'ok  ' if ok else 'FAIL'} {who:<20} should be {fate}")
    return int(not all(ok for *_, ok in result))


def cmd_inspect(a):
    from .inspect_host import inspect
    findings, seen, finished = inspect(a.root, a.seconds)
    for f in findings:
        print(f"[{f['level'].upper()}] {f['path']!a}: {f['why']}")
    print(f'{seen} entries, {len(findings)} findings' + ('' if finished else '. NOT FINISHED: raise --seconds'))
    return 1 if any(f['level'] == 'high' for f in findings) else 0 if finished else 2


def cmd_gateway(a):
    from .gateway import check
    hits = bad = 0
    for n, line in enumerate(lines_of(a.logs), 1):
        if line.strip():
            try:
                hit = check(line)
            except ValueError:
                bad += 1
                continue
            if hit:
                hits += 1
                print(json.dumps(dict(line=n, **hit), ensure_ascii=False))
    print(f'{hits} suspicious, {bad} unreadable', file=sys.stderr)
    return int(hits > 0)


def parser():
    p = argparse.ArgumentParser(prog='arapuca', description='Traps, hunting and quarantine for attackers, AI agents included.')
    p.add_argument('--version', action='version', version=f'arapuca {__version__}')
    sub = p.add_subparsers(dest='command', metavar='command', required=True)

    def add(name, run, text):
        c = sub.add_parser(name, help=text, description=text, formatter_class=argparse.ArgumentDefaultsHelpFormatter)
        c.set_defaults(run=run)
        return c

    def about_logs(c):
        c.add_argument('logs', nargs='+', help='log files; - reads standard input')
        c.add_argument('--lure', action='append', default=[], metavar='PATH', help='path that nobody legitimate asks for; replaces the built-in ones')
        c.add_argument('--proxy', action='append', default=[], metavar='CIDR', help='your CDN or balancer, allowed to name the visitor')
        c.add_argument('--header', default='x-forwarded-for', help='header in which it names the visitor')
        c.add_argument('--ignore', action='append', default=[], metavar='SIGNAL', help='weak signal that is noisy here; strong ones are never ignored')
        c.add_argument('--diary', metavar='FILE', help='diary of the snare: whoever used a bait password is hostile')
        c.add_argument('--feed', action='append', default=[], metavar='FILE', help='reported addresses or networks, one per line')

    def about_folder(c):
        c.add_argument('--folder', default='quarantine', help='where the state and the lists are kept')
        c.add_argument('--snare', default='127.0.0.1:8099', metavar='HOST:PORT', help='where Caddy and lighttpd send who is held')

    def about_person(c):
        c.add_argument('--by', default='', metavar='NAME', help='who decided')
        c.add_argument('--note', default='', help='why, in the words of that person')

    def about_allowed(c):
        c.add_argument('--allow', action='append', default=[], metavar='CIDR', help='never held')
        c.add_argument('--allow-file', metavar='FILE', help='the same, one per line')

    c = add('measure', cmd_measure, 'Measure false positives on your logs, before anything else. Prints counts only.')
    about_logs(c)
    c.add_argument('--most', type=float, default=.001, help='share of visitors a signal may touch')
    c = add('hunt', cmd_hunt, 'Find AI agents in web, WAF and balancer logs. Changes nothing.')
    about_logs(c)
    c.add_argument('--json', action='store_true', help='full report')
    c.add_argument('--all', action='store_true', help='show weak findings too')
    c = add('study', cmd_study, 'Write a report about one attacker, to learn from it. Changes nothing.')
    about_logs(c)
    c.add_argument('--who', metavar='ADDRESS', help='without it, lists who is worth studying')
    c.add_argument('--full', action='store_true', help='add every request')
    c.add_argument('--folder', metavar='FOLDER', help='quarantine folder: adds what was decided about this address')
    c.add_argument('--publish', action='store_true', help='hide addresses and bait accounts; read it before you post it')
    c.add_argument('--language', choices=['en', 'pt'], default='en')
    c = add('score', cmd_score, 'Show which bait works: who was given it and whether its password came back.')
    c.add_argument('--diary', default='snare.jsonl', help='what the snare recorded')
    c.add_argument('--json', action='store_true')
    c = add('hold', cmd_hold, 'Quarantine what a hunt found, for a limited time.')
    c.add_argument('report', help='output of hunt --json')
    about_folder(c)
    about_allowed(c)
    c.add_argument('--minutes', type=int, default=60, help='counted from the last request seen; at most one day')
    c.add_argument('--at-once', type=int, default=50, help='add nobody if there are more new ones than this')
    c.add_argument('--at-most', type=int, default=500, help='add nobody if the total would pass this')
    c.add_argument('--internal', action='store_true', help='accept internal addresses')
    c.add_argument('--approve', action='append', default=[], metavar='ADDRESS', help='a person decided to hold this one; needs --by')
    c.add_argument('--leave', action='append', default=[], metavar='ADDRESS', help='a person decided to leave this one alone; needs --by')
    about_person(c)
    c.add_argument('--apply', action='store_true', help='do it; without this, only show')
    c = add('release', cmd_release, 'Let go of the expired and of the addresses you name. Run it every minute.')
    c.add_argument('addresses', nargs='*')
    c.add_argument('--everyone', action='store_true')
    about_person(c)
    about_folder(c)
    about_allowed(c)
    c = add('held', cmd_held, 'Show who is held, or the journal.')
    about_folder(c)
    c.add_argument('--journal', action='store_true')
    c = add('decisions', cmd_decisions, 'Show every decision: the rules in force, the evidence, the action, why, and who took it.')
    c.add_argument('--folder', default='quarantine', help='where the state is kept')
    c.add_argument('--who', metavar='ADDRESS')
    c.add_argument('--json', action='store_true')
    c.add_argument('--check', action='store_true', help='look for entries that were changed or removed')
    c.add_argument('--expect', default='', metavar='MARK', help='a last mark that you kept somewhere else; it must still be here')
    c = add('snare', cmd_snare, 'Run the bait application.')
    c.add_argument('--host', default='127.0.0.1')
    c.add_argument('--port', type=int, default=8099)
    c.add_argument('--key', default='snare.key', help='created if missing; keep it, it is what makes old bait recognisable')
    c.add_argument('--log', default='snare.jsonl')
    c.add_argument('--proxy', action='append', default=[], metavar='CIDR', help='your web server, allowed to name the visitor')
    c.add_argument('--trace', metavar='ACCOUNT', help='who was given this bait account, and who used it')
    c.add_argument('--sigma', action='store_true', help='print a SIEM rule for your own bait accounts')
    c = add('edge', cmd_edge, 'Write the web server configuration that feeds the snare.')
    c.add_argument('server', choices=['nginx', 'apache', 'haproxy', 'caddy', 'lighttpd', 'traefik'])
    c.add_argument('--app', default='127.0.0.1:8080', metavar='HOST:PORT')
    c.add_argument('--snare', default='127.0.0.1:8099', metavar='HOST:PORT')
    c.add_argument('--folder', default='/etc/arapuca', help='where the quarantine lists are')
    c.add_argument('--out', help='folder to write to; without it, print')
    c = add('rehearse', cmd_rehearse, 'Invent a day of traffic, offline, and check every verdict.')
    c.add_argument('--seed', type=int, default=1)
    c.add_argument('--save', metavar='FILE', help='keep the invented log, to try it in your SIEM')
    c = add('inspect', cmd_inspect, 'Look for traces on this machine or on a mounted image. Changes nothing.')
    c.add_argument('--root', default='/')
    c.add_argument('--seconds', type=int, default=120)
    c = add('gateway', cmd_gateway, 'Find agents that use your language model gateway.')
    c.add_argument('logs', nargs='+', help='one JSON request per line; - reads standard input')
    return p


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        return a.run(a)
    except BrokenPipeError:
        sys.stderr.close()
        return 0
    except (OSError, ValueError, KeyError) as e:
        print(f'arapuca: {type(e).__name__}: {e}', file=sys.stderr)
        return 4
    except Exception as e:  # sqlite3.DatabaseError and the like: stop, touch nothing, say why
        if type(e).__module__ != 'sqlite3':
            raise
        print(f'arapuca: the quarantine database cannot be used ({e}). The current lists were left as they are.', file=sys.stderr)
        return 4
