"""Groups events by visitor, weighs the evidence and joins visitors that are one attacker."""
import ipaddress
import json
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote_plus

from . import __version__, rules
from .events import LogReader, near, tidy
from .signals import DEFAULT_LURES, DETECTORS, FETCHER, Visitor, callbacks, is_script, must_send_origin, product

ORDER = ('clear', 'watch', 'suspicious', 'hostile')


def weigh(evidence, trusted=False):
    """Independent kinds of evidence decide, not a sum of points. `trusted`: forgeable evidence cannot decide alone."""
    kinds = {e.kind for e in evidence}
    strong = any(e.strong for e in evidence)
    if any(e.decisive and not (trusted and e.forgeable) for e in evidence) or (strong and len(kinds) >= 2) or len(kinds) >= 3:
        return 'hostile'
    if strong or len(kinds) == 2 or any(e.notable or not e.forgeable for e in evidence):
        return 'suspicious'
    return 'watch' if evidence else 'clear'


def why_not_hold(verdict, evidence, visitor):
    """Reason to leave the decision to a person, or '' when a machine may act."""
    if verdict != 'hostile':
        return 'not hostile'
    if visitor.shared:
        return 'several people seem to share this address'
    if all(e.forgeable for e in evidence) and all(is_script(a) for a in visitor.agents):
        return 'only its habits give this script away, and a badly written one can look the same'
    if all(e.forgeable for e in evidence):
        return 'a web page could have made an innocent browser do all of this'
    if visitor.has_person:
        return 'somebody also browses normally from this address'
    if weigh(evidence, trusted=True) != 'hostile':
        return 'a web page could have made an innocent browser do part of this'
    return ''


def origin_is_reliable(visitors):
    """Do real browsers reach this log with Sec-Fetch-Site? Plain HTTP or a proxy may remove it for everybody."""
    claims = [any(e.origin for e in events) for events in visitors.values() if any(e.origin is not None and must_send_origin(e.agent) for e in events)]
    return len(claims) >= 20 and sum(claims) >= .9 * len(claims)


def installed_products(visitors, lures):
    """Products this site answers for: whoever asks for them may be a customer. Lures do not count, because the snare answers them."""
    answered = {e.path for events in visitors.values() for e in events if 200 <= e.status < 300}
    return {product(p) for p in answered if tidy(p) not in lures} - {None}


def network(address):
    try:
        a = ipaddress.ip_address(address)
        return ipaddress.ip_network((a, 24 if a.version == 4 else 48), strict=False)
    except ValueError:
        return address


def handoffs(visitors):
    """One address stops and another goes on at once: same browser names, same kind of refusals, no target repeated."""
    runs = []
    for client, events in visitors.items():
        targets, agents = {tidy(e.path) for e in events if e.refused}, {e.agent for e in events}
        if len(targets) >= 20 and sum(e.refused for e in events) >= .9 * len(events) and not any(FETCHER.search(a) for a in agents):
            times = [e.when for e in events]
            runs.append((min(times), max(times), client, targets, agents))
    runs.sort(key=lambda r: r[0])
    ends = sorted(runs, key=lambda r: r[1])
    clock = [r[1] for r in ends]
    chain = {}  # address: everybody in the same chain
    for start, _, client, targets, agents in runs:
        for _, _, other, before, names in ends[bisect_left(clock, start - 10):bisect_right(clock, start + 2)][:50]:
            if other != client and len(targets & before) <= .02 * len(targets) and len(agents & names) >= .5 * len(agents | names):
                a, b = sorted((chain.setdefault(client, {client}), chain.setdefault(other, {other})), key=len)
                if a is not b:
                    b |= a
                    chain.update(dict.fromkeys(a, b))
    return list({id(c): c for c in chain.values()}.values())


def split_lists(visitors, lures):
    """Neighbours that start together and divide one list of hidden files. Shown only: the same company may rent its addresses to others."""
    runs = defaultdict(list)
    for client, events in visitors.items():
        asked = [tidy(e.path) for e in events]
        if sum(e.refused or p in lures for e, p in zip(events, asked)) >= .8 * len(events):
            try:
                net = ipaddress.ip_network((client, 48 if ':' in client else 16), strict=False)
            except ValueError:
                continue
            runs[net].append((min(e.when for e in events), client, asked))
    for found in runs.values():
        found.sort(key=lambda r: r[0])
        groups = [[found[0]]]
        for before, now in zip(found, found[1:]):
            if now[0] - before[0] > 10:
                groups.append([])
            groups[-1].append(now)
        for g in groups:
            asked = [p for _, _, paths in g for p in paths]
            if len(g) >= 3 and len(asked) >= 10 and len(set(asked)) >= .8 * len(asked) and len(set(asked) & lures) >= 3:
                yield {client for _, client, _ in g}


def same_tool(visitors, clients, lures=frozenset()):
    """Suspects that tried almost the same list, answered or not. One tool, perhaps in the hands of several people."""
    lists = defaultdict(set)
    for c in clients:
        targets = frozenset(p for p, refused in ((tidy(e.path), e.refused) for e in visitors[c]) if refused or p in lures)
        if len(targets) >= 5:
            lists[targets].add(c)
    groups = []  # [paths of the first list, paths that all share, addresses]
    for targets, c in sorted(lists.items(), key=lambda x: (-len(x[1]), -len(x[0]), sorted(x[0]))):
        near_one = next((g for g in groups[:300] if len(targets) >= 8 and min(len(g[0]), len(targets)) >= .8 * max(len(g[0]), len(targets)) and len(g[0] & targets) >= .8 * len(g[0] | targets)), None)
        if near_one:
            near_one[1] &= targets
            near_one[2] |= c
        else:
            groups.append([targets, set(targets), set(c)])
    return [dict(targets=len(shared), exact=len(shared) == len(first), example=sorted(shared)[:4], addresses=sorted(c)) for first, shared, c in sorted(groups, key=lambda g: (-len(g[2]), sorted(g[0]))) if len(c) >= 2]


def neighbours(visitors):
    """IPv6 gives one customer a whole /64, and a program can use a new address of it for every request."""
    nets = defaultdict(list)
    for client in visitors:
        if ':' in client:
            try:
                nets[str(ipaddress.ip_network((client, 64), strict=False))].append(client)
            except ValueError:
                continue
    return {n: c for n, c in nets.items() if len(c) >= 2}


def errands(diary):
    """One address takes the bait and another uses it. Only when a single network was given that account: older bait was the same for all."""
    given, used = defaultdict(set), defaultdict(set)
    for e in diary:
        for role, where in (('given', given), ('used', used)):
            if isinstance(e.get(role), str) and isinstance(e.get('client'), str):
                where[e[role]].add(e['client'])
    for account, users in used.items():
        if len({near(c) for c in given[account]}) == 1 and users - given[account]:
            yield given[account] | users


def campaigns(visitors, diary=(), lures=frozenset()):
    """Addresses that are one attacker: the same session travels, one TLS handshake splits a target list, or one address takes over from another."""
    sessions, handshakes = defaultdict(set), defaultdict(set)
    for client, events in visitors.items():
        for e in events:
            if e.session:
                sessions[e.session].add(client)
        if events[0].tls and all(e.refused for e in events):
            handshakes[events[0].tls].add(client)
    found = [('one session on many networks', c) for c in sessions.values() if len(c) >= 4 and len({network(x) for x in c}) >= 3]
    found += [('one address stopped and the next went on at once, targets never repeated', c) for c in handoffs(visitors)]
    found += [('a bait password given to one address was used by another', c) for c in errands(diary)]
    called = defaultdict(set)
    for client, events in visitors.items():
        texts = [(e, unquote_plus(unquote_plus(f'{e.path}?{e.query}'))) for e in events if '.' in e.query or '.' in e.path or '://' in e.agent or 'jndi' in e.agent.lower()]
        for address in callbacks(events, texts):
            called[address].add(client)
    found += [('asked the server to call the same address of an attacker', c) for c in called.values() if len(c) >= 2]
    found += [('neighbours started together and divided one list', c) for c in split_lists(visitors, lures)]
    for clients in handshakes.values():
        asked = [e.path for c in clients for e in visitors[c]]
        if len({network(c) for c in clients}) >= 10 and len(set(asked)) >= .8 * len(asked):
            found.append(('one TLS handshake, everything refused, targets never repeated', clients))
    merged = []
    for reason, clients in found:
        reasons, clients = {reason}, set(clients)
        for group in [g for g in merged if g[1] & clients]:
            merged.remove(group)
            reasons |= group[0]
            clients |= group[1]
        merged.append((reasons, clients))
    return [dict(reasons=sorted(r), networks=len({network(x) for x in c}), addresses=sorted(c)) for r, c in sorted(merged, key=lambda g: -len(g[1]))]


def listed_visitors(visitors, entries):
    """Visitors in a feed of addresses and networks. Entries that are neither are skipped."""
    entries = set(entries)
    nets = []
    for entry in entries:
        if '/' in entry:
            try:
                nets.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                continue

    def inside(client):
        try:
            return any(ipaddress.ip_address(client) in n for n in nets)
        except ValueError:
            return False
    return {c for c in visitors if c in entries or (nets and inside(c))}


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec='seconds')


def hunt(lines, lures=DEFAULT_LURES, proxies=(), header='x-forwarded-for', ignore=(), reported=(), diary=()):
    """Read-only. Returns a report that can be saved as JSON."""
    reader = LogReader(proxies, header)
    visitors = defaultdict(list)
    fields = defaultdict(int)
    for e in reader(lines):
        visitors[e.client].append(e)
        for name, seen in (('status', e.status), ('tls', e.tls), ('session', e.session), ('origin', e.origin is not None)):
            fields[name] += bool(seen)
    uses = defaultdict(list)
    diary = list(diary)
    for u in diary:
        if u.get('used') and isinstance(u.get('client'), str) and isinstance(u.get('when'), (int, float)):
            uses[u['client']].append(u)
    for client, used in uses.items():  # the web log may be older, or may not show who reached the snare
        for e in LogReader()(json.dumps(u) for u in used):
            if not any(abs(x.when - e.when) <= 5 and x.path == e.path for x in visitors[client]):
                visitors[client].append(e)
        if not visitors[client]:
            del visitors[client]
    lures, reliable = {tidy(x) for x in lures}, origin_is_reliable(visitors)
    installed = installed_products(visitors, lures)
    reported, ignore = listed_visitors(visitors, reported), frozenset(ignore)
    findings, networks = [], []

    def examine(client, events, used):
        v = Visitor(client, events, lures, reliable, reported, installed, used)
        return v, [e for e in (d(v) for d in DETECTORS) if e and (e.strong or e.signal not in ignore)]
    for client, events in visitors.items():
        v, evidence = examine(client, events, uses.get(client, ()))
        if not evidence:
            continue
        verdict = weigh(evidence)
        reason = why_not_hold(verdict, evidence, v)
        findings.append(dict(client=client, verdict=verdict, hold=not reason, needs_person=reason, requests=len(events),
                             first=iso(v.events[0].when), last=iso(v.events[-1].when), evidence=[vars(e) for e in evidence]))
    findings.sort(key=lambda f: (-ORDER.index(f['verdict']), -len(f['evidence'])))
    alone = {f['client']: ORDER.index(f['verdict']) for f in findings}
    for net, clients in neighbours(visitors).items():  # shown when together they did more than any of them, never held
        v, evidence = examine(net, [e for c in clients for e in visitors[c]], [u for c in clients for u in uses.get(c, ())])
        verdict = weigh(evidence)
        if ORDER.index(verdict) > max(1, *(alone.get(c, 0) for c in clients)):
            networks.append(dict(network=net, verdict=verdict, addresses=sorted(clients), requests=len(v.events), shared=v.shared or v.has_person,
                                 first=iso(v.events[0].when), last=iso(v.events[-1].when), evidence=[vars(e) for e in evidence]))
    networks.sort(key=lambda n: (-ORDER.index(n['verdict']), -len(n['addresses'])))
    total = reader.lines - reader.unreadable
    judged = dict(version=__version__, mark=rules(), ignored=sorted(ignore), lures='built-in' if lures == {tidy(x) for x in DEFAULT_LURES} else sorted(lures))
    report = dict(schema=1, rules=judged, lines=reader.lines, unreadable=reader.unreadable, visitors=len(visitors),
                  fields={k: round(fields[k] / max(1, total), 3) for k in ('status', 'tls', 'session', 'origin')},
                  warnings=[], findings=findings, networks=networks, campaigns=campaigns(visitors, diary, lures),
                  same_tool=same_tool(visitors, [f['client'] for f in findings if f['verdict'] in ('suspicious', 'hostile')], lures))
    inside = sum(len(ev) for c, ev in visitors.items() if not is_public(c))
    if total and inside > .9 * total:
        report['warnings'].append('Almost every request comes from an internal address. The log probably records your proxy, not the visitor: see --proxy.')
    if reader.unreadable > .05 * reader.lines:
        report['warnings'].append(f'{reader.unreadable} of {reader.lines} lines could not be read. Check the log format.')
    return report


def is_public(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def measure(report, most=.001):
    """Is this site ready for automatic quarantine? Counts only: nothing here identifies a visitor."""
    total = max(1, report['visitors'])
    count = defaultdict(int)
    for f in report['findings']:
        for e in f['evidence']:
            count[(e['signal'], e['strong'])] += 1
    verdicts = {v: sum(f['verdict'] == v for f in report['findings']) for v in ORDER[1:]}
    holds = sum(f['hold'] for f in report['findings'])
    stop = list(report['warnings'])
    if report['visitors'] < 1000:
        stop.append('Fewer than 1000 visitors: too few to judge.')
    if verdicts['hostile'] > most * total:
        stop.append(f"{verdicts['hostile']} visitors look hostile: review them by hand.")
    if holds:
        stop.append(f'{holds} would be held: confirm each one.')
    blind = dict(status='refused_sweep, foreign_software, guessed_names and checks_its_work', tls='one_handshake_many_names and half of the campaigns',
                 session='campaigns that share a session', origin='borrowed_browser')
    return dict(ready=not stop, reasons=stop, visitors=report['visitors'], verdicts=verdicts, would_hold=holds,
                signals={s: dict(visitors=n, share=round(n / total, 5)) for (s, _), n in sorted(count.items(), key=lambda x: -x[1])},
                noisy=sorted(s for (s, strong), n in count.items() if not strong and n >= 5 and n > most * total),
                cannot_see=[f'{k} is missing: no {v}' for k, v in blind.items() if not report['fields'][k]])
