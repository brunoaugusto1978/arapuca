"""Which bait works: how often each file was answered, to how many networks, and whether its password came back."""
import statistics
from collections import defaultdict

from .events import near


def score(diary):
    """One row per bait. A password counts for the file that gave it last, and only when a single network was given it: older bait was the same for all."""
    entries = sorted((e for e in diary if isinstance(e.get('when'), (int, float)) and isinstance(e.get('client'), str)), key=lambda e: e['when'])
    rows, given = defaultdict(lambda: dict(answered=0, networks=set(), used=0, waits=[])), defaultdict(list)
    unknown, seen = 0, set()
    for e in entries:
        if isinstance(e.get('bait'), str):
            row = rows['/' + e['bait'].lstrip('/')]
            row['answered'] += 1
            row['networks'].add(near(e['client']))
            if isinstance(e.get('given'), str):
                given[e['given']].append((e['when'], '/' + e['bait'].lstrip('/'), near(e['client'])))
        account = e.get('used')
        if isinstance(account, str) and account not in seen:
            seen.add(account)
            if len({net for _, _, net in given[account]}) == 1:
                when, bait, _ = given[account][-1]
                rows[bait]['used'] += 1
                rows[bait]['waits'].append(e['when'] - when)
            else:
                unknown += 1
    table = [dict(bait=b, answered=r['answered'], networks=len(r['networks']), used=r['used'], wait=statistics.median(r['waits']) if r['waits'] else None) for b, r in rows.items()]
    return dict(baits=sorted(table, key=lambda r: (-r['used'], -r['networks'], r['bait'])), unknown=unknown)
