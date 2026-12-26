"""Looks for what these agents leave on a machine, or on a mounted disk image. Changes nothing.

The names come from public incident reports (see docs/sources.md). An empty result is not a clean bill of
health: it only says that these particular traces are not there.
"""
import os
import re
import time
from collections import deque

KERNEL = {'proc', 'sys', 'dev'}
BULKY = {'node_modules', '.git', '__pycache__'}
NAMES = [
    ('high', 'agent program', r'^artex-(?:exec-wrap|runner|egress-proxy|mcp-server)$'),
    ('high', 'script named after a task counter', r'^zz\d{4,5}\w*\.(?:php|aspx?|jspx?|vbs|ps1|exe|dll|lnk)$'),
    ('medium', 'script named after a task counter', r'^i\d{3,5}\.(?:php|aspx?|jspx?|ashx)$'),
    ('medium', 'name mentions the framework', r'(?:^|[^a-z])(?:artex|artx)(?:[^a-z]|$)'),
]
NAMES = [(level, why, re.compile(rx, re.I)) for level, why, rx in NAMES]
MARKS = re.compile(rb'ARTX_PERSIST_OK|ARTEX_WRITE_PROBE|### ARTX-AGENT|X-ARTX-KEY', re.I)
READABLE = re.compile(r'\.(?:php|aspx?|ashx|jspx?|sh|py|ps1|vbs|service|timer|conf)$|^(?:crontab|authorized_keys)$', re.I)


def inspect(root='/', seconds=120, clock=time.monotonic):
    """(findings, entries seen, finished). Big folders of little interest wait until the end, but are never skipped."""
    root, deadline = os.path.abspath(root), clock() + seconds
    queue, seen, findings = deque([root]), 0, []
    while queue:
        if clock() > deadline:
            return findings, seen, False
        folder = queue.popleft()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for e in entries:
            seen += 1
            shown = '/' + os.path.relpath(e.path, root).replace(os.sep, '/')
            hit = next(((level, why) for level, why, rx in NAMES if rx.search(e.name)), None)
            try:
                if e.is_dir(follow_symlinks=False):
                    if e.name in KERNEL and (folder == root or os.path.ismount(e.path)):
                        continue
                    queue.append(e.path) if e.name in BULKY else queue.appendleft(e.path)
                elif not hit and READABLE.search(e.name) and e.is_file(follow_symlinks=False) and e.stat().st_size <= 1 << 20:
                    with open(e.path, 'rb') as f:
                        mark = MARKS.search(f.read())
                    hit = ('high', f'contains {mark[0].decode()}') if mark else None
            except OSError:
                pass
            if hit:
                findings.append(dict(level=hit[0], path=shown, why=hit[1]))
    return findings, seen, True
