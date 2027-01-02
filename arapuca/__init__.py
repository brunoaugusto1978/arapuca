"""Arapuca: traps, hunting and quarantine for AI attack agents."""
__version__ = "1.3.1"


def rules(folder=None):
    """A mark of the rules that judge. Two reports with the same mark were judged alike, whatever the version says."""
    import hashlib
    from pathlib import Path
    folder, mark = Path(folder or __file__).resolve(), hashlib.sha256()
    for name in ('events.py', 'hunt.py', 'signals.py', 'signatures.json'):
        mark.update(name.encode() + b'\n' + ((folder if folder.is_dir() else folder.parent) / name).read_bytes().replace(b'\r\n', b'\n'))
    return mark.hexdigest()[:12]
