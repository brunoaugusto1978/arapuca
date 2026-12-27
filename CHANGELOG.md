# Changes

## 1.0.2 (2026-12-27)

Learned from about eighteen hours in the log of a real static site.

- New signal `foreign_software`: one address asks for several things of products that this site does not have, such as WordPress or PHP on a static site. By itself it makes a visitor suspicious, never hostile. Silent about any product that the site answers for.
- More lures: `/.git/HEAD` and the usual copies of `/.env`. Generate your `edge` configuration again to use them.
- The snare answers `/.aws/credentials`. `edge` already sent visitors there, and they found nothing.
- `rehearse` has an eleventh character, the treasure hunter.

## 1.0.1 (2026-12-26)

- An address where somebody also browses normally is no longer held automatically: a home or a small office may share it with one bad script. Seen in the first log of a real site.
- `needs_person` gives the right reason when the visitor is a script.
- `rehearse` has a tenth character, the home.
- The licence file has its last line, and the introduction was rewritten.
- `deploy/try_edge.py` works without root on nginx and Apache as Linux distributions package them.

## 1.0.0 (2026-12-26)

First version: `measure`, `hunt`, `hold`, `release`, `held`, `snare`, `edge`, `rehearse`, `inspect` and `gateway`.
