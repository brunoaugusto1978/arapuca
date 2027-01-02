# Guide

[Português](guia.pt-BR.md)

Work in this order. Each stage is useful by itself, and quarantine is the last one.

**Measure → hunt for some weeks → set the bait → quarantine.**

To type `arapuca` instead of `python3 -m arapuca`: `pip install .`

## The log

Read as they are: nginx, Apache and lighttpd text logs, Caddy, Traefik, AWS balancer and AWS WAF. Any other product works if it writes one JSON object per line with `when`, `client`, `method`, `target`, `status` and `agent`.

Three extra fields open its eyes. The configuration written by `edge` records the first two:

| Field | What it reveals |
|---|---|
| `sec_fetch_site` | A script dressed as Chrome. Real browsers always send this header over HTTPS |
| `session`: a short piece of the cookie, never all of it | One attacker using many addresses |
| `ja4` or `tls` | The same, and one program using many names |

**Behind a CDN or balancer** the log may show its address instead of the visitor's. Say who is allowed to name the visitor:

```bash
python3 -m arapuca hunt waf.jsonl --proxy 198.51.100.0/24 --header true-client-ip
```

## measure

```bash
python3 -m arapuca measure access.log
```

Prints counts, never a visitor, so you can show it to anybody. `ready` is the verdict and `reasons` explains it. `noisy` lists weak signals that fire too often on your site: pass them to `--ignore`. `cannot_see` lists what your log is missing.

## hunt

```bash
python3 -m arapuca hunt access.log --json > report.json
```

| Signal | Kind | Strong | No page can cause it |
|---|---|---|---|
| `declared_tool`: says its own name | identity | yes | yes |
| `borrowed_browser`: a browser without its headers | identity | | yes |
| `borrowed_crawler`: says it is Google or an AI service, and also something else | identity | | |
| `one_handshake_many_names`: one TLS fingerprint, three programs | identity | | yes |
| `lure_touched`: asked for bait | lure | yes | only from a script |
| `collects_lures`: five different lures in ten minutes | lure | **decides alone** | only if a script asked for all five |
| `bait_used`: used a password or token from the snare. Needs `--diary` | bait | **decides alone** | a token, a script, or the snare's own form |
| `impossible_value`: made-up values agents repeat | probe | yes | only from a script |
| `thinking_rhythm`: uneven bursts, even pauses | tempo | | |
| `refused_sweep`: many paths, mostly refused | sweep | | |
| `foreign_software`: things of products this site does not have | sweep | | |
| `guessed_names`: eight folder names such as `/old` or `/backup`, however slowly | sweep | | |
| `reads_the_manual`, `checks_its_work` | sequence | | |
| `attack_payload`: SQL, scripts, commands, templates or foreign files in the address. Five requests with three different texts decide | payload | many | a script |
| `callback_address`: asks the server to call an address that reports to an attacker | payload | | |
| `quote_test`: one value ending in a quote, then two, then another sign | payload | | |
| `races`: fifteen identical orders in one second | race | | |
| `failed_logins`: twenty refused passwords in ten minutes | guessing | | |
| `counts_through_numbers`: a hundred orders, users or invoices in ten minutes, one number each | counting | | |
| `unsigned_token` | payload | | |
| `toolbox`: three tools in an hour | tools | | |
| `reported_address`: in a list given with `--feed` | reputation | | |

**Hostile** means one strong signal plus another kind, or three kinds. A bait password in use, many payloads or a list of lures is enough by itself. `hold` says whether a machine may act alone, and `needs_person` says why not.

`foreign_software` alone is enough for **suspicious**: five paths, or three products, in ten minutes; twenty paths if a browser also loads styles or pictures, except hidden files such as `/.git`, to which nobody has an old link. Most visitors it finds are ordinary scanners, not AI agents. It says nothing about a product your site answers for.

`attack_payload`, `failed_logins` and `counts_through_numbers` are enough for **suspicious**, whoever is behind them: a person, a robot or a model. If a server of yours calls your site with what its users type, put it in `allow.txt`. A log has no form bodies, so an attack sent inside a form is only seen by a WAF or by the application.

`guessed_names` is also enough for **suspicious**, with no time limit, because patient scanners try one name every few minutes.

`hunt` also shows addresses that belong together. No group puts anybody in quarantine:

- `network 2001:db8::/64`: IPv6 gives one customer a whole network, and a program can use a new address for every request. Shown when the addresses together did more than any of them alone. Somebody else may live there, so the decision is yours.
- `[CAMPAIGN]`: probably one attacker. The same session on many networks, one TLS handshake that splits a target list, or one address that stops while another goes on at once with the same browser names and new targets.
- `[CAMPAIGN]` also joins visitors that ask the server to call the same address of an attacker.
- `[CAMPAIGN]` also joins neighbours that start together and divide one list of hidden files.
- `[SAME TOOL]`: suspects that tried the same paths, or a list of eight or more that is at least 80% the same. Lures count even when the snare answers them. They run the same program, perhaps without knowing each other.

Built-in lures are `/.env` and its usual copies (`.bak`, `.dev`, `.local`, `.old`, `.production`, `.save`), `/.git/config`, `/.git/HEAD` and `/.aws/credentials`. `--lure` replaces them.

## study

```bash
python3 -m arapuca study access.log --diary snare.jsonl                       # who is worth studying
python3 -m arapuca study access.log --diary snare.jsonl --who 203.0.113.7     # the report
```

A report in Markdown: the aim, a timeline, what it did with the bait, whether it looks like a robot, the MITRE ATT&CK techniques, what the defence did in the words of MITRE Engage, and who did the same. Times are in UTC. `--full` adds every request, and `--language pt` writes it in Portuguese. Several logs can be given: a request that went through two servers counts once.

`--publish` hides addresses and bait accounts. It does not know what else is private in your paths, so read the report before you post it.

## score

```bash
python3 -m arapuca score --diary snare.jsonl
```

One line per bait: how often it was answered, to how many networks, and how many of its passwords came back, with the typical wait. A password counts for the file that gave it last.

## snare

```bash
python3 -m arapuca snare --proxy 127.0.0.1/32          # behind your web server
python3 -m arapuca snare --trace <account>             # who was given it, who used it
python3 -m arapuca snare --sigma > bait.yml            # rule for your SIEM
```

```bash
python3 -m arapuca hunt access.log --diary snare.jsonl --json > report.json
```

With `--diary`, whoever sent a bait password or token, to any page and in any field, is hostile and may be held, unless other people share the address. Put in `allow.txt` whoever tests the bait for you.

Run it on a machine with no route to production. The first start creates `snare.key`, and the whole site is derived from it: keep it private and keep it safe. Every small network is given its own secrets, and they change weekly. Each secret carries the mark of who took it, so it is recognised for as long as you keep `snare.key`. When a password given to one address is used by another, `hunt --diary` shows both as `[CAMPAIGN]`. Secrets given by versions before 1.0.7 were the same for everybody and are recognised for twelve weeks.

The diary records names of fields, never their values, because the visitor may be a real person.

## edge

```bash
python3 -m arapuca release --folder /etc/arapuca       # creates the empty lists
python3 -m arapuca edge nginx --app 127.0.0.1:8080 --snare 127.0.0.1:8099 --out /etc/arapuca
```

Also `apache`, `haproxy`, `caddy`, `lighttpd` and `traefik`. Each file says where to include it. **Check first that `/.env` and its copies, `/.git`, `/.aws/credentials` and `/backup` are not real paths of yours.** To try it on your own binary without root:

```bash
python3 deploy/try_edge.py nginx /usr/sbin/nginx
```

The bait says that its secrets work in `/api/v1`. These files send only the lures to the snare, so that path stays with your application, which refuses the false token. If your application has no `/api/v1`, send it to the snare too, and whoever tries the token is caught there.

## hold and release

```bash
python3 -m arapuca hold report.json --folder /etc/arapuca --allow-file allow.txt            # only shows
python3 -m arapuca hold report.json --folder /etc/arapuca --allow-file allow.txt --apply
python3 -m arapuca release 203.0.113.7 --folder /etc/arapuca
python3 -m arapuca held --journal --folder /etc/arapuca
```

In `allow.txt`, one per line: your offices, partners, monitoring, authorised testers, and the scanner that opens the links in your e-mail.

Time runs from the last request seen, so an old log holds nobody. **Lists do not shrink by themselves**, except in nftables: run `release` every minute, for example with the units in [`deploy/`](../deploy). Arapuca never reloads your server and never calls an API.

| List | For |
|---|---|
| `held.map` | nginx, Apache |
| `held.txt` | HAProxy, anything else |
| `held.caddy`, `held.lighttpd`, `held.traefik.yml` | Caddy, lighttpd, Traefik |
| `held.nft` | Firewall, only if visitors connect to it directly |
| `held.cloudflare.json`, `held.aws-ipv4.json`, `held.aws-ipv6.json` | Cloudflare, AWS WAF |

### Who decided what, and why

```bash
python3 -m arapuca hold report.json --folder /etc/arapuca --apply --approve 203.0.113.7 --by "Ana" --note "confirmed with the customer"
python3 -m arapuca hold report.json --folder /etc/arapuca --apply --leave 203.0.113.9 --by "Ana" --note "our own test"
python3 -m arapuca decisions --folder /etc/arapuca
python3 -m arapuca decisions --folder /etc/arapuca --who 203.0.113.7 --json
python3 -m arapuca decisions --folder /etc/arapuca --check
```

`hold --apply` and `release` write down every decision: the rules in force, the evidence, the action, why, who took it and the account of the machine. **Not holding is written too.** The same decision about the same evidence is written once.

`--approve` holds somebody that a machine may not hold alone. Your `--allow` list, the internal addresses and the limits still apply. `--leave` is for that run only: to leave an address alone always, put it in `allow.txt`.

The rules are named by the version and by a mark of the files that judge. If somebody edits a rule, the mark changes and the version does not.

What the record does not prove:

- `--by` is what was typed. The account of the machine is beside it for that reason.
- `--check` notices an entry changed or removed in the middle. Whoever can write to the folder can cut the end or rebuild everything. Keep the last mark somewhere else, for example in your SIEM, and pass it later in `--expect`.

## inspect and gateway

```bash
sudo python3 -m arapuca inspect --seconds 600
python3 -m arapuca inspect --root /mnt/image
python3 -m arapuca gateway requests.jsonl
```

## Exit codes

| | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| `measure` | ready | not ready | | | error |
| `hunt` | nobody hostile | hostile visitor or campaign | most lines unreadable | | error |
| `hold` | done | | | limit passed, nobody added | error, lists untouched |
| `decisions --check` | whole | changed or removed | | | error |
| `inspect` | nothing found | something serious | **did not finish** | | error |
| `rehearse`, `gateway` | as expected, nothing | wrong verdict, something found | | | error |

A mistake in the command itself also returns 2.

## Common problems

| You see | Do this |
|---|---|
| "Almost every request comes from an internal address" | Use `--proxy`, or make the server log the real address |
| "lines could not be read" | Compare your format with the section on logs |
| Hostile, but "needs a person" | Read the reason: usually the visitor may be a victim |
| "seen too long ago" | The log is old. Hunt on recent lines |
| "a limit was passed" | A bad rule, the wrong address in the log, or a campaign. Look at the report before raising it |
| "the quarantine database cannot be used" | The lists in use were not touched. Put `quarantine.db` aside and start again |
| Somebody was held by mistake | `release` the address, then add it to `allow.txt` |
