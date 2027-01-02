![Arapuca](docs/img/banner.svg)

**English** · [Português](README.pt-BR.md)

An *arapuca* is a Brazilian bird trap made of stacked sticks. This one is for AI agents that break into systems.

It does three things: **hunts** them in the logs you already have, **baits** them with secrets that open nothing, and **quarantines** them for a limited time, without touching the people who were merely in the way.

```bash
git clone https://github.com/brunoaugusto1978/arapuca.git && cd arapuca
python3 -m arapuca rehearse                                   # watch it judge an invented day of traffic
python3 -m arapuca measure /var/log/nginx/access.log          # how noisy is it on YOUR logs?
python3 -m arapuca hunt /var/log/nginx/access.log             # who does not look like a person?
```

Python 3.9 or newer and nothing else. No dependencies, no account, no data sent anywhere.

## Why

An intrusion used to need a person at the keyboard. Today a language model can plan it, run it and learn from each refusal, with tools such as ARTEX, PentAGI, HexStrike and CyberStrikeAI. [CISA](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks) and the [FBI](https://www.ic3.gov/PSA/2026/PSA261205) have both published warnings.

The obvious answer is to block faster. But a fast blocker can be aimed: whoever learns what triggers it decides who gets blocked, your customers included. Arapuca was built around that second problem as much as the first.

## What makes it careful

Most tools add up points. Arapuca asks two questions about each piece of evidence:

1. **Is it a different kind of evidence?** A visitor is hostile when independent kinds agree, or when it does what nobody innocent does, such as sending one attack after another.
2. **Could a third party have caused it?** Any web page can make your customer's browser request `/.env`. So no browser goes to quarantine for asking for bait. It takes something no page can fake, such as using a password that exists only in the bait, or a script that asks for five hidden files.

The reasoning, and what it cannot do, is in [design](docs/design.md).

## Commands

| | |
|---|---|
| `measure` | Counts false positives on your logs and says whether you are ready to quarantine |
| `hunt` | Judges every visitor and joins the addresses that are one attacker |
| `study` | Writes a report about one attacker: what it wanted, in which order, with which technique, and who did the same |
| `decisions` | Shows every decision: the rules in force, the evidence, the action, why, and who took it |
| `score` | Shows which bait works: who was given it, and whether its password came back |
| `hold`, `release`, `held` | Quarantine with a time limit, an allowlist, a journal, and lists for nginx, Apache, HAProxy, Caddy, lighttpd, Traefik, nftables, Cloudflare and AWS WAF |
| `snare` | A fake company site, different in every installation, that records who reads its secrets and who uses them |
| `edge` | Writes the web server configuration that sends agents to the snare |
| `rehearse` | Twenty-four invented characters, from a loud agent to a tricked customer, and the fate each one deserves |
| `inspect` | Looks for traces on a machine or a disk image |
| `gateway` | Finds agents spending your language model budget |

## Read next

- [Guide](docs/guide.md): from the first log to quarantine, every option, exit codes, common problems
- [Playbook](docs/playbook.md): what to fix first, and what to do if they are already inside
- [Design](docs/design.md): how it decides, and its limits
- [Sources](docs/sources.md): official alerts, rules for your SIEM, further reading

## What has been tested

| | |
|---|---|
| Every verdict | On invented traffic, twenty different days |
| The generated configuration | On real nginx 1.31.9, Apache 2.4.72, HAProxy 3.5.0, Caddy 2.11.9, lighttpd 1.4.85 and Traefik 3.8.3 |
| The nftables list | Loaded, replaced and released on 1.0.9 |
| The tests themselves | 232 faults were planted in the code, one at a time: all were noticed |
| **Traffic from a real intrusion** | **No** |
| **The false positives of your site** | **Only you can: `measure`** |
| **The systemd units in `deploy/`** | **Syntax only** |

## Rules

For systems that are yours, or that you are authorised to protect. It never strikes back: the machine on the other side may belong to another victim. Finding one of these tools does not tell you who is using it, and many people use them legitimately.

[Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Conduct](CODE_OF_CONDUCT.md) · [Changes](CHANGELOG.md) · [MIT licence](LICENSE) · [Notice](NOTICE)
