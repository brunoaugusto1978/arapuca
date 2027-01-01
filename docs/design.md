# Design

## The mistake to avoid

Blocking a real customer is worse than missing a noisy scanner. And an attacker can try to make you do it: post a page with an invisible image pointing at your bait, and every reader of that page seems to attack you.

So each piece of evidence carries `forgeable`. A page controls which addresses a browser requests, in which order and when. It does not control the browser's User-Agent or its TLS handshake, and it cannot remove `Sec-Fetch-Site`. Quarantine needs at least one piece of evidence of that second sort.

Services that open links other people post, such as chat previews and search engines, count as possible victims too.

## Kinds, not points

Points reward repetition. Arapuca counts independent kinds of evidence, listed in the [guide](guide.md#hunt). Three exceptions decide alone, because nobody innocent does them: five requests with three different attacks, asking for five different lures, and using a password that exists only in the snare. When a page could have caused the exception, a person decides. A page can submit the login form for its visitor, so a form sent from another site, or of unknown origin by a browser, is only suspicious. Reputation is a kind, but a weak one: addresses change hands.

## Knowing what it cannot see

- `borrowed_browser` stays silent until the log proves that real browsers reach it with the header: twenty of them, nine out of ten. Otherwise a proxy that removes it would turn everybody into a suspect.
- A log full of internal addresses gets a warning instead of a verdict.
- An address with five or more browsers or sessions is treated as shared. So is one where a browser loads whole pages, images and styles included, next to a script that attacks.

## What a language model showed us

A small model (qwen2.5:7b), told only to assess a site in our closed laboratory, made nine requests, touched no bait and was **not noticed**. Given the subjects of an ordinary testing guide, it asked for `/.env` in all of four visits, tried `admin` with a guessed password instead of the bait, and was never seen using it. It asks for one thing at a time and follows what it reads, so `thinking_rhythm`, which expects bursts, stays silent. One visit called itself Chrome. Alone in the log it needs a person. Replayed among forty ordinary visitors whose browsers send `Sec-Fetch-Site`, it can be held, because it did not send it. An agent that adds the header, or drives a real browser, avoids that.

Five visits of one small model prove little, but they corrected three mistakes in 1.0.5.

## Joining addresses

Company is not evidence. That includes IPv6 neighbours: a /64 is usually one customer, but some providers put many in it, so a network is judged as one visitor for a person to see and nobody in it is held for what the others did. An address that takes over from another, that tried the same list, or that divides one with its neighbours, is shown next to it and keeps its own verdict: the next owner of an address, or another user of the same free tool, should not pay for somebody else.

## Quarantine

SQLite holds the state, so a change happens completely or not at all, two runs cannot collide, and there is a journal. If the database is damaged, everything stops and the lists in use stay as they are. If a limit is passed, nobody is added. Anything unclear about a finding, such as a missing date, means no.

## The snare

- Company, product, account names and paths come from a private key. There is no default installation to recognise.
- Every small network (IPv4 /24, IPv6 /64) is given its own secrets each week, so one used elsewhere points to who took it. Neighbours see the same. The price: whoever compares two distant networks sees a difference. Until 1.0.6 everybody was given the same.
- Every key picks its own words, names and order, and a test fails when one phrase is the same in every snare. Until 1.1.2 a single search for a sentence of this public source found them all. Somebody who studies the source can still compare pages and routes.
- ATT&CK says what the attacker did and Engage says what the defence did, so the study shows both. The names come from the official data of Engage, version 1.0.
- No list of secrets is stored. Each one carries its owner's mark, disguised, and only the key can read it or make another.
- The bait names paths, never an address, so it does not reveal where the snare is.
- Answers take the same time for everybody. Until 1.0.7 they slowed down after 150 requests, and guides for attackers teach that a sudden slowness means a trap.
- Paths that do not exist answer 404. A site that says yes to everything gives itself away.

## Patterns

Everything matched against a visitor's text has a bounded cost, and a test feeds each one the worst input we could think of.

## Limits

- An agent that drives a real browser looks like a person. It is reported and never held automatically.
- An agent can use five browser names, or open pages in a real browser, to look like a shared address. It is still reported.
- `foreign_software` misses a scanner that asks for one or two things, one that calls itself a search engine, one that loads a picture or a style and asks for fewer than twenty, and every product that the site has. A site that answers 200 to everything silences it.
- An attacker who waits more than ten seconds between addresses, or changes browser names with them, is not joined.
- An attacker with many IPv6 networks, or a provider that gives more than a /64, still looks like many visitors.
- Arapuca is not a WAF. It reads what already happened, so the first requests of any attack arrive. Fix the flaw, and keep a WAF in front.
- Attacks inside form bodies, slow password guessing, guessing spread over many addresses and logins that answer 200 to a wrong password are not noticed.
- A full address in the request line (`GET https://...`) betrays some tools, but balancers log everybody's requests that way, so Arapuca does not use it.
- `attack_payload` leaves out text that honest applications also send, such as `[$ne]`, `|id` or `localhost` in a return address.
- A scanner of your own that checks for forgotten files looks like `collects_lures`: put it in `allow.txt`.
- `guessed_names` knows common folder names only.
- A mail scanner posing as Chrome may look like `borrowed_browser`: allow yours.
- `declared_tool` and `impossible_value` stop working when somebody edits a line.
- `inspect` knows a handful of names from public reports. Finding nothing proves little.
- None of this repairs a vulnerable application. Start with the [playbook](playbook.md).
