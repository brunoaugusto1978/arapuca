# Changes

## 1.3.1 (2027-01-02)

- `study` says more clearly what it does not prove, and reads better when there was a single request.

## 1.3.0 (2027-01-02)

A record of every decision, asked for by a reader.

- New command `decisions`: the rules in force, the evidence, the action, why, and who took it. Leaving somebody alone is a decision too, and is written with its reason.
- Each entry carries a mark made from the one before, so an entry that was changed or removed is noticed. `--check` looks for it.
- A person can decide with `hold --approve` or `hold --leave`. Both need a name, in `--by`.
- Every report says the version and a mark of the rules that judged. `study` shows them, and with `--folder` also what was decided.

## 1.2.0 (2027-01-01)

- Every snare has its own words, settings names and API routes. Before, one sentence of the public source was enough to recognise them all.
- `study` also says what the defence did, in the words of MITRE Engage.
- New command `score`: which bait works, and how long until its password comes back.
- New signal `callback_address`: asking the server to call an address that reports to an attacker. Visitors that name the same one are joined in `[CAMPAIGN]`.
- `attack_payload` knows XML entities and objects of Java, PHP and Python that do harm when they are opened.

## 1.1.2 (2027-01-01)

Learned from a visitor that asked for 99 things in eight seconds.

- `refused_sweep` no longer misses somebody who loads the page first and also asks for scripts that do not exist.
- The reason to leave a decision to a person no longer speaks of somebody else when the visitor itself may have opened the page.
- Decimals in Portuguese have a comma.

## 1.1.1 (2027-01-01)

- `study` in Portuguese no longer leaves details in English, and says whether quarantine is allowed or needs a person.
- Singular and plural are right in both languages.

## 1.1.0 (2027-01-01)

Learned from the first strangers that took the bait, and from reading the source of an attack tool.

- New command `study`: a report about one attacker, in English or Portuguese, with a version to publish.
- New signal `collects_lures`: five different lures in ten minutes are **hostile**, and a script that does it can be held. One took eight lures in twelve seconds and was only suspicious, because the snare answers and nothing looked refused.
- New signals `quote_test`, `borrowed_crawler` and `races`. The last two only add to other evidence.
- `[CAMPAIGN]` joins neighbours that divide one list of hidden files.
- `[SAME TOOL]` accepts lists that are almost the same, and counts the lures that the snare answered.
- `attack_payload` knows more: disguised addresses, line breaks that add headers, comments inside SQL, other templates.
- The snare no longer slows down for insistent visitors. That slowness told them it was a trap.
- `rehearse` has five more characters.

## 1.0.7 (2027-01-01)

The bait tells who took it.

- Every small network is given its own bait secrets, so one that comes back tells who took it. Nothing has to be stored: the secret itself carries the mark. Secrets given by earlier versions are still recognised.
- `hunt --diary` joins the address that took a password and the one that used it.
- The bait says where its secrets work, with the path of the false API. Without it, real visitors took the secrets and had nowhere to use them.

## 1.0.6 (2026-12-29)

Attacks are attacks, whoever is behind them.

- `attack_payload` knows more: commands, web shells, event handlers, blind SQL and disguised Log4Shell. One is now **suspicious** instead of only watched. Five requests with three different texts are **hostile**, and a script that sends them can be held.
- New signal `failed_logins`: one password after another.
- New signal `counts_through_numbers`: one order, user or invoice after another.
- `rehearse` has two more characters: the injector and the locksmith.

## 1.0.5 (2026-12-29)

Learned from the first visits of a real language model, in a closed laboratory.

- The snare recognises its passwords and tokens wherever they are sent: any page, field, header or address. Before, only the login page and the API routes with a header noticed them.
- A script that reads a style sheet is no longer taken for a person. The model read one, and `foreign_software` stayed silent.
- A browser that loads styles is no longer excused for asking for five hidden files, such as `/.git` and `/.svn`.
- [Design](docs/design.md) says what the model did, including the visit that nobody noticed.

## 1.0.4 (2026-12-29)

- Loading one style sheet no longer hides a sweep. A scanner on a real site read the styles, asked for 137 things that did not exist, and `refused_sweep` stayed silent. The signal still ignores pictures and scripts that are gone.
- `foreign_software` also speaks about a visitor that loads styles, after twenty paths instead of five.
- An IPv6 /64 is also judged as one visitor, and shown when its addresses together did more than any of them alone. Never held automatically. Tested on invented traffic only: we have not seen it in a real log.
- `rehearse` has two more characters: the shapeshifter and the neighbourhood.

## 1.0.3 (2026-12-29)

Learned from three days in the log of a real static site, and from using our own bait.

- `hunt --diary` reads the diary of the snare. New signal `bait_used`: a password or token that exists only in the bait is enough for quarantine. A form that another page could have submitted is not.
- New signal `guessed_names`: folder names tried one after another, even over many hours. Suspicious, never hostile by itself.
- `[CAMPAIGN]` also joins an address that stops and the one that goes on at once with the rest of the list.
- `[SAME TOOL]` shows suspects that were refused exactly the same paths. Neither group holds anybody.
- The diary records `via`: whether the bait was used in the form or as a token.
- `rehearse` has three more characters: the patient guesser, the runner and the thief.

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
