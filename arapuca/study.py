"""A report about one attacker, to learn from: what it wanted, in which order, with which technique, and who else did the same.

Says what the requests show and marks what is only likely. Everything the visitor wrote is cleaned before it is printed.
"""
import json
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .events import LogReader, tidy
from .hunt import hunt
from .signals import LOGIN, PAYLOAD, Visitor

SECRET = re.compile(r'/\.(?!well-known(?:/|$))[a-z]|credential|secret|passw|config\.(?:json|ya?ml|js|php|ini)|settings\.(?:json|py)|\.(?:sql|bak|pem|key|tfstate|log)$|/backup|phpinfo|docker-compose|appsettings|\.js\.map$', re.I)
WORDPRESS = re.compile(r'/wp-|/xmlrpc\.php|wlwmanifest', re.I)
PROGRAM = re.compile(r'\.(?:php\d?|phtml|aspx?|jspx?|cgi)$', re.I)
# MITRE Engage: what the defence does, where ATT&CK says what the attacker does. Names and goals from the official data, version 1.0.
ENGAGE = [('EAC0003 System Activity Monitoring', 'expose', 'watched'), ('EAC0005 Lures', 'expose', 'lured'), ('EAC0005 Lures', 'expose', 'caught'), ('EAC0020 Isolation', 'affect', 'isolation')]
# phase: MITRE ATT&CK technique
PHASES = {'bait': 'T1078 Valid Accounts', 'attack': 'T1190 Exploit Public-Facing Application', 'login': 'T1110 Brute Force', 'secrets': 'T1595.003 Wordlist Scanning',
          'wordpress': 'T1595.002 Vulnerability Scanning', 'programs': 'T1595.003 Wordlist Scanning', 'api': 'T1595.003 Wordlist Scanning', 'names': 'T1595.003 Wordlist Scanning',
          'reading': 'T1594 Search Victim-Owned Websites'}
WORDS = dict(
    en=dict(point='.', rules='Rules in force', decided='What was decided', held_='held', not_held='not held', left_alone='left alone', released_='released', by='by', machine='automatic', somebody='a person', under='rules', defence='What the defence did (MITRE Engage)', activity_='Activity', result='Result', goal='Goal', expose='Expose', affect='Affect', watched='requests read: {}', lured='answers from the bait: {}',
            caught='a false password came back: nobody else has it', bait='used a bait password', attack='sent attack text in the address', login='tried to log in', secrets='looked for files with secrets', wordpress='tried parts of WordPress',
            programs='looked for programs that may have been left behind', api='explored the API', names='asked for names that do not exist', reading='read what the site publishes',
            title='Study of', attacker='an attacker', summary='Summary', verdict='Verdict', clear='nothing suspicious', watch='worth watching', suspicious='suspicious', hostile='hostile',
            activity='Activity', requests='requests', request='request', hold='Quarantine', allowed='allowed', person='needs a person', span='in', frm='from', to='to', answers='Answers', served='served', refused='refused', served1='served', refused1='refused', aim='Aim', likely='LIKELY', unconfirmed='NOT CONFIRMED',
            unclear='not clear', why='Why Arapuca noticed', line='Timeline', pause='Pause of', more='and {} more', parts='And {} more moments. Use --full.', baited='What it did with the bait',
            none='Was given no bait password.', given1='Was given a bait password at {}, in {}.', given='Was given a bait password {}x, first at {}, in {}.', used='USED a bait password at {}', later=', {} later', elsewhere=', which this address had not been given before', owners='Given before to: {}.',
            shared='Everybody was given this old password, so it does not tell who passed it on.', unused='Did not use it from this address.', nature='Robot, AI or person?',
            few='Too few requests to tell.', robot='Automatic program: half of the requests came within {} s of the one before.', slow='One request at a time, typically every {} s. A slow robot, a person or an AI can look like this.',
            repeat='Repeated {} of {} requests: it seems to follow a list without learning from refusals.', tempo='The rhythm does not tell.', techniques='Techniques (MITRE ATT&CK)', technique='Technique', did='What it did',
            found='Took a false password out of a file', alone='Is it alone?', same='Same attack', tool='Same tool, perhaps another person', nobody='No link to another address in these logs.', names_='How it introduced itself', empty='(empty)',
            all='Every request', limits='Limits', limit=('The log has no form bodies.', 'An address shows where the connection came from, not who the person is.', 'The techniques show what was tried. This report does not say whether any of it worked on your real application.'),
            hidden='hidden address', account='bait account', worth='{} addresses in the logs, {} worth studying:', how='To study one: add --who ADDRESS', absent='That address is not in the logs', times='all times in UTC'),
    pt=dict(point=',', rules='Regras em vigor', decided='O que foi decidido', held_='isolado', not_held='não isolado', left_alone='deixado em paz', released_='solto', by='por', machine='automático', somebody='uma pessoa', under='regras', defence='O que a defesa fez (MITRE Engage)', activity_='Atividade', result='Resultado', goal='Objetivo', expose='Expor', affect='Afetar', watched='pedidos lidos: {}', lured='respostas da isca: {}',
            caught='uma senha falsa voltou: ninguém mais a tem', bait='usou uma senha da isca', attack='enviou texto de ataque no endereço', login='tentou entrar', secrets='procurou arquivos com segredos', wordpress='testou partes do WordPress',
            programs='procurou programas que alguém pode ter deixado', api='explorou a API', names='pediu nomes que não existem', reading='leu o que a aplicação publica',
            title='Estudo de', attacker='um atacante', summary='Resumo', verdict='Veredito', clear='nada suspeito', watch='em observação', suspicious='suspeito', hostile='hostil',
            activity='Atividade', requests='pedidos', request='pedido', hold='Isolamento', allowed='permitido', person='precisa de uma pessoa', span='em', frm='de', to='a', answers='Respostas', served='atendidos', refused='recusados', served1='atendido', refused1='recusado', aim='Objetivo', likely='PROVÁVEL', unconfirmed='NÃO CONFIRMADO',
            unclear='não ficou claro', why='Por que a Arapuca percebeu', line='Linha do tempo', pause='Pausa de', more='e mais {}', parts='E mais {} momentos. Use --full.', baited='O que fez com a isca',
            none='Não recebeu senha da isca.', given1='Recebeu uma senha da isca em {}, no caminho {}.', given='Recebeu uma senha da isca {}x, a primeira em {}, no caminho {}.', used='USOU uma senha da isca em {}', later=', {} depois', elsewhere=', sem tê-la recebido antes neste endereço', owners='Receberam antes: {}.',
            shared='Todos receberam essa senha antiga, então ela não diz quem a passou.', unused='Não a usou a partir deste endereço.', nature='Robô, IA ou pessoa?',
            few='São poucos pedidos para dizer.', robot='Programa automático: metade dos pedidos veio até {} s depois do anterior.', slow='Um pedido por vez, em geral a cada {} s. Pode ser robô lento, pessoa ou IA.',
            repeat='Repetiu {} de {} pedidos: parece seguir uma lista, sem aprender com as recusas.', tempo='O ritmo não permite dizer.', techniques='Técnicas (MITRE ATT&CK)', technique='Técnica', did='O que fez',
            found='Pegou uma senha falsa em um arquivo', alone='Está sozinho?', same='Mesmo ataque', tool='Mesma ferramenta, talvez outra pessoa', nobody='Nenhuma ligação com outro endereço destes registros.', names_='Como se apresentou', empty='(vazio)',
            all='Todos os pedidos', limits='Limites', limit=('O registro não guarda o conteúdo dos formulários.', 'O endereço mostra de onde veio a conexão, não quem é a pessoa.', 'As técnicas mostram o que foi tentado. Este relatório não diz se algo deu certo na sua aplicação de verdade.'),
            hidden='endereço oculto', account='conta da isca', worth='{} endereços nos registros, {} para estudar:', how='Para estudar um: acrescente --who ENDEREÇO', absent='Esse endereço não está nos registros', times='horários em UTC'))


# What the detectors and the judge say, in Portuguese. Whole phrases of one signal, so that text written by the visitor is never touched.
DETAILS = {
    'borrowed_browser': (r'(\d+) requests claim a modern browser and none has Sec-Fetch-Site', r'\1 pedidos dizem vir de um navegador moderno e nenhum tem Sec-Fetch-Site'),
    'borrowed_crawler': (r'says it is (.*?)(?: and (\d+) browsers)?', lambda m: f'diz ser {m[1]}' + (f' e mais {m[2]} navegadores' if m[2] else '')),
    'one_handshake_many_names': (r'(.*) says it is (.*)', r'\1 diz ser \2'),
    'toolbox': (r'(.*) within an hour', r'\1 em uma hora'),
    'thinking_rhythm': (r'(\d+) bursts, pauses of about (\d+) s', r'\1 rajadas, com pausas de cerca de \2 s'),
    'refused_sweep': (r'(\d+) of (\d+) paths refused', r'\1 de \2 caminhos recusados'),
    'foreign_software': (r'(\d+) paths of (.*) within (\d+) s, none exists here', lambda m: f'{m[1]} caminhos de ' + m[2].replace('a database panel', 'painel de banco de dados').replace('hidden files', 'arquivos ocultos').replace('forgotten copies', 'cópias esquecidas') + f' em {m[3]} s, e nenhum existe aqui'),
    'guessed_names': (r'(.*): none exists here', r'\1: nenhum existe aqui'),
    'reads_the_manual': (r'(\d+) routes called within (\d+) s of the description', r'chamou \1 rotas até \2 s depois de ler a descrição'),
    'checks_its_work': (r'(\d+) writes read back within 3 s', r'releu \1 gravações em até 3 s'),
    'attack_payload': (r'(.*), and (\d+) more', r'\1, e mais \2'),
    'callback_address': (r'(.*): (.*)', r'\1: pede que o servidor chame \2'),
    'quote_test': (r'(.*): the same value ending in (.*)', r'\1: o mesmo valor terminando em \2'),
    'races': (r'(\d+) identical (.*) within a second', r'\1 envios idênticos em um segundo: \2'),
    'failed_logins': (r'(\d+) refused at (.*) within (\d+) s', r'\1 recusas em \2 durante \3 s'),
    'counts_through_numbers': (r'(\d+) numbers at (.*) within (\d+) s', r'\1 números em \2 durante \3 s'),
    'collects_lures': (r'(\d+) different ones within (\d+) s', r'\1 diferentes em \2 s'),
    'reported_address': (r'listed in a feed: .*', 'está em uma lista de denúncias: endereços mudam de dono, então isto nunca decide sozinho'),
}
REASONS = {
    'several people seem to share this address': 'várias pessoas parecem dividir este endereço',
    'somebody also browses normally from this address': 'alguém também navega normalmente deste endereço',
    'only its habits give this script away, and a badly written one can look the same': 'só os hábitos denunciam este script, e um mal escrito pode parecer igual',
    'a web page could have made an innocent browser do all of this': 'uma página poderia ter feito um navegador inocente fazer tudo isto',
    'a web page could have made an innocent browser do part of this': 'uma página poderia ter feito um navegador inocente fazer parte disto',
}

ACTIONS = {'held': 'held_', 'not held': 'not_held', 'left alone': 'left_alone', 'released': 'released_'}
WHY = {'only suspicious': 'apenas suspeito', 'decided by a person': 'decisão de uma pessoa', 'expired': 'o tempo acabou', 'released': 'solto por ordem', 'allowed': 'está na lista de permitidos', 'seen too long ago': 'visto há tempo demais',
       'internal address': 'endereço interno', 'no valid address or time': 'sem endereço ou hora válidos'}


def told(evidence, language):
    """The detail of a piece of evidence, in the language of the report."""
    known = DETAILS.get(evidence['signal']) if language == 'pt' else None
    m = known and re.fullmatch(known[0], evidence['detail'], re.S)
    return m.expand(known[1]) if m and isinstance(known[1], str) else known[1](m) if m else evidence['detail']


def clean(text, size=90):
    """The attacker wrote this: nothing that moves a terminal or breaks a report may pass."""
    return ''.join(c if c.isprintable() and c not in '`|<>[]' else '?' for c in str(text)[:size])


def at(t, form='%Y-%m-%d %H:%M:%S'):
    return datetime.fromtimestamp(t, timezone.utc).strftime(form)


def many(n, w, one='request', more='requests'):
    return f'{n} {w[one if n == 1 else more]}'


def decimal(n, w):
    return f'{n:.1f}'.replace('.', w['point'])


def lasting(s, w):
    return f'{s:.0f} s' if s < 120 else f'{s / 60:.0f} min' if s < 7200 else f'{decimal(s / 3600, w)} h'


def gather(logs, proxies, header):
    """{address: events}. A request that went through two servers is in both logs, and counts once."""
    reader, out, seen = LogReader(proxies, header), defaultdict(list), defaultdict(list)
    for n, lines in enumerate(logs):
        for e in reader(lines):
            slot = int(e.when // 8)
            twin = next(((s, x) for s in (slot, slot - 1, slot + 1) for x in seen.get((e.client, e.method, e.path, s), [])[:50] if x[1] != n and abs(x[0] - e.when) < 8), None)
            if twin:
                seen[e.client, e.method, e.path, twin[0]].remove(twin[1])
                continue
            seen[e.client, e.method, e.path, slot].append((e.when, n))
            out[e.client].append(e)
    for events in out.values():
        events.sort(key=lambda e: e.when)
    return out


def target(e):
    return e.path + ('?' + e.query if e.query else '')


def as_line(e):
    more = {} if e.origin is None else dict(sec_fetch_site=e.origin)
    return json.dumps(dict(when=e.when, client=e.client, method=e.method, target=target(e), status=e.status, agent=e.agent, tls=e.tls, session=e.session, **more))


def phase(e, text, used):
    if any(u['target'].split('?')[0] == e.path and abs(u['when'] - e.when) < 8 for u in used):
        return 'bait'
    if PAYLOAD.search(text):
        return 'attack'
    if WORDPRESS.search(e.path):
        return 'wordpress'
    if e.method == 'POST' and LOGIN.search(e.path):
        return 'login'
    if SECRET.search(e.path):
        return 'secrets'
    if e.refused and PROGRAM.search(e.path):
        return 'programs'
    if re.match(r'/api(?:/|$)', e.path, re.I):
        return 'api'
    return 'names' if e.refused else 'reading'


def moments(events):
    """Splits where the pause is much longer than the visitor's usual one."""
    pauses = [b.when - a.when for a, b in zip(events, events[1:])]
    limit = max(30, 8 * statistics.median(pauses)) if pauses else 30
    out = [[0]]
    for i, p in enumerate(pauses, 1):
        if p > limit:
            out.append([])
        out[-1].append(i)
    return out


def nature(events, w):
    if len(events) < 5:
        return [f'[{w["unconfirmed"]}] {w["few"]}']
    out, middle = [], statistics.median(b.when - a.when for a, b in zip(events, events[1:]))
    if len(events) >= 20 and middle < 1:
        out.append(f'[{w["likely"]}] ' + w['robot'].format(decimal(max(middle, .1), w)))
    elif 3 <= middle <= 120:
        out.append(f'[{w["unconfirmed"]}] ' + w['slow'].format(f'{middle:.0f}'))
    asked = Counter((e.method, target(e)) for e in events)
    repeated = len(events) - len(asked)
    if len(events) >= 20 and repeated >= .3 * len(events):
        out.append(f'[{w["unconfirmed"]}] ' + w['repeat'].format(repeated, len(events)))
    return out or [f'[{w["unconfirmed"]}] {w["tempo"]}']


def with_bait(given, used, diary, w, name):
    if not given and not used:
        return [w['none']]
    where = (at(given[0]['when']), clean(given[0]['target'])) if given else ()
    out = [w['given1'].format(*where) if len(given) == 1 else w['given'].format(len(given), *where)] if given else []
    for account, first in {u['used']: u for u in reversed(used)}.items():
        mine = [g for g in given if g['given'] == account and g['when'] <= first['when']]
        out.append('**' + w['used'].format(at(first['when'])) + '**' + (w['later'].format(lasting(first['when'] - mine[0]['when'], w)) if mine else w['elsewhere']) + '.')
        if not mine:
            others = list(dict.fromkeys(g['client'] for g in diary if g.get('given') == account and g['when'] <= first['when']))
            old = re.search(r'-[0-9a-f]{5}$', account)  # before 1.0.7
            out += [w['shared']] if old and len(others) > 1 else [w['owners'].format(', '.join(name(c) for c in others[:10]))] if others else []
    return out if used else out + [w['unused']]


def study(logs, who=None, lures=(), proxies=(), header='x-forwarded-for', diary=(), language='en', full=False, publish=False, decided=()):
    """Markdown text. Without an address, a list of those worth studying."""
    w = WORDS[language]
    visitors = gather(logs, proxies, header)
    diary = sorted((d for d in diary if isinstance(d.get('client'), str) and isinstance(d.get('when'), (int, float)) and isinstance(d.get('target'), str)), key=lambda d: d['when'])
    report = hunt([as_line(e) for events in visitors.values() for e in events], lures, diary=diary)
    found = {f['client']: f for f in report['findings']}
    known = set(visitors)
    for e in LogReader()(json.dumps(d) for d in diary):  # somebody may be known only to the snare
        if e.client not in known:
            visitors[e.client].append(e)

    def examine(client):
        v = Visitor(client, visitors[client])
        used = [d for d in diary if d['client'] == client and isinstance(d.get('used'), str)]
        return v.events, [phase(e, text, used) for e, (_, text) in zip(v.events, v.texts)], used
    if not who:
        worth = [f for f in report['findings'] if f['verdict'] != 'watch' and visitors.get(f['client'])]
        out = [w['worth'].format(len(visitors), len(worth)), '']
        for f in worth[:50]:
            steps = Counter(p for p in examine(f['client'])[1] if p != 'reading').most_common(1)
            out.append(f"  {clean(f['client'], 39):<39}  {w[f['verdict']]:<10} {f['requests']:>6} {w['request' if f['requests'] == 1 else 'requests']:<8}  {w[steps[0][0]] if steps else w['reading']}")
        return '\n'.join(out + ['', w['how']])
    if not visitors.get(who):
        raise ValueError(f'{w["absent"]}: {clean(who)}')

    def name(c):
        return w['hidden'] if publish else clean(c, 39)
    events, steps, used = examine(who)
    given = [d for d in diary if d['client'] == who and isinstance(d.get('given'), str)]
    count, mine = Counter(steps), found.get(who)
    aim = 'bait' if 'bait' in count else next((p for p, _ in count.most_common() if p not in ('reading', 'names')), None)
    refused = sum(e.status >= 400 for e in events)
    out = [f'# {w["title"]} {w["attacker"] if publish else name(who)}', '', f'({w["times"]})', '', f'## {w["summary"]}', '', f'- {w["verdict"]}: **{w[mine["verdict"]] if mine else w["clear"]}**',
           f'- {w["activity"]}: {many(len(events), w)}' + (f' {w["span"]} {lasting(events[-1].when - events[0].when, w)}, {w["frm"]} {at(events[0].when)} {w["to"]} {at(events[-1].when)}' if len(events) > 1 else f', {at(events[0].when)}'),
           f'- {w["answers"]}: {many(len(events) - refused, w, "served1", "served")}, {many(refused, w, "refused1", "refused")}', f'- {w["aim"]}: ' + (f'[{w["likely"]}] {w[aim]}' if aim else f'[{w["unconfirmed"]}] {w["unclear"]}'), f'- {w["rules"]}: Arapuca {report["rules"]["version"]}, `{report["rules"]["mark"]}`', '']
    if mine:
        out += [f'## {w["why"]}', ''] + [f'- `{e["signal"]}`: {clean(told(e, language), 160)}' for e in mine['evidence']]
        if mine['verdict'] == 'hostile':
            why = REASONS.get(mine['needs_person'], mine['needs_person']) if language == 'pt' else mine['needs_person']
            out += [f'- {w["hold"]}: ' + (w['allowed'] if mine['hold'] else f'{w["person"]}, {why}')]
        out += ['']
    out += [f'## {w["line"]}', '']
    groups = moments(events)
    for n, m in enumerate(groups[:25], 1):
        out += [f'**{n}. {at(events[m[0]].when)}** ({many(len(m), w)})', '']
        for p in dict.fromkeys(steps[i] for i in m):
            asked = list(dict.fromkeys(clean(target(events[i]), 45) for i in m if steps[i] == p))
            out.append(f'- {w[p]}, {sum(steps[i] == p for i in m)}x: ' + ', '.join(f'`{x}`' for x in asked[:5]) + (' ' + w['more'].format(len(asked) - 5) if len(asked) > 5 else ''))
        out.append('')
        if n < min(len(groups), 25):
            out += [f'*{w["pause"]} {lasting(events[m[-1] + 1].when - events[m[-1]].when, w)}*', '']
    out += [w['parts'].format(len(groups) - 25), ''] if len(groups) > 25 else []
    out += [f'## {w["baited"]}', ''] + [f'- {x}' for x in with_bait(given, used, diary, w, name)]
    out += ['', f'## {w["nature"]}', ''] + [f'- {x}' for x in nature(events, w)]
    out += ['', f'## {w["techniques"]}', '', f'| {w["technique"]} | {w["did"]} | {w["requests"]} |', '|---|---|---|'] + [f'| {t} | {w[p]} | {count[p]} |' for p, t in PHASES.items() if p in count]
    out += [f'| T1552.001 Credentials In Files | {w["found"]} | {len(given)} |'] if given else []
    answers = sum(1 for d in diary if d['client'] == who and isinstance(d.get('bait'), str))
    held = (w['allowed'] if mine['hold'] else w['person']) if mine and mine['verdict'] == 'hostile' else ''
    told_ = dict(watched=w['watched'].format(len(events)), lured=w['lured'].format(answers) if answers else '', caught=w['caught'] if used else '', isolation=held)
    out += ['', f'## {w["defence"]}', '', f'| {w["activity_"]} | {w["result"]} | {w["goal"]} |', '|---|---|---|'] + [f'| {name_} | {told_[key]} | {w[goal]} |' for name_, goal, key in ENGAGE if told_[key]]
    if decided:
        out += ['', f'## {w["decided"]}', '']
        for d in list(decided)[-20:]:
            person = w['machine'] if d['by'] == 'automatic' else w['somebody'] if publish else clean(d['by'], 60)
            why = WHY.get(d['why'], REASONS.get(d['why'], d['why'])) if language == 'pt' else d['why']
            out.append(f"- {clean(d['at'][:19].replace('T', ' '), 19)}: **{w[ACTIONS.get(d['action'], 'not_held')]}**, {w['by']} {person}. {clean(why, 160)}" + (f" ({w['under']} {clean(d['rules']['version'], 12)}, `{clean(d['rules']['mark'], 12)}`)" if d['rules'] else '')
                       + (f" {clean(d['note'], 200)}" if d['note'] and not publish else ''))
    linked = [sorted(set(g['addresses']) - {who}) for g in report['campaigns'] if who in g['addresses']]
    tools = [sorted(set(g['addresses']) - {who}) for g in report['same_tool'] if who in g['addresses']]
    lines = [f'- [{w["likely"]}] {w[k]}: {len(c) if publish else ", ".join(name(x) for x in c[:20])}' for k, groups_ in (('same', linked), ('tool', tools)) for c in groups_ if c]
    out += ['', f'## {w["alone"]}', ''] + (lines or [f'- {w["nobody"]}'])
    out += ['', f'## {w["names_"]}', ''] + [f'- {n}x {clean(a, 160) or w["empty"]}' for a, n in Counter(e.agent for e in events).most_common(5)]
    if full:
        out += ['', f'## {w["all"]}', ''] + [f'- {at(e.when)}  {e.status}  {clean(e.method, 7)} `{clean(target(e), 200)}`' for e in events]
    text = '\n'.join(out + ['', f'## {w["limits"]}', ''] + [f'- {x}' for x in w['limit']])
    if publish:
        for s in sorted({d[k] for d in diary for k in ('given', 'used', 'tried') if isinstance(d.get(k), str)}, key=len, reverse=True):
            text = text.replace(s, f'({w["account"]})')
        for c in sorted(visitors, key=len, reverse=True):
            text = text.replace(c, f'({w["hidden"]})')
    return text
