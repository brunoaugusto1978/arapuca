# Guia

[English](guide.md)

Siga esta ordem. Cada etapa já é útil sozinha, e a quarentena é a última.

**Medir → caçar por algumas semanas → armar a isca → isolar.**

Para digitar `arapuca` em vez de `python3 -m arapuca`: `pip install .`

## O log

Lidos como estão: logs de texto do nginx, Apache e lighttpd, Caddy, Traefik, balanceador da AWS e AWS WAF. Qualquer outro produto serve se gravar um objeto JSON por linha com `when`, `client`, `method`, `target`, `status` e `agent`.

Três campos extras abrem os olhos dela. A configuração escrita pelo `edge` registra os dois primeiros:

| Campo | O que revela |
|---|---|
| `sec_fetch_site` | Um script vestido de Chrome. Navegadores reais sempre enviam esse cabeçalho em HTTPS |
| `session`: um pedaço curto do cookie, nunca inteiro | Um atacante usando muitos endereços |
| `ja4` ou `tls` | O mesmo, e um programa usando muitos nomes |

**Atrás de CDN ou balanceador**, o log pode mostrar o endereço dele em vez do visitante. Diga quem pode informar o visitante:

```bash
python3 -m arapuca hunt waf.jsonl --proxy 198.51.100.0/24 --header true-client-ip
```

## measure

```bash
python3 -m arapuca measure access.log
```

Imprime contagens, nunca um visitante, então pode ser mostrado a qualquer pessoa. `ready` é o veredito e `reasons` explica. `noisy` lista sinais fracos que disparam demais no seu site: passe-os no `--ignore`. `cannot_see` lista o que falta no seu log.

## hunt

```bash
python3 -m arapuca hunt access.log --json > report.json
```

| Sinal | Tipo | Forte | Nenhuma página consegue causar |
|---|---|---|---|
| `declared_tool`: diz o próprio nome | identidade | sim | sim |
| `borrowed_browser`: navegador sem os cabeçalhos dele | identidade | | sim |
| `borrowed_crawler`: diz ser o Google ou um serviço de IA, e também outra coisa | identidade | | |
| `one_handshake_many_names`: uma impressão TLS, três programas | identidade | | sim |
| `lure_touched`: pediu a isca | isca | sim | só vindo de script |
| `collects_lures`: cinco iscas diferentes em dez minutos | isca | **decide sozinho** | só se um script pediu as cinco |
| `bait_used`: usou uma senha ou um token da isca. Precisa do `--diary` | isca usada | **decide sozinho** | um token, um script ou o formulário da própria isca |
| `impossible_value`: valores inventados que agentes repetem | sondagem | sim | só vindo de script |
| `thinking_rhythm`: rajadas desiguais, pausas iguais | ritmo | | |
| `refused_sweep`: muitos caminhos, a maioria recusada | varredura | | |
| `foreign_software`: coisas de produtos que a sua aplicação não tem | varredura | | |
| `guessed_names`: oito nomes de pasta, como `/old` ou `/backup`, mesmo bem devagar | varredura | | |
| `reads_the_manual`, `checks_its_work` | sequência | | |
| `attack_payload`: SQL, scripts, comandos, modelos ou arquivos alheios no endereço. Cinco pedidos com três textos diferentes decidem | payload | muitos | um script |
| `callback_address`: pede que o servidor chame um endereço que avisa um atacante | payload | | |
| `quote_test`: um valor que termina com uma aspa, depois duas, depois outro sinal | payload | | |
| `races`: quinze envios idênticos em um segundo | corrida | | |
| `failed_logins`: vinte senhas recusadas em dez minutos | adivinhação | | |
| `counts_through_numbers`: cem pedidos, usuários ou faturas em dez minutos, um número de cada vez | contagem | | |
| `unsigned_token` | payload | | |
| `toolbox`: três ferramentas em uma hora | ferramentas | | |
| `reported_address`: está em uma lista passada no `--feed` | reputação | | |

**Hostil** significa um sinal forte mais outro tipo, ou três tipos. Uma senha da isca em uso, muitos payloads ou uma lista de iscas bastam sozinhos. `hold` diz se uma máquina pode agir sozinha, e `needs_person` diz por que não.

O `foreign_software` sozinho basta para **suspeito**: cinco caminhos, ou três produtos, em dez minutos; vinte caminhos se um navegador também carrega estilos ou imagens, exceto arquivos ocultos como `/.git`, para os quais ninguém tem um link antigo. A maioria de quem ele encontra é varredura comum, não agente de IA. Ele não diz nada sobre um produto que a sua aplicação usa.

`attack_payload`, `failed_logins` e `counts_through_numbers` bastam para **suspeito**, seja quem for: pessoa, robô ou modelo. Se um servidor seu chama a sua aplicação com o que os usuários digitam, ponha-o no `allow.txt`. O registro não guarda o corpo dos formulários, então um ataque enviado dentro de um formulário só é visto por um WAF ou pela aplicação.

O `guessed_names` também basta para **suspeito**, sem limite de tempo, porque quem é paciente tenta um nome a cada poucos minutos.

O `hunt` também mostra endereços relacionados. Nenhum grupo isola ninguém:

- `network 2001:db8::/64`: o IPv6 dá uma rede inteira a um só cliente, e um programa pode usar um endereço novo a cada pedido. Aparece quando os endereços juntos fizeram mais do que qualquer um deles sozinho. Outra pessoa pode estar nessa rede, então a decisão é sua.
- `[CAMPAIGN]`: provavelmente um só atacante. A mesma sessão em muitas redes, uma impressão TLS que divide uma lista de alvos, ou um endereço que para enquanto outro continua na hora, com os mesmos nomes de navegador e alvos novos.
- O `[CAMPAIGN]` também junta visitantes que pedem para o servidor chamar o mesmo endereço de um atacante.
- O `[CAMPAIGN]` também junta vizinhos que começam juntos e dividem uma lista de arquivos ocultos.
- `[SAME TOOL]`: suspeitos que tentaram os mesmos caminhos, ou uma lista de oito ou mais que é pelo menos 80% igual. As iscas contam mesmo quando o `snare` responde a elas. Usam o mesmo programa, talvez sem se conhecer.

As iscas embutidas são `/.env` e as cópias comuns (`.bak`, `.dev`, `.local`, `.old`, `.production`, `.save`), `/.git/config`, `/.git/HEAD` e `/.aws/credentials`. O `--lure` as substitui.

## study

```bash
python3 -m arapuca study access.log --diary snare.jsonl --language pt                       # quem vale a pena estudar
python3 -m arapuca study access.log --diary snare.jsonl --language pt --who 203.0.113.7     # o relatório
```

Um relatório em Markdown: o objetivo, a linha do tempo, o que fez com a isca, se parece um robô, as técnicas do MITRE ATT&CK, o que a defesa fez, nos termos do MITRE Engage, e quem fez o mesmo. Os horários são em UTC. O `--full` acrescenta todos os pedidos. Pode receber vários registros: um pedido que passou por dois servidores conta uma vez só.

O `--publish` esconde os endereços e as contas da isca. Ele não sabe o que mais é privado nos seus caminhos, então leia o relatório antes de publicar.

## score

```bash
python3 -m arapuca score --diary snare.jsonl
```

Uma linha por isca: quantas vezes respondeu, para quantas redes, e quantas das senhas voltaram, com a espera típica. Uma senha conta para o arquivo que a entregou por último.

## snare

```bash
python3 -m arapuca snare --proxy 127.0.0.1/32          # atrás do seu servidor web
python3 -m arapuca snare --trace <conta>               # quem recebeu, quem usou
python3 -m arapuca snare --sigma > bait.yml            # regra para o seu SIEM
```

```bash
python3 -m arapuca hunt access.log --diary snare.jsonl --json > report.json
```

Com `--diary`, quem enviou uma senha ou um token da isca, em qualquer página e em qualquer campo, é hostil e pode ser isolado, a não ser que outras pessoas dividam o endereço. Ponha no `allow.txt` quem testa a isca para você.

Rode em uma máquina sem rota para a produção. A primeira execução cria o `snare.key`, e o site inteiro deriva dele: mantenha em segredo e com cópia. Cada pequena rede recebe os próprios segredos, que mudam toda semana. Cada segredo leva a marca de quem o levou, então é reconhecido enquanto você guardar o `snare.key`. Quando uma senha entregue a um endereço é usada por outro, o `hunt --diary` mostra os dois como `[CAMPAIGN]`. Os segredos das versões anteriores à 1.0.7 eram iguais para todos e são reconhecidos por doze semanas.

O diário registra nomes de campos, nunca os valores, porque o visitante pode ser uma pessoa real.

## edge

```bash
python3 -m arapuca release --folder /etc/arapuca       # cria as listas vazias
python3 -m arapuca edge nginx --app 127.0.0.1:8080 --snare 127.0.0.1:8099 --out /etc/arapuca
```

Também `apache`, `haproxy`, `caddy`, `lighttpd` e `traefik`. Cada arquivo diz onde deve ser incluído. **Antes, confira se `/.env` e suas cópias, `/.git`, `/.aws/credentials` e `/backup` não são caminhos reais seus.** Para testar com o seu próprio binário, sem root:

```bash
python3 deploy/try_edge.py nginx /usr/sbin/nginx
```

A isca diz que os segredos servem em `/api/v1`. Estes arquivos mandam só as iscas para o `snare`, então esse caminho continua com a sua aplicação, que recusa o token falso. Se a sua aplicação não tem `/api/v1`, mande-o também para o `snare`: quem tentar o token é pego ali.

## hold e release

```bash
python3 -m arapuca hold report.json --folder /etc/arapuca --allow-file allow.txt            # só mostra
python3 -m arapuca hold report.json --folder /etc/arapuca --allow-file allow.txt --apply
python3 -m arapuca release 203.0.113.7 --folder /etc/arapuca
python3 -m arapuca held --journal --folder /etc/arapuca
```

No `allow.txt`, um por linha: escritórios, parceiros, monitoramento, testadores autorizados e o scanner que abre os links dos seus e-mails.

O prazo conta do último pedido visto, então um log antigo não isola ninguém. **As listas não encolhem sozinhas**, exceto no nftables: rode o `release` a cada minuto, por exemplo com as unidades de [`deploy/`](../deploy). A Arapuca nunca recarrega o seu servidor nem chama uma API.

| Lista | Para |
|---|---|
| `held.map` | nginx, Apache |
| `held.txt` | HAProxy e qualquer outro |
| `held.caddy`, `held.lighttpd`, `held.traefik.yml` | Caddy, lighttpd, Traefik |
| `held.nft` | Firewall, só se os visitantes conectam direto nele |
| `held.cloudflare.json`, `held.aws-ipv4.json`, `held.aws-ipv6.json` | Cloudflare, AWS WAF |

### Quem decidiu o quê, e por quê

```bash
python3 -m arapuca hold report.json --folder /etc/arapuca --apply --approve 203.0.113.7 --by "Ana" --note "confirmado com o cliente"
python3 -m arapuca hold report.json --folder /etc/arapuca --apply --leave 203.0.113.9 --by "Ana" --note "teste nosso"
python3 -m arapuca decisions --folder /etc/arapuca
python3 -m arapuca decisions --folder /etc/arapuca --who 203.0.113.7 --json
python3 -m arapuca decisions --folder /etc/arapuca --check
```

`hold --apply` e `release` anotam cada decisão: as regras em vigor, as provas, a ação, o motivo, quem decidiu e a conta da máquina. **Não isolar também é anotado.** A mesma decisão sobre as mesmas provas é escrita uma vez só.

`--approve` isola alguém que a máquina não pode isolar sozinha. A sua lista `--allow`, os endereços internos e os limites continuam valendo. `--leave` vale só para aquela execução: para nunca isolar um endereço, coloque-o em `allow.txt`.

As regras são identificadas pela versão e por uma marca dos arquivos que julgam. Se alguém editar uma regra, a marca muda e a versão não.

O que o registro não prova:

- `--by` é o que foi digitado. Por isso a conta da máquina fica ao lado.
- `--check` nota uma anotação alterada ou removida no meio. Quem pode escrever na pasta pode cortar o final ou refazer tudo. Guarde a última marca em outro lugar, por exemplo no seu SIEM, e informe-a depois em `--expect`.

## inspect e gateway

```bash
sudo python3 -m arapuca inspect --seconds 600
python3 -m arapuca inspect --root /mnt/image
python3 -m arapuca gateway requests.jsonl
```

## Códigos de saída

| | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| `measure` | pronto | não pronto | | | erro |
| `hunt` | ninguém hostil | visitante hostil ou campanha | maioria das linhas ilegível | | erro |
| `hold` | feito | | | limite excedido, ninguém adicionado | erro, listas intactas |
| `decisions --check` | íntegro | alterado ou removido | | | erro |
| `inspect` | nada achado | algo grave | **não terminou** | | erro |
| `rehearse`, `gateway` | como esperado, nada | veredito errado, algo achado | | | erro |

Um erro no próprio comando também retorna 2.

## Problemas comuns

| Você vê | Faça |
|---|---|
| "Almost every request comes from an internal address" | Use `--proxy` ou faça o servidor registrar o endereço real |
| "lines could not be read" | Compare o seu formato com a seção sobre logs |
| Hostil, mas "needs a person" | Leia o motivo: em geral, o visitante pode ser uma vítima |
| "seen too long ago" | O log é antigo. Cace em linhas recentes |
| "a limit was passed" | Regra ruim, endereço errado no log ou uma campanha. Veja o relatório antes de aumentar |
| "the quarantine database cannot be used" | As listas em uso não foram tocadas. Separe o `quarantine.db` e recomece |
| Alguém foi isolado por engano | Use `release` no endereço e inclua no `allow.txt` |
