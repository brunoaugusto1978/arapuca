![Arapuca](docs/img/banner.svg)

[English](README.md) · **Português**

Arapuca é a armadilha brasileira de varetas empilhadas, feita para pegar passarinho. Esta aqui é para agentes de IA que invadem sistemas.

Ela faz três coisas: **caça** esses agentes nos logs que você já tem, **atrai** com segredos que não abrem nada e **isola** por tempo limitado, sem mexer com quem só estava no caminho.

```bash
git clone https://github.com/brunoaugusto1978/arapuca.git && cd arapuca
python3 -m arapuca rehearse                                   # veja ela julgar um dia de tráfego inventado
python3 -m arapuca measure /var/log/nginx/access.log          # quanto ruído ela faz no SEU log?
python3 -m arapuca hunt /var/log/nginx/access.log             # quem não parece uma pessoa?
```

Só precisa do Python 3.9 ou mais novo. Sem dependências, sem cadastro, e nenhum dado é enviado a lugar algum.

## Por quê

Uma invasão costumava precisar de alguém no teclado. Hoje, um modelo de linguagem consegue planejar, executar e aprender com cada recusa, usando ferramentas como ARTEX, PentAGI, HexStrike e CyberStrikeAI. A [CISA](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks) e o [FBI](https://www.ic3.gov/PSA/2026/PSA261205) já publicaram alertas.

A resposta óbvia é bloquear mais rápido. Só que um bloqueio rápido pode ser apontado: quem descobre o que o dispara escolhe quem será bloqueado, inclusive os seus clientes. A Arapuca foi feita pensando nesse segundo problema tanto quanto no primeiro.

## O que a torna cuidadosa

A maioria das ferramentas soma pontos. A Arapuca faz duas perguntas sobre cada evidência:

1. **É um tipo diferente de evidência?** Um visitante é hostil quando tipos independentes concordam, ou quando faz o que ninguém inocente faz, como enviar um ataque atrás do outro.
2. **Outra pessoa poderia ter causado isso?** Qualquer página pode fazer o navegador do seu cliente pedir `/.env`. Por isso, nenhum navegador é isolado por pedir a isca. É preciso algo que página nenhuma consegue forjar, como usar uma senha que só existe na isca, ou um script que pede cinco arquivos ocultos.

O raciocínio e os limites estão em [design](docs/design.md) (em inglês).

## Comandos

| | |
|---|---|
| `measure` | Conta os falsos positivos no seu log e diz se você está pronto para isolar |
| `hunt` | Julga cada visitante e junta os endereços que são um só atacante |
| `study` | Escreve um relatório sobre um atacante: o que ele queria, em que ordem, com qual técnica e quem fez o mesmo |
| `decisions` | Mostra cada decisão: as regras em vigor, as provas, a ação, o motivo e quem decidiu |
| `score` | Mostra qual isca funciona: quem a recebeu e se a senha voltou |
| `hold`, `release`, `held` | Quarentena com prazo, lista de permitidos, diário e listas para nginx, Apache, HAProxy, Caddy, lighttpd, Traefik, nftables, Cloudflare e AWS WAF |
| `snare` | Um site de empresa falso, diferente em cada instalação, que registra quem leu os segredos e quem os usou |
| `edge` | Escreve a configuração do servidor web que manda os agentes para a isca |
| `rehearse` | Vinte e quatro personagens inventados, do agente barulhento ao cliente enganado, e o destino que cada um merece |
| `inspect` | Procura vestígios em uma máquina ou imagem de disco |
| `gateway` | Encontra agentes gastando o seu orçamento de modelos de linguagem |

## Leia depois

- [Guia](docs/guia.pt-BR.md): do primeiro log à quarentena, todas as opções, códigos de saída e problemas comuns
- [Plano de defesa](docs/plano.pt-BR.md): o que corrigir primeiro e o que fazer se já entraram
- [Design](docs/design.md) e [fontes](docs/sources.md) (em inglês)

## O que foi testado

| | |
|---|---|
| Cada veredito | Em tráfego inventado, vinte dias diferentes |
| A configuração gerada | Em nginx 1.31.9, Apache 2.4.72, HAProxy 3.5.0, Caddy 2.11.9, lighttpd 1.4.85 e Traefik 3.8.3 reais |
| A lista do nftables | Carregada, substituída e liberada na versão 1.0.9 |
| Os próprios testes | 232 defeitos foram plantados no código, um por vez: todos foram notados |
| **Tráfego de uma invasão real** | **Não** |
| **Os falsos positivos do seu site** | **Só você pode medir: `measure`** |
| **As unidades systemd de `deploy/`** | **Só a sintaxe** |

## Regras

Para sistemas seus, ou que você tem autorização para proteger. Ela nunca revida: a máquina do outro lado pode ser de outra vítima. Encontrar uma dessas ferramentas não diz quem está usando, e muita gente as usa de forma legítima.

[Contribua](CONTRIBUTING.md) · [Relate uma vulnerabilidade](SECURITY.md) · [Conduta](CODE_OF_CONDUCT.md) · [Mudanças](CHANGELOG.md) · [Licença MIT](LICENSE) · [Avisos](NOTICE)
