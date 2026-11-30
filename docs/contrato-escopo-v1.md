# Contrato de Contexto v1

Lei do escopo LLM da casa. Versionado: repo que declara `contrato-escopo v1` no rodapé do
`CLAUDE.md` local está sob esta versão. Auditoria futura identifica defasados pelo rodapé.

Enforcement: `npm run escopo:check -- <path>` (roda contra qualquer repo). Disciplina não conta — o
script conta.

## Camadas carregadas por sessão

Toda sessão de agente carrega, e **paga em tokens a cada interação**:

1. `~/.claude/CLAUDE.md` (global) + `~/.claude/rules/*.md` sem `paths:` (always-on)
2. `~/.claude/settings.json` + permissions globais
3. MCPs globais (cada servidor injeta schemas de tools)
4. `CLAUDE.md` local **+ todos os `@imports`** (import custa igual a inline)
5. `.claude/settings*.json` locais
6. `.mcp.json` local
7. Listagem de `commands/`, `skills/`, `agents/` (globais e locais) — nome + descrição de cada um

## Regras

1. **Global define, local complementa.** Global carrega comportamento, stack e padrões da casa.
   Local **nunca repete** o global.
2. **Local contém apenas**: mapa do projeto (arquitetura, módulos, onde ficam as coisas), comandos
   específicos, decisões/particularidades, divergências explícitas, ponteiros pra `docs/`.
3. **Divergência é explícita**: "diferente do padrão da casa porque X". Divergência silenciosa é bug.
   Global vence no silêncio; regra local só prevalece com a divergência declarada.
4. **Nenhuma afirmação local que o código atual contradiga.** Path, script, pasta ou comando citado
   tem que existir.
5. **Orçamento** (v1.1, ajustado com medição):
   - instruções globais (`CLAUDE.md` + rules always-on): **≤3k tokens**
   - listagens globais (skills + agents + commands): **≤6.5k tokens** — hoje o número real é ~8.4k e o teto **não é alcançável**: os 17 built-ins do harness sozinhos pesam 8.087B ≈ 3.7k e não têm switch. Precisa ser recalibrado (D10)
   - escopo local por repo: **alvo 1.5k, teto 2.5k tokens**
   - **cadeia de leitura obrigatória** (o que o `CLAUDE.md` manda ler antes de agir):
     **alvo 3k, teto 5k tokens**, contando o próprio `CLAUDE.md` — ver §Cadeia de leitura.
   Referência extensa vive em `docs/` e é **apontada**, nunca colada inline.
6. **MCP enxuto**: `.mcp.json` local só com servidor que o projeto USA. MCPs globais mínimos.
   Servidor declarado sem uso = corte (paga schemas em toda sessão).
7. **Rodapé obrigatório** em todo `CLAUDE.md` local: `contrato-escopo v1`.
8. **Fonte única local**: `CLAUDE.md` é canônico. `AGENTS.md` é ponteiro curto pro `CLAUDE.md`
   (existe pra Codex e outros agents que não leem `CLAUDE.md`). Dois arquivos com conteúdo próprio =
   duas fontes de verdade = achado. **Bloco auto-gerenciado não conta no orçamento do ponteiro**:
   o `nextjs-agent-rules` é reescrito pelo `next dev` a cada run, então cobrá-lo exigiria brigar com
   o framework em toda sessão (`escopo:check` o desconta desde 2026-08-18).

## Cadeia de leitura (orçamento v1.2, 2026-08-19)

Escopo pequeno não é escopo barato. O orçamento media o **tamanho do arquivo** e ficava cego pro que
o arquivo **manda ler**. Um repo real provou o furo: `CLAUDE.md` de 1.513B ≈ **688 tokens** — o menor
da casa, folgadíssimo no teto — e **≈8.9k tokens de custo real por sessão** (o `/context` media
~8.3k; a diferença é a folga da calibração bytes÷2.2), porque abria com
"## Ordem de leitura obrigatória" e 8 itens, e o item 2 (`AGENTS.md`) mandava ler outros 7. Passava
no check pagando 12× o medido. O `escopo:check` agora segue essa cadeia e reporta duas linhas:
o custo do `CLAUDE.md` e o **custo real da sessão** (`CLAUDE.md` + cadeia obrigatória), com o peso de
cada arquivo puxado.

**O que conta.** Referência a arquivo em tom de leitura obrigatória incondicional: seção
"Ordem de leitura obrigatória" / "Leia antes de agir", "Siga `X` antes de qualquer ação",
"antes de planejar, leia nesta ordem:", `@import`. Cadeia é transitiva (o arquivo lido que manda ler
outro), com ciclo protegido e **profundidade máxima 3** — abaixo disso o check avisa que parou em vez
de devolver número que ninguém confere.

**O que não conta.** Ponteiro on-demand — "detalhe em `X`", "veja também", seção `## Ponteiros`,
"sob demanda" — é exatamente o que a regra 5 pede (referência apontada, não colada) e continua
grátis. Também fora da soma: leitura condicional presa a um assunto ("ler `X` antes de mexer em
routing"), diretório e glob (`docs/prompts/frentes/*` é o source da frente da vez, não os 15 —
reportados com o tamanho da exposição, nunca somados) e ref pra fora do repo (`~/.claude/...`, que já
é orçamento das camadas 1-3).

**Por que teto 5k.** É o teto local (2.5k) aplicado **duas vezes**: o repo tem direito a UM salto
legítimo — o `CLAUDE.md` manda ler o `AGENTS.md` ou um doc canônico — e esse salto pode custar, no
pior caso, outro escopo local inteiro. Acima disso a sessão paga mais no "leia antes" do que no
escopo declarado. Alvo 3k pela mesma conta. Sobe e desce junto com o teto local; não é número
redondo por estética.

**Achado próprio:** mandar ler arquivo que não existe é `R4-cadeia-stale` — o escopo mente sobre o
repo, e o agente gasta turno procurando.

**Limite declarado.** Isto é heurística sobre texto em PT-BR, não interpretação. Não pega ordem sem
verbo reconhecido ("o manifesto rege tudo"), só segue documento (`.md`/`.mdx`/`.markdown`/`.txt`/`.rst`) —
ref a código ou config é o agente trabalhando, não escopo carregado, e é custo real que esta conta
não mostra —, herda escopo por heading sem aninhamento, e mede o que o escopo **manda** ler, não o
que o agente leu. É teto de instrução, não telemetria. A lista completa de limites vive no cabeçalho
do `scripts/escopo-check.mjs`, junto do código que os cria.

## Estrutura do CLAUDE.md local (template canônico)

```
# CLAUDE.md — <Nome do repo>

## Identificação        o que é, categoria (clients|products|platform|templates|labs), stack, produção?
## Mapa                 arquitetura e onde ficam as coisas (camadas, módulos, pastas-chave)
## Comandos             os que o repo realmente tem (validados contra package.json)
## Decisões locais      particularidade que o código não conta sozinho
## Divergências         "diferente do padrão da casa porque X" — ou "— nenhuma"
## Ponteiros            docs/ e specs que valem leitura sob demanda

<!-- contrato-escopo v1 -->
```

Seção sem conteúdo escreve `— nenhuma`. Seção ausente falha o `escopo:check`.

## Como auditar

- Um repo: `npm run escopo:check -- <path>` — ou `node scripts/escopo-check.mjs <path>`. Sem
  argumento, audita o diretório atual.
- Escopo de contexto de um repo, com julgamento: subagent `auditor-escopo` (read-only, rubrica A–F).
- Rubrica: **A** contrato pleno · **B** desvio menor · **C** duplicação relevante ou stale
  significativo · **D** conflito não-explícito com o global · **F** quebra ativa (path morto,
  afirmação que o código desmente, tooling morto interferindo). Nota é a pior condição, não a média.

## Números de orçamento no validador

`R5-orcamento-vN` e `R9-roteamento`, em `scripts/escopo-check.mjs`, publicam números de startup por cenário,
custo por executor, descriptions de subagent e o teto de 5% do KPI de roteamento. São a calibração de UMA frota,
medida numa versão específica do Claude Code, e entram aqui como exemplo. A auditoria que os produziu não faz
parte deste repo. Recalibre na sua frota antes de cobrar qualquer um deles.
