#!/usr/bin/env node
/**
 * escopo:check — valida o escopo de contexto LLM de um repo contra o Contrato de Contexto v1.
 * Doc: ../docs/contrato-escopo-v1.md
 *
 * Uso:
 *   node scripts/escopo-check.mjs [path-do-repo]   # default: cwd
 *   node scripts/escopo-check.mjs --json           # saída pra CI
 *   node scripts/escopo-check.mjs --alvo           # trata alvo (1.5k) como falha, não aviso
 *   node scripts/escopo-check.mjs --roteamento-estrito   # R9 e o sub-teto de ORÇ-4 reprovam em vez de avisar
 *
 * Exit: 0 = pass (avisos permitidos) · 1 = fail de regra · 2 = erro de uso ou erro
 * inesperado do próprio gate (nunca se confunde com o 1: "o gate não rodou" ≠ "o repo
 * está fora do contrato").
 *
 * Os argumentos são lidos de `process.argv` aqui mesmo (`args.includes`): flag nova
 * precisa de linha nesta lista e de teste.
 *
 * Mede duas coisas diferentes: o CLAUDE.md (+ `@imports`) e a **cadeia de leitura
 * obrigatória** — o que esse arquivo manda ler antes de agir. Ver §D9 abaixo.
 *
 * `R9-roteamento` lê, além do repo, o log de roteamento em
 * `docs/ai/metrics/roteamento.jsonl` do repo onde este script mora (canônico,
 * versionado) ou no antigo `state/roteamento-<AAAA-MM>.jsonl`. Sem nenhum dos dois a
 * regra é fail-open: publica **não medido** e não reprova.
 *
 * `R5-orcamento-vN` publica o orçamento aprovado na Fase 6 de uma auditoria de contexto
 * (interna, não incluída neste repo):
 * startup por cenário (ORÇ-1), custo por tarefa-tipo (ORÇ-2), roteamento (ORÇ-3) e
 * descriptions de subagent (ORÇ-4). Todo número carrega instrumento, entrypoint e a
 * versão do Claude Code em que foi medido — sem isso não é publicável.
 *
 * Zero dependências: roda em qualquer repo com Node 18+, sem install.
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { userInfo } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';

const CONTRATO = 'contrato-escopo v1';
const TOKENS_POR_BYTE = 1 / 2.2; // calibrado contra /context medido em 14 repos (2026-08-18): bytes/2.4 ficava 9.8% baixo
const ALVO_LOCAL = 1500;
const TETO_LOCAL = 2500;
// Cadeia de leitura obrigatória (D9). Teto = 2× o teto local, alvo = 2× o alvo local.
// Racional: o repo tem direito a UM salto legítimo — o CLAUDE.md manda ler o AGENTS.md
// ou um doc canônico do projeto — e esse salto pode custar, no pior caso, outro escopo
// local inteiro. Dois escopos locais é o limite: acima disso a sessão paga mais no
// "leia antes" do que no escopo declarado, que é exatamente o furo do caso real
// (688 tokens declarados, ~8.9k reais). Não é número redondo por estética: é o teto
// local aplicado duas vezes, e sobe/desce junto com ele.
const ALVO_CADEIA = ALVO_LOCAL * 2;
const TETO_CADEIA = TETO_LOCAL * 2;
const CADEIA_PROFUNDIDADE_MAX = 3; // CLAUDE.md → AGENTS.md → doc → doc. O caso real usa 2.
const CADEIA_EXT = /\.(md|mdx|markdown|txt|rst)$/i;
const AGENTS_PONTEIRO_MAX = 800; // bytes: acima disso AGENTS.md deixou de ser ponteiro
const SECOES = ['identificacao', 'mapa', 'comandos', 'decisoes locais', 'divergencias', 'ponteiros'];
const TOOLING_MORTO = ['.cursorrules', '.windsurfrules', '.aiderrules', '.aider.conf.yml'];
// o usuario da maquina sai do sistema, nao hardcoded: rodando como outro user,
// todo `/Users/<outro>/...` legitimo virava falso "path morto".
const USUARIO = (() => {
  try {
    return userInfo().username;
  } catch {
    return process.env.USER ?? '';
  }
})();
// R9-roteamento — telemetria de roteamento de subagent (i.4 da auditoria de contexto).
// Fonte: `state/roteamento-<AAAA-MM>.jsonl`, uma linha por execução de
// subagent, gravada pelo hook `SubagentStop`. Diretório alternativo: env
// `AUC_ROTEAMENTO_DIR` (usado pelos testes; não muda nada em uso normal).
//
// NASCE WARN-ONLY: enquanto o hook que grava o log não estiver aplicado, todo veredito
// entra em `avisos`, nunca em `problemas`. E a ausência do arquivo do mês é fail-open
// EXPLÍCITO: avisa e sai 0. Sem essa cláusula o gate ficaria vermelho por construção no
// dia 1 em todo repo da casa (`npm run escopo:check -- <repo>` roda em fork de cliente
// também): o log não existe e o KPI 3 de partida é 29,2% em 30 d (170/583) contra teto
// de 5% — reprova por 5,8×.
const R9_WARN_ONLY = true;
const R9_KPI3_TETO = 0.05; // MECÂNICA em TOPO ≤ 5% das execuções com natureza declarada
const R9_TIER_INDETERMINADO_BASE = 0.034; // 28/816 transcripts sem `message.model` — baseline, não meta
const R9_FONTE_INDISPONIVEL_TETO = 0.05; // acima disso a telemetria está cega
const R9_RET_TOK_TETO = 823; // 20 linhas de retorno pela densidade medida 2,41 B/tok
const R9_RET_TOK_TETO_DIV4 = 496; // a mesma régua pelo ÷4; entra no relatório, não na decisão
const R9_RET_TOK_FRACAO = 0.5; // veredito só quando passa de metade das execuções do tipo

/* ────────────────────────────────────────────────────────────────────────────
 * Orçamento vN — aprovado no checkpoint da Fase 6 (bloco D de
 * `decisoes/operador-fase6.md`), texto em `05-plano.md` §5 "Texto literal da seção".
 *
 * Regra que governa o bloco inteiro, e é a primeira do orçamento: **todo número
 * carrega o instrumento**. ORÇ-1 é Total do `/context`, entrypoint `sdk-cli`,
 * leitura headless — e a Fase 4 declara que isso NÃO é o startup real (falta o bloco
 * de 1º turno, 27.327 tok em 2.1.268; o operador trabalha em `cli`). Não há fator de
 * conversão publicável: n=2 na janela de 2.1.268. Por isso ORÇ-1 aqui é **publicado,
 * nunca cobrado** — este script não mede `/context`, e gate que reprova sobre número
 * que não mediu é gate que o operador desliga.
 * ──────────────────────────────────────────────────────────────────────────── */
const VERSAO_CALIBRACAO = '2.1.268'; // Claude Code em que o orçamento vN inteiro foi medido
const VERSAO_ARQUIVO = '.last-update-result.json'; // `version_to`; nunca lemos `~/.claude.json`

// ORÇ-1 — startup por cenário. `meta` = ORÇ-1a (min(leitura de 08-18, 60% da de 09-11));
// `teto` = ORÇ-1b, o número que o gate reprovaria; `hoje` = medido em 2026-09-11.
// ⚠ ORÇ-1b é TETO PROPOSTO: a aprovação do bloco D traz a ressalva de que o portão
// publica WARN e não FAIL enquanto os outros dois termos do desconto não executam.
const ORC1_CENARIOS = [
  { id: 'C4', rotulo: 'molde templates/', prefixo: 'templates/', meta: 11137, teto: 14618.9, hoje: 18561 },
  { id: 'CB', rotulo: 'platform/governanca', prefixo: 'platform/governanca', meta: 11287, teto: 14868.9, hoje: 18811 },
  { id: 'C2', rotulo: 'repo de clients/', prefixo: 'clients/', meta: 13049, teto: 17805.9, hoje: 21748 },
  { id: 'C3', rotulo: 'repo de products/', prefixo: 'products/', meta: 12065, teto: 16166.9, hoje: 20109 },
];
const ORC1_C1 = { id: 'C1', rotulo: 'fora de repo', meta: 14120, teto: 19591.9, hoje: 23534 };

// ORÇ-2 — custo por tarefa-tipo, em tokens por execução. Unidade = executor
// (`agent_type`), que é o que está medido. Orçado = prefixo de entrada + retorno ao
// pai; NÃO orçado = tokens totais do subagent (dominados por cache_read) nem
// `maxTurns` (campo inexistente nesta versão). Os 5 cobrem 521 de 556 execuções em
// 30 d. Linhas 1 e 2 são guarda-corpo: os dois tipos não têm frontmatter.
const ORC2_POR_EXECUTOR = {
  'workflow-subagent': { exec30d: 315, prefixo: 88500, retorno: 8700, total: 97200, exigivel: false },
  'general-purpose': { exec30d: 118, prefixo: 55900, retorno: 3600, total: 59500, exigivel: false },
  'revisor-da-casa': { exec30d: 36, prefixo: 19300, retorno: 2000, total: 21300, exigivel: true },
  'code-review-expert': { exec30d: 28, prefixo: 23600, retorno: 3400, total: 27000, exigivel: true },
  Explore: { exec30d: 24, prefixo: 24000, retorno: 5600, total: 29600, exigivel: true },
};
// `S-ORÇ-2`: tipo que não alcança n=3 na janela fica SEM validação, por tipo. O limiar
// fixo "≥30 de cada tipo" caiu porque `Explore` tem 24 execuções em 30 d: o universo do
// tipo é o teto, não um limiar escolhido.
const ORC2_N_MINIMO = 3;

// ORÇ-4 — descriptions de subagent. Teto do harness (M08) = 15.000 tok somados; medido
// em 2026-09-11 = 956 tok / 9 agents = 6,4% do teto. O teto do harness NÃO é o binding
// constraint (15.000 seriam 63,8% de todo o `/context` de C1): quem manda é ORÇ-1b, e
// por isso o teto interno é guarda-corpo derivado do desenho, não de M08.
const ORC4_TETO_HARNESS = 15000; // M08
const ORC4_TETO_DURO = 2550; // ponto do desenho 2.337 + folga de 2 agents (213 ≈ 2 × 106,2)
const ORC4_ALERTA = 2350; // o ponto do desenho arredondado: o 23º agent abre revisão
const ORC4_SUBTETO = 150; // 330 B ÷ 2,2, sob o divisor deste script; 1,41× a média de 106,2

const PATHS_MORTOS = [
  /~\/work\b/,
  /\/Users\/[^/\s"']+\/work\//,
  /\/home\/[^/\s"']+\//,
  new RegExp(`/Users/(?!${USUARIO.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b)[A-Za-z0-9._-]+/`),
];

const args = process.argv.slice(2);
const asJson = args.includes('--json');
const alvoEstrito = args.includes('--alvo');
// `--roteamento-estrito` é o interruptor de R9: sem ele a regra publica WARN, com ele
// reprova. Existe porque este gate roda na frota inteira — fork de cliente incluído —
// e o KPI 3 de partida é 29,2% em 30 d contra teto de 5%: ligar o FAIL por padrão
// deixaria 18 repos vermelhos por um número que é global, não do repo. Ver §R9.
// O mesmo interruptor governa o sub-teto de ORÇ-4 desde `rev-12` — mesma razão, mesma
// frota; ver o comentário de `checaOrcamentoVN`.
const roteamentoEstrito = args.includes('--roteamento-estrito');
const repo = resolve(args.find((a) => !a.startsWith('--')) ?? process.cwd());

const problemas = [];
const avisos = [];
const info = [];
const fail = (regra, msg) => problemas.push({ regra, msg });
const warn = (regra, msg) => avisos.push({ regra, msg });

function norm(s) {
  return s
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .trim();
}

function tokens(bytes) {
  return Math.round(bytes * TOKENS_POR_BYTE);
}

/** caminho legível no relatório: relativo ao repo quando está dentro dele */
function relativo(abs) {
  return abs.startsWith(`${repo}/`) ? abs.slice(repo.length + 1) : abs;
}

/**
 * Todos os .md sob um diretorio, sem depender de API nova do fs.
 *
 * Duas decisões, e elas são diferentes de propósito:
 *  - ARQUIVO resolve por `statSync`, que SEGUE symlink: em `~/.claude/agents` **3 dos
 *    9** agents são symlink para outro repo, e `e.isFile()` é falso em
 *    symlink — o walker via dirent perdia um terço do índice e subestimava o custo em
 *    silêncio, o mesmo modo de falha que o comentário do `readdirSync(recursive)`
 *    abaixo já nomeia. Symlink quebrado cai no `catch` e some.
 *  - RECURSÃO resolve pelo dirent, que NÃO segue symlink de diretório. Descer por
 *    symlink de diretório é o que o walker antigo nunca fez: abriria ciclo (hoje quem
 *    o segurava era o `ELOOP` do SO caindo num `catch` genérico — funcionava por
 *    acidente) e varreria árvore inteira fora do escopo, sem teto de profundidade.
 */
function mdRecursivo(dir, acc = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      mdRecursivo(p, acc); // dirent: só diretório de verdade, nunca symlink de diretório
      continue;
    }
    if (!e.name.endsWith('.md')) continue;
    let st;
    try {
      st = statSync(p);
    } catch {
      continue; // symlink quebrado: não existe pro agente, não conta pro orçamento
    }
    if (st.isFile()) acc.push(p);
  }
  return acc;
}

function mcpAprovados() {
  // lista aprovada vive como dado em `config/mcp-aprovados.json` (`{ "aprovados": [...] }`) no repo
  // onde este script mora; sem o arquivo, vale a lista de exemplo do `return` abaixo
  const candidatos = [join(dirname(new URL(import.meta.url).pathname), '..', 'config', 'mcp-aprovados.json')];
  for (const c of candidatos) {
    try {
      return JSON.parse(readFileSync(c, 'utf8')).aprovados;
    } catch {}
  }
  return ['cloudflare', 'context7', 'lean-ctx', 'vercel'];
}

/** resolve @imports (1 nível de recursão, como o CC faz) e devolve bytes totais + lista */
function escopoCarregado(claudeMd) {
  const vistos = new Set();
  let bytes = 0;
  const arquivos = [];
  const fila = [claudeMd];
  while (fila.length) {
    const f = fila.shift();
    const abs = resolve(repo, f);
    if (vistos.has(abs) || !existsSync(abs)) continue;
    vistos.add(abs);
    const raw = readFileSync(abs, 'utf8');
    bytes += Buffer.byteLength(raw);
    arquivos.push({ path: abs, bytes: Buffer.byteLength(raw), raw });
    for (const m of raw.matchAll(/^@([^\s]+)\s*$/gm)) {
      const alvo = resolve(dirname(abs), m[1]);
      if (!existsSync(alvo)) fail('R4-stale', `${basename(abs)} importa \`@${m[1]}\` — arquivo não existe`);
      else fila.push(alvo);
    }
  }
  return { bytes, arquivos };
}

/* ────────────────────────────────────────────────────────────────────────────
 * D9 — cadeia de leitura obrigatória
 *
 * O orçamento media o tamanho do CLAUDE.md e ficava cego pro que ele MANDA ler.
 * Caso que provou o furo (um repo real): CLAUDE.md de 1.513B ≈ 688 tokens, o menor da
 * casa, folgadíssimo no teto — e ≈8.9k tokens de custo real por sessão (o /context
 * media ~8.3k; a diferença é a folga da calibração bytes÷2.2), porque o
 * arquivo abria com "## Ordem de leitura obrigatória" + 8 itens, e o item 2
 * (`AGENTS.md`) mandava ler outros 7. Passava no check pagando 12× o medido.
 *
 * O QUE ISTO É: heurística sobre texto em PT-BR (com um pouco de EN), não
 * interpretação. Classifica cada sentença em OBRIGATÓRIA (verbo de leitura +
 * precedência incondicional → soma no custo) ou ON-DEMAND (ponteiro, condicional,
 * "sob demanda" → lista, não soma). Item de lista sem verbo herda o modo do
 * heading ou da linha-guia que abriu a lista — é assim que a casa escreve:
 * o "obrigatória" está no título da seção, não em cada item.
 *
 * O QUE ISTO NÃO PEGA (limites declarados aqui, não descobertos em produção):
 *  - não interpreta. Ordem sem verbo reconhecido ("o manifesto rege tudo",
 *    "nada acontece sem o protocolo") passa batido;
 *  - só segue arquivo de documentação (.md/.mdx/.markdown/.txt/.rst). Ref a código
 *    ou config (`package.json`, `plans.ts`) não entra: ler fonte é o agente
 *    trabalhando, não escopo carregado — mas é custo real que esta conta não mostra;
 *  - diretório e glob que não casa nada entram como "não medido", nunca somados:
 *    medir pasta inteira transformaria ponteiro vago em número inventado;
 *  - ref pra fora do repo (`~/.claude/...`, `/Users/...`) é listada e não somada —
 *    aquilo é orçamento global (§Camadas 1-3); cobrar aqui contaria duas vezes;
 *  - a herança de escopo é por heading, sem aninhamento: um `###` dentro de uma
 *    seção obrigatória reinicia o escopo;
 *  - mede o que o escopo MANDA ler, não o que o agente de fato leu. É teto de
 *    instrução, não telemetria.
 * ──────────────────────────────────────────────────────────────────────────── */

/** Gatilhos de leitura obrigatória, colhidos de CLAUDE.md/AGENTS.md reais da casa. */
const CADEIA_GATILHOS = [
  /ordem de leitura/, // caso real: "## Ordem de leitura obrigatória"
  /leitura obrigatoria/,
  /\ble(ia|r) antes\b/, // caso real, AGENTS.md: "## Leia antes de agir"
  /antes de (qualquer (acao|coisa|edit|tarefa|passo)|agir|planejar|comecar|iniciar|responder)/,
  /\b(leia|ler|leitura|consulte|consultar|abra|abrir|siga|seguir|carregue|carregar|estude|estudar)\b[^.]*\bantes\b/,
  /\bantes\b[^.]*\b(leia|ler|consulte|consultar|abra|abrir|siga|seguir|carregue|carregar)\b/,
  /\b(sempre|primeiro)\b[^.]*\b(leia|ler|carregue|carregar|consulte|consultar|abra|abrir)\b/,
  /\b(leia|ler|carregue|carregar|consulte|consultar)\b[^.]*\bprimeiro\b/,
  /\b(read|load|follow)\b[^.]*\bfirst\b/,
  /\bread first\b/,
  /\balways[- ]load\b/,
  /\b(boot order|ordem de boot)\b/,
  /\brequired (order|reading)\b/,
  /\bobrigatori[ao]\b[^.]*\b(ler|leitura|consultar|abrir|carregar)\b/,
  /\b(ler|leitura|consultar|abrir|carregar)\b[^.]*\bobrigatori/,
];

/**
 * Vetos: derrubam o gatilho na mesma sentença. Duas famílias, as duas reais:
 *  - ON-DEMAND — o Contrato QUER que o detalhe seja apontado, não colado. Ponteiro
 *    não é custo de sessão ("Detalhe + scripts em `docs/ai/FERRAMENTA.md`").
 *  - CONDICIONAL — leitura presa a um assunto, não à sessão. Um repo real manda
 *    "ler `node_modules/next/dist/docs/` antes de mexer em routing": quem não mexe
 *    em routing não paga. Cobrar isso sempre seria inflar o orçamento por medo.
 */
const CADEIA_VETOS = [
  /sob demanda/,
  /on-?demand/,
  /\bse (precisar|necessario|relevante|houver|for|voce)\b/,
  /\bquando (precisar|necessario|for o caso|houver)\b/,
  /\bif (relevant|needed|necessary)\b/,
  /\bas needed\b/,
  /\b(veja|ver) tambem\b/,
  /\bsee also\b/,
  /\bponteiro/,
  /\bopcional\b/,
  /\bnao enumere\b/,
  /\bdetalhe\b/,
  /\breferencia (extensa|completa)\b/,
  /antes de (mexer|editar|tocar|alterar|mudar|escrever|implementar|subir|abrir|rodar|commitar)/,
  /\bao (mexer|editar|tocar|alterar)\b/,
  /\bem (tarefa|task)s? [a-z0-9/]/, // "em tarefa M/L"
  /\bespecifico?s? (da|de) (tarefa|task|sprint)\b/,
  /\bpara (t2|t3)\b/,
];

/** Headings que são, por contrato, consulta on-demand — nunca abrem escopo obrigatório. */
const CADEIA_HEADING_ONDEMAND =
  /^(ponteiros?|refs?|referencias?|links?|ver tambem|veja tambem|see also|leitura opcional|apendice)/;

function subdiretorios(dir, acc = []) {
  let entradas = [];
  try {
    entradas = readdirSync(dir, { withFileTypes: true });
  } catch {
    return acc;
  }
  for (const e of entradas) {
    if (!e.isDirectory()) continue;
    const p = join(dir, e.name);
    acc.push(p);
    subdiretorios(p, acc);
  }
  return acc;
}

/** glob mínimo: `*` dentro de um segmento, `**` recursivo. Sem dep, sem fs.glob (Node 22+). */
function expandeGlob(base, padrao) {
  let atual = [base];
  for (const parte of padrao.split('/')) {
    if (!parte || parte === '.') continue;
    const prox = [];
    for (const dir of atual) {
      if (parte === '**') {
        prox.push(dir, ...subdiretorios(dir));
        continue;
      }
      if (!parte.includes('*')) {
        const c = join(dir, parte);
        if (existsSync(c)) prox.push(c);
        continue;
      }
      const re = new RegExp(
        `^${parte.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*')}$`,
      );
      try {
        for (const e of readdirSync(dir, { withFileTypes: true })) {
          if (re.test(e.name)) prox.push(join(dir, e.name));
        }
      } catch {}
    }
    atual = [...new Set(prox)];
  }
  return atual.filter((p) => {
    try {
      return statSync(p).isFile();
    } catch {
      return false;
    }
  });
}

/** separa a linha em sentenças: `.`/`!`/`?` e o separador `·` que a casa usa em listas inline */
function sentencas(linha) {
  return linha
    .split(/(?<=[.!?])\s+|\s+·\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** candidatos a caminho numa sentença: crase, link markdown, @import e caminho nu com extensão de doc */
function refsBrutas(s) {
  const out = new Set();
  for (const m of s.matchAll(/`([^`\n]+)`/g)) out.add(m[1]);
  for (const m of s.matchAll(/\[[^\]]*\]\(([^)\s]+)\)/g)) out.add(m[1]);
  for (const m of s.matchAll(/(?:^|[\s(])@([^\s`)]+)/g)) out.add(m[1]);
  for (const m of s.matchAll(/(?:^|[\s("'])([\w.@/*-]+\.(?:md|mdx|markdown|txt|rst))\b/gi)) {
    out.add(m[1]);
  }
  return [...out];
}

/** normaliza o candidato e descarta o que é comando, URL ou prosa. `null` = não é caminho. */
function refUtil(bruto) {
  const r = bruto
    .trim()
    .replace(/^[<("']+/, '')
    .replace(/[.,;:!?)>"']+$/, '');
  if (!r) return null;
  if (/[\s|$=(){}]|--/.test(r)) return null; // `pnpm dev|build`, `git status --short`
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(r)) return null; // URL
  if (r.startsWith('~') || r.startsWith('/')) return { ref: r, foraDoRepo: true };
  if (!r.includes('/') && !CADEIA_EXT.test(r)) return null; // `pnpm`, `RolePagina`
  return { ref: r, foraDoRepo: false };
}

/**
 * Varre um arquivo e devolve as refs com o modo de leitura de cada uma.
 * O escopo vem, nesta ordem: veto/gatilho na própria sentença → escopo da lista
 * aberta por uma linha-guia terminada em `:` → escopo do heading corrente.
 */
function analisaArquivo(raw) {
  const achados = [];
  let escopoSecao = 'ondemand';
  let escopoLista = null;
  let dentroDeFence = false;
  for (const [i, linha] of raw.split('\n').entries()) {
    // Bloco de código é ILUSTRAÇÃO, não instrução: um repo que mostra, dentro de
    // um fence, como OUTRO repo escreve a ordem de leitura não tem cadeia nenhuma
    // — e sem isto o check reprovava esse repo. Blockquote entra pela mesma razão
    // (citação de escopo alheio). Falso positivo aqui faz o operador desligar o
    // check, que é o pior desfecho possível.
    if (/^\s*(?:```|~~~)/.test(linha)) {
      dentroDeFence = !dentroDeFence;
      continue;
    }
    if (dentroDeFence || /^\s*>/.test(linha)) continue;
    const heading = linha.match(/^#{1,6}\s+(.+)$/);
    if (heading) {
      const h = norm(heading[1]);
      escopoSecao = CADEIA_HEADING_ONDEMAND.test(h)
        ? 'ondemand'
        : CADEIA_VETOS.some((re) => re.test(h))
          ? 'ondemand'
          : CADEIA_GATILHOS.some((re) => re.test(h))
            ? 'obrigatoria'
            : 'ondemand';
      escopoLista = null;
      // heading pode carregar a própria ref ("## Leia `docs/X.md` antes de agir").
      // Só quando ele próprio é obrigatório: senão o título do arquivo
      // ("# CLAUDE.md — Projeto") entraria como ponteiro pra si mesmo.
      if (escopoSecao === 'obrigatoria') {
        for (const bruto of refsBrutas(heading[1])) {
          const u = refUtil(bruto);
          if (u) achados.push({ ...u, modo: 'obrigatoria', linha: i + 1, trecho: heading[1].slice(0, 120) });
        }
      }
      continue;
    }
    const item = /^\s*(?:[-*+]|\d+[.)])\s+/.test(linha);
    if (escopoLista && !item && linha.trim() !== '') escopoLista = null;

    for (const s of sentencas(linha)) {
      const n = norm(s);
      const vetada = CADEIA_VETOS.some((re) => re.test(n));
      const gatilho = !vetada && CADEIA_GATILHOS.some((re) => re.test(n));
      const modo = vetada ? 'ondemand' : gatilho ? 'obrigatoria' : (escopoLista ?? escopoSecao);
      // linha-guia: "Required order for non-trivial tasks:" abre escopo pra lista abaixo
      if (gatilho && /:$/.test(s.trim())) escopoLista = 'obrigatoria';
      for (const bruto of refsBrutas(s)) {
        const u = refUtil(bruto);
        if (u) achados.push({ ...u, modo, linha: i + 1, trecho: s.slice(0, 120) });
      }
    }
  }
  return achados;
}

/**
 * Segue a cadeia a partir dos arquivos já carregados (CLAUDE.md + @imports).
 * BFS com `vistos` (ciclo A→B→A converge) e teto de profundidade.
 */
function cadeiaDeLeitura(raizes) {
  const vistos = new Set(raizes.map((a) => resolve(a.path)));
  const somados = [];
  const ondemand = [];
  const naoMedidos = [];
  const inexistentes = [];
  const profundidadeEstourada = [];
  const fila = raizes.map((a) => ({ abs: resolve(a.path), raw: a.raw, prof: 0 }));

  const resolveRef = (origem, ref) => {
    const relArquivo = resolve(dirname(origem), ref);
    if (existsSync(relArquivo)) return relArquivo;
    const relRepo = resolve(repo, ref);
    return existsSync(relRepo) ? relRepo : relArquivo;
  };

  while (fila.length) {
    const no = fila.shift();
    const achados = analisaArquivo(no.raw);
    const origemNome = basename(no.abs);
    if (no.prof >= CADEIA_PROFUNDIDADE_MAX && achados.some((a) => a.modo === 'obrigatoria')) {
      // para aqui e diz ONDE parou: cadeia funda demais é sintoma, continuar
      // descendo em silêncio devolveria um número que ninguém consegue conferir,
      // e um aviso sem o nome do arquivo não diz ao operador onde cortar.
      profundidadeEstourada.push(relativo(no.abs));
      continue;
    }
    for (const a of achados) {
      if (a.modo !== 'obrigatoria') {
        // ponteiro reconhecido e deliberadamente NÃO cobrado — o Contrato quer o
        // detalhe apontado (R5). Registrado só quando é doc de verdade, pra o
        // relatório mostrar o que ficou de fora sem virar lista de crase solta.
        if (!a.foraDoRepo && !a.ref.includes('*')) {
          const alvo = resolveRef(no.abs, a.ref);
          // `vistos` já contém as raízes (CLAUDE.md + os @imports que ele puxa).
          // Sem esta guarda o relatório listava um arquivo em "apontados e NÃO
          // cobrados" ao mesmo tempo que o contava em "escopo carregado" — o
          // repo real (`@AGENTS.md` na linha 1) exibia as duas coisas na
          // mesma tela. Relatório que se contradiz é bug, não cosmético.
          if (vistos.has(alvo)) continue;
          if (existsSync(alvo) && statSync(alvo).isFile() && CADEIA_EXT.test(alvo)) {
            const rel = relativo(alvo);
            if (!ondemand.some((o) => o.path === rel)) {
              ondemand.push({ path: rel, via: origemNome, tokens: tokens(statSync(alvo).size) });
            }
          }
        }
        continue;
      }
      if (a.foraDoRepo) {
        naoMedidos.push({ ref: a.ref, via: origemNome, motivo: 'fora do repo (orçamento global)' });
        continue;
      }
      // Glob é família, não arquivo: `docs/prompts/frentes/*` é "o source exigido
      // pela frente da vez", um por tarefa, não os 15. Somar a família inteira
      // inventava número (o caso real saltava de ~9k pra 677k tokens na primeira
      // rodada desta regra). Expande, mostra o tamanho da exposição, não soma.
      if (a.ref.includes('*')) {
        const casados = expandeGlob(repo, a.ref).filter((p) => CADEIA_EXT.test(p));
        if (!casados.length) {
          inexistentes.push({ ref: a.ref, via: origemNome, linha: a.linha });
        } else {
          const b = casados.reduce((s, p) => s + statSync(p).size, 0);
          naoMedidos.push({
            ref: a.ref,
            via: origemNome,
            motivo: `glob: ${casados.length} arquivo(s), ≈${tokens(b)} tokens se todos — seleção por tarefa, custo não medido`,
          });
        }
        continue;
      }
      for (const alvo of [resolveRef(no.abs, a.ref)]) {
        if (!existsSync(alvo)) {
          // só cobra o que se anuncia como documento: ref sem extensão pode ser
          // pasta, comando ou prosa, e acusar tudo viraria ruído que desliga o check.
          if (CADEIA_EXT.test(alvo)) inexistentes.push({ ref: a.ref, via: origemNome, linha: a.linha });
          continue;
        }
        if (statSync(alvo).isDirectory()) {
          naoMedidos.push({ ref: a.ref, via: origemNome, motivo: 'diretório — custo não medido' });
          continue;
        }
        if (!CADEIA_EXT.test(alvo)) continue; // código/config: fora desta conta (ver limites)
        if (vistos.has(alvo)) continue; // ciclo ou repetição: paga uma vez
        vistos.add(alvo);
        let raw;
        try {
          raw = readFileSync(alvo, 'utf8');
        } catch {
          naoMedidos.push({ ref: a.ref, via: origemNome, motivo: 'ilegível nesta máquina' });
          continue;
        }
        const bytes = Buffer.byteLength(raw);
        somados.push({ path: alvo, bytes, prof: no.prof + 1, via: origemNome, trecho: a.trecho });
        fila.push({ abs: alvo, raw, prof: no.prof + 1 });
      }
    }
  }
  const bytes = somados.reduce((s, a) => s + a.bytes, 0);
  // a mesma ref citada duas vezes no mesmo arquivo é um achado, não dois
  const unico = (lista, chave) => {
    const visto = new Set();
    return lista.filter((x) => !visto.has(chave(x)) && visto.add(chave(x)));
  };
  return {
    bytes,
    somados,
    ondemand,
    naoMedidos: unico(naoMedidos, (x) => `${x.via}|${x.ref}|${x.motivo}`),
    inexistentes: unico(inexistentes, (x) => `${x.via}|${x.ref}`),
    profundidadeEstourada,
  };
}

function checaPathsMortos(arquivos) {
  for (const { path, raw } of arquivos) {
    raw.split('\n').forEach((linha, i) => {
      for (const re of PATHS_MORTOS) {
        if (re.test(linha)) {
          fail('R4-path-morto', `${basename(path)}:${i + 1} cita caminho inválido nesta máquina → ${linha.trim().slice(0, 100)}`);
          break;
        }
      }
    });
  }
}

/** `AAAA-MM` de hoje — o log de roteamento rotaciona por nome de arquivo */
function mesCorrente(d = new Date()) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

/**
 * Log de roteamento, ou null quando o hook ainda não grava (fail-open).
 *
 * Duas fontes, nesta ordem:
 *  1. `docs/ai/metrics/roteamento.jsonl` — **canônica**, versionada, sem rotação por mês.
 *     É o endereço que o orçamento vN (ORÇ-3) nomeia, e o que o gate desta auditoria lê.
 *  2. `state/roteamento-<AAAA-MM>.jsonl` — a rotativa que `M-i3` ligou. Fica porque o
 *     mecanismo (i) depende de M18, que é PARCIAL: enquanto o hook grava ali, apagar a
 *     leitura cegaria a regra sem ninguém notar.
 * `AUC_ROTEAMENTO_DIR` continua ganhando das duas (é como os testes apontam o log).
 */
function logRoteamento(mes) {
  const nome = `roteamento-${mes}.jsonl`;
  const brain = join(dirname(new URL(import.meta.url).pathname), '..');
  const dirEnv = process.env.AUC_ROTEAMENTO_DIR;
  // Quando a env está setada ela é AUTORITATIVA: só olha ali. Sem isso o teste de
  // "arquivo ausente" dependeria de o disco da máquina não ter o log canônico — e
  // passaria hoje e falharia no dia em que o hook começasse a gravar.
  const candidatos = dirEnv
    ? [join(dirEnv, 'roteamento.jsonl'), join(dirEnv, nome)]
    : [
        join(brain, 'docs/ai/metrics/roteamento.jsonl'),
        join(brain, 'state', nome),
      ];
  return candidatos.find((c) => existsSync(c)) ?? null;
}

/** MECANICA | EXECUCAO | JULGAMENTO, ou null — aceita acento e caixa livres */
function natureza(v) {
  if (typeof v !== 'string') return null;
  const s = norm(v);
  if (s.startsWith('mecanica')) return 'MECANICA';
  if (s.startsWith('execucao')) return 'EXECUCAO';
  if (s.startsWith('julgamento')) return 'JULGAMENTO';
  return null;
}

/** arquivo de frontmatter do agent, ou null quando o tipo não tem onde declarar `tools:` */
function arquivoDeAgent(nome) {
  if (typeof nome !== 'string' || !/^[A-Za-z0-9._-]+$/.test(nome)) return null;
  const candidatos = [
    join(repo, '.claude', 'agents', `${nome}.md`),
    join(process.env.HOME ?? '', '.claude', 'agents', `${nome}.md`),
    join(dirname(new URL(import.meta.url).pathname), '..', 'agents', `${nome}.md`),
  ];
  return candidatos.find((c) => existsSync(c)) ?? null;
}

function declaraTools(path) {
  let raw;
  try {
    raw = readFileSync(path, 'utf8');
  } catch {
    return true; // arquivo ilegível não vira acusação: gate não acusa o que não leu
  }
  if (!raw.startsWith('---')) return false;
  const fim = raw.indexOf('\n---', 3);
  return /^tools\s*:/m.test(fim === -1 ? raw : raw.slice(0, fim));
}

/* ────────────────────────────────────────────────────────────────────────────
 * R5-orcamento-vN — o orçamento aprovado, publicado com instrumento e versão.
 * ──────────────────────────────────────────────────────────────────────────── */

/**
 * Versão do Claude Code instalada nesta máquina.
 * Fonte: `~/.claude/.last-update-result.json`, campo `version_to` — que é o registro do
 * próprio updater. NÃO lemos `~/.claude.json`: aquele arquivo carrega `mcpServers` com
 * segredo em claro, e o item 3 do escopo desta rodada o põe fora de alcance; o
 * `lastReleaseNotesSeen` que ele traz também não é a versão instalada, é a última nota
 * lida. Máquina sem o arquivo devolve `null` e o check segue sem citar versão.
 */
function versaoInstalada() {
  const p = join(process.env.HOME ?? '', '.claude', VERSAO_ARQUIVO);
  try {
    const j = JSON.parse(readFileSync(p, 'utf8'));
    const v = typeof j.version_to === 'string' ? j.version_to : null;
    return v && /^\d+\.\d+\.\d+$/.test(v) ? { versao: v, fonte: `~/.claude/${VERSAO_ARQUIVO}` } : null;
  } catch {
    return null;
  }
}

/**
 * cenário de startup do repo, pelo lugar dele na frota. A raiz da frota vem da env
 * `AUC_FROTA_DIR` (ex.: `~/dev/minha-org`); sem ela, ou com o repo fora dela → null
 */
function cenarioDoRepo() {
  const base = process.env.AUC_FROTA_DIR ? resolve(process.env.AUC_FROTA_DIR) : null;
  if (!base || !repo.startsWith(`${base}/`)) return null;
  const rel = repo.slice(base.length + 1);
  // `platform/governanca` antes de `platform/` genérico: a lista já está nessa ordem
  return ORC1_CENARIOS.find((c) => rel === c.prefixo || rel.startsWith(c.prefixo)) ?? null;
}

/**
 * Lê a `description:` do frontmatter de um agent, inclusive em bloco YAML (`>-`, `|`),
 * que é como metade dos agents da casa escreve. Sem isso o `oracle` media 2 B.
 * Devolve string vazia quando não há frontmatter ou não há campo.
 */
function descricaoDeAgent(raw) {
  if (!raw.startsWith('---')) return '';
  const fim = raw.indexOf('\n---', 3);
  const fm = fim === -1 ? raw : raw.slice(3, fim);
  const linhas = fm.split('\n');
  const i = linhas.findIndex((l) => /^description\s*:/.test(l));
  if (i === -1) return '';
  const cabeca = linhas[i].replace(/^description\s*:\s*/, '').trim();
  if (cabeca && !/^[>|][-+]?\d*$/.test(cabeca)) return cabeca.replace(/^['"]|['"]$/g, '');
  const corpo = [];
  for (const l of linhas.slice(i + 1)) {
    if (l.trim() === '') continue;
    if (!/^\s/.test(l)) break; // voltou à coluna 0: acabou o bloco
    corpo.push(l.trim());
  }
  return corpo.join(' ');
}

/** descriptions visíveis nesta sessão: índice global + `<repo>/.claude/agents` */
function descricoesDeAgents() {
  const out = [];
  const fontes = [
    { dir: join(process.env.HOME ?? '', '.claude', 'agents'), escopo: 'global' },
    { dir: join(repo, '.claude', 'agents'), escopo: 'local' },
  ];
  for (const { dir, escopo } of fontes) {
    if (!existsSync(dir)) continue;
    for (const a of mdRecursivo(dir)) {
      let raw;
      try {
        raw = readFileSync(a, 'utf8');
      } catch {
        continue;
      }
      const d = descricaoDeAgent(raw);
      if (!d) continue;
      out.push({ nome: basename(a, '.md'), escopo, tokens: tokens(Buffer.byteLength(d)) });
    }
  }
  return out;
}

/**
 * ORÇ-1 e ORÇ-4. A assimetria entre os dois é deliberada e vem da mesma doutrina que já
 * governa a cadeia de leitura (§D9, "ref pra fora do repo é orçamento global"):
 *  - ORÇ-1 é **só publicado**. Este script não mede `/context`; cobrar startup aqui seria
 *    inventar número, e a própria aprovação do bloco D manda WARN, não FAIL.
 *  - ORÇ-4 **só cobra o que é do repo**. Description de agent global custa igual em todo
 *    repo da frota: reprovar `clients/x` por um arquivo de `~/.claude/agents` mudaria o
 *    veredito de repo de cliente por causa de config global — é o item 4 do escopo
 *    desta rodada. Global vira WARN, sempre.
 *
 * ⚠ `rev-12`: o ramo local também era FAIL por padrão, e isso reprovava repo da frota no
 * mesmo dia em que a regra nasceu. Pior, `<repo>/.claude/agents/` aceita **symlink** para
 * `~/.claude/agents/` (é o bug de walker que `V-escopo` consertou), logo uma mudança
 * global podia reprovar um repo de `clients/` por um arquivo que não é dele. A regra passa
 * a publicar **WARN por padrão** nos dois escopos; `--roteamento-estrito` é que reprova o
 * ramo local — mesmo interruptor de R9, mesma doutrina: gate novo não nasce vermelho na
 * frota inteira.
 */
function checaOrcamentoVN() {
  const v = versaoInstalada();
  // C1 é "fora de repo" — nenhum repo é C1, e rotular `labs/` ou `assets` de C1 seria
  // publicar o número errado. Repo sem cenário sai sem linha de ORÇ-1, de propósito.
  const alvoCen = cenarioDoRepo();
  info.push(
    `orçamento vN (calibrado em CC ${VERSAO_CALIBRACAO})${v ? ` · instalado ${v.versao} (${v.fonte})` : ' · versão instalada não legível nesta máquina'}`,
  );
  if (v && v.versao !== VERSAO_CALIBRACAO) {
    warn(
      'R5-orcamento-vN',
      `orçamento vN medido em CC ${VERSAO_CALIBRACAO} e a máquina roda ${v.versao} — os números de ORÇ-1 são do instrumento \`/context\` naquela versão; re-medir antes de citar (regra 1 do orçamento: todo número carrega o instrumento)`,
    );
  }
  if (alvoCen) {
    info.push(
      `  ↳ ORÇ-1 ${alvoCen.id} (${alvoCen.rotulo}): meta ${alvoCen.meta} · teto ${alvoCen.teto} · medido 2026-09-11 ${alvoCen.hoje} tok — instrumento \`/context\` (6 de 10 categorias), entrypoint \`sdk-cli\`, headless. NÃO é o startup real e NÃO é cobrado aqui: este script não mede \`/context\``,
    );
  }

  const descs = descricoesDeAgents();
  if (!descs.length) return;
  const soma = descs.reduce((s, d) => s + d.tokens, 0);
  const nLocais = descs.filter((d) => d.escopo === 'local').length;
  info.push(
    `ORÇ-4 descriptions de subagent: ${soma} tok em ${descs.length} agent(s)${nLocais ? ` (${nLocais} no repo)` : ''} — teto interno ${ORC4_TETO_DURO}, alerta ${ORC4_ALERTA}, sub-teto por description ${ORC4_SUBTETO}; teto do harness (M08) ${ORC4_TETO_HARNESS}`,
  );
  if (soma > ORC4_TETO_DURO) {
    warn(
      'R5-orcamento-vN',
      `descriptions somam ${soma} tok > teto interno ${ORC4_TETO_DURO} — o índice é majoritariamente global, logo WARN: quem corta é o dono de \`~/.claude/agents\`, não este repo`,
    );
  } else if (soma > ORC4_ALERTA) {
    warn('R5-orcamento-vN', `descriptions somam ${soma} tok > alerta ${ORC4_ALERTA} (teto ${ORC4_TETO_DURO}) — abre revisão, não reprova`);
  }
  for (const d of descs.filter((x) => x.tokens > ORC4_SUBTETO).sort((a, b) => b.tokens - a.tokens)) {
    const msg = `description de \`${d.nome}\` tem ${d.tokens} tok > sub-teto ${ORC4_SUBTETO} — description inflada move o índice antes de a soma morder`;
    if (d.escopo !== 'local') {
      warn('R5-orcamento-vN', `${msg} (índice global)`);
    } else if (roteamentoEstrito) {
      fail('R5-orcamento-vN', `${msg} (\`.claude/agents/\` deste repo) — R5 ESTRITO (reprova)`);
    } else {
      warn(
        'R5-orcamento-vN',
        `${msg} (\`.claude/agents/\` deste repo) — WARN-only (ORÇ-4 ainda não é obrigatório; --roteamento-estrito reprova)`,
      );
    }
  }
}

/**
 * R9-roteamento — vereditos de i.4 sobre o log do mês.
 * Todo veredito passa por `veredito()`, que é `warn` enquanto R9_WARN_ONLY estiver ligado.
 * A ausência do arquivo é sempre aviso, nunca problema, independentemente desse flag.
 */
function checaRoteamento() {
  const mes = mesCorrente();
  const arquivo = logRoteamento(mes);
  if (!arquivo) {
    // **NÃO MEDIDO — não é falha.** O mecanismo (i) depende de M18, que segue PARCIAL
    // (o payload de `SubagentStart`/`SubagentStop` não traz modelo nem tokens; a
    // correlação é externa). Estourar o check por ausência do arquivo deixaria os 18
    // repos da frota vermelhos no dia 1 por um arquivo que ninguém escreveu ainda.
    warn(
      'R9-roteamento',
      `KPI 3 NÃO MEDIDO — sem \`docs/ai/metrics/roteamento.jsonl\` nem \`state/roteamento-${mes}.jsonl\`; telemetria não instalada (M18 PARCIAL). Fail-open por desenho: a regra não inventa KPI sobre log que não existe`,
    );
    return;
  }

  let bruto;
  try {
    bruto = readFileSync(arquivo, 'utf8');
  } catch (e) {
    // o gate roda em todo repo da casa: log ilegível vira aviso, nunca exceção
    warn('R9-roteamento', `roteamento-${mes}.jsonl existe e não pôde ser lido (${e.code ?? 'erro'}) — nenhum veredito emitido`);
    return;
  }

  const linhas = [];
  let invalidas = 0;
  for (const l of bruto.split('\n')) {
    const s = l.trim();
    if (!s) continue;
    try {
      // `JSON.parse` só garante SINTAXE. `null`, `[]` e `3` são JSON válido e passavam
      // pelo `try` inteiros, estourando adiante em `l.natureza_estrutural` — e o arquivo
      // lido é o log CANÔNICO da frota (`docs/ai/metrics/roteamento.jsonl`): uma linha
      // ruim escrita pelo hook derrubava o `escopo:check` de TODO repo da casa. Só
      // objeto entra no denominador; o resto é linha inválida, como a que não parseia.
      const v = JSON.parse(s);
      if (v && typeof v === 'object' && !Array.isArray(v)) linhas.push(v);
      else invalidas += 1;
    } catch {
      invalidas += 1;
    }
  }
  if (invalidas) {
    warn('R9-roteamento', `${invalidas} linha(s) de roteamento-${mes}.jsonl não parseiam ou não são objeto — fora de todo denominador`);
  }
  if (!linhas.length) {
    warn('R9-roteamento', `roteamento-${mes}.jsonl sem execução registrada — nenhum veredito emitido`);
    return;
  }

  const n = linhas.length;
  // WARN-only continua sendo o padrão de M-i3; `--roteamento-estrito` é o que faz a
  // regra REPROVAR. Quem roda o portão da auditoria passa a flag; a varredura da frota
  // não passa, e por isso um KPI global não pinta 18 repos de vermelho.
  const modoEstrito = roteamentoEstrito || !R9_WARN_ONLY;
  const veredito = modoEstrito ? fail : warn;
  const pct = (x, base) => `${((x / base) * 100).toFixed(1)}%`;
  info.push(
    `roteamento: ${n} execução(ões) em ${relativo(arquivo)}${modoEstrito ? ' — R9 ESTRITO (reprova)' : ' — R9 em WARN-only (a telemetria ainda não é obrigatória; --roteamento-estrito reprova)'}`,
  );

  // KPI 3 — MECÂNICA em TOPO ≤ 5% das execuções do mês.
  //
  // Duas réguas, e P-1 (decisão do operador) ainda não disse qual é a contratual:
  //  - V1 **estrutural** — `natureza_estrutural`, derivada por regra R0–R7 sobre os blocos
  //    `tool_use` do transcript. É computável sem o chamador cooperar, e é a que o
  //    orçamento vN chama de "variante nomeada".
  //  - V0 **declarada** — `natureza_declarada`, o marcador `NATUREZA:` da 1ª mensagem.
  //    Depende de o chamador declarar, e a cobertura entra no relato.
  // A regra publica o KPI sob a régua que a LINHA oferece, dizendo qual usou — nunca
  // mistura as duas num denominador só, e nunca inventa PASS por ausência.
  for (const [chave, rotulo] of [
    ['natureza_estrutural', 'V1 estrutural'],
    ['natureza_declarada', 'V0 declarada'],
  ]) {
    const comRegua = linhas.filter((l) => natureza(l[chave]));
    if (!comRegua.length) continue;
    const mecTopo = comRegua.filter((l) => natureza(l[chave]) === 'MECANICA' && l.tier === 'TOPO');
    const relato = `KPI 3 (MECÂNICA em TOPO, ${rotulo}) ${pct(mecTopo.length, comRegua.length)} (${mecTopo.length}/${comRegua.length}) · cobertura de \`${chave}\` ${pct(comRegua.length, n)} (${comRegua.length}/${n})`;
    if (mecTopo.length / comRegua.length > R9_KPI3_TETO) {
      veredito('R9-roteamento', `${relato} — acima do teto de ${R9_KPI3_TETO * 100}%`);
    } else {
      info.push(`  ↳ ${relato} — dentro do teto de ${R9_KPI3_TETO * 100}%`);
    }
  }
  const declaradas = linhas.filter((l) => natureza(l.natureza_declarada));
  if (!declaradas.length && !linhas.some((l) => natureza(l.natureza_estrutural))) {
    warn('R9-roteamento', `KPI 3 NÃO COMPUTÁVEL em ${n} execução(ões) — nenhuma linha traz \`natureza_estrutural\` nem \`natureza_declarada\``);
  }
  if (declaradas.length && declaradas.length < n) {
    const sem = n - declaradas.length;
    warn(
      'R9-roteamento',
      `KPI 3 não computável em ${sem} de ${n} execuções (${pct(sem, n)}) — sem marcador \`NATUREZA:\` na 1ª mensagem; cobertura ${pct(declaradas.length, n)}`,
    );
  }

  // Divergência declarada × estrutural — é o achado, não o erro. O limiar é decisão do
  // operador (P-1), então a regra publica a taxa com o n em vez de inventar um corte.
  const comAsDuas = linhas.filter((l) => natureza(l.natureza_declarada) && natureza(l.natureza_estrutural));
  const divergentes = comAsDuas.filter((l) => natureza(l.natureza_declarada) !== natureza(l.natureza_estrutural));
  if (divergentes.length) {
    warn(
      'R9-roteamento',
      `natureza_declarada ≠ natureza_estrutural em ${pct(divergentes.length, comAsDuas.length)} (${divergentes.length}/${comAsDuas.length}) — limiar pendente de decisão do operador; a divergência é o achado`,
    );
  }

  // `tier: INDETERMINADO` — baseline 3,4% (28/816 transcripts sem `message.model`).
  const indeterminados = linhas.filter((l) => l.tier === 'INDETERMINADO').length;
  if (indeterminados / n > R9_TIER_INDETERMINADO_BASE) {
    warn(
      'R9-roteamento',
      `tier INDETERMINADO em ${pct(indeterminados, n)} (${indeterminados}/${n}) — acima do baseline de ${(R9_TIER_INDETERMINADO_BASE * 100).toFixed(1)}% (28/816): modelo não resolvido no transcript`,
    );
  }

  // `fonte: indisponivel` — outra falha, e mais grave: a telemetria está cega.
  const cegas = linhas.filter((l) => l.fonte === 'indisponivel').length;
  if (cegas / n > R9_FONTE_INDISPONIVEL_TETO) {
    veredito(
      'R9-roteamento',
      `fonte indisponível em ${pct(cegas, n)} (${cegas}/${n}) — acima do teto de ${R9_FONTE_INDISPONIVEL_TETO * 100}%: a telemetria está cega`,
    );
  }

  // Retorno por `agent_type` — contrato de g.4 ("≤ 20 linhas ou grave em <arquivo>").
  const porTipo = new Map();
  for (const l of linhas) {
    const t = typeof l.agente === 'string' && l.agente ? l.agente : '(sem agent_type)';
    if (!porTipo.has(t)) porTipo.set(t, []);
    porTipo.get(t).push(l);
  }
  for (const [tipo, execs] of [...porTipo].sort((a, b) => b[1].length - a[1].length)) {
    const comRet = execs.filter((l) => Number.isFinite(l.ret_tok));
    if (!comRet.length) continue;
    const acima = comRet.filter((l) => l.ret_tok > R9_RET_TOK_TETO).length;
    if (acima / comRet.length > R9_RET_TOK_FRACAO) {
      const acimaDiv4 = comRet.filter((l) => l.ret_tok > R9_RET_TOK_TETO_DIV4).length;
      veredito(
        'R9-roteamento',
        `\`${tipo}\` devolve acima do teto de ${R9_RET_TOK_TETO} tok em ${pct(acima, comRet.length)} (${acima}/${comRet.length}) das execuções — pela régua ÷4 (${R9_RET_TOK_TETO_DIV4} tok) seriam ${acimaDiv4}`,
      );
    }
  }

  // ORÇ-2 — custo por tarefa-tipo, teto POR EXECUTOR. Substitui, para os 5 tipos
  // orçados, a régua única de 823 tok acima: aquela é contrato de formato de retorno
  // (20 linhas); esta é orçamento medido, e um `workflow-subagent` legitimamente devolve
  // 8.700. Regra de `S-ORÇ-2`: 0 execução acima do total, com n ≥ 3 no tipo; tipo com
  // n < 3 fica SEM validação e sai no relato, nunca como PASS silencioso.
  for (const [tipo, orc] of Object.entries(ORC2_POR_EXECUTOR)) {
    const execs = porTipo.get(tipo);
    if (!execs) continue;
    if (execs.length < ORC2_N_MINIMO) {
      info.push(`  ↳ ORÇ-2 \`${tipo}\`: ${execs.length} execução(ões) < n=${ORC2_N_MINIMO} — sem validação nesta janela`);
      continue;
    }
    for (const [campo, teto, rotulo] of [
      ['pre_tok', orc.prefixo, 'prefixo'],
      ['ret_tok', orc.retorno, 'retorno ao pai'],
      ['tot_tok', orc.total, 'total por execução'],
    ]) {
      const com = execs.filter((l) => Number.isFinite(l[campo]));
      if (!com.length) continue;
      const acima = com.filter((l) => l[campo] > teto);
      if (!acima.length) {
        info.push(`  ↳ ORÇ-2 \`${tipo}\` ${rotulo}: 0 de ${com.length} acima de ${teto} tok`);
        continue;
      }
      const pior = Math.max(...acima.map((l) => l[campo]));
      veredito(
        'R9-roteamento',
        `ORÇ-2 \`${tipo}\` ${rotulo} acima de ${teto} tok em ${acima.length} de ${com.length} execução(ões) (pior ${pior})${orc.exigivel ? '' : ' — ⚠ linha de guarda-corpo: o tipo não tem frontmatter e o prefixo não é orçável por arquivo'}`,
      );
    }
  }

  // `tools:` no frontmatter — escopado aos tipos que TÊM arquivo. Os tipos sem arquivo
  // saem num WARN separado, com o n: FAIL que nenhum trabalho em frontmatter resolve
  // treina o operador a ignorar o escopo:check inteiro.
  const semArquivo = [];
  for (const [tipo, execs] of [...porTipo].sort((a, b) => b[1].length - a[1].length)) {
    const path = arquivoDeAgent(tipo);
    if (!path) {
      semArquivo.push([tipo, execs.length]);
      continue;
    }
    if (!declaraTools(path)) {
      veredito(
        'R9-roteamento',
        `\`${tipo}\` tem arquivo de agent e não declara \`tools:\` — ${execs.length} execução(ões) sem superfície declarada (${relativo(path)})`,
      );
    }
  }
  if (semArquivo.length) {
    const total = semArquivo.reduce((s, [, q]) => s + q, 0);
    warn(
      'R9-roteamento',
      `${semArquivo.length} tipo(s) sem arquivo de agent, ${total} de ${n} execuções (${pct(total, n)}) — não há frontmatter onde declarar \`tools:\`: ${semArquivo.map(([t, q]) => `${t} (${q})`).join(', ')}`,
    );
  }
}

function main() {
  if (!existsSync(repo)) {
    console.error(`escopo:check — path não existe: ${repo}`);
    process.exit(2);
  }

  const claudeMd = join(repo, 'CLAUDE.md');
  const agentsMd = join(repo, 'AGENTS.md');

  // R2/R7 — existe CLAUDE.md?
  if (!existsSync(claudeMd)) {
    fail('R2-sem-escopo', 'CLAUDE.md não existe — o Claude Code não carrega AGENTS.md, o repo roda sem escopo local');
  }

  const { bytes, arquivos } = existsSync(claudeMd) ? escopoCarregado(claudeMd) : { bytes: 0, arquivos: [] };
  const tok = tokens(bytes);
  info.push(`escopo carregado: ${bytes}B ≈ ${tok} tokens (${arquivos.map((a) => basename(a.path)).join(' + ') || '—'})`);

  // R5 — orçamento do arquivo
  if (tok > TETO_LOCAL) fail('R5-orcamento', `escopo local ${tok} tokens > teto ${TETO_LOCAL}`);
  else if (tok > ALVO_LOCAL) {
    const msg = `escopo local ${tok} tokens > alvo ${ALVO_LOCAL} (teto ${TETO_LOCAL})`;
    alvoEstrito ? fail('R5-orcamento', msg) : warn('R5-orcamento', msg);
  }

  // R5-cadeia (D9) — orçamento do que o escopo MANDA ler antes de agir
  const cadeia = cadeiaDeLeitura(arquivos);
  const tokCadeia = tokens(cadeia.bytes);
  const tokReal = tok + tokCadeia;
  if (cadeia.somados.length) {
    info.push(
      `cadeia de leitura obrigatória: +${cadeia.bytes}B ≈ ${tokCadeia} tokens em ${cadeia.somados.length} arquivo(s) → custo real ≈ ${tokReal} tokens`,
    );
    for (const a of cadeia.somados) {
      info.push(
        `  ↳ ${relativo(a.path)} ${a.bytes}B ≈ ${tokens(a.bytes)} tok (d${a.prof} ← ${a.via})`,
      );
    }
    info.push(
      'heurística de texto, não interpretação: só conta ref em tom de leitura obrigatória, só segue doc (.md/.txt), não mede diretório, glob nem ref global',
    );
  }
  if (cadeia.ondemand.length) {
    const t = cadeia.ondemand.reduce((s, o) => s + o.tokens, 0);
    info.push(
      `ponteiros on-demand: ${cadeia.ondemand.length} doc(s) ≈ ${t} tokens apontados e NÃO cobrados (é o que o Contrato quer — detalhe apontado, não colado)`,
    );
  }
  for (const x of cadeia.inexistentes) {
    fail(
      'R4-cadeia-stale',
      `${x.via}:${x.linha} manda ler \`${x.ref}\` antes de agir — arquivo não existe (o escopo mente sobre o repo)`,
    );
  }
  for (const x of cadeia.naoMedidos) {
    warn('R5-cadeia', `${x.via} manda ler \`${x.ref}\` — ${x.motivo}, não entra na soma`);
  }
  if (cadeia.profundidadeEstourada.length) {
    warn(
      'R5-cadeia',
      `cadeia mais funda que a profundidade máxima (${CADEIA_PROFUNDIDADE_MAX} níveis) em ${cadeia.profundidadeEstourada.join(', ')} — o custo abaixo desse ponto não foi medido`,
    );
  }
  if (cadeia.somados.length) {
    if (tokReal > TETO_CADEIA) {
      fail(
        'R5-cadeia',
        `custo real da sessão ${tokReal} tokens > teto ${TETO_CADEIA} (CLAUDE.md ${tok} + cadeia obrigatória ${tokCadeia}) — escopo pequeno não é escopo barato`,
      );
    } else if (tokReal > ALVO_CADEIA) {
      const msg = `custo real da sessão ${tokReal} tokens > alvo ${ALVO_CADEIA} (teto ${TETO_CADEIA})`;
      alvoEstrito ? fail('R5-cadeia', msg) : warn('R5-cadeia', msg);
    }
  }

  const texto = arquivos.map((a) => a.raw).join('\n');

  // R7 — rodapé de versão
  if (existsSync(claudeMd) && !texto.includes(CONTRATO)) {
    fail('R7-rodape', `falta o rodapé \`${CONTRATO}\` no CLAUDE.md`);
  }

  // Template — seções obrigatórias
  if (existsSync(claudeMd)) {
    const headings = [...texto.matchAll(/^#{2,3}\s+(.+)$/gm)].map((m) => norm(m[1]));
    for (const s of SECOES) {
      if (!headings.some((h) => h.startsWith(s) || h.includes(s))) {
        fail('template', `falta a seção "${s}" no CLAUDE.md`);
      }
    }
  }

  // R4 — paths mortos
  checaPathsMortos(arquivos);

  // R8 — fonte única: AGENTS.md ponteiro (ou importado pelo CLAUDE.md)
  if (existsSync(agentsMd)) {
    // Blocos auto-gerenciados não são escopo humano: o `next dev` reescreve o
    // `nextjs-agent-rules` a cada run, então cobrá-lo do orçamento do ponteiro
    // exigiria brigar com o framework toda sessão. Contam zero.
    const aBytes = Buffer.byteLength(
      readFileSync(agentsMd, 'utf8').replace(
        /<!-- BEGIN:nextjs-agent-rules -->[\s\S]*?<!-- END:nextjs-agent-rules -->/g,
        '',
      ),
      'utf8',
    );
    const importado = arquivos.some((a) => resolve(a.path) === resolve(agentsMd));
    if (!importado && aBytes > AGENTS_PONTEIRO_MAX) {
      fail('R8-fonte-unica', `AGENTS.md tem ${aBytes}B de conteúdo próprio e não é importado pelo CLAUDE.md — duas fontes de verdade`);
    }
    if (importado) {
      warn('R8-fonte-unica', 'CLAUDE.md importa AGENTS.md — funciona, mas o padrão da casa é CLAUDE.md canônico + AGENTS.md ponteiro');
    }
  } else if (existsSync(claudeMd)) {
    warn('R8-fonte-unica', 'sem AGENTS.md — agents que não leem CLAUDE.md (ex. Codex) ficam sem escopo');
  }

  // R6 — MCP ⊆ aprovados
  const mcpPath = join(repo, '.mcp.json');
  if (existsSync(mcpPath)) {
    const aprovados = mcpAprovados();
    let servers = [];
    try {
      servers = Object.keys(JSON.parse(readFileSync(mcpPath, 'utf8')).mcpServers ?? {});
    } catch {
      fail('R6-mcp', '.mcp.json inválido (JSON não parseia)');
    }
    const fora = servers.filter((s) => !aprovados.includes(s));
    if (fora.length) fail('R6-mcp', `.mcp.json declara servidor fora da lista aprovada: ${fora.join(', ')} (aprovados: ${aprovados.join(', ')})`);
    if (servers.length) info.push(`.mcp.json: ${servers.join(', ')}`);
  }

  // tooling morto
  for (const t of TOOLING_MORTO) {
    if (existsSync(join(repo, t))) fail('tooling-morto', `${t} presente — ferramenta fora de uso ainda instruindo agente`);
  }

  // custo de listagem local (.claude/agents + commands + skills)
  const dotClaude = join(repo, '.claude');
  if (existsSync(dotClaude)) {
    let listagem = 0;
    const conta = [];
    for (const sub of ['agents', 'commands', 'skills']) {
      const d = join(dotClaude, sub);
      if (!existsSync(d)) continue;
      // walker proprio: `readdirSync(recursive)` so existe a partir do 18.17 e
      // `e.parentPath` e mais novo ainda — com `engines: >=18` isso degradava em
      // silencio pra listagem nao-recursiva, subestimando o custo sem avisar.
      const arqs = mdRecursivo(d);
      if (!arqs.length) continue;
      conta.push(`${sub}: ${arqs.length}`);
      for (const a of arqs) {
        const raw = readFileSync(a, 'utf8');
        const fm = raw.split('---')[1] ?? '';
        listagem += Buffer.byteLength(fm);
      }
    }
    if (conta.length) {
      const tl = tokens(listagem);
      info.push(`.claude/ listagem: ${conta.join(' · ')} ≈ ${tl} tokens/sessão`);
      if (tl > 500) warn('R5-orcamento', `listagem local ≈ ${tl} tokens/sessão — valide se cada agent/command tem papel que o global não cobre`);
    }
  }

  // R5-orcamento-vN — o orçamento aprovado, publicado com instrumento e versão
  checaOrcamentoVN();

  // R9 — roteamento de subagent (WARN-only; sem log do mês, fail-open e exit 0)
  checaRoteamento();

  const ok = problemas.length === 0;
  if (asJson) {
    console.log(
      JSON.stringify(
        {
          repo,
          ok,
          tokens: tok,
          tokensCadeia: tokCadeia,
          tokensReais: tokReal,
          cadeia: cadeia.somados.map((a) => ({
            path: relativo(a.path),
            bytes: a.bytes,
            tokens: tokens(a.bytes),
            profundidade: a.prof,
            via: a.via,
          })),
          cadeiaNaoMedida: cadeia.naoMedidos,
          cadeiaOndemand: cadeia.ondemand,
          orcamentoVN: {
            versaoCalibracao: VERSAO_CALIBRACAO,
            versaoInstalada: versaoInstalada()?.versao ?? null,
            cenario: cenarioDoRepo()?.id ?? null,
            instrumento: 'Total do /context (6 de 10 categorias), entrypoint sdk-cli, headless — não é o startup real',
            orc1: [ORC1_C1, ...ORC1_CENARIOS].map(({ id, rotulo, meta, teto, hoje }) => ({ id, rotulo, meta, teto, hoje })),
            orc2: ORC2_POR_EXECUTOR,
            orc4: { tetoHarness: ORC4_TETO_HARNESS, tetoDuro: ORC4_TETO_DURO, alerta: ORC4_ALERTA, subteto: ORC4_SUBTETO },
            roteamento: { tetoKpi3: R9_KPI3_TETO, estrito: roteamentoEstrito || !R9_WARN_ONLY },
          },
          problemas,
          avisos,
          info,
        },
        null,
        2,
      ),
    );
  } else {
    console.log(`escopo:check — ${basename(repo)}`);
    info.forEach((i) => console.log(`  · ${i}`));
    problemas.forEach((p) => console.log(`  FAIL [${p.regra}] ${p.msg}`));
    avisos.forEach((a) => console.log(`  WARN [${a.regra}] ${a.msg}`));
    console.log(ok ? `  PASS${avisos.length ? ` (${avisos.length} aviso(s))` : ''}` : `  FAIL — ${problemas.length} problema(s)`);
  }
  process.exit(ok ? 0 : 1);
}

// Mesma rede que `scripts/posupdate-gate.mjs` já tem: erro inesperado sai legível e com
// exit code PRÓPRIO. Sem isto, uma exceção virava stack trace com exit 1 — o mesmo código
// de "regra reprovou" —, sem JSON de saída, e quem automatiza o gate lia "repo fora do
// contrato" onde o certo é "o gate não rodou". Portão que crasha é pior que portão que
// reprova. `process.exit()` dentro de `main()` não passa por aqui: encerra na hora.
try {
  main();
} catch (e) {
  console.error(`escopo:check — erro inesperado: ${e?.message ?? e}`);
  process.exitCode = 2;
}
