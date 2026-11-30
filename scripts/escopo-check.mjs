#!/usr/bin/env node
/**
 * escopo:check — validates the LLM context scope of a repo against the Context Contract v1.
 * Doc: ../docs/contrato-escopo-v1.md
 *
 * Usage:
 *   node scripts/escopo-check.mjs [path-do-repo]   # default: cwd
 *   node scripts/escopo-check.mjs --json           # output for CI
 *   node scripts/escopo-check.mjs --alvo           # treats target (1.5k) as a failure, not a warning
 *   node scripts/escopo-check.mjs --roteamento-estrito   # R9 and the ORÇ-4 sub-ceiling fail instead of warning
 *
 * Exit: 0 = pass (warnings allowed) · 1 = rule fail · 2 = usage error or unexpected error
 * of the gate itself (never confused with 1: "the gate did not run" ≠ "the repo
 * is outside the contract").
 *
 * Arguments are read from `process.argv` right here (`args.includes`): a new flag
 * needs a line in this list and a test.
 *
 * Measures two different things: the CLAUDE.md (+ `@imports`) and the **mandatory
 * reading chain** — what that file orders to be read before acting. See §D9 below.
 *
 * `R9-roteamento` reads, besides the repo, the routing log at
 * `docs/ai/metrics/roteamento.jsonl` of the repo where this script lives (canonical,
 * versioned) or the old `state/roteamento-<AAAA-MM>.jsonl`. With neither of the two the
 * rule is fail-open: it publishes **não medido** and does not fail.
 *
 * `R5-orcamento-vN` publishes the budget approved in Phase 6 of a context audit
 * (internal, not included in this repo):
 * startup per scenario (ORÇ-1), cost per task type (ORÇ-2), routing (ORÇ-3) and
 * subagent descriptions (ORÇ-4). Every number carries the instrument, the entrypoint and the
 * Claude Code version in which it was measured — without that it is not publishable.
 *
 * Zero dependencies: runs in any repo with Node 18+, no install.
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { userInfo } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';

const CONTRATO = 'contrato-escopo v1';
const TOKENS_POR_BYTE = 1 / 2.2; // calibrated against /context measured in 14 repos (2026-08-18): bytes/2.4 came out 9.8% low
const ALVO_LOCAL = 1500;
const TETO_LOCAL = 2500;
// Mandatory reading chain (D9). Ceiling = 2× the local ceiling, target = 2× the local target.
// Rationale: the repo is entitled to ONE legitimate hop — the CLAUDE.md orders reading the AGENTS.md
// or a canonical project doc — and that hop can cost, in the worst case, another whole local
// scope. Two local scopes is the limit: above that the session pays more in the
// "read first" than in the declared scope, which is exactly the hole in the real case
// (688 tokens declared, ~8.9k real). It is not a round number for aesthetics: it is the local
// ceiling applied twice, and it goes up/down together with it.
const ALVO_CADEIA = ALVO_LOCAL * 2;
const TETO_CADEIA = TETO_LOCAL * 2;
const CADEIA_PROFUNDIDADE_MAX = 3; // CLAUDE.md → AGENTS.md → doc → doc. The real case uses 2.
const CADEIA_EXT = /\.(md|mdx|markdown|txt|rst)$/i;
const AGENTS_PONTEIRO_MAX = 800; // bytes: above that AGENTS.md stopped being a pointer
const SECOES = ['identificacao', 'mapa', 'comandos', 'decisoes locais', 'divergencias', 'ponteiros'];
const TOOLING_MORTO = ['.cursorrules', '.windsurfrules', '.aiderrules', '.aider.conf.yml'];
// the machine user comes from the system, not hardcoded: running as another user,
// every legitimate `/Users/<outro>/...` turned into a false "dead path".
const USUARIO = (() => {
  try {
    return userInfo().username;
  } catch {
    return process.env.USER ?? '';
  }
})();
// R9-roteamento — subagent routing telemetry (i.4 of the context audit).
// Source: `state/roteamento-<AAAA-MM>.jsonl`, one line per subagent
// execution, written by the `SubagentStop` hook. Alternative directory: env
// `AUC_ROTEAMENTO_DIR` (used by the tests; changes nothing in normal use).
//
// BORN WARN-ONLY: while the hook that writes the log is not applied, every verdict
// goes into `avisos`, never into `problemas`. And the absence of the month file is an
// EXPLICIT fail-open: it warns and exits 0. Without that clause the gate would be red by construction on
// day 1 in every house repo (`npm run escopo:check -- <repo>` also runs in a client
// fork): the log does not exist and the starting KPI 3 is 29.2% in 30 d (170/583) against a ceiling
// of 5% — it fails by 5.8×.
const R9_WARN_ONLY = true;
const R9_KPI3_TETO = 0.05; // MECÂNICA em TOPO <= 5% of the executions with a declared nature
const R9_TIER_INDETERMINADO_BASE = 0.034; // 28/816 transcripts without `message.model` — baseline, not a goal
const R9_FONTE_INDISPONIVEL_TETO = 0.05; // above that the telemetry is blind
const R9_RET_TOK_TETO = 823; // 20 return lines at the measured density 2.41 B/tok
const R9_RET_TOK_TETO_DIV4 = 496; // the same ruler by ÷4; goes into the report, not into the decision
const R9_RET_TOK_FRACAO = 0.5; // verdict only when it goes past half of the executions of the type

/* ────────────────────────────────────────────────────────────────────────────
 * Budget vN — approved at the Phase 6 checkpoint of an internal context audit (block D of the
 * operator decisions; the text is in section 5 of the audit plan).
 *
 * Rule that governs the whole block, and it is the first of the budget: **every number
 * carries the instrument**. ORÇ-1 is the `/context` Total, entrypoint `sdk-cli`,
 * headless reading — and Phase 4 declares that this is NOT the real startup (the 1st-turn
 * block is missing, 27,327 tok in 2.1.268; the operator works in `cli`). There is no publishable
 * conversion factor: n=2 in the 2.1.268 window. That is why ORÇ-1 here is **published,
 * never enforced** — this script does not measure `/context`, and a gate that fails on a number
 * it did not measure is a gate the operator turns off.
 * ──────────────────────────────────────────────────────────────────────────── */
const VERSAO_CALIBRACAO = '2.1.268'; // Claude Code in which the whole budget vN was measured
const VERSAO_ARQUIVO = '.last-update-result.json'; // `version_to`; we never read `~/.claude.json`

// ORÇ-1 — startup per scenario. `meta` = ORÇ-1a (min(reading of 08-18, 60% of the one of 09-11));
// `teto` = ORÇ-1b, the number the gate would fail on; `hoje` = measured on 2026-09-11.
// ⚠ ORÇ-1b is a PROPOSED CEILING: the approval of block D comes with the caveat that the gate
// publishes WARN and not FAIL while the other two terms of the discount are not executed.
const ORC1_CENARIOS = [
  { id: 'C4', rotulo: 'molde templates/', prefixo: 'templates/', meta: 11137, teto: 14618.9, hoje: 18561 },
  { id: 'CB', rotulo: 'platform/governanca', prefixo: 'platform/governanca', meta: 11287, teto: 14868.9, hoje: 18811 },
  { id: 'C2', rotulo: 'repo de clients/', prefixo: 'clients/', meta: 13049, teto: 17805.9, hoje: 21748 },
  { id: 'C3', rotulo: 'repo de products/', prefixo: 'products/', meta: 12065, teto: 16166.9, hoje: 20109 },
];
const ORC1_C1 = { id: 'C1', rotulo: 'fora de repo', meta: 14120, teto: 19591.9, hoje: 23534 };

// ORÇ-2 — cost per task type, in tokens per execution. Unit = executor
// (`agent_type`), which is what is measured. Budgeted = input prefix + return to the
// parent; NOT budgeted = total tokens of the subagent (dominated by cache_read) nor
// `maxTurns` (a field that does not exist in this version). The 5 cover 521 of 556 executions in
// 30 d. Lines 1 and 2 are guardrails: the two types have no frontmatter.
const ORC2_POR_EXECUTOR = {
  'workflow-subagent': { exec30d: 315, prefixo: 88500, retorno: 8700, total: 97200, exigivel: false },
  'general-purpose': { exec30d: 118, prefixo: 55900, retorno: 3600, total: 59500, exigivel: false },
  'revisor-da-casa': { exec30d: 36, prefixo: 19300, retorno: 2000, total: 21300, exigivel: true },
  'code-review-expert': { exec30d: 28, prefixo: 23600, retorno: 3400, total: 27000, exigivel: true },
  Explore: { exec30d: 24, prefixo: 24000, retorno: 5600, total: 29600, exigivel: true },
};
// `S-ORÇ-2`: a type that does not reach n=3 in the window stays WITHOUT validation, per type.
// The fixed threshold "≥30 of each type" was dropped because `Explore` has 24 executions in 30 d:
// the universe of the type is the ceiling, not a chosen threshold.
const ORC2_N_MINIMO = 3;

// ORÇ-4 — subagent descriptions. Harness ceiling (M08) = 15,000 tok summed; measured
// on 2026-09-11 = 956 tok / 9 agents = 6.4% of the ceiling. The harness ceiling is NOT the binding
// constraint (15,000 would be 63.8% of the whole `/context` of C1): what rules is ORÇ-1b, and
// that is why the internal ceiling is a guardrail derived from the design, not from M08.
const ORC4_TETO_HARNESS = 15000; // M08
const ORC4_TETO_DURO = 2550; // design point 2,337 + slack of 2 agents (213 ≈ 2 × 106.2)
const ORC4_ALERTA = 2350; // the design point rounded: the 23rd agent opens a review
const ORC4_SUBTETO = 150; // 330 B ÷ 2.2, under the divisor of this script; 1.41× the average of 106.2

const PATHS_MORTOS = [
  /~\/work\b/,
  /\/Users\/[^/\s"']+\/work\//,
  /\/home\/[^/\s"']+\//,
  new RegExp(`/Users/(?!${USUARIO.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b)[A-Za-z0-9._-]+/`),
];

const args = process.argv.slice(2);
const asJson = args.includes('--json');
const alvoEstrito = args.includes('--alvo');
// `--roteamento-estrito` is the R9 switch: without it the rule publishes WARN, with it
// it fails. It exists because this gate runs on the whole fleet — client forks included —
// and the starting KPI 3 is 29.2% in 30 d against a ceiling of 5%: turning FAIL on by default
// would leave 18 repos red over a number that is global, not of the repo. See §R9.
// The same switch governs the ORÇ-4 sub-ceiling since `rev-12` — same reason, same
// fleet; see the comment of `checaOrcamentoVN`.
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

/** readable path in the report: relative to the repo when it is inside it */
function relativo(abs) {
  return abs.startsWith(`${repo}/`) ? abs.slice(repo.length + 1) : abs;
}

/**
 * All .md files under a directory, without depending on a new fs API.
 *
 * Two decisions, and they are different on purpose:
 *  - FILE resolves by `statSync`, which FOLLOWS symlinks: in `~/.claude/agents` **3 of the
 *    9** agents are symlinks to another repo, and `e.isFile()` is false on a
 *    symlink — the dirent walker lost a third of the index and underestimated the cost
 *    silently, the same failure mode that the comment on `readdirSync(recursive)`
 *    below already names. A broken symlink falls into the `catch` and disappears.
 *  - RECURSION resolves by the dirent, which does NOT follow a directory symlink. Descending through a
 *    directory symlink is what the old walker never did: it would open a cycle (today what
 *    held it was the OS `ELOOP` falling into a generic `catch` — it worked by
 *    accident) and would sweep a whole tree outside the scope, with no depth ceiling.
 */
function mdRecursivo(dir, acc = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      mdRecursivo(p, acc); // dirent: only a real directory, never a directory symlink
      continue;
    }
    if (!e.name.endsWith('.md')) continue;
    let st;
    try {
      st = statSync(p);
    } catch {
      continue; // broken symlink: does not exist for the agent, does not count for the budget
    }
    if (st.isFile()) acc.push(p);
  }
  return acc;
}

function mcpAprovados() {
  // the approved list can live as data in `config/mcp-aprovados.json` (`{ "aprovados": [...] }`) in the repo
  // where this script lives (not shipped); without the file, the example list of the `return` below applies
  const candidatos = [join(dirname(new URL(import.meta.url).pathname), '..', 'config', 'mcp-aprovados.json')];
  for (const c of candidatos) {
    try {
      return JSON.parse(readFileSync(c, 'utf8')).aprovados;
    } catch {}
  }
  return ['cloudflare', 'context7', 'lean-ctx', 'vercel'];
}

/** resolves @imports (1 level of recursion, as CC does) and returns total bytes + list */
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
 * D9 — mandatory reading chain
 *
 * The budget measured the size of the CLAUDE.md and was blind to what it ORDERS to be read.
 * Case that proved the hole (a real repo): CLAUDE.md of 1,513B ≈ 688 tokens, the smallest of the
 * house, well within the ceiling — and ≈8.9k tokens of real cost per session (/context
 * measured ~8.3k; the difference is the slack of the bytes÷2.2 calibration), because the
 * file opened with "## Ordem de leitura obrigatória" + 8 items, and item 2
 * (`AGENTS.md`) ordered reading 7 others. It passed the check while paying 12× the measured.
 *
 * WHAT THIS IS: a heuristic over PT-BR text (with a bit of EN), not
 * interpretation. It classifies each sentence as MANDATORY (reading verb +
 * unconditional precedence → adds to the cost) or ON-DEMAND (pointer, conditional,
 * "sob demanda" → listed, not added). A list item without a verb inherits the mode of the
 * heading or of the guide line that opened the list — that is how the house writes:
 * the "obrigatória" is in the section title, not in each item.
 *
 * WHAT THIS DOES NOT CATCH (limits declared here, not discovered in production):
 *  - it does not interpret. An order without a recognized verb ("o manifesto rege tudo",
 *    "nada acontece sem o protocolo") slips through;
 *  - it only follows documentation files (.md/.mdx/.markdown/.txt/.rst). A ref to code
 *    or config (`package.json`, `plans.ts`) does not count: reading source is the agent
 *    working, not loaded scope — but it is a real cost that this count does not show;
 *  - a directory and a glob that matches nothing go in as "não medido", never added:
 *    measuring a whole folder would turn a vague pointer into an invented number;
 *  - a ref to outside the repo (`~/.claude/...`, `/Users/...`) is listed and not added —
 *    that is global budget (§Camadas 1-3); charging it here would count twice;
 *  - scope inheritance is by heading, without nesting: a `###` inside a mandatory
 *    section restarts the scope;
 *  - it measures what the scope ORDERS to read, not what the agent actually read. It is an
 *    instruction ceiling, not telemetry.
 * ──────────────────────────────────────────────────────────────────────────── */

/** Mandatory reading triggers, harvested from real house CLAUDE.md/AGENTS.md files. */
const CADEIA_GATILHOS = [
  /ordem de leitura/, // real case: "## Ordem de leitura obrigatória"
  /leitura obrigatoria/,
  /\ble(ia|r) antes\b/, // real case, AGENTS.md: "## Leia antes de agir"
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
 * Vetoes: they knock the trigger down in the same sentence. Two families, both real:
 *  - ON-DEMAND — the Contract WANTS the detail to be pointed to, not pasted. A pointer
 *    is not a session cost ("Detalhe + scripts em `docs/ai/FERRAMENTA.md`").
 *  - CONDITIONAL — reading tied to a subject, not to the session. A real repo orders
 *    "ler `node_modules/next/dist/docs/` antes de mexer em routing": whoever does not touch
 *    routing does not pay. Charging that always would inflate the budget out of fear.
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

/** Headings that are, by contract, an on-demand lookup — they never open a mandatory scope. */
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

/** minimal glob: `*` inside a segment, `**` recursive. No dep, no fs.glob (Node 22+). */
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

/** splits the line into sentences: `.`/`!`/`?` and the `·` separator that the house uses in inline lists */
function sentencas(linha) {
  return linha
    .split(/(?<=[.!?])\s+|\s+·\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** path candidates in a sentence: backtick, markdown link, @import and bare path with a doc extension */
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

/** normalizes the candidate and discards what is a command, URL or prose. `null` = not a path. */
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
 * Scans a file and returns the refs with the reading mode of each one.
 * The scope comes, in this order: veto/trigger in the sentence itself → scope of the list
 * opened by a guide line ending in `:` → scope of the current heading.
 */
function analisaArquivo(raw) {
  const achados = [];
  let escopoSecao = 'ondemand';
  let escopoLista = null;
  let dentroDeFence = false;
  for (const [i, linha] of raw.split('\n').entries()) {
    // A code block is ILLUSTRATION, not instruction: a repo that shows, inside
    // a fence, how ANOTHER repo writes the reading order has no chain at all
    // — and without this the check failed that repo. Blockquote is skipped too, for the same reason
    // (quote of a scope that is not its own). A false positive here makes the operator turn the
    // check off, which is the worst possible outcome.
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
      // a heading can carry its own ref ("## Leia `docs/X.md` antes de agir").
      // Only when it is itself mandatory: otherwise the file title
      // ("# CLAUDE.md — Projeto") would come in as a pointer to itself.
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
      // guide line: "Required order for non-trivial tasks:" opens a scope for the list below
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
 * Follows the chain from the already loaded files (CLAUDE.md + @imports).
 * BFS with `vistos` (cycle A→B→A converges) and a depth ceiling.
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
      // stops here and says WHERE it stopped: a chain that is too deep is a symptom, going on
      // descending in silence would return a number nobody can check,
      // and a warning without the file name does not tell the operator where to cut.
      profundidadeEstourada.push(relativo(no.abs));
      continue;
    }
    for (const a of achados) {
      if (a.modo !== 'obrigatoria') {
        // pointer recognized and deliberately NOT charged — the Contract wants the
        // detail pointed to (R5). Recorded only when it is a real doc, so the
        // report shows what was left out without becoming a list of loose backticks.
        if (!a.foraDoRepo && !a.ref.includes('*')) {
          const alvo = resolveRef(no.abs, a.ref);
          // `vistos` already contains the roots (CLAUDE.md + the @imports it pulls in).
          // Without this guard the report listed a file under "apontados e NÃO
          // cobrados" at the same time as it counted it under "escopo carregado" — the
          // real repo (`@AGENTS.md` on line 1) showed both things on the
          // same screen. A report that contradicts itself is a bug, not cosmetic.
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
      // A glob is a family, not a file: `docs/prompts/frentes/*` is "the source required
      // by the front of the day", one per task, not all 15. Adding the whole family
      // invented a number (the real case jumped from ~9k to 677k tokens in the first
      // round of this rule). It expands, shows the size of the exposure, does not add.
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
          // it only charges what announces itself as a document: a ref without an extension can be a
          // folder, a command or prose, and accusing everything would become noise that turns the check off.
          if (CADEIA_EXT.test(alvo)) inexistentes.push({ ref: a.ref, via: origemNome, linha: a.linha });
          continue;
        }
        if (statSync(alvo).isDirectory()) {
          naoMedidos.push({ ref: a.ref, via: origemNome, motivo: 'diretório — custo não medido' });
          continue;
        }
        if (!CADEIA_EXT.test(alvo)) continue; // code/config: outside this count (see limits)
        if (vistos.has(alvo)) continue; // cycle or repetition: pays once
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
  // the same ref cited twice in the same file is one finding, not two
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

/** today `AAAA-MM` — the routing log rotates by file name */
function mesCorrente(d = new Date()) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

/**
 * Routing log, or null when the hook does not write yet (fail-open).
 *
 * Two sources, in this order:
 *  1. `docs/ai/metrics/roteamento.jsonl` — **canonical**, versioned, no rotation by month.
 *     It is the address that budget vN (ORÇ-3) names, and the one the gate of this audit reads.
 *  2. `state/roteamento-<AAAA-MM>.jsonl` — the rotating one that `M-i3` turned on. It stays because the
 *     mechanism (i) depends on M18, which is PARTIAL: while the hook writes there, deleting the
 *     reading would blind the rule without anyone noticing.
 * `AUC_ROTEAMENTO_DIR` still wins over both (it is how the tests point at the log).
 */
function logRoteamento(mes) {
  const nome = `roteamento-${mes}.jsonl`;
  const brain = join(dirname(new URL(import.meta.url).pathname), '..');
  const dirEnv = process.env.AUC_ROTEAMENTO_DIR;
  // When the env is set it is AUTHORITATIVE: it only looks there. Without that the "absent
  // file" test would depend on the machine disk not having the canonical log — and
  // it would pass today and fail on the day the hook started writing.
  const candidatos = dirEnv
    ? [join(dirEnv, 'roteamento.jsonl'), join(dirEnv, nome)]
    : [
        join(brain, 'docs/ai/metrics/roteamento.jsonl'),
        join(brain, 'state', nome),
      ];
  return candidatos.find((c) => existsSync(c)) ?? null;
}

/** MECANICA | EXECUCAO | JULGAMENTO, or null — accepts free accent and case */
function natureza(v) {
  if (typeof v !== 'string') return null;
  const s = norm(v);
  if (s.startsWith('mecanica')) return 'MECANICA';
  if (s.startsWith('execucao')) return 'EXECUCAO';
  if (s.startsWith('julgamento')) return 'JULGAMENTO';
  return null;
}

/** frontmatter file of the agent, or null when the type has nowhere to declare `tools:` */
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
    return true; // an unreadable file does not become an accusation: the gate does not accuse what it did not read
  }
  if (!raw.startsWith('---')) return false;
  const fim = raw.indexOf('\n---', 3);
  return /^tools\s*:/m.test(fim === -1 ? raw : raw.slice(0, fim));
}

/* ────────────────────────────────────────────────────────────────────────────
 * R5-orcamento-vN — the approved budget, published with instrument and version.
 * ──────────────────────────────────────────────────────────────────────────── */

/**
 * Claude Code version installed on this machine.
 * Source: `~/.claude/.last-update-result.json`, field `version_to` — which is the record of the
 * updater itself. We do NOT read `~/.claude.json`: that file carries `mcpServers` with
 * a secret in the clear, and item 3 of the scope of this round puts it out of reach; the
 * `lastReleaseNotesSeen` that it brings is also not the installed version, it is the last note
 * read. A machine without the file returns `null` and the check goes on without citing a version.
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
 * startup scenario of the repo, by its place in the fleet. The fleet root comes from the env
 * `AUC_FROTA_DIR` (e.g. `~/dev/minha-org`); without it, or with the repo outside it → null
 */
function cenarioDoRepo() {
  const base = process.env.AUC_FROTA_DIR ? resolve(process.env.AUC_FROTA_DIR) : null;
  if (!base || !repo.startsWith(`${base}/`)) return null;
  const rel = repo.slice(base.length + 1);
  // `platform/governanca` before generic `platform/`: the list is already in that order
  return ORC1_CENARIOS.find((c) => rel === c.prefixo || rel.startsWith(c.prefixo)) ?? null;
}

/**
 * Reads the `description:` of the frontmatter of an agent, including in a YAML block (`>-`, `|`),
 * which is how half of the house agents write it. Without this the `oracle` measured 2 B.
 * Returns an empty string when there is no frontmatter or no field.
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
    if (!/^\s/.test(l)) break; // back to column 0: the block is over
    corpo.push(l.trim());
  }
  return corpo.join(' ');
}

/** descriptions visible in this session: global index + `<repo>/.claude/agents` */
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
 * ORÇ-1 and ORÇ-4. The asymmetry between the two is deliberate and comes from the same doctrine that
 * already governs the reading chain (§D9, "a ref to outside the repo is global budget"):
 *  - ORÇ-1 is **only published**. This script does not measure `/context`; charging startup here would be
 *    inventing a number, and the approval of block D itself orders WARN, not FAIL.
 *  - ORÇ-4 **only charges what belongs to the repo**. A global agent description costs the same in every
 *    repo of the fleet: failing `clients/x` over a file in `~/.claude/agents` would change the
 *    verdict of a client repo because of global config — it is item 4 of the scope
 *    of this round. Global becomes WARN, always.
 *
 * ⚠ `rev-12`: the local branch was also FAIL by default, and that failed a fleet repo on the
 * same day the rule was born. Worse, `<repo>/.claude/agents/` accepts a **symlink** to
 * `~/.claude/agents/` (it is the walker bug that `V-escopo` fixed), so a global change
 * could fail a `clients/` repo over a file that is not its own. The rule now
 * publishes **WARN by default** in both scopes; `--roteamento-estrito` is what fails the
 * local branch — same switch as R9, same doctrine: a new gate is not born red across the
 * whole fleet.
 */
function checaOrcamentoVN() {
  const v = versaoInstalada();
  // C1 is "fora de repo" — no repo is C1, and labeling `labs/` or `assets` as C1 would be
  // publishing the wrong number. A repo without a scenario comes out without an ORÇ-1 line, on purpose.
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
 * R9-roteamento — verdicts of i.4 over the log of the month.
 * Every verdict goes through `veredito()`, which is `warn` while R9_WARN_ONLY is on.
 * The absence of the file is always a warning, never a problem, regardless of that flag.
 */
function checaRoteamento() {
  const mes = mesCorrente();
  const arquivo = logRoteamento(mes);
  if (!arquivo) {
    // **NÃO MEDIDO — not a failure.** Mechanism (i) depends on M18, which remains PARTIAL
    // (the `SubagentStart`/`SubagentStop` payload carries neither model nor tokens; the
    // correlation is external). Blowing up the check over the absence of the file would leave the 18
    // repos of the fleet red on day 1 over a file nobody has written yet.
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
    // the gate runs on every house repo: an unreadable log becomes a warning, never an exception
    warn('R9-roteamento', `roteamento-${mes}.jsonl existe e não pôde ser lido (${e.code ?? 'erro'}) — nenhum veredito emitido`);
    return;
  }

  const linhas = [];
  let invalidas = 0;
  for (const l of bruto.split('\n')) {
    const s = l.trim();
    if (!s) continue;
    try {
      // `JSON.parse` only guarantees SYNTAX. `null`, `[]` and `3` are valid JSON and went through
      // the `try` whole, blowing up later at `l.natureza_estrutural` — and the file
      // read is the CANONICAL log of the fleet (`docs/ai/metrics/roteamento.jsonl`): one bad
      // line written by the hook brought down the `escopo:check` of EVERY house repo. Only an
      // object goes into the denominator; the rest is an invalid line, like one that does not parse.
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
  // WARN-only remains the default of M-i3; `--roteamento-estrito` is what makes the
  // rule FAIL. Whoever runs the audit gate passes the flag; the fleet sweep
  // does not, and that is why a global KPI does not paint 18 repos red.
  const modoEstrito = roteamentoEstrito || !R9_WARN_ONLY;
  const veredito = modoEstrito ? fail : warn;
  const pct = (x, base) => `${((x / base) * 100).toFixed(1)}%`;
  info.push(
    `roteamento: ${n} execução(ões) em ${relativo(arquivo)}${modoEstrito ? ' — R9 ESTRITO (reprova)' : ' — R9 em WARN-only (a telemetria ainda não é obrigatória; --roteamento-estrito reprova)'}`,
  );

  // KPI 3 — MECÂNICA em TOPO <= 5% of the executions of the month.
  //
  // Two rulers, and P-1 (operator decision) has not yet said which is the contractual one:
  //  - V1 **structural** — `natureza_estrutural`, derived by rule R0–R7 over the `tool_use`
  //    blocks of the transcript. It is computable without the caller cooperating, and it is the one the
  //    budget vN calls the "variante nomeada".
  //  - V0 **declared** — `natureza_declarada`, the `NATUREZA:` marker of the 1st message.
  //    It depends on the caller declaring, and the coverage goes into the report.
  // The rule publishes the KPI under the ruler that the LINE offers, saying which one it used — it never
  // mixes the two in a single denominator, and it never invents a PASS by absence.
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

  // Declared × structural divergence — it is the finding, not the error. The threshold is a decision
  // of the operator (P-1), so the rule publishes the rate with the n instead of inventing a cutoff.
  const comAsDuas = linhas.filter((l) => natureza(l.natureza_declarada) && natureza(l.natureza_estrutural));
  const divergentes = comAsDuas.filter((l) => natureza(l.natureza_declarada) !== natureza(l.natureza_estrutural));
  if (divergentes.length) {
    warn(
      'R9-roteamento',
      `natureza_declarada ≠ natureza_estrutural em ${pct(divergentes.length, comAsDuas.length)} (${divergentes.length}/${comAsDuas.length}) — limiar pendente de decisão do operador; a divergência é o achado`,
    );
  }

  // `tier: INDETERMINADO` — baseline 3.4% (28/816 transcripts without `message.model`).
  const indeterminados = linhas.filter((l) => l.tier === 'INDETERMINADO').length;
  if (indeterminados / n > R9_TIER_INDETERMINADO_BASE) {
    warn(
      'R9-roteamento',
      `tier INDETERMINADO em ${pct(indeterminados, n)} (${indeterminados}/${n}) — acima do baseline de ${(R9_TIER_INDETERMINADO_BASE * 100).toFixed(1)}% (28/816): modelo não resolvido no transcript`,
    );
  }

  // `fonte: indisponivel` — another failure, and a more serious one: the telemetry is blind.
  const cegas = linhas.filter((l) => l.fonte === 'indisponivel').length;
  if (cegas / n > R9_FONTE_INDISPONIVEL_TETO) {
    veredito(
      'R9-roteamento',
      `fonte indisponível em ${pct(cegas, n)} (${cegas}/${n}) — acima do teto de ${R9_FONTE_INDISPONIVEL_TETO * 100}%: a telemetria está cega`,
    );
  }

  // Return per `agent_type` — contract of g.4 ("≤ 20 lines or write to <file>").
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

  // ORÇ-2 — cost per task type, ceiling PER EXECUTOR. Replaces, for the 5 budgeted
  // types, the single ruler of 823 tok above: that one is a return format contract
  // (20 lines); this one is a measured budget, and a `workflow-subagent` legitimately returns
  // 8,700. Rule of `S-ORÇ-2`: 0 executions above the total, with n ≥ 3 in the type; a type with
  // n < 3 stays WITHOUT validation and goes out in the report, never as a silent PASS.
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

  // `tools:` in the frontmatter — scoped to the types that HAVE a file. The types without a file
  // come out in a separate WARN, with the n: a FAIL that no frontmatter work resolves
  // trains the operator to ignore the whole escopo:check.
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

  // R2/R7 — does a CLAUDE.md exist?
  if (!existsSync(claudeMd)) {
    fail('R2-sem-escopo', 'CLAUDE.md não existe — o Claude Code não carrega AGENTS.md, o repo roda sem escopo local');
  }

  const { bytes, arquivos } = existsSync(claudeMd) ? escopoCarregado(claudeMd) : { bytes: 0, arquivos: [] };
  const tok = tokens(bytes);
  info.push(`escopo carregado: ${bytes}B ≈ ${tok} tokens (${arquivos.map((a) => basename(a.path)).join(' + ') || '—'})`);

  // R5 — budget of the file
  if (tok > TETO_LOCAL) fail('R5-orcamento', `escopo local ${tok} tokens > teto ${TETO_LOCAL}`);
  else if (tok > ALVO_LOCAL) {
    const msg = `escopo local ${tok} tokens > alvo ${ALVO_LOCAL} (teto ${TETO_LOCAL})`;
    alvoEstrito ? fail('R5-orcamento', msg) : warn('R5-orcamento', msg);
  }

  // R5-cadeia (D9) — budget of what the scope ORDERS to be read before acting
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

  // R7 — version footer
  if (existsSync(claudeMd) && !texto.includes(CONTRATO)) {
    fail('R7-rodape', `falta o rodapé \`${CONTRATO}\` no CLAUDE.md`);
  }

  // Template — mandatory sections
  if (existsSync(claudeMd)) {
    const headings = [...texto.matchAll(/^#{2,3}\s+(.+)$/gm)].map((m) => norm(m[1]));
    for (const s of SECOES) {
      if (!headings.some((h) => h.startsWith(s) || h.includes(s))) {
        fail('template', `falta a seção "${s}" no CLAUDE.md`);
      }
    }
  }

  // R4 — dead paths
  checaPathsMortos(arquivos);

  // R8 — single source: AGENTS.md pointer (or imported by the CLAUDE.md)
  if (existsSync(agentsMd)) {
    // Self-managed blocks are not human scope: `next dev` rewrites the
    // `nextjs-agent-rules` on every run, so charging it to the pointer budget
    // would require fighting the framework every session. They count zero.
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

  // R6 — MCP ⊆ approved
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

  // dead tooling
  for (const t of TOOLING_MORTO) {
    if (existsSync(join(repo, t))) fail('tooling-morto', `${t} presente — ferramenta fora de uso ainda instruindo agente`);
  }

  // local listing cost (.claude/agents + commands + skills)
  const dotClaude = join(repo, '.claude');
  if (existsSync(dotClaude)) {
    let listagem = 0;
    const conta = [];
    for (const sub of ['agents', 'commands', 'skills']) {
      const d = join(dotClaude, sub);
      if (!existsSync(d)) continue;
      // own walker: `readdirSync(recursive)` only exists from 18.17 on and
      // `e.parentPath` is newer still — with `engines: >=18` this degraded in
      // silence to a non-recursive listing, underestimating the cost without warning.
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

  // R5-orcamento-vN — the approved budget, published with instrument and version
  checaOrcamentoVN();

  // R9 — subagent routing (WARN-only; without the log of the month, fail-open and exit 0)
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

// Same net as another gate of the original setup: an unexpected error comes out readable and with
// its OWN exit code. Without this, an exception became a stack trace with exit 1 — the same code
// as "rule failed" —, with no output JSON, and whoever automates the gate read "repo outside the
// contract" where the right reading is "the gate did not run". A gate that crashes is worse than a gate that
// fails. `process.exit()` inside `main()` does not pass through here: it ends right away.
try {
  main();
} catch (e) {
  console.error(`escopo:check — erro inesperado: ${e?.message ?? e}`);
  process.exitCode = 2;
}
