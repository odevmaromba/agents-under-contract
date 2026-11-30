/**
 * Regressão do hook `hooks/router-inject.sh` (UserPromptSubmit).
 *
 * O hook injeta o Router Protocol no topo do contexto — mas só em prompt com
 * intenção de trabalho. Os dois modos de falhar:
 *  - injetar em tudo: cada "oi" passa a custar o diretivo inteiro, em toda
 *    sessão de toda máquina;
 *  - injetar JSON quebrado: o Claude Code recebe lixo no lugar do contexto.
 */
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';

const HOOK = resolve(dirname(fileURLToPath(import.meta.url)), '../../hooks/router-inject.sh');

// CLAUDE_PROJECT_DIR herdado (npm test rodado de uma sessão aberta num repo com marcador) mudaria o resultado
const { CLAUDE_PROJECT_DIR: _herdado, ...ENV_BASE } = process.env;

// spawnCwd: o cwd do processo do hook (≠ cwd do payload). timeout: laço que não termina falha o teste em
// vez de pendurar a suíte até o teto da CI.
function roda(prompt, { cwd, env, semEnv = [], spawnCwd } = {}) {
  const envFinal = { ...ENV_BASE, ...env };
  for (const k of semEnv) delete envFinal[k];
  const r = spawnSync('bash', [HOOK], {
    input: JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt, ...(cwd === undefined ? {} : { cwd }) }),
    encoding: 'utf8',
    env: envFinal,
    cwd: spawnCwd,
    timeout: 10_000,
  });
  return { code: r.status, out: (r.stdout ?? '').trim() };
}

const contexto = (out) => JSON.parse(out).hookSpecificOutput.additionalContext;

describe('router-inject — filtro de intenção', () => {
  it('injeta em prompt de trabalho', () => {
    for (const p of [
      'implementa o endpoint de billing',
      'corrige o bug do webhook',
      'refatora esse componente',
      'review do diff antes do PR',
      'add a test for the parser',
    ]) {
      const r = roda(p);
      assert.equal(r.code, 0, p);
      assert.match(contexto(r.out), /Router: task=/, p);
    }
  });

  it('fica em silêncio em conversa que não é trabalho', () => {
    for (const p of ['oi', 'bom dia', 'valeu, era isso', 'obrigado!', '']) {
      const r = roda(p);
      assert.equal(r.code, 0, p);
      assert.equal(r.out, '', `não devia injetar em: "${p}"`);
    }
  });

  // Audit 2026-10-08 RC-09: sem âncora, o stem casava no meio da palavra.
  it('não dispara com o stem no meio da palavra nem em meta-conversa', () => {
    for (const p of [
      'qual o address do servidor?',
      'o prefix da tabela',
      'pega a versão latest',
      'the hooked function',
      'manda o preview',
      'quanto credito sobrou',
      'como funciona esse hook?',
      'quais skills estão ativas?',
      'essa query demora',
    ]) {
      const r = roda(p);
      assert.equal(r.code, 0, p);
      assert.equal(r.out, '', `não devia injetar em: "${p}"`);
    }
  });

  it('dispara com a palavra real no início, no meio e depois de pontuação', () => {
    for (const p of [
      'fix no parser',
      'Implementa o login',
      'pode corrigir o login?',
      'we are adding a column',
      'então rewrite o README',
      'ok,fix o parser',
      '(refactor) do módulo',
      'login/debug',
      'ok.add',
      'linha 1\nedita a linha 2',
    ]) {
      const r = roda(p);
      assert.equal(r.code, 0, p);
      assert.match(contexto(r.out), /Router: task=/, p);
    }
  });
});

// Repo fora do padrão da casa opta por sair com `.auc-no-router` na raiz. O modo de
// falhar que importa é o inverso: o marcador vazar e calar o Router nos outros repos.
describe('router-inject — marcador de repo fora da casa', () => {
  // realpath: no macOS o tmpdir é symlink (/var → /private/var); o cwd do CC chega resolvido
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'router-inject-')));
  after(() => rmSync(base, { recursive: true, force: true }));

  const dir = (...partes) => {
    const d = join(base, ...partes);
    mkdirSync(d, { recursive: true });
    return d;
  };
  const casa = dir('casa');
  writeFileSync(join(casa, 'package.json'), '{}');
  const optout = dir('optout');
  writeFileSync(join(optout, '.auc-no-router'), '');
  const worktree = dir('optout', '.claude', 'worktrees', 'wt');
  const home = dir('home');
  writeFileSync(join(home, '.auc-no-router'), '');
  const doHome = dir('home', 'repo');

  const injeta = (r, caso) => {
    assert.equal(r.code, 0, caso);
    assert.match(contexto(r.out), /Router: task=/, caso);
  };
  const mudo = (r, caso) => {
    assert.equal(r.code, 0, caso);
    assert.equal(r.out, '', caso);
  };

  it('repo sem marcador segue recebendo o Router', () => {
    injeta(roda('implementa o parser', { cwd: casa }), 'cwd na casa');
    injeta(roda('implementa o parser', { cwd: casa, env: { CLAUDE_PROJECT_DIR: casa } }), 'projeto na casa');
    injeta(roda('implementa o parser'), 'payload sem cwd');
  });

  it('marcador na raiz cala o hook, também numa worktree aninhada', () => {
    mudo(roda('implementa o parser', { cwd: optout }), 'raiz do optout');
    mudo(roda('implementa o parser', { cwd: worktree }), 'worktree aninhada');
  });

  it('CLAUDE_PROJECT_DIR com marcador cala mesmo com o cwd noutro repo', () => {
    mudo(roda('implementa o parser', { cwd: casa, env: { CLAUDE_PROJECT_DIR: optout } }), 'projeto no optout');
  });

  it('marcador no $HOME não conta: calaria todo repo', () => {
    injeta(roda('implementa o parser', { cwd: doHome, env: { HOME: home } }), 'repo dentro do home');
    injeta(roda('implementa o parser', { cwd: doHome, env: { HOME: `${home}/` } }), 'HOME com barra final');
    injeta(roda('implementa o parser', { cwd: `${home}/`, env: { HOME: home } }), 'cwd = home com barra final');
    injeta(roda('implementa o parser', { cwd: `${doHome}/..`, env: { HOME: home } }), 'cwd = home via ..');
  });

  it('marcador na raiz também cala com o cwd não canônico', () => {
    mudo(roda('implementa o parser', { cwd: `${worktree}/` }), 'barra final');
    mudo(roda('implementa o parser', { cwd: `${casa}/../optout` }), '..');
  });

  it('sem HOME no ambiente (set -u) segue injetando, sem quebrar', () => {
    injeta(roda('implementa o parser', { cwd: casa, semEnv: ['HOME'] }), 'HOME indefinido');
    mudo(roda('implementa o parser', { cwd: optout, semEnv: ['HOME'] }), 'HOME indefinido, optout');
  });

  it('cwd relativo ou inválido não trava nem cala', () => {
    // o processo roda em `base`, onde `optout` existe com marcador: relativo não é seguido
    injeta(roda('implementa o parser', { cwd: 'optout', spawnCwd: base }), 'relativo');
    injeta(roda('implementa o parser', { cwd: null }), 'null');
    injeta(roda('implementa o parser', { cwd: join(base, 'nao-existe') }), 'dir inexistente');
  });

  it('prompt sem trabalho segue mudo onde não há marcador', () => {
    mudo(roda('bom dia', { cwd: casa }), 'conversa na casa');
  });
});

describe('router-inject — contrato do hook', () => {
  it('emite JSON válido no formato do UserPromptSubmit', () => {
    const r = roda('implementa o parser');
    const j = JSON.parse(r.out);
    assert.equal(j.hookSpecificOutput.hookEventName, 'UserPromptSubmit');
    assert.equal(typeof j.hookSpecificOutput.additionalContext, 'string');
  });

  it('o diretivo cita os freios e o formato da linha', () => {
    const ctx = contexto(roda('implementa o parser').out);
    assert.match(ctx, /skill=<nome\|none>/);
    assert.match(ctx, /docs-only/);
  });

  // `printf | grep -q` sob pipefail: o grep sai no 1º match, o printf leva SIGPIPE e o `|| exit 0`
  // engolia a injeção justamente no prompt grande que casa. O `\n` depois do match é o que arma o
  // teste: sem ele a linha que casa só fecha no EOF, o grep lê tudo e o bug não dispara. A cauda
  // precisa passar da capacidade do pipe (~64 KB).
  it('injeta em prompt grande que casa logo no início', () => {
    for (let i = 0; i < 3; i++) {
      const r = roda('fix no parser\n' + 'x'.repeat(300_000));
      assert.equal(r.code, 0);
      assert.match(contexto(r.out), /Router: task=/);
    }
  });

  it('entrada inválida não quebra a sessão', () => {
    const r = spawnSync('bash', [HOOK], { input: 'não é json', encoding: 'utf8' });
    assert.equal(r.status, 0);
    assert.equal((r.stdout ?? '').trim(), '');
  });
});
