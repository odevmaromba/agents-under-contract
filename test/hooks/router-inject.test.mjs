/**
 * Regression test of the `hooks/router-inject.sh` hook (UserPromptSubmit).
 *
 * The hook injects the Router Protocol at the top of the context — but only on a prompt with
 * work intent. The two ways to fail:
 *  - injecting on everything: every "hi" starts to cost the whole directive, in every
 *    session on every machine;
 *  - injecting broken JSON: Claude Code receives garbage in place of the context.
 */
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';

const HOOK = resolve(dirname(fileURLToPath(import.meta.url)), '../../hooks/router-inject.sh');

// inherited CLAUDE_PROJECT_DIR (npm test run from a session open in a repo with a marker) would change the result
const { CLAUDE_PROJECT_DIR: _herdado, ...ENV_BASE } = process.env;

// spawnCwd: the cwd of the hook process (≠ cwd of the payload). timeout: a loop that does not end fails the test
// instead of hanging the suite until the CI ceiling.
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

  // Audit 2026-10-08 RC-09: without an anchor, the stem matched in the middle of the word.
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

// A repo outside the house standard opts out with `.auc-no-router` at the root. The failure mode
// that matters is the inverse: the marker leaking and silencing the Router in the other repos.
describe('router-inject — marcador de repo fora da casa', () => {
  // realpath: on macOS the tmpdir is a symlink (/var → /private/var); the CC cwd arrives resolved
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
    // the process runs in `base`, where `optout` exists with a marker: relative is not followed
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

  // `printf | grep -q` under pipefail: grep exits at the 1st match, printf gets SIGPIPE and the `|| exit 0`
  // swallowed the injection precisely on the large prompt that matches. The `\n` after the match is what arms the
  // test: without it the matching line only closes at EOF, grep reads everything and the bug does not fire.
  // The tail must exceed the pipe capacity (~64 KB).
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
