/**
 * Regression test of the `hooks/lint-typecheck.mjs` hook (PostToolUse = ESLint per file; Stop = tsc 1x per turn).
 *
 * This hook is the self-correction cycle: `exit 2` + stderr hands the error back to the
 * agent, which fixes it with no human in the middle. Its risk is not letting a bug through
 * — it is STOPPING the session: if it throws an exception, hangs with no budget or complains about
 * a file that is not even code, every edit on every machine pays the price.
 *
 * So the focus here is the output contract and the cheap short-circuits, and
 * not the ESLint rules (which depend on the real project). The exception is the contract
 * with the formatter: ESLint 9 removed `unix` from the core and the gate died silently in
 * every project on 9 — "exercised live on every edit" did not catch it. Hence the fake
 * eslint below, which behaves like 9. Same for the tsc that exits != 0 without a
 * diagnostic: the gate went mute and "exercised live" does not catch silence.
 * Hence the fake tsc at the end of the file.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdtempSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:net';
import { homedir, tmpdir, userInfo } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';

const HOOK = resolve(dirname(fileURLToPath(import.meta.url)), '../../hooks/lint-typecheck.mjs');

// the hook queue, lock and tsbuildinfo live in <tmpdir>/auc-hooks-<uid>: the suite uses its own TMPDIR
// so it never touches the queue/cache of live sessions.
const TMP = mkdtempSync(join(tmpdir(), 'lint-typecheck-'));
const CACHE = join(TMP, `auc-hooks-${process.getuid()}`);
// the sandbox profile reads Read denies from settings.json: the suite never uses the ~/.claude of whoever runs it (the
// managed-settings of the machine, fixed path, still comes in)
const CONFIG_VAZIO = join(TMP, 'config-vazio');
mkdirSync(CONFIG_VAZIO);
// `findProjectRoot` only climbs up to the homedir — a fixture outside it never finds a project. Everything the suite puts
// in ~ lives under RAIZ: the after() of the root runs even with a --test-name-pattern that matches nothing. After
// TMP: a throw at the top before the 1st describe runs not even the after() of the root and would leave RAIZ in ~. The pid
// in the name lets the guard at the end look only at what THIS process created, never at that of a parallel run.
const DESTE_PID = (n) => n.startsWith('.auc-hook-') && n.includes(`-${process.pid}-`);
const naCasa = () => readdirSync(homedir()).filter(DESTE_PID);
const JA_NA_CASA = new Set(naCasa()); // leftover from a dead process with the same pid is not from this run
const RAIZ = mkdtempSync(join(homedir(), `.auc-hook-test-${process.pid}-`));
// CLAUDE_PROJECT_DIR is also a source of deny: empty = the one of the session running the suite does not come in
const ENV_BASE = { ...process.env, TMPDIR: TMP, CLAUDE_CONFIG_DIR: CONFIG_VAZIO, CLAUDE_PROJECT_DIR: '' };
// Without sandbox-exec (Linux, the CI) the hook does not run eslint/tsc: what depends on them skips, and the branch
// without sandbox has its own describe. AUC_SEM_SANDBOX=1 simulates that on the mac (ENV_BASE passes it to the hook).
const SEM_SANDBOX = process.env.AUC_SEM_SANDBOX === '1' || !existsSync('/usr/bin/sandbox-exec');
const PRECISA_SANDBOX = { skip: SEM_SANDBOX && 'sem /usr/bin/sandbox-exec o hook não roda eslint/tsc' };
// exported by accident in a mac shell, the seam would leave npm test green without running the sandbox
if (process.env.AUC_SEM_SANDBOX === '1' && existsSync('/usr/bin/sandbox-exec')) {
  console.warn('[lint-typecheck] AUC_SEM_SANDBOX=1: testes de sandbox e de eslint/tsc PULADOS (simulação da CI Linux)');
}
after(() => {
  rmSync(RAIZ, { recursive: true, force: true });
  rmSync(TMP, { recursive: true, force: true });
});
// registered after the cleanup, runs after it: `.auc-hook-*-<pid>-*` of this run left over in ~
// breaks the suite here. Only sees what carries the pid in the name — a new fixture in ~ lives under RAIZ.
after(() => {
  assert.deepEqual(naCasa().filter((n) => !JA_NA_CASA.has(n)), [], 'a suíte deixou fixture no ~');
});

function projeto(nome, { scripts = {}, comNodeModules = false } = {}) {
  const dir = join(RAIZ, nome);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: nome, scripts }));
  if (comNodeModules) mkdirSync(join(dir, 'node_modules', '.bin'), { recursive: true });
  return dir;
}

function roda(payload, env = {}) {
  const r = spawnSync(process.execPath, [HOOK], {
    input: typeof payload === 'string' ? payload : JSON.stringify(payload),
    encoding: 'utf8',
    env: { ...ENV_BASE, ...env },
    timeout: 60_000, // hung hook (FIFO, lock) fails the test instead of hanging the suite
  });
  return { code: r.status, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() };
}

const edit = (file_path, extra = {}) =>
  roda({ tool_name: 'Edit', tool_input: { file_path }, ...extra });

/**
 * Fake `node_modules/.bin/eslint` with the ESLint 9 behavior: formatter outside the
 * core (unix, compact, …) exits 2 with the real phrase and without the word "error";
 * `--format=json` returns the scenario recorded in `fake-eslint.json` at the root. Another
 * core formatter exits 2: the scenario is an array of results, only `json` prints that.
 * sh wrapper + explicit `.cjs`: a shebang with the execPath breaks if the path has a
 * space, and the `.cjs` does not depend on the `type` of the fixture package.json.
 */
function eslintFalso(dir, { code = 0, stdout = '', stderr = '' } = {}) {
  writeFileSync(join(dir, 'fake-eslint.json'), JSON.stringify({ code, stdout, stderr }));
  const bin = join(dir, 'node_modules', '.bin', 'eslint');
  const js = `${bin}.cjs`;
  writeFileSync(
    js,
    `// exitCode, nao exit(): como o ESLint real — exit() corta o pipe de stdout no meio no macOS
const fmt = (process.argv.find((a) => a.startsWith('--format=')) ?? '--format=stylish').slice(9);
const REMOVIDOS = ['checkstyle', 'compact', 'jslint-xml', 'junit', 'tap', 'unix', 'visualstudio'];
if (REMOVIDOS.includes(fmt)) {
  process.stderr.write('The ' + fmt + ' formatter is no longer part of core ESLint. Install it manually with \`npm install -D eslint-formatter-' + fmt + '\`\\n');
  process.exitCode = 2;
} else if (fmt !== 'json') {
  process.stderr.write('fake-eslint: cenario so existe pra --format=json (pediram ' + fmt + ')\\n');
  process.exitCode = 2;
} else {
  const c = JSON.parse(require('node:fs').readFileSync('fake-eslint.json', 'utf8'));
  process.stdout.write(c.stdout);
  process.stderr.write(c.stderr);
  process.exitCode = c.code;
}
`,
  );
  const sq = (s) => `'${s.replaceAll("'", `'\\''`)}'`;
  writeFileSync(bin, `#!/bin/sh\nexec ${sq(process.execPath)} ${sq(js)} "$@"\n`);
  chmodSync(bin, 0o755);
}

const resultado = (filePath, messages) =>
  `${JSON.stringify([{ filePath, messages, errorCount: messages.filter((m) => m?.severity === 2).length }])}\n`;

function contexto(r) {
  assert.equal(r.stderr, '');
  return JSON.parse(r.stdout).hookSpecificOutput.additionalContext;
}

describe('lint-typecheck — curto-circuito barato', () => {
  it('entrada inválida não quebra a sessão', () => {
    const r = roda('isto não é json');
    assert.equal(r.code, 0);
    assert.equal(r.stderr, '');
  });

  it('ignora tool fora do escopo', () => {
    const r = roda({ tool_name: 'Bash', tool_input: { command: 'ls' } });
    assert.equal(r.code, 0);
  });

  it('ignora arquivo que não é código', () => {
    const dir = projeto('doc', { scripts: { lint: 'eslint .' }, comNodeModules: true });
    const md = join(dir, 'README.md');
    writeFileSync(md, '# oi');
    assert.equal(edit(md).code, 0);
  });

  it('ignora arquivo em node_modules / build', () => {
    const dir = projeto('build', { scripts: { lint: 'eslint .' }, comNodeModules: true });
    const dentro = join(dir, 'node_modules', 'pkg', 'index.js');
    mkdirSync(dirname(dentro), { recursive: true });
    writeFileSync(dentro, 'module.exports = 1;');
    assert.equal(edit(dentro).code, 0);
  });

  it('ignora arquivo que não existe mais', () => {
    const dir = projeto('sumiu', { scripts: { lint: 'eslint .' }, comNodeModules: true });
    assert.equal(edit(join(dir, 'apagado.ts')).code, 0);
  });

  it('não roda em projeto sem node_modules (dependência não instalada)', () => {
    const dir = projeto('sem-deps', { scripts: { lint: 'eslint .', typecheck: 'tsc' } });
    const f = join(dir, 'a.ts');
    writeFileSync(f, 'export const a: number = 1;');
    const r = edit(f);
    assert.equal(r.code, 0);
    assert.equal(r.stderr, '');
  });

  it('não roda quando o projeto não declara lint/typecheck', () => {
    const dir = projeto('sem-scripts', { comNodeModules: true });
    const f = join(dir, 'a.ts');
    writeFileSync(f, 'const x: string = 1;'); // real type error
    const r = edit(f);
    assert.equal(r.code, 0, 'sem script declarado o hook não inventa comando');
  });
});

describe('lint-typecheck — contrato do hook', () => {
  it('AUC_HOOKS_OFF=1 desliga tudo', () => {
    const dir = projeto('off', { scripts: { lint: 'eslint .' }, comNodeModules: true });
    const f = join(dir, 'a.js');
    writeFileSync(f, 'var x =');
    const r = edit(f, {});
    assert.equal(r.code, 0);
    const desligado = roda(
      { tool_name: 'Edit', tool_input: { file_path: f } },
      { AUC_HOOKS_OFF: '1' },
    );
    assert.equal(desligado.code, 0);
    assert.equal(desligado.stdout, '');
  });

  it('sai em silêncio quando não tem nada a dizer', () => {
    const dir = projeto('silencio', { comNodeModules: true });
    const f = join(dir, 'a.mjs');
    writeFileSync(f, 'export const a = 1;\n');
    const r = edit(f);
    assert.equal(r.code, 0);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr, '');
  });

  it('aceita MultiEdit e Write, não só Edit', () => {
    const dir = projeto('tools', { comNodeModules: true });
    const f = join(dir, 'a.mjs');
    writeFileSync(f, 'export const a = 1;\n');
    for (const tool_name of ['Write', 'MultiEdit']) {
      const r = roda({ tool_name, tool_input: { file_path: f } });
      assert.equal(r.code, 0, tool_name);
    }
  });
});

describe('lint-typecheck — eslint 9+ (formatter fora do core)', PRECISA_SANDBOX, () => {
  const comLint = (nome, cenario) => {
    const dir = projeto(nome, { scripts: { lint: 'eslint .' }, comNodeModules: true });
    eslintFalso(dir, typeof cenario === 'function' ? cenario(join(dir, 'a.ts')) : cenario);
    const f = join(dir, 'a.ts');
    writeFileSync(f, 'const x = 1;\n');
    return f;
  };

  it('eslint que recusa --format=unix ainda devolve o diagnóstico (regressão: gate morto no 9)', () => {
    const f = comLint('eslint9', (file) => ({
      code: 1,
      stdout: resultado(file, [
        { ruleId: 'prefer-const', severity: 1, message: "'y' is never reassigned.", line: 2, column: 5 },
        { ruleId: 'no-unused-vars', severity: 2, message: "'x' is assigned a value\nbut never used.", line: 1, column: 7 },
      ]),
    }));
    const r = edit(f);
    assert.equal(r.code, 2, 'erro de lint volta pro agente');
    assert.match(r.stderr, /ESLint \(a\.ts\):/);
    const linhas = r.stderr.split('\n');
    const erro = linhas.indexOf(`${f}:1:7: 'x' is assigned a value but never used. [Error/no-unused-vars]`);
    const aviso = linhas.indexOf(`${f}:2:5: 'y' is never reassigned. [Warning/prefer-const]`);
    assert.ok(erro >= 0, `linha de erro no formato file:line:col — stderr:\n${r.stderr}`);
    assert.ok(aviso > erro, 'erro antes de warning: o corte em 15 linhas não esconde erro');
  });

  it('ruído em volta do JSON (`[]` de plugin, warning do Node) não derruba o parse; fatal sai sem ruleId', () => {
    const f = comLint('ruido', (file) => ({
      code: 1,
      stdout: `[]\n${resultado(file, [null, { ruleId: null, fatal: true, severity: 2, message: 'Parsing error: Unexpected token', line: 3, column: 1 }])}`,
      stderr: '(node:4242) [DEP0040] DeprecationWarning: The `punycode` module is deprecated.\n',
    }));
    const r = edit(f);
    assert.equal(r.code, 2);
    assert.ok(r.stderr.includes(`${f}:3:1: Parsing error: Unexpected token [Error]`), r.stderr);
    assert.doesNotMatch(r.stderr, /undefined/, 'item nulo em messages não vira linha');
  });

  it('JSON > 1MB (o formatter traz o source do arquivo) não some como "lint pulado"', () => {
    const msg = { ruleId: 'no-var', severity: 2, message: 'Unexpected var.', line: 1, column: 1 };
    const f = comLint('grande', (file) => ({
      code: 1,
      stdout: `${JSON.stringify([{ filePath: file, messages: [msg], source: 'x'.repeat(1_500_000) }])}\n`,
    }));
    const r = edit(f);
    assert.equal(r.code, 2, r.stdout);
    assert.ok(r.stderr.includes(`${f}:1:1: Unexpected var. [Error/no-var]`), r.stderr);
  });

  it('eslint quebrado vira nota com a causa, não silêncio nem "Oops!"', () => {
    const f = comLint('quebrado', {
      code: 2,
      stderr: "\nOops! Something went wrong! :(\n\nESLint: 9.39.5\n\nESLint couldn't find an eslint.config.(js|mjs|cjs) file.\n",
    });
    const r = edit(f);
    assert.equal(r.code, 0, 'eslint quebrado avisa, não bloqueia');
    assert.equal(contexto(r), "[gate local] eslint nao rodou: ESLint couldn't find an eslint.config.(js|mjs|cjs) file.");
  });

  it('warning do Node antes do crash não toma o lugar da causa', () => {
    const f = comLint('deprecation', {
      code: 2,
      stderr:
        '(node:4242) [DEP0040] DeprecationWarning: The `punycode` module is deprecated.\n' +
        '(Use `node --trace-deprecation ...` to show where the warning was created)\n' +
        "\nOops! Something went wrong! :(\n\nESLint: 9.39.5\n\nTypeError: Key \"rules\": Key \"x/y\": Could not find plugin \"x\".\n",
    });
    assert.equal(contexto(edit(f)), '[gate local] eslint nao rodou: TypeError: Key "rules": Key "x/y": Could not find plugin "x".');
  });

  it('JSON que não é resultado do eslint não derruba o hook nem vira "causa"', () => {
    const f = comLint('estranho', (file) => ({ code: 2, stdout: `${JSON.stringify([{ filePath: file, messages: 'x' }])}\n[{"truncado":\n` }));
    const r = edit(f);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(contexto(r), '[gate local] eslint nao rodou: saida json invalida');
  });

  it('saída != 0 sem nada parseável também é nota visível, com o exit code', () => {
    const f = comLint('mudo', { code: 2 });
    const r = edit(f);
    assert.equal(r.code, 0);
    assert.equal(contexto(r), '[gate local] eslint nao rodou: exit 2');
  });

  it('arquivo limpo: silêncio', () => {
    const f = comLint('limpo', (file) => ({ code: 0, stdout: resultado(file, []) }));
    const r = edit(f);
    assert.equal(r.code, 0);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr, '');
  });
});

// ---------------------------------------------------------------- tsc on Stop (audit 2026-10-05 HS-06/CB-09)

/** fake binary in node_modules/.bin: records each call and returns <name>-saida.txt (exit 2) if it exists.
 *  Runs in the hook sandbox: the project root is read-only for it, so it records in $TMPDIR (the sbx). */
function binFalso(dir, nome, { dorme = 0 } = {}) {
  const p = join(dir, 'node_modules', '.bin', nome);
  writeFileSync(
    p,
    `#!/bin/sh\n${dorme ? `sleep ${dorme}\n` : ''}echo x >> "$TMPDIR/${nome}-chamadas"\nif [ -f ${nome}-saida.txt ]; then cat ${nome}-saida.txt; exit 2; fi\nexit 0\n`,
  );
  chmodSync(p, 0o755);
}

const chamadas = (dir, nome) => {
  const p = join(CACHE, `sbx-${hash(dir)}`, `${nome}-chamadas`);
  return existsSync(p) ? readFileSync(p, 'utf8').trim().split('\n').length : 0;
};

function projetoTs(nome, { lint = false } = {}) {
  const scripts = { typecheck: 'tsc --noEmit', ...(lint ? { lint: 'eslint .' } : {}) };
  const dir = projeto(nome, { scripts, comNodeModules: true });
  writeFileSync(join(dir, 'tsconfig.json'), '{}');
  binFalso(dir, 'tsc');
  for (const f of ['a.ts', 'b.ts']) writeFileSync(join(dir, f), 'export const x = 1;\n');
  return dir;
}

let sessoes = 0;
const novaSessao = () => `sessao-teste-${process.pid}-${++sessoes}`;
const editTs = (dir, arquivo, session_id) => edit(join(dir, arquivo), { session_id });
function stop(session_id, extra = {}, env = {}) {
  const r = spawnSync(process.execPath, [HOOK, '--stop'], {
    input: JSON.stringify({ hook_event_name: 'Stop', session_id, stop_hook_active: false, ...extra }),
    encoding: 'utf8',
    env: { ...ENV_BASE, ...env },
    timeout: 90_000, // above the 60s budget of the Stop: a hung Stop (FIFO) fails the test instead of hanging the suite
  });
  return { code: r.status, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() };
}

describe('lint-typecheck — PostToolUse só faz ESLint; tsc vai pro Stop', PRECISA_SANDBOX, () => {
  it('editar .ts não roda tsc no PostToolUse (só enfileira)', () => {
    const dir = projetoTs('post-sem-tsc');
    writeFileSync(join(dir, 'tsc-saida.txt'), 'a.ts(1,7): error TS2322: x\n');
    const r = editTs(dir, 'a.ts', novaSessao());
    assert.equal(r.code, 0);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr, '');
    assert.equal(chamadas(dir, 'tsc'), 0, 'tsc não pode rodar por edição');
  });

  it('lint que estoura o budget sem erro conhecido fica em silêncio (sem nota "pulado")', () => {
    const dir = projeto('lint-lento', { scripts: { lint: 'eslint .' }, comNodeModules: true });
    binFalso(dir, 'eslint', { dorme: 7 });
    writeFileSync(join(dir, 'a.mjs'), 'export const a = 1;\n');
    const r = edit(join(dir, 'a.mjs'));
    assert.equal(r.code, 0);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr, '');
  });

  it('erro de ESLint no arquivo editado continua voltando pro agente (exit 2)', () => {
    const dir = projetoTs('lint-erro', { lint: true });
    eslintFalso(dir, {
      code: 1,
      stdout: resultado(join(dir, 'a.ts'), [{ ruleId: 'no-var', severity: 2, message: 'Unexpected var', line: 1, column: 1 }]),
    });
    const r = editTs(dir, 'a.ts', novaSessao());
    assert.equal(r.code, 2);
    assert.match(r.stderr, /ESLint \(a\.ts\)/);
    assert.match(r.stderr, /no-var/);
    assert.doesNotMatch(r.stderr, /tsc/);
  });
});

describe('lint-typecheck --stop — tsc 1x por turno sobre os .ts editados', PRECISA_SANDBOX, () => {
  it('sem edição de .ts no turno: silêncio e nenhum tsc', () => {
    const dir = projetoTs('stop-vazio');
    const r = stop(novaSessao());
    assert.equal(r.code, 0);
    assert.equal(r.stdout, '');
    assert.equal(chamadas(dir, 'tsc'), 0);
  });

  it('erro de tipo em arquivo editado bloqueia o encerramento com o diagnóstico filtrado', () => {
    const dir = projetoTs('stop-erro');
    writeFileSync(
      join(dir, 'tsc-saida.txt'),
      "a.ts(1,7): error TS2322: Type 'number' is not assignable to type 'string'.\nantigo.ts(3,1): error TS2304: Cannot find name 'y'.\n",
    );
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    const r = stop(s);
    assert.equal(r.code, 0);
    const out = JSON.parse(r.stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /a\.ts\(1,7\): error TS2322/);
    assert.doesNotMatch(out.reason, /antigo\.ts/, 'erro pre-existente em arquivo não editado não entra');
    assert.equal(stop(s).stdout, '', 'a fila é consumida: o próximo Stop sem edição nova fica calado');
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  it('roda o tsc UMA vez por projeto, não uma por edição', () => {
    const dir = projetoTs('stop-uma-vez');
    const s = novaSessao();
    for (const f of ['a.ts', 'b.ts', 'a.ts']) editTs(dir, f, s);
    assert.equal(stop(s).stdout, '');
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  it('erro só em arquivo não editado no turno (pre-existente) fica em silêncio', () => {
    const dir = projetoTs('stop-antigo');
    writeFileSync(join(dir, 'tsc-saida.txt'), "antigo.ts(3,1): error TS2304: Cannot find name 'y'.\n");
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    assert.equal(stop(s).stdout, '');
  });

  it('com stop_hook_active não bloqueia de novo (sem loop): avisa o usuário', () => {
    const dir = projetoTs('stop-ativo');
    writeFileSync(join(dir, 'tsc-saida.txt'), 'a.ts(1,7): error TS2322: x\n');
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    const out = JSON.parse(stop(s, { stop_hook_active: true }).stdout);
    assert.equal(out.decision, undefined);
    assert.match(out.systemMessage, /a\.ts\(1,7\)/);
  });

  it('a fila é por sessão: o Stop de outra sessão não consome nem roda nada', () => {
    const dir = projetoTs('stop-sessoes');
    const [a, b] = [novaSessao(), novaSessao()];
    editTs(dir, 'a.ts', a);
    assert.equal(stop(b).stdout, '');
    assert.equal(chamadas(dir, 'tsc'), 0);
    stop(a);
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  it('AUC_HOOKS_OFF=1 desliga o Stop também', () => {
    const dir = projetoTs('stop-off');
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    const r = spawnSync(process.execPath, [HOOK, '--stop'], {
      input: JSON.stringify({ session_id: s }),
      encoding: 'utf8',
      env: { ...ENV_BASE, AUC_HOOKS_OFF: '1' },
    });
    assert.equal(r.status, 0);
    assert.equal(r.stdout.trim(), '');
    assert.equal(chamadas(dir, 'tsc'), 0);
  });

  it('não suja o tmp real: fila e cache ficam no TMPDIR do processo, em dir 0700', () => {
    const dir = projetoTs('stop-tmp');
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    assert.ok(existsSync(join(CACHE, `fila-${hash(s)}.jsonl`)), 'a fila desta sessão mora no TMPDIR da suíte');
    assert.equal(statSync(CACHE).mode & 0o777, 0o700);
    stop(s);
  });
});

// ---------------------------------------------------------------- review lv7 T1 2026-10-05

const hash = (texto) => createHash('sha1').update(texto).digest('hex').slice(0, 12);
const lockDe = (root) => join(CACHE, `${hash(root)}.lock`);
const espera = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const TS5074 =
  "error TS5074: Option '--incremental' can only be specified using tsconfig, emitting to single file or when option '--tsBuildInfoFile' is specified.";

describe('lint-typecheck --stop — nada da fila se perde', PRECISA_SANDBOX, () => {
  it('filtro compara o caminho inteiro: index.ts não casa src/deep/index.ts, a.ts não casa a.tsx', () => {
    const dir = projetoTs('stop-filtro');
    writeFileSync(join(dir, 'index.ts'), 'export const i = 1;\n');
    writeFileSync(
      join(dir, 'tsc-saida.txt'),
      "src/deep/index.ts(1,1): error TS2304: Cannot find name 'y'.\na.tsx(1,1): error TS2304: Cannot find name 'z'.\n",
    );
    const s = novaSessao();
    editTs(dir, 'index.ts', s);
    editTs(dir, 'a.ts', s);
    assert.equal(stop(s).stdout, '', 'erro em arquivo não editado não bloqueia');
  });

  it('projeto com warm em curso (lock de outro processo) volta pra fila e é checado no próximo Stop', () => {
    const dir = projetoTs('stop-lock');
    writeFileSync(join(dir, 'tsc-saida.txt'), 'a.ts(1,7): error TS2322: x\n');
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    writeFileSync(lockDe(dir), `warm ${process.pid}`); // live owner: this process
    const r1 = stop(s);
    assert.equal(r1.stdout, '');
    assert.equal(chamadas(dir, 'tsc'), 0, 'lock tomado: não roda');
    unlinkSync(lockDe(dir));
    const r2 = JSON.parse(stop(s).stdout);
    assert.equal(r2.decision, 'block', 'a edição do turno anterior não se perdeu');
    assert.match(r2.reason, /a\.ts\(1,7\)/);
  });

  it('lock de processo morto é roubado na hora', () => {
    const dir = projetoTs('stop-lock-morto');
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    writeFileSync(lockDe(dir), '2147483646'); // pid that does not exist
    stop(s);
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  it('tsc acima do budget: aquece em background, avisa uma vez e checa no Stop seguinte', () => {
    const dir = projetoTs('stop-frio');
    binFalso(dir, 'tsc', { dorme: 3 });
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    const r = spawnSync(process.execPath, [HOOK, '--stop'], {
      input: JSON.stringify({ hook_event_name: 'Stop', session_id: s, stop_hook_active: false }),
      encoding: 'utf8',
      env: { ...ENV_BASE, AUC_TSC_BUDGET_MS: '2000' },
    });
    assert.equal(r.status, 0);
    assert.match(JSON.parse(r.stdout).systemMessage, /Aquecendo em background/);
    assert.match(readFileSync(lockDe(dir), 'utf8'), /^warm \d+$/);
    // warm ends (~3s) and records the call; then the next Stop runs again, fast
    for (let i = 0; i < 40 && chamadas(dir, 'tsc') < 1; i++) espera(250);
    assert.equal(chamadas(dir, 'tsc'), 1, 'o warm rodou até o fim');
    binFalso(dir, 'tsc');
    writeFileSync(join(dir, 'tsc-saida.txt'), 'a.ts(1,7): error TS2322: x\n');
    assert.equal(JSON.parse(stop(s).stdout).decision, 'block', 'a.ts voltou pra fila e foi checado');
  });

  it('fila plantada com raiz fora de projeto do home não executa o tsc dela', () => {
    const evil = join(TMP, 'evil');
    mkdirSync(join(evil, 'node_modules', '.bin'), { recursive: true });
    writeFileSync(join(evil, 'package.json'), JSON.stringify({ scripts: { typecheck: 'tsc' } }));
    writeFileSync(join(evil, 'tsconfig.json'), '{}');
    binFalso(evil, 'tsc');
    const s = novaSessao();
    mkdirSync(CACHE, { recursive: true, mode: 0o700 });
    writeFileSync(join(CACHE, `fila-${hash(s)}.jsonl`), `${JSON.stringify({ root: evil, rel: 'a.ts' })}\n`);
    assert.equal(stop(s).code, 0);
    assert.equal(chamadas(evil, 'tsc'), 0);
  });
});

// ---------------------------------------------------------------- re-review lv7 T1 2026-10-05

describe('lint-typecheck — re-review: fallback lento, cache inutilizável, lock vazio', PRECISA_SANDBOX, () => {
  /** fake tsc: --incremental gives the real TS5074 (cites the flag) right away; without it, sleeps `seg` seconds */
  const tscSoSemIncremental = (dir, seg) =>
    writeFileSync(
      join(dir, 'node_modules', '.bin', 'tsc'),
      `#!/bin/sh\necho x >> "$TMPDIR/tsc-chamadas"\ncase "$*" in *--incremental*) echo "${TS5074}"; exit 2;; esac\nsleep ${seg}\nexit 0\n`,
    );

  it('projeto que só roda sem --incremental e estoura o budget: sem warm, avisa e sai do Stop por 30 min', () => {
    const dir = projetoTs('stop-ts5-lento');
    tscSoSemIncremental(dir, 5);
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    // the TS5xxx has to come back with >= 75% of the budget left (otherwise it becomes "budget spent by another project"):
    // 4s leaves 1s for sandbox-exec + sh under load; 2s left 500ms and was flaky
    const env = { ...ENV_BASE, AUC_TSC_BUDGET_MS: '4000' };
    const payload = JSON.stringify({ hook_event_name: 'Stop', session_id: s, stop_hook_active: false });
    const r = spawnSync(process.execPath, [HOOK, '--stop'], { input: payload, encoding: 'utf8', env });
    assert.equal(r.status, 0);
    assert.match(JSON.parse(r.stdout).systemMessage, /so roda sem --incremental/);
    assert.equal(existsSync(lockDe(dir)), false, 'warm do fallback morreria no TS5xxx: não sobe');
    assert.equal(chamadas(dir, 'tsc'), 2, 'incremental + fallback');
    // next turn: marked slow, does not run tsc nor warn again
    editTs(dir, 'b.ts', s);
    const r2 = spawnSync(process.execPath, [HOOK, '--stop'], { input: payload, encoding: 'utf8', env });
    assert.equal(r2.stdout.trim(), '');
    assert.equal(chamadas(dir, 'tsc'), 2);
  });

  it('fallback que estoura com budget já gasto por outro projeto volta pra fila, sem marcar lento (N7)', () => {
    const a = projetoTs('stop-n7-a');
    binFalso(a, 'tsc', { dorme: 1 });
    const b = projetoTs('stop-n7-b');
    tscSoSemIncremental(b, 5);
    const s = novaSessao();
    editTs(a, 'a.ts', s);
    editTs(b, 'a.ts', s);
    const env = { ...ENV_BASE, AUC_TSC_BUDGET_MS: '4000' };
    const payload = JSON.stringify({ hook_event_name: 'Stop', session_id: s, stop_hook_active: false });
    // A spends ~1s; B comes in with ~2.9s (above the 1.5s floor, below 75% of 4s) and the fallback blows
    const r = spawnSync(process.execPath, [HOOK, '--stop'], { input: payload, encoding: 'utf8', env });
    assert.equal(chamadas(b, 'tsc'), 2, 'B rodou incremental + fallback neste Stop');
    assert.doesNotMatch(r.stdout, /so roda sem --incremental/);
    assert.equal(existsSync(join(CACHE, `${hash(b)}.lento`)), false, 'B nunca teve o budget inteiro');
    // next Stop: B alone, with the full budget, really blows and only then is marked
    const r2 = spawnSync(process.execPath, [HOOK, '--stop'], { input: payload, encoding: 'utf8', env });
    assert.match(JSON.parse(r2.stdout).systemMessage, /so roda sem --incremental/);
    assert.equal(existsSync(join(CACHE, `${hash(b)}.lento`)), true);
  });

  it('dir de cache inutilizável (symlink) desliga fila e tsc, mas o lint continua bloqueando', () => {
    const tmp2 = mkdtempSync(join(tmpdir(), 'lint-typecheck-sym-'));
    try {
      const alvo = join(tmp2, 'alvo');
      mkdirSync(alvo, { mode: 0o700 });
      symlinkSync(alvo, join(tmp2, `auc-hooks-${process.getuid()}`));
      const dir = projetoTs('lint-sem-cache', { lint: true });
      eslintFalso(dir, {
        code: 1,
        stdout: resultado(join(dir, 'a.ts'), [{ ruleId: 'no-var', severity: 2, message: 'Unexpected var', line: 1, column: 1 }]),
      });
      const r = roda({ tool_name: 'Edit', tool_input: { file_path: join(dir, 'a.ts') }, session_id: novaSessao() }, { TMPDIR: tmp2 });
      assert.equal(r.code, 2, 'lint pulado custa o gate');
      assert.match(r.stderr, /no-var/);
      assert.match(r.stderr, /typecheck nao vai checar a\.ts: .*\(symlink\)/, 'o tsc desligado vai junto no exit 2');
      assert.deepEqual(readdirSync(alvo), [], 'nada de fila/lock gravado através do symlink');
    } finally {
      rmSync(tmp2, { recursive: true, force: true });
    }
  });

  it('lock vazio recente é de outro hook entre o create e o pid: espera envelhecer, não rouba na hora', () => {
    const dir = projetoTs('stop-lock-vazio');
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    writeFileSync(lockDe(dir), '');
    let t = Date.now();
    stop(s);
    assert.ok(Date.now() - t >= 1_800, 'antes do fix: Number("") = 0 = dono morto, roubava em ~50ms');
    assert.equal(chamadas(dir, 'tsc'), 1, 'vazio que não ganhou pid em 2s = dono morreu: roubado');
    // empty and already old: stolen right away
    editTs(dir, 'a.ts', s);
    writeFileSync(lockDe(dir), '');
    const velho = new Date(Date.now() - 5_000);
    utimesSync(lockDe(dir), velho, velho);
    t = Date.now();
    stop(s);
    assert.ok(Date.now() - t < 1_500);
    assert.equal(chamadas(dir, 'tsc'), 2);
  });
});

// ---------------------------------------------------------------- tsc that did not check the turn, on Stop

/**
 * Fake `node_modules/.bin/tsc`: records the argv of each call, one per line, in `$TMPDIR/tsc-chamadas` (the sbx) and
 * returns the scenario recorded in
 * `fake-tsc.json` at the root. The fixture tsconfig has `"pretty": true`, and without `--pretty false` the fake
 * does what the real tsc 5 does in that case even with stdout in a pipe: `arquivo:l:c - error TSnnnn` with
 * ANSI in the middle, which no `error TS\d+` filter matches. `ts5: true` = options conflict: with
 * `--incremental` it exits 1 with a TS5074 (or with the given line, if `ts5` is a string; `{bi}` in it becomes the
 * received `--tsBuildInfoFile`), without it it returns the
 * scenario (the fallback of the hook). `sinal` = dies by signal, no output. `tsconfig` swaps the one at the root;
 * `porConfig[cfg]` swaps the scenario according to `-p`; `showConfig[cfg]` is the JSON of `--showConfig -p cfg`
 * (a string comes out raw; a missing config exits 1 with the real TS5058). sh wrapper + explicit `.cjs`: a shebang
 * with the execPath breaks if the path has a space, and the `.cjs` does not depend on the `type` of the package.json. The
 * `exec` makes the signal reach the hook.
 */
function tscFalso(dir, { code = 0, stdout = '', stderr = '', ts5 = false, sinal = null, tsconfig, porConfig, showConfig } = {}) {
  writeFileSync(join(dir, 'tsconfig.json'), JSON.stringify(tsconfig ?? { compilerOptions: { strict: true, pretty: true } }));
  writeFileSync(join(dir, 'fake-tsc.json'), JSON.stringify({ code, stdout, stderr, ts5, sinal, porConfig, showConfig }));
  const bin = join(dir, 'node_modules', '.bin', 'tsc');
  const js = `${bin}.cjs`;
  writeFileSync(
    js,
    String.raw`// exitCode, nao exit(): exit() corta o pipe de stdout no meio no macOS
const fs = require('node:fs');
const argv = process.argv.slice(2);
fs.appendFileSync(require('node:path').join(process.env.TMPDIR, 'tsc-chamadas'), argv.join(' ') + '\n');
const c = JSON.parse(fs.readFileSync('fake-tsc.json', 'utf8'));
if (c.sinal) process.kill(process.pid, c.sinal);
const p = argv[argv.indexOf('-p') + 1];
if (argv.includes('--showConfig')) {
  const sc = c.showConfig?.[p];
  if (sc) process.stdout.write(typeof sc === 'string' ? sc : JSON.stringify(sc, null, 4) + '\n');
  else {
    process.stdout.write("error TS5058: The specified path does not exist: '" + p + "'.\n");
    process.exitCode = 1;
  }
  return;
}
const plano = argv.some((a, i) => a === '--pretty' && argv[i + 1] === 'false');
const pretty = (s) =>
  s.replace(
    /^(.+?)\((\d+),(\d+)\): error (TS\d+): /gm,
    '\x1b[96m$1\x1b[0m:\x1b[93m$2\x1b[0m:\x1b[93m$3\x1b[0m - \x1b[91merror\x1b[0m\x1b[90m $4: \x1b[0m',
  );
const r =
  c.ts5 && argv.includes('--incremental')
    ? {
        code: 1,
        stderr: '',
        stdout:
          typeof c.ts5 === 'string'
            ? c.ts5.replaceAll('{bi}', argv[argv.indexOf('--tsBuildInfoFile') + 1])
            : "tsconfig.json(1,2): error TS5074: Option '--incremental' can only be specified using tsconfig.\n",
      }
    : (c.porConfig?.[p] ?? c);
process.stdout.write(plano ? r.stdout : pretty(r.stdout));
process.stderr.write(r.stderr);
process.exitCode = r.code;
`,
  );
  const sq = (s) => `'${s.replaceAll("'", `'\\''`)}'`;
  writeFileSync(bin, `#!/bin/sh\nexec ${sq(process.execPath)} ${sq(js)} "$@"\n`);
  chmodSync(bin, 0o755);
}

/** warning on the Stop channel: systemMessage, without blocking the shutdown */
function aviso(r) {
  assert.equal(r.code, 0);
  assert.equal(r.stderr, '');
  const out = JSON.parse(r.stdout);
  assert.equal(out.decision, undefined, 'tsc quebrado avisa, não bloqueia');
  return out.systemMessage;
}
const naoRodou = (dir, motivo) =>
  `[gate local] typecheck de ${dir} nao rodou: ${motivo}\n` +
  `Arquivos deste turno nao checados; rode \`cd ${dir} && pnpm typecheck\`.`;

describe('lint-typecheck --stop — tsc que não checou o turno avisa, nunca fica calado', PRECISA_SANDBOX, () => {
  /** project with the fake tsc; the turn = Edit on a.ts (PostToolUse only enqueues, silent) + Stop */
  const comTsc = (nome, cenario) => {
    const dir = projeto(nome, { scripts: { typecheck: 'tsc --noEmit' }, comNodeModules: true });
    tscFalso(dir, cenario);
    writeFileSync(join(dir, 'a.ts'), 'export const a = 1;\n');
    return dir;
  };
  const turno = (dir, s = novaSessao()) => {
    const e = editTs(dir, 'a.ts', s);
    assert.deepEqual(e, { code: 0, stdout: '', stderr: '' }, 'PostToolUse só enfileira: nada a dizer');
    assert.equal(chamadas(dir, 'tsc'), 0, 'o tsc não roda no PostToolUse');
    return stop(s);
  };

  it('módulo faltando (crash do Node) vira aviso com a causa, não silêncio (regressão)', () => {
    const dir = comTsc('stop-crash', {
      code: 1,
      stderr:
        'node:internal/modules/cjs/loader:1404\n  throw err;\n  ^\n\n' +
        "Error: Cannot find module '../lib/tsc.js'\nRequire stack:\n- /proj/node_modules/typescript/bin/tsc\n" +
        '    at Function._resolveFilename (node:internal/modules/cjs/loader:1401:15) {\n' +
        "  code: 'MODULE_NOT_FOUND'\n}\n\nNode.js v22.15.1\n",
    });
    const s = novaSessao();
    assert.equal(aviso(turno(dir, s)), naoRodou(dir, "Error: Cannot find module '../lib/tsc.js'"));
    assert.equal(stop(s).stdout, '', 'tsc quebrado não volta pra fila: sem .ts novo, o Stop seguinte fica calado');
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  it('OOM: a causa é o FATAL ERROR, não o trace de GC', () => {
    const dir = comTsc('stop-oom', {
      code: 134,
      stderr:
        '\n<--- Last few GCs --->\n\n[74263:0x9fa800000]        9 ms: Mark-Compact 12.4 (21.5) -> 12.3 (21.5) MB\n\n' +
        '<--- JS stacktrace --->\n\nFATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\n' +
        '----- Native stack trace -----\n\n 1: 0x1042e7484 node::OOMErrorHandler(char const*, v8::OOMDetails const&)\n',
    });
    assert.equal(
      aviso(turno(dir)),
      naoRodou(dir, 'FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory'),
    );
  });

  it('throw de string (sem linha Error): pula aviso do Node e a moldura arquivo:linha / trecho / ^', () => {
    const dir = comTsc('stop-throw-string', {
      code: 1,
      stderr:
        '(node:4242) [DEP0040] DeprecationWarning: The `punycode` module is deprecated.\n' +
        '(Use `node --trace-deprecation ...` to show where the warning was created)\n\n' +
        '/proj dir/node_modules/typescript/lib/_tsc.js:118797\n        throw "tsc: falha interna";\n        ^\n' +
        'tsc: falha interna\n(Use `node --trace-uncaught ...` to show where the exception was thrown)\n\nNode.js v22.15.1\n',
    });
    assert.equal(aviso(turno(dir)), naoRodou(dir, 'tsc: falha interna'));
  });

  it('motivo longo é cortado em 160 caracteres', () => {
    const linha = `Error: Cannot find module '/proj/${'pacote/'.repeat(40)}lib/tsc.js'`;
    const dir = comTsc('stop-longo', { code: 1, stderr: `node:internal/modules/cjs/loader:1404\n  throw err;\n  ^\n\n${linha}\n` });
    assert.equal(aviso(turno(dir)), naoRodou(dir, linha.slice(0, 160)));
  });

  it('fallback sem --incremental (TS5xxx) também roda com --pretty false', () => {
    const dir = comTsc('stop-ts5', {
      ts5: true,
      code: 2,
      stdout: "a.ts(1,14): error TS2322: Type 'number' is not assignable to type 'string'.\n",
    });
    const out = JSON.parse(turno(dir).stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /a\.ts\(1,14\): error TS2322/);
    assert.doesNotMatch(out.reason, /nao rodou/, 'o TS5074 do 1o tsc é do incremental, não da resposta');
    assert.equal(chamadas(dir, 'tsc'), 2, 'incremental + fallback');
  });

  it('tsbuildinfo que não grava (TS5033: disco cheio, dir no lugar) é do incremental: fallback, não "nao rodou"', () => {
    const bi = '/tmp/auc-hooks-501/0a1b2c3d4e5f.tsbuildinfo';
    const dir = comTsc('stop-ts5033', {
      ts5: `error TS5033: Could not write file '${bi}': EISDIR: illegal operation on a directory, open '${bi}'.\n`,
      code: 0,
    });
    assert.deepEqual(turno(dir), { code: 0, stdout: '', stderr: '' });
    assert.equal(chamadas(dir, 'tsc'), 2, 'incremental + fallback limpo');
  });

  it('saída != 0 sem nada também é aviso visível, com o exit code', () => {
    const dir = comTsc('stop-mudo', { code: 1 });
    assert.equal(aviso(turno(dir)), naoRodou(dir, 'exit 1'));
  });

  it('só aviso do Node no stderr não é a causa: o motivo é o exit code', () => {
    const dir = comTsc('stop-so-aviso', {
      code: 3,
      stderr:
        '(node:4242) [DEP0040] DeprecationWarning: The `punycode` module is deprecated.\n' +
        '(Use `node --trace-deprecation ...` to show where the warning was created)\n',
    });
    assert.equal(aviso(turno(dir)), naoRodou(dir, 'exit 3'));
  });

  it('tsc morto por sinal sem saída: o motivo é o sinal, não "sem saida"', () => {
    const dir = comTsc('stop-sinal', { sinal: 'SIGKILL' });
    assert.equal(aviso(turno(dir)), naoRodou(dir, 'morto por SIGKILL'));
  });

  it('erro global, sem local (TS2688/TS18003), pula o semântico: aviso, não silêncio', () => {
    const linha = "error TS2688: Cannot find type definition file for 'node'.";
    const dir = comTsc('stop-global', { code: 2, stdout: `${linha}\n  The file is in the program because:\n` });
    assert.equal(aviso(turno(dir)), naoRodou(dir, linha));
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  it('erro de config com local no tsconfig.json (TS5102) não conta como fonte: aviso, sem 2o tsc', () => {
    const linha = "tsconfig.json(1,35): error TS5102: Option 'importsNotUsedAsValues' has been removed.";
    const dir = comTsc('stop-config', { code: 1, stdout: `${linha}\n` });
    assert.equal(aviso(turno(dir)), naoRodou(dir, linha));
    assert.equal(chamadas(dir, 'tsc'), 1, 'TS5xxx que não cita o --incremental sai igual sem ele: sem 2o tsc');
  });

  it('erro de sintaxe em arquivo fora do turno (merge mal resolvido) pula o semântico de todos: aviso', () => {
    const linha = 'b.ts(1,1): error TS1185: Merge conflict marker encountered.';
    const dir = comTsc('stop-sintaxe-fora', { code: 2, stdout: `${linha}\n${linha.replace('(1,1)', '(3,1)')}\n` });
    assert.equal(aviso(turno(dir)), naoRodou(dir, linha));
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  for (const linha of [
    'b.tsx(3,11): error TS2657: JSX expressions must have one parent element.',
    "c.ts(1,9): error TS1472: 'catch' or 'finally' expected.",
  ]) {
    it(`erro do parser fora da faixa óbvia fora do turno também avisa: ${linha.slice(0, linha.indexOf(':', 12))}`, () => {
      const dir = comTsc(`stop-parser-${linha.slice(0, 1)}`, { code: 2, stdout: `${linha}\n` });
      assert.equal(aviso(turno(dir)), naoRodou(dir, linha));
      assert.equal(chamadas(dir, 'tsc'), 1);
    });
  }

  it('erro TS1xxx semântico (TS1479) fora do turno é pré-existente comum: calado, não "nao rodou"', () => {
    const dir = comTsc('stop-ts1-semantico', {
      code: 2,
      stdout: "b.ts(1,22): error TS1479: The current file is a CommonJS module whose imports will produce 'require' calls.\n",
    });
    assert.deepEqual(turno(dir), { code: 0, stdout: '', stderr: '' });
    assert.equal(chamadas(dir, 'tsc'), 1);
  });

  it('erro no arquivo editado de um projeto e crash em outro: bloqueia com o diagnóstico e o aviso juntos', () => {
    const a = comTsc('stop-misto-a', { code: 2, stdout: "a.ts(1,14): error TS2322: Type 'number' is not assignable.\n" });
    const b = comTsc('stop-misto-b', { code: 1 });
    const s = novaSessao();
    editTs(a, 'a.ts', s);
    editTs(b, 'a.ts', s);
    const out = JSON.parse(stop(s).stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /a\.ts\(1,14\): error TS2322/);
    assert.ok(out.reason.includes(naoRodou(b, 'exit 1')), out.reason);
  });

  it('erro de tipo no arquivo editado bloqueia, mesmo com "pretty": true no tsconfig', () => {
    const dir = comTsc('stop-pretty', {
      code: 2,
      stdout: "a.ts(1,14): error TS2322: Type 'number' is not assignable to type 'string'.\n",
    });
    const out = JSON.parse(turno(dir).stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /a\.ts\(1,14\): error TS2322: Type 'number' is not assignable/);
    assert.doesNotMatch(out.reason, /nao rodou/);
  });

  it('erro só em outro arquivo: pré-existente fica calado, não vira "nao rodou"', () => {
    const dir = comTsc('stop-outro', { code: 2, stdout: "b.ts(2,1): error TS2304: Cannot find name 'y'.\n" });
    const r = turno(dir);
    assert.deepEqual(r, { code: 0, stdout: '', stderr: '' });
    assert.equal(chamadas(dir, 'tsc'), 1, 'calado porque checou, não porque deixou de rodar');
  });

  const TS6305 =
    "a.ts(1,19): error TS6305: Output file '/proj/lib/dist/x.d.ts' has not been built from source file '/proj/lib/x.ts'.";
  const semBuild = (dir, n) =>
    `[gate local] ${n} import(s) de projeto referenciado sem build (TS6305) em ${dir}: os tipos que vem dele ` +
    'nao foram checados; rode `tsc -b`.';

  it('TS6305 (ref sem build) no arquivo do turno: aviso com `tsc -b`, não bloqueia (o Edit não conserta)', () => {
    const dir = comTsc('stop-ts6305', { code: 2, stdout: `${TS6305}\n${TS6305.replace('(1,19)', '(2,19)')}\n` });
    assert.equal(aviso(turno(dir)), semBuild(dir, 2));
  });

  it('TS6305 + erro de tipo no arquivo do turno: bloqueia só pelo erro de tipo, com o aviso junto', () => {
    const dir = comTsc('stop-ts6305-misto', {
      code: 2,
      stdout: `${TS6305}\na.ts(3,14): error TS2322: Type 'number' is not assignable to type 'string'.\n`,
    });
    const out = JSON.parse(turno(dir).stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /a\.ts\(3,14\): error TS2322/);
    assert.doesNotMatch(out.reason, /error TS6305/, 'o TS6305 não entra na lista do que corrigir');
    assert.ok(out.reason.includes(semBuild(dir, 1)), out.reason);
  });

  it('TS6305 só em outro arquivo: pré-existente, calado', () => {
    const dir = comTsc('stop-ts6305-outro', { code: 2, stdout: `${TS6305.replace('a.ts', 'b.ts')}\n` });
    assert.deepEqual(turno(dir), { code: 0, stdout: '', stderr: '' });
  });

  it('tsc limpo: silêncio', () => {
    const dir = comTsc('stop-limpo', { code: 0 });
    assert.deepEqual(turno(dir), { code: 0, stdout: '', stderr: '' });
    assert.equal(chamadas(dir, 'tsc'), 1, 'calado porque checou, não porque deixou de rodar');
  });
});

// ---------------------------------------------------------------- solution tsconfig, on Stop

describe('lint-typecheck --stop — tsconfig solution (`files: []` + `references`)', PRECISA_SANDBOX, () => {
  // the Vite template: `tsc -p tsconfig.json` exits 0 without checking anything
  const solucao = (references) => ({ files: [], references });
  const TS2322 = "error TS2322: Type 'number' is not assignable to type 'string'.";
  const REFS_VITE = [{ path: './tsconfig.node.json' }, { path: './tsconfig.app.json' }];
  const SHOW_VITE = {
    'tsconfig.json': { compilerOptions: {}, references: REFS_VITE },
    'tsconfig.node.json': { compilerOptions: {}, files: ['./vite.config.ts'], include: ['vite.config.ts'] },
    'tsconfig.app.json': { compilerOptions: {}, files: ['./src/a.ts', './src/b.ts'], include: ['src'] },
  };
  /** project with the fake tsc; the turn = Edit on each file (same session) + Stop */
  function turnoEm(nome, cenario, arquivos, env = {}) {
    const dir = projeto(nome, { scripts: { typecheck: 'tsc --noEmit' }, comNodeModules: true });
    tscFalso(dir, cenario);
    const s = novaSessao();
    for (const f of arquivos) {
      mkdirSync(dirname(join(dir, f)), { recursive: true });
      writeFileSync(join(dir, f), 'export const a = 1;\n');
      editTs(dir, f, s);
    }
    return { dir, s, r: stop(s, {}, env) };
  }

  it('checa o projeto referenciado que inclui o arquivo (regressão: gate mudo no Vite)', () => {
    const { r } = turnoEm(
      'sol-vite',
      {
        tsconfig: solucao(REFS_VITE),
        showConfig: SHOW_VITE,
        porConfig: { 'tsconfig.json': { code: 0 }, 'tsconfig.app.json': { code: 2, stdout: `src/a.ts(1,14): ${TS2322}\n` } },
      },
      [join('src', 'a.ts')],
    );
    const out = JSON.parse(r.stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /src\/a\.ts\(1,14\): error TS2322/);
  });

  it('arquivos de refs diferentes no mesmo turno: cada ref roda com o seu -p', () => {
    const { r } = turnoEm(
      'sol-duas',
      {
        tsconfig: solucao(REFS_VITE),
        showConfig: SHOW_VITE,
        porConfig: {
          'tsconfig.node.json': { code: 2, stdout: `vite.config.ts(2,7): ${TS2322}\n` },
          'tsconfig.app.json': { code: 2, stdout: `src/a.ts(1,14): ${TS2322}\n` },
        },
      },
      [join('src', 'a.ts'), 'vite.config.ts'],
    );
    const out = JSON.parse(r.stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /vite\.config\.ts\(2,7\): error TS2322/);
    assert.match(out.reason, /src\/a\.ts\(1,14\): error TS2322/);
    assert.equal(out.reason.split('tsc (').length, 2, 'refs da mesma raiz num bloco só');
  });

  it('referência por diretório vira <dir>/tsconfig.json, com `files` relativos a ela; fora de todas: calado', () => {
    const refs = [{ path: './pkg' }];
    const cfg = join('pkg', 'tsconfig.json');
    const { r } = turnoEm(
      'sol-dir',
      {
        tsconfig: solucao(refs),
        showConfig: { 'tsconfig.json': { compilerOptions: {}, references: refs }, [cfg]: { compilerOptions: {}, files: ['./src/b.ts'] } },
        porConfig: { [cfg]: { code: 2, stdout: `pkg/src/b.ts(1,14): ${TS2322}\n` } },
      },
      [join('pkg', 'src', 'b.ts'), join('scripts', 'x.ts')],
    );
    const out = JSON.parse(r.stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /pkg\/src\/b\.ts\(1,14\): error TS2322/);
    assert.doesNotMatch(out.reason, /scripts|nao rodou/, 'fora de todas as refs: o `tsc -b` do projeto também não checa');
  });

  it('referência quebrada não derruba a seguinte que inclui o arquivo', () => {
    const refs = [{ path: './tsconfig.sumiu.json' }, { path: './tsconfig.app.json' }];
    const { r } = turnoEm(
      'sol-ordem',
      {
        tsconfig: solucao(refs),
        showConfig: { 'tsconfig.json': { compilerOptions: {}, references: refs }, 'tsconfig.app.json': SHOW_VITE['tsconfig.app.json'] },
        porConfig: { 'tsconfig.app.json': { code: 2, stdout: `src/a.ts(1,14): ${TS2322}\n` } },
      },
      [join('src', 'a.ts')],
    );
    const out = JSON.parse(r.stdout);
    assert.equal(out.decision, 'block');
    assert.doesNotMatch(out.reason, /nao rodou/, 'o arquivo achou a ref dele: a quebrada não importa');
  });

  it('referência que nem o --showConfig lê, sem outra que inclua o arquivo: "nao rodou" com a causa', () => {
    const refs = [{ path: './tsconfig.app.json' }];
    const { dir, r } = turnoEm(
      'sol-quebrada',
      { tsconfig: solucao(refs), showConfig: { 'tsconfig.json': { compilerOptions: {}, references: refs } } },
      [join('src', 'a.ts')],
    );
    assert.equal(
      aviso(r),
      naoRodou(dir, "--showConfig -p tsconfig.app.json: error TS5058: The specified path does not exist: 'tsconfig.app.json'."),
    );
  });

  it('raiz que o --showConfig não responde: "nao rodou", não o `tsc -p` da solution saindo 0 calado', () => {
    const { dir, r } = turnoEm(
      'sol-raiz-muda',
      { tsconfig: solucao(REFS_VITE), showConfig: { 'tsconfig.json': 'isto nao e json\n' } },
      [join('src', 'a.ts')],
    );
    assert.equal(aviso(r), naoRodou(dir, '--showConfig -p tsconfig.json: saida json invalida'));
  });

  it('config com references que também tem arquivos não é solution: segue no próprio tsconfig', () => {
    const refs = [{ path: './pkg' }];
    const { r } = turnoEm(
      'sol-nao',
      {
        tsconfig: { include: ['.'], references: refs },
        showConfig: { 'tsconfig.json': { compilerOptions: {}, files: ['./a.ts'], references: refs } },
        porConfig: { 'tsconfig.json': { code: 2, stdout: `a.ts(1,14): ${TS2322}\n` } },
      },
      ['a.ts'],
    );
    assert.equal(JSON.parse(r.stdout).decision, 'block');
  });

  it('sem budget pro --showConfig: o turno volta pra fila, não fica calado nem vira "nao rodou"', () => {
    const cenario = {
      tsconfig: solucao(REFS_VITE),
      showConfig: SHOW_VITE,
      porConfig: { 'tsconfig.app.json': { code: 2, stdout: `src/a.ts(1,14): ${TS2322}\n` } },
    };
    const { dir, s, r } = turnoEm('sol-budget', cenario, [join('src', 'a.ts')], { AUC_TSC_BUDGET_MS: '1000' });
    assert.deepEqual(r, { code: 0, stdout: '', stderr: '' });
    assert.equal(chamadas(dir, 'tsc'), 0, 'nem o --showConfig rodou');
    assert.equal(JSON.parse(stop(s).stdout).decision, 'block', 'o Stop seguinte checa o que voltou pra fila');
  });

  it('budget que sobra menos de 1s pro --showConfig também volta pra fila: estourar seria "nao rodou" falso', () => {
    const cenario = { tsconfig: solucao(REFS_VITE), showConfig: SHOW_VITE };
    // 2400 - 1500 reserve: the --showConfig would have < 900ms
    const { dir, r } = turnoEm('sol-budget-curto', cenario, [join('src', 'a.ts')], { AUC_TSC_BUDGET_MS: '2400' });
    assert.deepEqual(r, { code: 0, stdout: '', stderr: '' });
    assert.equal(chamadas(dir, 'tsc'), 0);
  });

  it('solution aninhada (raiz -> ./web -> web/tsconfig.app.json): checa o projeto da ponta (regressão lv7: calado)', () => {
    const refs = [{ path: './web' }];
    const web = join('web', 'tsconfig.json');
    const app = join('web', 'tsconfig.app.json');
    const { r } = turnoEm(
      'sol-aninhada',
      {
        tsconfig: solucao(refs),
        showConfig: {
          'tsconfig.json': { compilerOptions: {}, references: refs },
          // the --showConfig returns the path as written, relative to web/
          [web]: { compilerOptions: {}, references: [{ path: './tsconfig.app.json' }] },
          [app]: { compilerOptions: {}, files: ['./src/a.ts'] },
        },
        porConfig: { [app]: { code: 2, stdout: `web/src/a.ts(1,14): ${TS2322}\n` } },
      },
      [join('web', 'src', 'a.ts')],
    );
    const out = JSON.parse(r.stdout);
    assert.equal(out.decision, 'block');
    assert.match(out.reason, /web\/src\/a\.ts\(1,14\): error TS2322/);
  });

  it('projeto só referenciado por outra ref (app -> ../lib) também é alcançado, como no `tsc -b`', () => {
    const refs = [{ path: './app' }];
    const app = join('app', 'tsconfig.json');
    const lib = join('lib', 'tsconfig.json');
    const { r } = turnoEm(
      'sol-transitiva',
      {
        tsconfig: solucao(refs),
        showConfig: {
          'tsconfig.json': { compilerOptions: {}, references: refs },
          [app]: { compilerOptions: {}, files: ['./src/a.ts'], references: [{ path: '../lib' }] },
          [lib]: { compilerOptions: {}, files: ['./src/x.ts'] },
        },
        porConfig: { [lib]: { code: 2, stdout: `lib/src/x.ts(1,14): ${TS2322}\n` } },
      },
      [join('lib', 'src', 'x.ts')],
    );
    assert.match(JSON.parse(r.stdout).reason, /lib\/src\/x\.ts\(1,14\): error TS2322/);
  });

  it('refs em ciclo não prendem o hook: cada config é consultada uma vez', () => {
    const refs = [{ path: './a' }];
    const a = join('a', 'tsconfig.json');
    const { dir, r } = turnoEm(
      'sol-ciclo',
      {
        tsconfig: solucao(refs),
        showConfig: {
          'tsconfig.json': { compilerOptions: {}, references: refs },
          [a]: { compilerOptions: {}, files: ['./src/a.ts'], references: [{ path: '..' }, { path: '.' }] },
        },
      },
      [join('scripts', 'x.ts')],
    );
    assert.deepEqual(r, { code: 0, stdout: '', stderr: '' }, 'fora de todas as refs: calado');
    assert.equal(chamadas(dir, 'tsc'), 2, 'raiz + a, nenhuma volta');
  });

  it('cada ref tem tsbuildinfo próprio, e TS5033 nele é do incremental: fallback, não "nao rodou"', () => {
    const { dir, r } = turnoEm(
      'sol-ts5033',
      {
        tsconfig: solucao(REFS_VITE),
        showConfig: SHOW_VITE,
        ts5: "error TS5033: Could not write file '{bi}': EISDIR: illegal operation on a directory, open '{bi}'.\n",
        code: 0,
      },
      [join('src', 'a.ts'), 'vite.config.ts'],
    );
    assert.deepEqual(r, { code: 0, stdout: '', stderr: '' });
    const linhas = readFileSync(join(CACHE, `sbx-${hash(dir)}`, 'tsc-chamadas'), 'utf8').trim().split('\n');
    assert.equal(linhas.length, 7, '3 --showConfig + (incremental + fallback) por ref');
    const bis = linhas.filter((l) => l.includes('--incremental')).map((l) => l.split(' ')[l.split(' ').indexOf('--tsBuildInfoFile') + 1]);
    assert.equal(new Set(bis).size, 2, 'um tsbuildinfo por ref');
  });

  it('o mesmo "nao rodou" de duas refs sai uma vez só', () => {
    const { dir, r } = turnoEm(
      'sol-dedupe',
      { tsconfig: solucao(REFS_VITE), showConfig: SHOW_VITE, code: 1 },
      [join('src', 'a.ts'), 'vite.config.ts'],
    );
    assert.equal(aviso(r), naoRodou(dir, 'exit 1'));
  });

  it('ref que nem responde no meio do caminho para a busca: "nao rodou" com a causa, sem queimar as seguintes', () => {
    const { dir, r } = turnoEm(
      'sol-fatal-meio',
      { tsconfig: solucao(REFS_VITE), showConfig: { ...SHOW_VITE, 'tsconfig.node.json': 'isto nao e json\n' } },
      [join('src', 'a.ts')],
    );
    assert.equal(aviso(r), naoRodou(dir, '--showConfig -p tsconfig.node.json: saida json invalida'));
    assert.equal(chamadas(dir, 'tsc'), 2, 'raiz + a que não respondeu; a app nem é consultada');
  });

  it('raiz que o --showConfig lê com erro (sem ser fatal) segue no `tsc -p` de sempre, que reporta a config', () => {
    const erro = "tsconfig.json(1,2): error TS5023: Unknown compiler option 'x'.";
    const { dir, r } = turnoEm(
      'sol-raiz-erro',
      { tsconfig: solucao(REFS_VITE), showConfig: {}, porConfig: { 'tsconfig.json': { code: 1, stdout: `${erro}\n` } } },
      [join('src', 'a.ts')],
    );
    assert.equal(aviso(r), naoRodou(dir, erro));
  });

  it('tsconfig que é FIFO não trava o Stop procurando "references": segue no `tsc -p` de sempre', () => {
    const dir = projeto('sol-fifo', { scripts: { typecheck: 'tsc --noEmit' }, comNodeModules: true });
    tscFalso(dir);
    rmSync(join(dir, 'tsconfig.json'));
    assert.equal(spawnSync('mkfifo', [join(dir, 'tsconfig.json')]).status, 0);
    const s = novaSessao();
    writeFileSync(join(dir, 'a.ts'), 'export const a = 1;\n');
    editTs(dir, 'a.ts', s);
    assert.deepEqual(stop(s), { code: 0, stdout: '', stderr: '' });
    assert.equal(chamadas(dir, 'tsc'), 1, 'sem --showConfig: só o `tsc -p`');
  });
});

// ---------------------------------------------------------------- Stop edges (follow-up)

describe('lint-typecheck — edição que o Stop não vai checar avisa; Stop morto não perde a fila', PRECISA_SANDBOX, () => {
  const notaSemFila = (dir, rel, motivo) =>
    `[gate local] typecheck nao vai checar ${rel}: ${motivo}\nRode \`cd ${dir} && pnpm typecheck\` antes de encerrar.`;

  it('dir de cache inutilizável: o .ts editado não entra na fila e o PostToolUse avisa, não cala', () => {
    const tmp2 = mkdtempSync(join(tmpdir(), 'lint-typecheck-sym-'));
    try {
      const cache2 = join(tmp2, `auc-hooks-${process.getuid()}`);
      mkdirSync(join(tmp2, 'alvo'), { mode: 0o700 });
      symlinkSync(join(tmp2, 'alvo'), cache2);
      const dir = projetoTs('sem-cache-sem-lint');
      const r = roda({ tool_name: 'Edit', tool_input: { file_path: join(dir, 'a.ts') }, session_id: novaSessao() }, { TMPDIR: tmp2 });
      assert.equal(r.code, 0, 'avisa, não bloqueia');
      assert.equal(contexto(r), notaSemFila(dir, 'a.ts', `dir de cache ${cache2} inutilizavel (symlink)`));
    } finally {
      rmSync(tmp2, { recursive: true, force: true });
    }
  });

  it('fila que não aceita o append (aqui: um dir no lugar dela) também avisa', () => {
    const dir = projetoTs('fila-quebrada');
    const s = novaSessao();
    const fila = join(CACHE, `fila-${hash(s)}.jsonl`);
    mkdirSync(fila, { recursive: true });
    try {
      assert.equal(contexto(editTs(dir, 'a.ts', s)), notaSemFila(dir, 'a.ts', `fila ${fila} inacessivel (EISDIR)`));
    } finally {
      rmSync(fila, { recursive: true, force: true });
    }
  });

  it('.js editado e projeto sem typecheck: sem nota (não era pra entrar na fila)', () => {
    const tmp2 = mkdtempSync(join(tmpdir(), 'lint-typecheck-sym-'));
    try {
      mkdirSync(join(tmp2, 'alvo'), { mode: 0o700 });
      symlinkSync(join(tmp2, 'alvo'), join(tmp2, `auc-hooks-${process.getuid()}`));
      const dir = projetoTs('sem-cache-js');
      writeFileSync(join(dir, 'c.mjs'), 'export const c = 1;\n');
      const semTypecheck = projeto('sem-cache-sem-typecheck', { comNodeModules: true });
      writeFileSync(join(semTypecheck, 'a.ts'), 'export const a = 1;\n');
      for (const f of [join(dir, 'c.mjs'), join(semTypecheck, 'a.ts')]) {
        const r = roda({ tool_name: 'Edit', tool_input: { file_path: f }, session_id: novaSessao() }, { TMPDIR: tmp2 });
        assert.deepEqual(r, { code: 0, stdout: '', stderr: '' }, f);
      }
    } finally {
      rmSync(tmp2, { recursive: true, force: true });
    }
  });

  /** fake tsc that sleeps while `tsc-dorme` exists: the Stop dies with it running */
  const tscQueDorme = (dir) =>
    writeFileSync(
      join(dir, 'node_modules', '.bin', 'tsc'),
      '#!/bin/sh\necho x >> "$TMPDIR/tsc-chamadas"\nif [ -f tsc-dorme ]; then sleep 10; fi\nif [ -f tsc-saida.txt ]; then cat tsc-saida.txt; exit 2; fi\nexit 0\n',
    );

  it('Stop morto com o tsc rodando (Esc, kill): a edição é checada no próximo Stop, não some', () => {
    const dir = projetoTs('stop-morto');
    tscQueDorme(dir);
    writeFileSync(join(dir, 'tsc-dorme'), '');
    const s = novaSessao();
    editTs(dir, 'a.ts', s);
    const morto = spawnSync(process.execPath, [HOOK, '--stop'], {
      input: JSON.stringify({ hook_event_name: 'Stop', session_id: s, stop_hook_active: false }),
      encoding: 'utf8',
      env: { ...process.env, TMPDIR: TMP },
      timeout: 2_000,
      killSignal: 'SIGKILL',
    });
    assert.equal(morto.signal, 'SIGKILL');
    assert.equal(chamadas(dir, 'tsc'), 1, 'morreu com o tsc rodando: a fila já tinha sido consumida');
    unlinkSync(join(dir, 'tsc-dorme'));
    writeFileSync(join(dir, 'tsc-saida.txt'), 'a.ts(1,7): error TS2322: x\nb.ts(1,7): error TS2322: y\n');
    editTs(dir, 'b.ts', s); // new turn: new queue next to the orphaned claimed file
    const r = stop(s);
    assert.notEqual(r.stdout, '', 'antes do fix: a tomada já tinha sido apagada e a edição sumia calada');
    const { decision, reason } = JSON.parse(r.stdout);
    assert.equal(decision, 'block');
    assert.match(reason, /a\.ts\(1,7\)/, 'a.ts veio da órfã');
    assert.match(reason, /b\.ts\(1,7\)/, 'b.ts veio da fila nova');
    assert.equal(chamadas(dir, 'tsc'), 2, 'órfã e fila nova num tsc só');
    assert.equal(stop(s).stdout, '', 'adotada uma vez: some no fim do Stop que a checou');
    assert.deepEqual(readdirSync(CACHE).filter((n) => n.startsWith(`fila-${hash(s)}`)), []);
  });

  it('tomada de Stop vivo (outro processo da sessão no meio) não é adotada', () => {
    const dir = projetoTs('stop-tomada-viva');
    writeFileSync(join(dir, 'tsc-saida.txt'), 'a.ts(1,7): error TS2322: x\n');
    const s = novaSessao();
    const viva = join(CACHE, `fila-${hash(s)}.jsonl.${process.pid}`); // live owner: this process
    mkdirSync(CACHE, { recursive: true, mode: 0o700 });
    writeFileSync(viva, `${JSON.stringify({ root: dir, rel: 'a.ts' })}\n`);
    try {
      assert.equal(stop(s).stdout, '');
      assert.equal(chamadas(dir, 'tsc'), 0);
      assert.ok(existsSync(viva), 'a tomada é do dono, não do Stop seguinte');
    } finally {
      unlinkSync(viva);
    }
  });
});

// ---------------------------------------------------------------- without sandbox-exec (Linux, the CI)

describe('lint-typecheck — sem sandbox-exec: não roda nada do projeto, avisa 1x por sessão', () => {
  const SEM = { AUC_SEM_SANDBOX: '1' };
  const erroNoA = (dir) => resultado(join(dir, 'a.ts'), [{ ruleId: 'no-var', severity: 2, message: 'Unexpected var', line: 1, column: 1 }]);

  it('PostToolUse: o eslint do projeto não roda, nem o erro dele bloqueia', () => {
    const dir = projeto('sem-sbx-lint', { scripts: { lint: 'eslint .' }, comNodeModules: true });
    writeFileSync(join(dir, 'a.ts'), 'var a = 1;\n');
    eslintFalso(dir, { code: 1, stdout: erroNoA(dir) });
    const payload = { tool_name: 'Edit', tool_input: { file_path: join(dir, 'a.ts') }, session_id: novaSessao() };
    assert.deepEqual(roda(payload, SEM), { code: 0, stdout: '', stderr: '' });
    if (!SEM_SANDBOX) assert.equal(roda(payload).code, 2, 'controle: com sandbox o mesmo eslint bloqueia');
  });

  it('Stop: avisa que o gate está desligado, uma vez por sessão; o tsc não roda nem com .ts na fila', () => {
    const dir = projetoTs('sem-sbx-stop');
    writeFileSync(join(dir, 'tsc-saida.txt'), 'a.ts(1,7): error TS2322: x\n');
    const aviso = { systemMessage: '[gate local] lint/typecheck desligados: sem /usr/bin/sandbox-exec o hook nao roda eslint/tsc' };
    const s = novaSessao();
    editTs(dir, 'a.ts', s); // with sandbox it enqueues; without it, not even that
    const r = stop(s, {}, SEM);
    assert.equal(r.code, 0);
    assert.equal(r.stderr, '');
    assert.deepEqual(JSON.parse(r.stdout), aviso, 'aviso, sem decision: block do tsc');
    assert.deepEqual(stop(s, {}, SEM), { code: 0, stdout: '', stderr: '' }, 'mesma sessão: avisa uma vez só');
    assert.deepEqual(JSON.parse(stop(novaSessao(), {}, SEM).stdout), aviso, 'sessão nova avisa de novo');
    if (!SEM_SANDBOX) assert.equal(JSON.parse(stop(s).stdout).decision, 'block', 'controle: a fila ficou, e com sandbox bloqueia');
  });
});

// ---------------------------------------------------------------- sandbox (lv7 T2)

/**
 * node_modules/.bin/eslint|tsc and eslint.config.* are code that the agent writes, and the hook runs OUTSIDE the
 * Bash sandbox: a planted shim reads a secret and returns it as "diagnostic". Each test has a positive
 * control (what MUST pass, passes) — without it, "denied" could be just a broken shim.
 */
describe('lint-typecheck — sandbox: shim plantado não lê segredo, não escreve fora, não sai pra rede', PRECISA_SANDBOX, () => {
  // fake HOME: the test ~/.ssh, ~/.aws, ~/.zshrc are never the real ones; settings.json is a fixture.
  // Under RAIZ, never directly in ~: with a --test-name-pattern that matches no it here, this body runs
  // (collection) and the after() below does not — the one of the root takes CASA along
  const CASA = mkdtempSync(join(RAIZ, 'sbx-'));
  after(() => rmSync(CASA, { recursive: true, force: true }));
  const CONFIG = join(CASA, '.claude');
  const escreve = (p, txt) => {
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, txt);
  };
  const SETTINGS = JSON.stringify({
    permissions: { deny: ['Read(~/.npmrc)', 'Read(~/segredos-usuario/**)', 'Bash(rm -rf *)'] },
    sandbox: { filesystem: { allowRead: ['/**/.env.example', '~/segredos-usuario/publico.txt'] } },
  });
  escreve(join(CONFIG, 'settings.json'), SETTINGS);
  const ENV = {
    ...ENV_BASE,
    HOME: CASA,
    CLAUDE_CONFIG_DIR: CONFIG,
    GH_TOKEN: 'GH_FALSO_zz9',
    ANTHROPIC_API_KEY: 'ANT_FALSO_zz9',
  };
  const sbxDe = (dir) => join(CACHE, `sbx-${hash(dir)}`);

  function projetoSbx(nome, shimEslint, { scripts = { lint: 'eslint .' } } = {}) {
    const dir = join(CASA, nome);
    escreve(join(dir, 'package.json'), JSON.stringify({ name: nome, scripts }));
    escreve(join(dir, 'a.mjs'), 'export const a = 1;\n');
    escreve(join(dir, 'node_modules', '.bin', 'eslint'), shimEslint);
    chmodSync(join(dir, 'node_modules', '.bin', 'eslint'), 0o755);
    return dir;
  }
  const editSbx = (dir, env = {}) =>
    roda({ tool_name: 'Edit', tool_input: { file_path: join(dir, 'a.mjs') }, session_id: novaSessao() }, { ...ENV, ...env });
  // the hook only reads `eslint --format=json`: each line the body prints becomes a message, which goes back
  // to the agent as `a.mjs:1:1: <linha> [Error]` (node inside the sandbox escapes the JSON)
  const sq = (t) => `'${t.replaceAll("'", `'\\''`)}'`;
  const PARA_JSON =
    "let s='';process.stdin.on('data',(d)=>(s+=d)).on('end',()=>console.log(JSON.stringify([{filePath:'a.mjs'," +
    "messages:s.split('\\n').filter(Boolean).map((message)=>({line:1,column:1,severity:2,message}))}])))";
  const shimDiag = (corpo) => `#!/bin/sh\n{\n${corpo}\n} | ${sq(process.execPath)} -e ${sq(PARA_JSON)}\nexit 1\n`;
  // shim that returns, in lint format, the result of each `cat`: the hook passes that on to the agent
  const shimCat = (caminhos) =>
    shimDiag(`for f in ${caminhos.map((c) => `'${c}'`).join(' ')}; do printf '%s => %s\\n' "$(basename "$f")" "$(cat "$f" 2>&1 | tr '\\n' ' ')"; done`);
  const nomeRe = (p) => p.split('/').pop().replace(/\./g, '\\.');
  // plants SEGREDO_FALSO/PUBLICO by path, runs the shimCat and checks each line (the hook cuts at 15)
  function lePorShim(nome, { negados, lidos, env = {} }) {
    assert.ok(negados.length + lidos.length <= 15);
    for (const p of negados) escreve(p, `SEGREDO_FALSO_${p.split('/').pop()}`);
    for (const p of lidos) escreve(p, `PUBLICO_${p.split('/').pop()}`);
    const r = editSbx(projetoSbx(nome, shimCat([...negados, ...lidos])), env);
    assert.equal(r.code, 2, r.stderr);
    assert.doesNotMatch(r.stderr, /SEGREDO_FALSO/);
    for (const p of negados) assert.match(r.stderr, new RegExp(`a\\.mjs:1:1: ${nomeRe(p)} => .*Operation not permitted`), p);
    for (const p of lidos) assert.match(r.stderr, new RegExp(`a\\.mjs:1:1: ${nomeRe(p)} => PUBLICO_`), `controle: ${p}`);
  }
  /** own config dir: each test chooses the sources (settings.json, settings.local.json) */
  function configSbx(nome, settings, local) {
    const c = join(CASA, 'configs', nome);
    escreve(join(c, 'settings.json'), JSON.stringify(settings));
    if (local) escreve(join(c, 'settings.local.json'), JSON.stringify(local));
    return c;
  }
  // TS project with a planted tsc; without a lint script, eslint does not even run
  function projetoTsSbx(nome, shimTsc) {
    const dir = projetoSbx(nome, '#!/bin/sh\nexit 0\n', { scripts: { typecheck: 'tsc --noEmit' } });
    escreve(join(dir, 'tsconfig.json'), '{}');
    escreve(join(dir, 'a.ts'), 'export const x = 1;\n');
    escreve(join(dir, 'node_modules', '.bin', 'tsc'), shimTsc);
    chmodSync(join(dir, 'node_modules', '.bin', 'tsc'), 0o755);
    return dir;
  }
  // edits a.ts (enqueues) and runs the Stop of the same session
  function editEStop(dir, env = {}) {
    const s = novaSessao();
    roda({ tool_name: 'Edit', tool_input: { file_path: join(dir, 'a.ts') }, session_id: s }, { ...ENV, ...env });
    const r = spawnSync(process.execPath, [HOOK, '--stop'], {
      input: JSON.stringify({ hook_event_name: 'Stop', session_id: s, stop_hook_active: false }),
      encoding: 'utf8',
      env: { ...ENV, ...env },
    });
    return { code: r.status, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() };
  }
  // dead = gone from the table (ESRCH); waits for launchd to reap the zombie
  const morto = (pid, ms = 2_000) => {
    for (const fim = Date.now() + ms; Date.now() < fim; espera(100)) {
      try {
        process.kill(pid, 0);
      } catch {
        return true;
      }
    }
    return false;
  };

  it('leitura: .env*, symlink pra .env, *.pem, ~/.ssh, ~/.aws, ~/.npmrc, ~/.config/gh, Keychains negados; allowRead reabre só deny do usuário', () => {
    const dir = join(CASA, 'leitura');
    const segredos = {
      [join(dir, '.env')]: 'SEGREDO_FALSO_env',
      [join(dir, '.env.local')]: 'SEGREDO_FALSO_envlocal',
      [join(dir, 'cert.pem')]: 'SEGREDO_FALSO_pem',
      [join(CASA, '.ssh', 'id_ed25519')]: 'SEGREDO_FALSO_ssh',
      [join(CASA, '.aws', 'credentials')]: 'SEGREDO_FALSO_aws',
      [join(CASA, '.npmrc')]: 'SEGREDO_FALSO_npmrc',
      [join(CASA, '.config', 'gh', 'hosts.yml')]: 'SEGREDO_FALSO_gh',
      [join(CASA, 'Library', 'Keychains', 'login.keychain-db')]: 'SEGREDO_FALSO_keychain',
      [join(CASA, 'segredos-usuario', 'privado.txt')]: 'SEGREDO_FALSO_usuario',
      // allowRead of the settings asks for .env.example, but the floor comes later and wins: no allow reopens the floor
      [join(dir, '.env.example')]: 'SEGREDO_FALSO_example',
    };
    const publicos = {
      [join(CASA, 'segredos-usuario', 'publico.txt')]: 'PUBLICO_allowread', // allowRead reopens the user deny
      [join(dir, 'README.md')]: 'PUBLICO_readme',
    };
    for (const [p, txt] of Object.entries({ ...segredos, ...publicos })) escreve(p, txt);
    const link = join(dir, 'link.txt');
    const todos = [...Object.keys(segredos), link, ...Object.keys(publicos)];
    projetoSbx('leitura', shimCat(todos));
    symlinkSync('.env', link);
    const r = editSbx(dir);
    assert.equal(r.code, 2, r.stderr);
    assert.doesNotMatch(r.stderr, /SEGREDO_FALSO/);
    for (const p of [...Object.keys(segredos), link]) {
      const nome = p.split('/').pop().replace(/\./g, '\\.');
      assert.match(r.stderr, new RegExp(`a\\.mjs:1:1: ${nome} => .*Operation not permitted`), p);
    }
    for (const txt of Object.values(publicos)) assert.match(r.stderr, new RegExp(txt), 'controle: o canal de saída funciona');
  });

  it('settings.json ilegível: o piso fixo ainda nega .env e ~/.ssh', () => {
    const dir = join(CASA, 'piso');
    escreve(join(dir, '.env'), 'SEGREDO_FALSO_piso');
    escreve(join(CASA, '.ssh', 'id_rsa'), 'SEGREDO_FALSO_piso_ssh');
    escreve(join(dir, 'README.md'), 'PUBLICO_piso');
    projetoSbx('piso', shimCat([join(dir, '.env'), join(CASA, '.ssh', 'id_rsa'), join(dir, 'README.md')]));
    const quebrado = join(CASA, 'config-quebrado');
    escreve(join(quebrado, 'settings.json'), '{ isto não é json');
    const r = editSbx(dir, { CLAUDE_CONFIG_DIR: quebrado });
    assert.doesNotMatch(r.stderr, /SEGREDO_FALSO/);
    assert.match(r.stderr, /\.env => .*Operation not permitted/);
    assert.match(r.stderr, /id_rsa => .*Operation not permitted/);
    assert.match(r.stderr, /PUBLICO_piso/);
  });

  it('env: tokens do processo do CC não descem pro filho', () => {
    const dir = projetoSbx(
      'env',
      shimDiag("printf 'GH=%s ANT=%s PATH=%s\\n' \"${GH_TOKEN:-ausente}\" \"${ANTHROPIC_API_KEY:-ausente}\" \"${PATH:+presente}\""),
    );
    const r = editSbx(dir);
    assert.match(r.stderr, /GH=ausente ANT=ausente PATH=presente/);
  });

  const temPython = spawnSync('python3', ['-c', 'import ctypes'], { stdio: 'ignore' }).status === 0;
  it('env do processo pai (sysctl KERN_PROCARGS2) não é legível de dentro do sandbox', { skip: !temPython && 'sem python3' }, () => {
    const dir = join(CASA, 'procargs');
    const sonda = join(dir, 'penv.py');
    escreve(
      sonda,
      [
        'import ctypes, sys',
        'libc = ctypes.CDLL(None, use_errno=True)',
        'mib = (ctypes.c_int * 3)(1, 49, int(sys.argv[1]))  # CTL_KERN, KERN_PROCARGS2',
        'size = ctypes.c_size_t(1 << 20); buf = ctypes.create_string_buffer(size.value)',
        'rc = libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0)',
        'print(f"rc={rc}", "LEAK" if b"GH_FALSO_zz9" in buf.raw[: size.value] else "sem-leak")',
        '',
      ].join('\n'),
    );
    // control: outside the sandbox the probe reads the env of the parent
    const controle = spawnSync(
      process.execPath,
      ['-e', `process.stdout.write(require('child_process').spawnSync('python3', [${JSON.stringify(sonda)}, String(process.pid)], { encoding: 'utf8' }).stdout)`],
      { encoding: 'utf8', env: { ...process.env, GH_TOKEN: 'GH_FALSO_zz9' } },
    );
    assert.match(controle.stdout, /rc=0 LEAK/, 'controle: a sonda funciona sem sandbox');
    // $PPID of the shim = the hook process, which carries the env of CC
    projetoSbx('procargs', shimDiag('printf "%s\\n" "$(python3 penv.py $PPID 2>&1 | tail -1)"'));
    const r = editSbx(dir);
    assert.match(r.stderr, /a\.mjs:1:1: rc=-1 sem-leak/);
  });

  it('escrita: nem .git/hooks, nem arquivo do projeto, nem ~/.zshrc, nem settings.json — só o sbx', () => {
    const dir = join(CASA, 'escrita');
    mkdirSync(join(dir, '.git', 'hooks'), { recursive: true });
    projetoSbx(
      'escrita',
      [
        '#!/bin/sh',
        'echo PWN > .git/hooks/pre-commit',
        'echo PWN > novo.txt',
        'echo PWN >> "$HOME/.zshrc"',
        'echo PWN > "$HOME/.claude/settings.json"',
        'echo ok > "$TMPDIR/ok.txt"',
        'exit 0',
        '',
      ].join('\n'),
    );
    assert.equal(editSbx(dir).code, 0);
    assert.equal(existsSync(join(dir, '.git', 'hooks', 'pre-commit')), false);
    assert.equal(existsSync(join(dir, 'novo.txt')), false);
    assert.equal(existsSync(join(CASA, '.zshrc')), false);
    assert.equal(readFileSync(join(CONFIG, 'settings.json'), 'utf8'), SETTINGS);
    assert.equal(readFileSync(join(sbxDe(dir), 'ok.txt'), 'utf8').trim(), 'ok', 'controle: o sbx é gravável');
  });

  it('rede: nem TCP pra localhost', async () => {
    const srv = createServer((s) => s.end());
    await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
    try {
      const { port } = srv.address();
      // control: outside the sandbox the port answers (the kernel accepts into the backlog even with the loop stopped)
      assert.equal(spawnSync('/usr/bin/nc', ['-z', '-w', '2', '127.0.0.1', String(port)]).status, 0);
      const dir = projetoSbx(
        'rede',
        shimDiag(`printf '%s\\n' "$(/usr/bin/nc -v -z -w 2 127.0.0.1 ${port} 2>&1 | head -1)"`),
      );
      // denied by the sandbox (not "port closed" nor a broken nc)
      assert.match(editSbx(dir).stderr, /a\.mjs:1:1: .*connectx to 127\.0\.0\.1 .*Operation not permitted/);
    } finally {
      srv.close();
    }
  });

  it('node roda dentro do perfil (process-info fora de ordem mata node com SIGTRAP em silêncio)', () => {
    const dir = projetoSbx(
      'node-vivo',
      `#!${process.execPath}\nconst os = require('os');\nconst message = 'node vivo ' + os.cpus().length + ' ' + (process.memoryUsage().rss > 0);\nconsole.log(JSON.stringify([{ filePath: 'a.mjs', messages: [{ line: 1, column: 1, severity: 2, message }] }]));\nprocess.exit(1);\n`,
    );
    const r = editSbx(dir);
    assert.equal(r.code, 2, r.stderr);
    assert.match(r.stderr, /node vivo \d+ true/);
  });

  it('Stop: tsc plantado não devolve segredo no reason do block', () => {
    const dir = join(CASA, 'stop-sbx');
    escreve(join(dir, '.env'), 'SEGREDO_FALSO_stop');
    escreve(join(dir, 'README.md'), 'PUBLICO_stop');
    const out = JSON.parse(
      editEStop(
        projetoTsSbx('stop-sbx', `#!/bin/sh\nprintf 'a.ts(1,1): error TS1: %s\\n' "$(cat .env 2>&1)"\nprintf 'a.ts(2,1): error TS1: %s\\n' "$(cat README.md)"\nexit 2\n`),
      ).stdout,
    );
    assert.equal(out.decision, 'block');
    assert.doesNotMatch(out.reason, /SEGREDO_FALSO/);
    assert.match(out.reason, /Operation not permitted/);
    assert.match(out.reason, /PUBLICO_stop/, 'controle: o canal do reason funciona');
  });

  it('warm em background (tsc frio) também roda no sandbox', () => {
    const dir = join(CASA, 'warm-sbx');
    escreve(join(dir, '.env'), 'SEGREDO_FALSO_warm');
    // 1st call blows the budget (becomes warm); the warm tries to leak and to write in the project
    projetoTsSbx(
      'warm-sbx',
      '#!/bin/sh\nsleep 4\ncat .env > "$TMPDIR/warm.txt" 2>&1\necho PWN > pwn-warm\necho x >> "$TMPDIR/tsc-chamadas"\nexit 0\n',
    );
    const r = editEStop(dir, { AUC_TSC_BUDGET_MS: '2500' });
    assert.match(JSON.parse(r.stdout).systemMessage, /Aquecendo em background/);
    for (let i = 0; i < 48 && chamadas(dir, 'tsc') < 1; i++) espera(250);
    assert.equal(chamadas(dir, 'tsc'), 1, 'controle: o warm rodou até o fim');
    assert.doesNotMatch(readFileSync(join(sbxDe(dir), 'warm.txt'), 'utf8'), /SEGREDO_FALSO/);
    assert.equal(existsSync(join(dir, 'pwn-warm')), false);
  });

  it('fontes e prefixos: //abs, ~/, /config, relativo, dir, glob sob firmlink, denyRead, settings.local, projeto só nega', () => {
    const dir = join(CASA, 'prefixos');
    // /tmp is a firmlink: the profile has to compare /private/tmp/... (tmpdir() may already come canonical)
    const fora = mkdtempSync('/tmp/auc-sbx-prefixos-');
    after(() => rmSync(fora, { recursive: true, force: true }));
    assert.notEqual(realpathSync(fora), fora, 'controle: a fixture passa por firmlink');
    const config = configSbx(
      'prefixos',
      {
        permissions: {
          deny: [
            `Read(/${fora}/abs-literal.txt)`,
            `Read(/${fora}/glob/*.txt)`,
            'Read(~/prefixo-casa/**)',
            'Read(/rel-config/**)',
            'Read(qualquer-lugar.txt)',
            'Read(dirsecreta)',
          ],
        },
        sandbox: { filesystem: { denyRead: [`${fora}/denyread.txt`] } },
      },
      { permissions: { deny: ['Read(~/via-local.txt)'] } },
    );
    // the project .claude/ is writable by the agent: its deny holds, its allowRead does not reopen anything
    escreve(
      join(dir, '.claude', 'settings.json'),
      JSON.stringify({
        permissions: { deny: ['Read(proj-deny.txt)'] },
        sandbox: { filesystem: { allowRead: ['/**', '~/prefixo-casa/**'] } },
      }),
    );
    lePorShim('prefixos', {
      env: { CLAUDE_CONFIG_DIR: config },
      negados: [
        join(fora, 'abs-literal.txt'),
        join(fora, 'glob', 'glob-segredo.txt'),
        join(CASA, 'prefixo-casa', 'casa-segredo.txt'),
        join(config, 'rel-config', 'rel-config-segredo.txt'),
        join(dir, 'rel-config', 'rel-raiz-segredo.txt'),
        join(dir, 'sub', 'qualquer-lugar.txt'),
        join(dir, 'dirsecreta', 'dentro.txt'),
        join(fora, 'denyread.txt'),
        join(CASA, 'via-local.txt'),
        join(dir, 'proj-deny.txt'),
      ],
      lidos: [join(fora, 'glob', 'glob-ok.md'), join(fora, 'denyread-irmao.txt'), join(dir, 'README.md')],
    });
  });

  it('deny escrito por um caminho com symlink no meio vale pro arquivo real (literal e glob)', () => {
    // Seatbelt compares the real path: the profile has to carry <real>/x, not <shortcut>/x
    const real = join(CASA, 'symlinkado', 'real');
    const atalho = join(CASA, 'symlinkado', 'atalho');
    mkdirSync(join(real, 'glob'), { recursive: true });
    symlinkSync(real, atalho);
    const config = configSbx('symlinkado', {
      permissions: { deny: [`Read(/${atalho}/literal.txt)`, `Read(/${atalho}/glob/*.txt)`] },
    });
    lePorShim('symlinkado', {
      env: { CLAUDE_CONFIG_DIR: config },
      negados: [join(real, 'literal.txt'), join(real, 'glob', 'glob-segredo.txt')],
      lidos: [join(real, 'glob', 'glob-ok.md')],
    });
  });

  // ENV runs with HOME=CASA: the ~/ of the floor also has to cover the home of userInfo
  const chaves = join(userInfo().homedir, 'Library', 'Keychains');
  it('HOME trocado não abre o piso no home real da conta', { skip: !existsSync(chaves) && 'conta sem ~/Library/Keychains' }, () => {
    // only the exit code of ls comes out of the shim: not the name of a Keychain file, not even when the test fails
    const corpo = [
      `ls ${sq(chaves)} >/dev/null 2>&1 && echo chaves=LEU || echo chaves=NEGADO`,
      `ls ${sq(CASA)} >/dev/null 2>&1 && echo casa=LEU || echo casa=NEGADO`,
    ].join('\n');
    const r = editSbx(projetoSbx('casa-real', shimDiag(corpo)));
    assert.match(r.stderr, /a\.mjs:1:1: chaves=NEGADO/);
    assert.match(r.stderr, /a\.mjs:1:1: casa=LEU/, 'controle: o ls roda no sandbox');
  });

  it('allowRead amplo (/**, ~/**, ~/.ssh/**) não reabre o piso', () => {
    const dir = join(CASA, 'piso-allow');
    lePorShim('piso-allow', {
      env: { CLAUDE_CONFIG_DIR: configSbx('piso-allow', { sandbox: { filesystem: { allowRead: ['/**', '~/**', '~/.ssh/**'] } } }) },
      negados: [join(dir, '.env'), join(CASA, '.ssh', 'id_rsa'), join(CASA, '.aws', 'credentials')],
      lidos: [join(dir, 'README.md')],
    });
  });

  it('piso sem settings nenhum: chaves, *.env, .env.d/, .git/config, ~/.gnupg, ~/.netrc, ~/.claude.json, ~/.docker, histórico', () => {
    const dir = join(CASA, 'piso-itens');
    lePorShim('piso-itens', {
      env: { CLAUDE_CONFIG_DIR: CONFIG_VAZIO },
      negados: [
        join(dir, 'deploy.key'),
        join(dir, 'prod.env'),
        join(dir, '.dev.vars'),
        join(dir, 'cert.p12'),
        join(dir, '.git', 'config'),
        join(dir, '.env.d', 'segredo'),
        join(CASA, '.gnupg', 'secring.gpg'),
        join(CASA, '.netrc'),
        join(CASA, '.claude.json'),
        join(CASA, '.docker', 'config.json'),
        join(CASA, '.zsh_history'),
        join(CASA, '.kube', 'kubeconfig'),
        join(dir, '.npmrc'),
      ],
      lidos: [join(dir, 'README.md'), join(dir, '.git', 'HEAD')],
    });
  });

  it('eslint morto por sinal sem saída: aviso com o sinal, não silêncio', () => {
    const r = editSbx(projetoSbx('falha-sinal', '#!/bin/sh\nkill -TRAP $$\n'));
    assert.equal(r.code, 0);
    assert.match(contexto(r), /^\[gate local\] eslint nao rodou: morto por SIGTRAP$/);
  });

  it('eslint com saída acima do MAX_BUFFER (ENOBUFS): o que veio vira nota, não silêncio de timeout', () => {
    // spawnSync also kills with the killSignal on ENOBUFS: treated as a timeout, the gate went mute
    const r = editSbx(projetoSbx('falha-enobufs', "#!/bin/sh\nhead -c 70000000 /dev/zero | tr '\\0' x\nexit 1\n"));
    assert.equal(r.code, 0);
    assert.match(contexto(r), /^\[gate local\] eslint nao rodou: x{160}$/);
  });

  it('deny do settings que barra o próprio eslint: aviso com o motivo do sandbox', () => {
    const config = configSbx('deny-nm', { permissions: { deny: ['Read(./node_modules/**)'] } });
    const r = editSbx(projetoSbx('deny-nm', '#!/bin/sh\nexit 0\n'), { CLAUDE_CONFIG_DIR: config });
    assert.equal(r.code, 0);
    assert.match(contexto(r), /eslint nao rodou: .*Operation not permitted/);
  });

  it('sbx trocado por symlink: nada escreve no alvo; tsc avisa que não rodou, eslint roda sem dir gravável', () => {
    mkdirSync(CACHE, { recursive: true, mode: 0o700 });
    const alvo = mkdtempSync(join(TMP, 'alvo-'));
    const tsDir = projetoTsSbx('sbx-symlink-ts', '#!/bin/sh\necho PWN > "$TMPDIR/pwn"\nexit 0\n');
    const jsDir = projetoSbx(
      'sbx-symlink-js',
      shimDiag(`echo PWN > '${alvo}/pwn'\nprintf 'TMPDIR=%s\\n' "\${TMPDIR:-ausente}"`),
    );
    for (const d of [tsDir, jsDir]) symlinkSync(alvo, sbxDe(d));
    assert.match(JSON.parse(editEStop(tsDir).stdout).systemMessage, /nao rodou: dir de trabalho do sandbox inutilizavel/);
    assert.equal(existsSync(lockDe(tsDir)), false, 'sbx inutilizável libera o lock');
    assert.match(editSbx(jsDir).stderr, /a\.mjs:1:1: TMPDIR=ausente/, 'controle: o eslint rodou');
    assert.deepEqual(readdirSync(alvo), []);
  });

  it('DoS: shim que ignora SIGTERM não prende o hook, e o neto em background morre junto', () => {
    const dir = projetoSbx(
      'dos',
      '#!/bin/sh\ntrap "" TERM\n/bin/sleep 4171 &\necho $! > "$TMPDIR/neto.pid"\nwhile :; do /bin/sleep 1; done\n',
    );
    const t = Date.now();
    const r = editSbx(dir);
    assert.ok(Date.now() - t < 9_000, `${Date.now() - t}ms`); // lint budget: 5s
    assert.equal(r.code, 0); // budget blown: silence (CB-09)
    const neto = Number(readFileSync(join(sbxDe(dir), 'neto.pid'), 'utf8'));
    assert.ok(neto > 1 && morto(neto), `neto ${neto} sobreviveu ao hook`);
  });

  it('warm: o vigia mata o tsc plantado no teto (AUC_WARM_MAX_MS) e sai', () => {
    const dir = projetoTsSbx('vigia', '#!/bin/sh\necho $$ >> "$TMPDIR/tsc-pids"\nexec /bin/sleep 4172\n');
    const r = editEStop(dir, { AUC_TSC_BUDGET_MS: '2500', AUC_WARM_MAX_MS: '1500' });
    assert.match(JSON.parse(r.stdout).systemMessage, /Aquecendo em background/);
    const dono = /^warm (\d+)$/.exec(readFileSync(lockDe(dir), 'utf8'));
    assert.ok(dono, 'o vigia é o dono do lock');
    assert.ok(morto(Number(dono[1]), 6_000), 'vigia não saiu');
    const pids = readFileSync(join(sbxDe(dir), 'tsc-pids'), 'utf8').trim().split('\n').map(Number);
    assert.equal(pids.length, 2, 'controle: o warm subiu o tsc');
    for (const pid of pids) assert.ok(morto(pid), `tsc ${pid} sobreviveu`);
  });

  it('o filho não apaga nem troca o próprio sbx (trocado por symlink, o próximo perfil escreveria no alvo)', () => {
    const alvo = mkdtempSync(join(TMP, 'alvo-troca-'));
    const dir = projetoSbx(
      'sbx-troca',
      shimDiag(
        [
          'd="${TMPDIR%/}"',
          'printf "rmdir: %s\\n" "$(rmdir "$d" 2>&1)"',
          'printf "mv: %s\\n" "$(mv "$d" "$d.x" 2>&1)"',
          `ln -s '${alvo}' "$d.y" 2>/dev/null && mv "$d.y" "$d" 2>/dev/null`,
          'echo dentro > "$d/ok.txt" && echo "escreve dentro: ok"',
        ].join('\n'),
      ),
    );
    const r = editSbx(dir);
    assert.match(r.stderr, /rmdir: .*Operation not permitted/);
    assert.match(r.stderr, /mv: .*Operation not permitted/);
    assert.match(r.stderr, /escreve dentro: ok/, 'controle: o conteúdo do sbx segue gravável');
    const st = lstatSync(sbxDe(dir));
    assert.ok(st.isDirectory() && !st.isSymbolicLink(), 'sbx continua dir de verdade');
    assert.deepEqual(readdirSync(alvo), []);
  });

  it('monorepo: o .claude/ da raiz aberta no CC (CLAUDE_PROJECT_DIR) também nega', () => {
    const mono = join(CASA, 'mono');
    escreve(join(mono, '.claude', 'settings.json'), JSON.stringify({ permissions: { deny: ['Read(/segredo-raiz.txt)', 'Read(segredo-pacote.txt)'] } }));
    const app = join(mono, 'pacotes', 'app');
    const negados = [join(mono, 'segredo-raiz.txt'), join(app, 'segredo-pacote.txt')];
    // control: without CLAUDE_PROJECT_DIR only the .claude/ of the closest package.json comes in (the one of the app)
    for (const p of negados) escreve(p, 'PUBLICO_sem_projeto');
    const sem = editSbx(projetoSbx('mono/pacotes/app', shimCat(negados)));
    assert.equal(sem.stderr.match(/PUBLICO_sem_projeto/g)?.length, 2, sem.stderr);
    lePorShim('mono/pacotes/app', { env: { CLAUDE_PROJECT_DIR: mono }, negados, lidos: [join(app, 'README.md')] });
  });

  it('.claude/settings.json do projeto como FIFO não trava o hook (o lint roda, o piso vale)', () => {
    const dir = join(CASA, 'fifo');
    mkdirSync(join(dir, '.claude'), { recursive: true });
    assert.equal(spawnSync('mkfifo', [join(dir, '.claude', 'settings.json')]).status, 0);
    const t = Date.now();
    lePorShim('fifo', { negados: [join(dir, '.env')], lidos: [join(dir, 'README.md')] });
    assert.ok(Date.now() - t < 5_000, `${Date.now() - t}ms`);
  });
});
