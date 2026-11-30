/**
 * Regression test for `scripts/escopo-check.mjs` — mandatory reading chain (D9).
 *
 * The defect that motivated it: the budget measured the SIZE of CLAUDE.md and did not see
 * the READING CHAIN. A real repo had the smallest CLAUDE.md of the house (1,513B ≈ 688
 * tokens) and cost ≈8.9k tokens per session as measured by this check (~8.3k by
 * /context), because the file itself opened with
 * "## Ordem de leitura obrigatória" and ordered reading 8 others. It passed the check
 * while paying 12× the measured amount.
 *
 * Two classes of bug that these tests catch:
 *  - BLINDNESS: direct chain, transitive chain, cycle and nonexistent path not seen.
 *  - FALSE POSITIVE: on-demand pointer (`docs/` pointed to, which is what the Contract
 *    WANTS), conditional reading ("antes de mexer em routing") and task-selection glob
 *    charged as fixed cost. A check that fails a legitimate repo is turned off by the
 *    operator, and then it checks nothing.
 *
 * Runs the real process, as `npm run escopo:check` calls it, against a fixture in a
 * temporary directory.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';

const CHECK = resolve(dirname(fileURLToPath(import.meta.url)), '../scripts/escopo-check.mjs');
const temporarios = [];

after(() => {
  for (const d of temporarios) rmSync(d, { recursive: true, force: true });
});

/** minimal body that satisfies template + footer, so only the rule under test speaks */
function claudeMd(extra = '') {
  return [
    '# CLAUDE.md — fixture',
    '',
    '## Identificação',
    '',
    'Repo de fixture do teste do escopo:check.',
    extra,
    '',
    '## Mapa',
    '',
    '- `src/` — código.',
    '',
    '## Comandos',
    '',
    '- `npm test`.',
    '',
    '## Decisões locais',
    '',
    '- Nenhuma decisão real: isto é fixture.',
    '',
    '## Divergências',
    '',
    '— nenhuma.',
    '',
    '## Ponteiros',
    '',
    '`README.md`.',
    '',
    '<!-- contrato-escopo v1 -->',
    '',
  ].join('\n');
}

/** creates a temporary repo; `arquivos` is { 'relative/path': content } */
function repoFixture(arquivos) {
  const dir = mkdtempSync(join(tmpdir(), 'escopo-check-'));
  temporarios.push(dir);
  for (const [rel, conteudo] of Object.entries(arquivos)) {
    const alvo = join(dir, rel);
    mkdirSync(dirname(alvo), { recursive: true });
    writeFileSync(alvo, conteudo, 'utf8');
  }
  return dir;
}

function roda(dir, ...flags) {
  const r = spawnSync(process.execPath, [CHECK, dir, '--json', ...flags], { encoding: 'utf8' });
  assert.notEqual(r.stdout.trim(), '', `sem stdout: ${r.stderr}`);
  return { ...JSON.parse(r.stdout), exit: r.status };
}

const regras = (r) => [...r.problemas, ...r.avisos].map((p) => p.regra);
const caminhos = (r) => r.cadeia.map((c) => c.path);

describe('escopo:check — base sem cadeia', () => {
  it('repo conforme passa e não inventa cadeia', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd(), 'README.md': 'oi\n' });
    const r = roda(dir);
    assert.equal(r.exit, 0);
    assert.equal(r.tokensCadeia, 0);
    assert.deepEqual(r.cadeia, []);
    assert.equal(r.tokensReais, r.tokens);
  });
});

describe('escopo:check — cadeia detectada', () => {
  it('segue "## Ordem de leitura obrigatória" e soma os arquivos apontados', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        [
          '',
          '## Ordem de leitura obrigatória',
          '',
          '1. `docs/LEIS.md`.',
          '2. `docs/PROTOCOLO.md`.',
        ].join('\n'),
      ),
      'docs/LEIS.md': 'L'.repeat(2200),
      'docs/PROTOCOLO.md': 'P'.repeat(1100),
    });
    const r = roda(dir);
    assert.deepEqual(caminhos(r).sort(), ['docs/LEIS.md', 'docs/PROTOCOLO.md']);
    assert.equal(r.tokensCadeia, Math.round(2200 / 2.2) + Math.round(1100 / 2.2));
    assert.equal(r.tokensReais, r.tokens + r.tokensCadeia);
    // the report shows the two lines separately, with the weight of each file
    assert.ok(r.info.some((i) => i.includes('cadeia de leitura obrigatória')));
    assert.ok(r.info.some((i) => i.includes('docs/LEIS.md') && i.includes('1000 tok')));
  });

  it('segue frase inline em tom obrigatório ("Siga X antes de qualquer ação")', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\nSiga `AGENTS.md` antes de qualquer ação.'),
      'AGENTS.md': 'A'.repeat(900),
    });
    const r = roda(dir);
    assert.deepEqual(caminhos(r), ['AGENTS.md']);
  });

  it('respeita a linha-guia terminada em ":" que abre a lista', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        ['', 'Antes de planejar, leia nesta ordem:', '', '1. `docs/A.md`', '2. `docs/B.md`'].join(
          '\n',
        ),
      ),
      'docs/A.md': 'a'.repeat(100),
      'docs/B.md': 'b'.repeat(100),
    });
    assert.deepEqual(caminhos(roda(dir)).sort(), ['docs/A.md', 'docs/B.md']);
  });
});

describe('escopo:check — cadeia transitiva, ciclo e profundidade', () => {
  it('soma o arquivo que o arquivo lido manda ler (transitivo, com profundidade)', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\nSiga `AGENTS.md` antes de qualquer ação.'),
      'AGENTS.md': '# AGENTS\n\n## Leia antes de agir\n\n1. `docs/NIVEL2.md`\n',
      'docs/NIVEL2.md': '## Leitura obrigatória\n\n- `docs/NIVEL3.md`\n',
      'docs/NIVEL3.md': 'fim da linha\n',
    });
    const r = roda(dir);
    assert.deepEqual(caminhos(r), ['AGENTS.md', 'docs/NIVEL2.md', 'docs/NIVEL3.md']);
    assert.deepEqual(
      r.cadeia.map((c) => c.profundidade),
      [1, 2, 3],
    );
    assert.equal(r.tokensCadeia > 0, true);
  });

  it('ciclo A→B→A termina e cada arquivo entra uma vez só', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\nLeia `docs/A.md` antes de agir.'),
      'docs/A.md': '## Leitura obrigatória\n\n- `docs/B.md`\n',
      'docs/B.md': '## Leitura obrigatória\n\n- `docs/A.md`\n- `CLAUDE.md`\n',
    });
    const r = roda(dir);
    assert.deepEqual(caminhos(r), ['docs/A.md', 'docs/B.md']);
    assert.equal(r.cadeia.filter((c) => c.path === 'docs/A.md').length, 1);
  });

  it('avisa quando a cadeia é mais funda que o teto de profundidade', () => {
    const arquivos = { 'CLAUDE.md': claudeMd('\nLeia `docs/n1.md` antes de agir.') };
    for (let i = 1; i <= 6; i++) {
      arquivos[`docs/n${i}.md`] = `## Leitura obrigatória\n\n- \`docs/n${i + 1}.md\`\n`;
    }
    const r = roda(repoFixture(arquivos));
    assert.ok(r.avisos.some((a) => /profundidade/i.test(a.msg)));
    assert.equal(r.cadeia.length, 3); // CADEIA_PROFUNDIDADE_MAX
  });
});

describe('escopo:check — o escopo mente sobre o repo', () => {
  it('falha quando manda ler arquivo que não existe', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\n## Ordem de leitura obrigatória\n\n1. `docs/FANTASMA.md`\n'),
    });
    const r = roda(dir);
    assert.equal(r.exit, 1);
    assert.ok(r.problemas.some((p) => p.regra === 'R4-cadeia-stale'));
    assert.ok(r.problemas.some((p) => p.msg.includes('docs/FANTASMA.md')));
  });

  it('glob que não casa nada também é achado', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\n## Ordem de leitura obrigatória\n\n1. `docs/nada/*.md`\n'),
    });
    assert.ok(roda(dir).problemas.some((p) => p.regra === 'R4-cadeia-stale'));
  });
});

describe('escopo:check — o que NÃO pode entrar na soma', () => {
  it('ponteiro on-demand não entra (é o que o Contrato quer)', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        [
          '',
          '## Tooling',
          '',
          '- Detalhe + scripts em `docs/FERRAMENTA.md`. Veja também `docs/EXTRA.md`.',
          '- Referência extensa vive em `docs/ARQUITETURA.md`, sob demanda.',
        ].join('\n'),
      ),
      'docs/FERRAMENTA.md': 'g'.repeat(9000),
      'docs/EXTRA.md': 'e'.repeat(9000),
      'docs/ARQUITETURA.md': 'a'.repeat(9000),
    });
    const r = roda(dir);
    assert.equal(r.exit, 0);
    assert.equal(r.tokensCadeia, 0);
    assert.deepEqual(r.cadeia, []);
    // recognized and explicitly not charged
    assert.deepEqual(
      r.cadeiaOndemand.map((o) => o.path).sort(),
      ['docs/ARQUITETURA.md', 'docs/EXTRA.md', 'docs/FERRAMENTA.md'],
    );
  });

  it('a seção Ponteiros não abre escopo obrigatório pros itens sem verbo', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd().replace(
        '`README.md`.',
        '`docs/A.md` (arquitetura) · `docs/B.md` · `docs/C.md` (deploy).',
      ),
      'docs/A.md': 'a'.repeat(9000),
      'docs/B.md': 'b'.repeat(9000),
      'docs/C.md': 'c'.repeat(9000),
    });
    const r = roda(dir);
    assert.deepEqual(r.cadeia, []);
    assert.equal(r.exit, 0);
  });

  it('mas frase explícita cobra mesmo dentro de Ponteiros (o texto vence a seção)', () => {
    // A pointer that orders reading before acting is no longer a pointer. The heuristic
    // follows what is written, not the section title.
    const dir = repoFixture({
      'CLAUDE.md': claudeMd().replace('`README.md`.', 'Leia `docs/PESADO.md` antes de agir.'),
      'docs/PESADO.md': 'x'.repeat(20000),
    });
    const r = roda(dir);
    assert.deepEqual(caminhos(r), ['docs/PESADO.md']);
  });

  it('leitura condicional presa a um assunto não é custo fixo de sessão', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        '\n- Next 16 tem breaking changes: ler `docs/NEXT16.md` antes de mexer em routing.',
      ),
      'docs/NEXT16.md': 'n'.repeat(30000),
    });
    const r = roda(dir);
    assert.deepEqual(r.cadeia, []);
    assert.equal(r.exit, 0);
  });

  it('glob é seleção por tarefa: reportado, nunca somado', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        '\n## Ordem de leitura obrigatória\n\n1. O source exigido pela frente em `docs/frentes/*.txt`\n',
      ),
      'docs/frentes/F01.txt': 'f'.repeat(9000),
      'docs/frentes/F02.txt': 'f'.repeat(9000),
    });
    const r = roda(dir);
    assert.equal(r.tokensCadeia, 0);
    assert.ok(r.cadeiaNaoMedida.some((n) => /glob: 2 arquivo/.test(n.motivo)));
    assert.equal(r.exit, 0);
  });

  it('diretório é reportado como não medido, não vira número inventado', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\n## Ordem de leitura obrigatória\n\n1. `docs/prompts`\n'),
      'docs/prompts/UM.md': 'u'.repeat(9000),
    });
    const r = roda(dir);
    assert.equal(r.tokensCadeia, 0);
    assert.ok(r.cadeiaNaoMedida.some((n) => /diretório/.test(n.motivo)));
  });

  it('ref pra fora do repo é orçamento global, não local', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\nLeia `~/.claude/rules/code.md` antes de agir.'),
    });
    const r = roda(dir);
    assert.equal(r.tokensCadeia, 0);
    assert.ok(r.cadeiaNaoMedida.some((n) => /fora do repo/.test(n.motivo)));
  });

  it('comando e config não são cadeia de contexto', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        '\n## Ordem de leitura obrigatória\n\n1. `npm test`\n2. `package.json`\n3. `git status --short --branch`\n',
      ),
      'package.json': `{"name":"x","padding":"${'p'.repeat(9000)}"}`,
    });
    const r = roda(dir);
    assert.deepEqual(r.cadeia, []);
    assert.equal(r.problemas.length, 0);
  });
});

describe('escopo:check — orçamento da cadeia', () => {
  it('CLAUDE.md pequeno e caro (caso real) reprova pelo custo real', () => {
    // 1.5KB of declared scope — very comfortable under the local ceiling of 2.5k tokens —
    // ordering reading of 16KB of docs: ~7.9k tokens of real cost per session.
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        [
          '',
          '## Ordem de leitura obrigatória',
          '',
          '1. `README.md`.',
          '2. `docs/LEIS.txt`.',
          '3. `docs/MANIFESTO.txt`.',
        ].join('\n'),
      ),
      'README.md': 'r'.repeat(6000),
      'docs/LEIS.txt': 'l'.repeat(5000),
      'docs/MANIFESTO.txt': 'm'.repeat(5000),
    });
    const r = roda(dir);
    assert.ok(r.tokens < 2500, `escopo declarado deveria passar no teto local: ${r.tokens}`);
    assert.ok(r.tokensReais > 5000, `custo real deveria estourar: ${r.tokensReais}`);
    assert.equal(r.exit, 1);
    const cadeia = r.problemas.filter((p) => p.regra === 'R5-cadeia');
    assert.equal(cadeia.length, 1);
    assert.ok(/custo real da sessão/.test(cadeia[0].msg));
    // and the file budget alone stays clean: it is the chain that fails
    assert.equal(regras(r).includes('R5-orcamento'), false);
  });

  it('cadeia entre alvo e teto é aviso, e vira falha com --alvo', () => {
    const arquivos = {
      'CLAUDE.md': claudeMd('\n## Ordem de leitura obrigatória\n\n1. `docs/UM.md`\n'),
      'docs/UM.md': 'u'.repeat(7000),
    };
    const dir = repoFixture(arquivos);
    const r = roda(dir);
    assert.equal(r.exit, 0);
    assert.ok(r.avisos.some((a) => a.regra === 'R5-cadeia'));
    const estrito = roda(dir, '--alvo');
    assert.equal(estrito.exit, 1);
    assert.ok(estrito.problemas.some((p) => p.regra === 'R5-cadeia'));
  });

  it('o relatório declara que é heurística quando cobra alguma coisa', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\nLeia `docs/A.md` antes de agir.'),
      'docs/A.md': 'a'.repeat(100),
    });
    assert.ok(roda(dir).info.some((i) => /heurística de texto, não interpretação/.test(i)));
  });
});

describe('escopo:check — regressões do review lv7', () => {
  it('bloco de código é ilustração, não instrução', () => {
    // A repo that SHOWS, inside a fence, how another repo writes the chain has
    // no chain at all. Before the fix this failed with R5-cadeia (8,371 tokens
    // of invented cost) on a compliant repo — the false positive that makes the operator
    // turn the check off.
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        '\nOutro repo da casa escreve assim, e aqui NÃO fazemos:\n\n' +
          '```markdown\n## Ordem de leitura obrigatória\n\n1. `docs/A.md`\n2. `docs/B.md`\n```\n',
      ),
      'docs/A.md': 'a'.repeat(9000),
      'docs/B.md': 'b'.repeat(9000),
    });
    const r = roda(dir);
    assert.deepEqual(caminhos(r), []);
    assert.ok(!regras(r).includes('R5-cadeia'));
    assert.equal(r.exit, 0);
  });

  it('blockquote citando escopo alheio também não cobra', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\n> Citação de outro escopo: leia `docs/A.md` antes de agir.'),
      'docs/A.md': 'a'.repeat(9000),
    });
    assert.deepEqual(caminhos(roda(dir)), []);
  });

  it('fence fechado volta a valer: cadeia depois do bloco é cobrada', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(
        '\n```sh\nnpm test\n```\n\n## Ordem de leitura obrigatória\n\n1. `docs/A.md`\n',
      ),
      'docs/A.md': 'a'.repeat(9000),
    });
    assert.deepEqual(caminhos(roda(dir)), ['docs/A.md']);
  });

  it('arquivo já carregado por @import não é listado como "não cobrado"', () => {
    // A real repo (`@AGENTS.md` on line 1) appeared at the same time in
    // "escopo carregado" and in "apontados e NÃO cobrados" — a report
    // contradicting itself on the same screen.
    const dir = repoFixture({
      'CLAUDE.md': `@AGENTS.md\n\n${claudeMd()}`,
      'AGENTS.md': 'agents'.repeat(200),
    });
    const r = roda(dir);
    assert.ok(!r.cadeiaOndemand.some((o) => o.path === 'AGENTS.md'));
    assert.ok(r.info.some((i) => /AGENTS\.md/.test(i)));
  });

  it('glob `**` expande sem somar e informa a exposição', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd('\n## Ordem de leitura obrigatória\n\n1. `docs/**/*.md`\n'),
      'docs/um/A.md': 'a'.repeat(4000),
      'docs/dois/tres/B.md': 'b'.repeat(4000),
    });
    const r = roda(dir);
    assert.deepEqual(caminhos(r), []);
    assert.ok(regras(r).includes('R5-cadeia'));
  });
});

/* ────────────────────────────────────────────────────────────────────────────
 * Budget vN — Phase 6 of the context audit (2026-09-11).
 *
 * Three things that these tests hold, in this order of importance:
 *  1. ABSENCE OF TELEMETRY DOES NOT FAIL. Mechanism (i) depends on M18, which is
 *     PARTIAL. If the routing rule blew up for lack of the file, the 18 repos of the
 *     fleet would be red on day 1 — and a gate that is red by construction is a gate
 *     turned off.
 *  2. THE 5% CEILING REALLY FAILS when `--roteamento-estrito` is on, and
 *     passes when the KPI fits. A rule that only warns is not a rule.
 *  3. ORÇ-4 separates the GLOBAL index from the repo `.claude/agents`: failing `clients/x` because
 *     of a file in `~/.claude/agents` is changing the verdict of a client repo by
 *     global config (item 4 of the scope of Phase 7).
 * ──────────────────────────────────────────────────────────────────────────── */

/** runs the check with the routing log pointed to by env (authoritative) */
function rodaComLog(dir, linhas, ...flags) {
  const logDir = mkdtempSync(join(tmpdir(), 'roteamento-'));
  temporarios.push(logDir);
  if (linhas !== null) {
    writeFileSync(join(logDir, 'roteamento.jsonl'), `${linhas.map((l) => JSON.stringify(l)).join('\n')}\n`, 'utf8');
  }
  const r = spawnSync(process.execPath, [CHECK, dir, '--json', ...flags], {
    encoding: 'utf8',
    env: { ...process.env, AUC_ROTEAMENTO_DIR: logDir },
  });
  assert.notEqual(r.stdout.trim(), '', `sem stdout: ${r.stderr}`);
  return { ...JSON.parse(r.stdout), exit: r.status };
}

/** n executions of a type, with explicit structural nature and tier */
function execs(n, extra) {
  return Array.from({ length: n }, () => ({ agente: 'Explore', ...extra }));
}

describe('escopo:check — orçamento vN: versão e cenário', () => {
  it('publica a versão de calibração e o cenário do repo', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = roda(dir);
    assert.equal(r.orcamentoVN.versaoCalibracao, '2.1.268');
    // a fixture in tmpdir is not in the fleet: null scenario, and the ORÇ-1 line does not come out
    assert.equal(r.orcamentoVN.cenario, null);
    assert.equal(r.orcamentoVN.orc1.length, 5, 'os 5 cenários do orçamento');
    assert.equal(r.orcamentoVN.orc4.tetoDuro, 2550);
    assert.equal(r.orcamentoVN.roteamento.tetoKpi3, 0.05);
  });

  it('com AUC_FROTA_DIR apontando a raiz da frota, o cenário sai pelo lugar do repo', () => {
    // the fleet root is not a fixed path in the script: it comes from the env, without it the scenario is null (test above)
    const frota = repoFixture({ 'clients/acme/CLAUDE.md': claudeMd() });
    const r = spawnSync(process.execPath, [CHECK, join(frota, 'clients/acme'), '--json'], {
      encoding: 'utf8',
      env: { ...process.env, AUC_FROTA_DIR: frota },
    });
    assert.notEqual(r.stdout.trim(), '', `sem stdout: ${r.stderr}`);
    const j = JSON.parse(r.stdout);
    assert.equal(j.orcamentoVN.cenario, 'C2');
    assert.ok(j.info.some((i) => /ORÇ-1 C2 \(repo de clients\/\)/.test(i)));
  });
});

describe('escopo:check — ORÇ-4: descriptions de subagent', () => {
  // rev-12: the local branch was FAIL by default and failed a fleet repo on the day the
  // rule was born — and `<repo>/.claude/agents/` accepts a symlink to the global index, so
  // a global change could fail a client repo. WARN by default, FAIL only in strict.
  it('description local acima do sub-teto AVISA por padrão, e nomeia o agent', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      '.claude/agents/inflado.md': `---\nname: inflado\ndescription: ${'x'.repeat(400)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    const r = rodaComLog(dir, null);
    assert.equal(r.exit, 0);
    assert.ok(!r.problemas.some((p) => p.regra === 'R5-orcamento-vN'));
    assert.ok(r.avisos.some((a) => a.regra === 'R5-orcamento-vN' && /inflado/.test(a.msg)));
  });

  it('description local acima do sub-teto reprova com --roteamento-estrito, e nomeia o agent', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      '.claude/agents/inflado.md': `---\nname: inflado\ndescription: ${'x'.repeat(400)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    const r = rodaComLog(dir, null, '--roteamento-estrito');
    assert.equal(r.exit, 1);
    assert.ok(r.problemas.some((p) => p.regra === 'R5-orcamento-vN' && /inflado/.test(p.msg)));
  });

  it('description GLOBAL acima do sub-teto nunca reprova, nem no estrito', () => {
    // the global index costs the same in every repo of the fleet: failing `clients/x` because of a
    // file in `~/.claude/agents` is changing the verdict of a client repo by global config
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = rodaComLog(dir, null, '--roteamento-estrito');
    assert.ok(!r.problemas.some((p) => p.regra === 'R5-orcamento-vN' && /índice global/.test(p.msg)));
  });

  it('description local dentro do sub-teto passa', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      '.claude/agents/ok.md': `---\nname: ok\ndescription: ${'x'.repeat(200)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    const r = rodaComLog(dir, null);
    assert.equal(r.exit, 0);
    assert.ok(!r.problemas.some((p) => p.regra === 'R5-orcamento-vN'));
  });

  it('lê bloco YAML (`>-`), que é como metade dos agents da casa escreve', () => {
    // without this the `oracle` measured 2 B of description and passed any ceiling
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      '.claude/agents/bloco.md': `---\nname: bloco\ndescription: >-\n  ${'palavra '.repeat(60)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    // in strict, because after rev-12 the local branch is WARN by default — what this
    // test holds is the MEASUREMENT of the description, not the severity
    const r = rodaComLog(dir, null, '--roteamento-estrito');
    assert.equal(r.exit, 1);
    assert.ok(r.problemas.some((p) => /bloco/.test(p.msg)));
  });
});

describe('escopo:check — ORÇ-3: regra de roteamento', () => {
  it('sem arquivo de telemetria o check PASSA e publica "NÃO MEDIDO"', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = rodaComLog(dir, null);
    assert.equal(r.exit, 0, 'ausência de telemetria não pode reprovar (M18 PARCIAL)');
    assert.ok(r.avisos.some((a) => a.regra === 'R9-roteamento' && /NÃO MEDIDO/.test(a.msg)));
    assert.ok(!r.problemas.some((p) => p.regra === 'R9-roteamento'));
  });

  it('MECÂNICA em TOPO acima de 5% reprova com --roteamento-estrito', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [
      ...execs(6, { natureza_estrutural: 'MECANICA', tier: 'TOPO' }),
      ...execs(14, { natureza_estrutural: 'JULGAMENTO', tier: 'TOPO' }),
    ]; // 6/20 = 30.0%, the order of magnitude of the 29.2% measured over 30 d
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.equal(r.exit, 1);
    assert.ok(r.problemas.some((p) => p.regra === 'R9-roteamento' && /KPI 3.*30\.0%/.test(p.msg)));
    assert.ok(r.problemas.some((p) => /V1 estrutural/.test(p.msg)), 'diz sob qual régua computou');
  });

  it('o mesmo log sem a flag avisa e não reprova — a frota não fica vermelha por KPI global', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [
      ...execs(6, { natureza_estrutural: 'MECANICA', tier: 'TOPO' }),
      ...execs(14, { natureza_estrutural: 'JULGAMENTO', tier: 'TOPO' }),
    ];
    const r = rodaComLog(dir, linhas);
    assert.equal(r.exit, 0);
    assert.ok(r.avisos.some((a) => a.regra === 'R9-roteamento' && /KPI 3/.test(a.msg)));
  });

  it('KPI dentro do teto passa mesmo em modo estrito', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [
      ...execs(1, { natureza_estrutural: 'MECANICA', tier: 'TOPO' }),
      ...execs(99, { natureza_estrutural: 'MECANICA', tier: 'BASE' }),
    ]; // 1/100 = 1.0%
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.equal(r.exit, 0);
    assert.ok(r.info.some((i) => /dentro do teto/.test(i)));
  });

  it('log sem nenhuma das duas naturezas sai como NÃO COMPUTÁVEL, nunca PASS silencioso', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = rodaComLog(dir, execs(5, { tier: 'TOPO' }), '--roteamento-estrito');
    assert.ok(r.avisos.some((a) => /NÃO COMPUTÁVEL/.test(a.msg)));
  });
});

describe('escopo:check — ORÇ-2: custo por tarefa-tipo', () => {
  it('`workflow-subagent` devolvendo 8.000 tok não é achado: o teto do tipo é 8.700', () => {
    // the single ruler of 823 tok (format contract, 20 lines) would flag the 10
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = Array.from({ length: 10 }, () => ({ agente: 'workflow-subagent', ret_tok: 8000 }));
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.ok(!r.problemas.some((p) => /ORÇ-2/.test(p.msg)), 'ORÇ-2 não pode acusar dentro do teto do tipo');
    assert.ok(r.info.some((i) => /ORÇ-2 `workflow-subagent` retorno ao pai: 0 de 10/.test(i)));
  });

  it('acima do teto do tipo é achado, com o pior valor', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = Array.from({ length: 4 }, (_, i) => ({ agente: 'revisor-da-casa', ret_tok: 2000 + i * 500 }));
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.equal(r.exit, 1);
    assert.ok(r.problemas.some((p) => /ORÇ-2 `revisor-da-casa` retorno ao pai acima de 2000 tok em 3 de 4/.test(p.msg)));
  });

  it('tipo com n < 3 na janela fica sem validação, e o relato diz isso', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [{ agente: 'Explore', ret_tok: 99999 }, { agente: 'Explore', ret_tok: 99999 }];
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.ok(r.info.some((i) => /ORÇ-2 `Explore`: 2 execução\(ões\) < n=3 — sem validação/.test(i)));
    assert.ok(!r.problemas.some((p) => /ORÇ-2/.test(p.msg)));
  });
});

/* ────────────────────────────────────────────────────────────────────────────
 * Branches of R9 and of the budget vN that the lv7 review found uncovered — all of
 * first class: they are the alarms that say the MEASUREMENT is broken, not the repo.
 * ──────────────────────────────────────────────────────────────────────────── */
describe('escopo:check — R9: a telemetria acusando a si mesma', () => {
  it('`fonte: indisponivel` acima de 5% é o alarme mais grave — reprova no estrito', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [
      ...execs(2, { fonte: 'indisponivel', tier: 'BASE' }),
      ...execs(8, { fonte: 'transcript', tier: 'BASE' }),
    ]; // 2/10 = 20% against a ceiling of 5%
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.equal(r.exit, 1);
    assert.ok(
      r.problemas.some((p) => p.regra === 'R9-roteamento' && /fonte indisponível em 20\.0% \(2\/10\).*telemetria está cega/.test(p.msg)),
    );
  });

  it('o mesmo log sem a flag avisa e não reprova', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [...execs(2, { fonte: 'indisponivel', tier: 'BASE' }), ...execs(8, { fonte: 'transcript', tier: 'BASE' })];
    const r = rodaComLog(dir, linhas);
    assert.equal(r.exit, 0);
    assert.ok(r.avisos.some((a) => /telemetria está cega/.test(a.msg)));
  });

  it('`fonte: indisponivel` dentro do teto não vira achado', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [...execs(1, { fonte: 'indisponivel', tier: 'BASE' }), ...execs(99, { fonte: 'transcript', tier: 'BASE' })];
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.ok(![...r.problemas, ...r.avisos].some((p) => /telemetria está cega/.test(p.msg)));
  });

  it('`tier: INDETERMINADO` acima do baseline de 3,4% avisa, com o n', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [...execs(1, { tier: 'INDETERMINADO' }), ...execs(9, { tier: 'BASE' })]; // 10%
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.ok(
      r.avisos.some((a) => /tier INDETERMINADO em 10\.0% \(1\/10\).*acima do baseline de 3\.4%/.test(a.msg)),
    );
  });

  it('divergência declarada × estrutural é publicada como TAXA — a divergência é o achado', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [
      ...execs(2, { natureza_declarada: 'JULGAMENTO', natureza_estrutural: 'MECANICA', tier: 'BASE' }),
      ...execs(2, { natureza_declarada: 'MECANICA', natureza_estrutural: 'MECANICA', tier: 'BASE' }),
    ];
    const r = rodaComLog(dir, linhas, '--roteamento-estrito');
    assert.equal(r.exit, 0, 'sem limiar decidido (P-1), divergência não reprova');
    assert.ok(
      r.avisos.some((a) => /natureza_declarada ≠ natureza_estrutural em 50\.0% \(2\/4\)/.test(a.msg)),
    );
  });
});

describe('escopo:check — R9: `tools:` declarado no frontmatter', () => {
  it('agent com arquivo e sem `tools:` reprova no estrito, nomeando o arquivo', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      '.claude/agents/semtools.md': `---\nname: semtools\ndescription: ${'x'.repeat(100)}\n---\n\ncorpo\n`,
      '.claude/agents/comtools.md': `---\nname: comtools\ndescription: ${'x'.repeat(100)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    const r = rodaComLog(dir, [{ agente: 'semtools' }, { agente: 'comtools' }], '--roteamento-estrito');
    assert.equal(r.exit, 1);
    assert.ok(
      r.problemas.some((p) => /`semtools` tem arquivo de agent e não declara `tools:`.*semtools\.md/.test(p.msg)),
    );
    assert.ok(![...r.problemas, ...r.avisos].some((p) => /`comtools`.*não declara/.test(p.msg)));
  });

  it('tipo SEM arquivo sai em aviso separado com o n — FAIL que nenhum trabalho resolve desliga o gate', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = rodaComLog(dir, execs(3, { tier: 'BASE' }).map((l) => ({ ...l, agente: 'tipo-sem-arquivo' })), '--roteamento-estrito');
    assert.ok(
      r.avisos.some((a) => /1 tipo\(s\) sem arquivo de agent, 3 de 3 execuções \(100\.0%\).*tipo-sem-arquivo \(3\)/.test(a.msg)),
    );
    assert.ok(!r.problemas.some((p) => /tipo-sem-arquivo/.test(p.msg)));
  });
});

describe('escopo:check — orçamento vN: versão instalada ≠ versão de calibração', () => {
  // fake HOME: the ORÇ-1 numbers depend on the Claude Code version, and reading the
  // REAL version of the machine would make the test pass today and fail on the day of the next update.
  // `repoFixture` is just a `mkdtemp` with files inside — it serves as the fixture HOME.
  function rodaComHome(dir, home, ...flags) {
    const logDir = mkdtempSync(join(tmpdir(), 'roteamento-'));
    temporarios.push(logDir);
    const r = spawnSync(process.execPath, [CHECK, dir, '--json', ...flags], {
      encoding: 'utf8',
      env: { ...process.env, HOME: home, AUC_ROTEAMENTO_DIR: logDir },
    });
    assert.notEqual(r.stdout.trim(), '', `sem stdout: ${r.stderr}`);
    return { ...JSON.parse(r.stdout), exit: r.status };
  }

  it('máquina em outra versão avisa que o orçamento precisa ser re-medido', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const home = repoFixture({ '.claude/.last-update-result.json': JSON.stringify({ version_to: '9.9.9' }) });
    const r = rodaComHome(dir, home, '--roteamento-estrito');
    assert.equal(r.orcamentoVN.versaoInstalada, '9.9.9');
    assert.ok(
      r.avisos.some((a) => a.regra === 'R5-orcamento-vN' && /medido em CC 2\.1\.268 e a máquina roda 9\.9\.9/.test(a.msg)),
    );
    assert.equal(r.exit, 0, 'versão fora de calibração avisa, nunca reprova — o número é que envelheceu');
  });

  it('máquina na versão de calibração não avisa', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const home = repoFixture({ '.claude/.last-update-result.json': JSON.stringify({ version_to: '2.1.268' }) });
    const r = rodaComHome(dir, home);
    assert.equal(r.orcamentoVN.versaoInstalada, '2.1.268');
    assert.ok(!r.avisos.some((a) => /a máquina roda/.test(a.msg)));
  });

  it('versão ilegível não vira acusação: publica `null` e diz que não leu', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const home = repoFixture({ '.claude/.last-update-result.json': '{ não é json' });
    const r = rodaComHome(dir, home);
    assert.equal(r.orcamentoVN.versaoInstalada, null);
    assert.ok(r.info.some((i) => /versão instalada não legível nesta máquina/.test(i)));
    assert.ok(!r.avisos.some((a) => /a máquina roda/.test(a.msg)));
  });
});

/* ────────────────────────────────────────────────────────────────────────────
 * Gate robustness — rev-lv7 (CRITICAL).
 *
 * `docs/ai/metrics/roteamento.jsonl` is the CANONICAL and SHARED log of the fleet: it is read
 * by the `escopo:check` of every repo of the house. `JSON.parse` only guarantees syntax, and `null`,
 * `[]` and `3` are valid JSON — they passed the `try` and blew up further on in
 * `l.natureza_estrutural`. One bad line written by the hook took the gate down in 18
 * repos, with a stack trace, no output JSON and exit 1 (the same as "rule failed").
 * ──────────────────────────────────────────────────────────────────────────── */

/** runs the check with RAW lines in the log — what the `JSON.stringify` of the helper above does not reach */
function rodaComLogBruto(dir, texto, ...flags) {
  const logDir = mkdtempSync(join(tmpdir(), 'roteamento-bruto-'));
  temporarios.push(logDir);
  writeFileSync(join(logDir, 'roteamento.jsonl'), texto, 'utf8');
  const r = spawnSync(process.execPath, [CHECK, dir, '--json', ...flags], {
    encoding: 'utf8',
    env: { ...process.env, AUC_ROTEAMENTO_DIR: logDir },
  });
  return { saida: r.stdout, erro: r.stderr, exit: r.status };
}

describe('escopo:check — linha de roteamento fora de forma não derruba o portão', () => {
  it('linha `null` no meio do log sai graciosa, com a válida ainda contada', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = rodaComLogBruto(
      dir,
      '{"agente":"Explore","tier":"TOPO","natureza_estrutural":"MECANICA"}\nnull\n',
      '--roteamento-estrito',
    );
    assert.notEqual(r.saida.trim(), '', `crashou sem JSON: ${r.erro}`);
    assert.ok(!/TypeError|Cannot read properties/.test(r.erro), `stack trace vazou: ${r.erro}`);
    const j = JSON.parse(r.saida);
    assert.ok(
      [...j.avisos, ...j.problemas].some((a) => a.regra === 'R9-roteamento' && /^1 linha\(s\)/.test(a.msg)),
      'a linha fora de forma tem que ser CONTADA, não descartada em silêncio',
    );
    // the good execution stays in the denominator: 1/1 MECÂNICA em TOPO > ceiling, and in strict it fails
    assert.equal(r.exit, 1);
    assert.ok(j.problemas.some((p) => /KPI 3.*100\.0%.*\(1\/1\)/.test(p.msg)));
  });

  it('array, número, string, booleano e sintaxe quebrada: todos viram `invalidas`, nenhum crash', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = rodaComLogBruto(dir, 'null\n[1,2]\n3\n"texto"\ntrue\n{"a":\n');
    assert.notEqual(r.saida.trim(), '', `crashou sem JSON: ${r.erro}`);
    const j = JSON.parse(r.saida);
    assert.equal(r.exit, 0, 'log 100% inválido é fail-open, não reprovação');
    assert.ok(j.avisos.some((a) => /^6 linha\(s\).*fora de todo denominador/.test(a.msg)));
    assert.ok(j.avisos.some((a) => /sem execução registrada/.test(a.msg)));
  });
});

/* ────────────────────────────────────────────────────────────────────────────
 * Walker of `.claude/agents` — rev-lv7 (MEDIUM).
 *
 * The walker has two DIFFERENT policies on purpose, and neither of them had a test:
 *  - a FILE symlink IS followed (3 of the 9 agents of the house are a symlink to
 *    another repo; `e.isFile()` is false for them and the index lost a third);
 *  - a DIRECTORY symlink is NOT followed (otherwise it opens a cycle — and what held it was the
 *    OS `ELOOP` falling into a generic `catch` — and scans a tree outside the scope).
 * ──────────────────────────────────────────────────────────────────────────── */
describe('escopo:check — walker de agents e symlink', () => {
  it('agent que é symlink de ARQUIVO entra no índice e é medido', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      'agents-fonte/linkado.md': `---\nname: linkado\ndescription: ${'x'.repeat(400)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    mkdirSync(join(dir, '.claude/agents'), { recursive: true });
    symlinkSync(join(dir, 'agents-fonte/linkado.md'), join(dir, '.claude/agents/linkado.md'));
    const r = rodaComLog(dir, null, '--roteamento-estrito');
    assert.equal(r.exit, 1);
    assert.ok(
      r.problemas.some((p) => p.regra === 'R5-orcamento-vN' && /linkado/.test(p.msg)),
      'symlink de arquivo tem que ser medido, não sumir do índice em silêncio',
    );
  });

  it('symlink de DIRETÓRIO não é seguido: nem árvore de fora, nem ciclo dependendo de ELOOP', () => {
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      'fora/pesado.md': `---\nname: pesado\ndescription: ${'x'.repeat(400)}\ntools: Bash\n---\n\ncorpo\n`,
      '.claude/agents/ok.md': `---\nname: ok\ndescription: ${'x'.repeat(100)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    symlinkSync(join(dir, 'fora'), join(dir, '.claude/agents/atalho')); // points outside the tree
    symlinkSync(join(dir, '.claude/agents'), join(dir, '.claude/agents/ciclo')); // pure cycle
    const r = rodaComLog(dir, null, '--roteamento-estrito');
    assert.equal(r.exit, 0, 'ciclo de symlink não pode derrubar nem reprovar o portão');
    assert.ok(
      ![...r.problemas, ...r.avisos].some((p) => /pesado/.test(p.msg)),
      'agent atrás de symlink de diretório não entra no índice',
    );
  });
});

describe('escopo:check — erro inesperado sai legível, não como stack trace', () => {
  it('falha interna sai com exit 2 (≠ 1 de regra reprovada) e mensagem de uma linha', () => {
    // CLAUDE.md as a DIRECTORY: `existsSync` passes and the `readFileSync` of `escopoCarregado`
    // blows up with EISDIR. It is the cheapest deterministic trigger to prove the top-level safety net.
    const dir = mkdtempSync(join(tmpdir(), 'escopo-check-eisdir-'));
    temporarios.push(dir);
    mkdirSync(join(dir, 'CLAUDE.md'), { recursive: true });
    const r = spawnSync(process.execPath, [CHECK, dir, '--json'], { encoding: 'utf8' });
    assert.equal(r.status, 2, 'erro do gate não pode se passar por FAIL de regra (exit 1)');
    assert.match(r.stderr, /escopo:check — erro inesperado:/);
    assert.ok(!/\n\s+at /.test(r.stderr), `stack trace vazou: ${r.stderr}`);
  });
});
