/**
 * Regressão do `scripts/escopo-check.mjs` — cadeia de leitura obrigatória (D9).
 *
 * O defeito que motivou: o orçamento media o TAMANHO do CLAUDE.md e não enxergava
 * a CADEIA DE LEITURA. Um repo real tinha o menor CLAUDE.md da casa (1.513B ≈ 688
 * tokens) e custava ≈8.9k tokens por sessão medidos por este check (~8.3k pelo
 * /context), porque o próprio arquivo abria com
 * "## Ordem de leitura obrigatória" e mandava ler outros 8. Passava no check
 * pagando 12× o medido.
 *
 * Duas classes de bug que estes testes seguram:
 *  - CEGUEIRA: cadeia direta, transitiva, ciclo e path inexistente não vistos.
 *  - FALSO POSITIVO: ponteiro on-demand (`docs/` apontado, que é o que o Contrato
 *    QUER), leitura condicional ("antes de mexer em routing") e glob de seleção
 *    por tarefa cobrados como custo fixo. Check que reprova repo legítimo é
 *    desligado pelo operador, e aí não checa nada.
 *
 * Roda o processo real, como o `npm run escopo:check` o chama, contra fixture em
 * diretório temporário.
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

/** corpo mínimo que satisfaz template + rodapé, pra só a regra sob teste falar */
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

/** cria um repo temporário; `arquivos` é { 'caminho/relativo': conteúdo } */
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
    // o relatório mostra as duas linhas separadas, com o peso de cada arquivo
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
    // reconhecidos e explicitamente não cobrados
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
    // Ponteiro que manda ler antes de agir deixou de ser ponteiro. A heurística
    // segue o que está escrito, não o título da seção.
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
    // 1.5KB de escopo declarado — folgadíssimo no teto local de 2.5k tokens —
    // mandando ler 16KB de doc: ~7.9k tokens de custo real por sessão.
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
    // e o orçamento do arquivo sozinho continua limpo: é a cadeia que reprova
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
    // Repo que MOSTRA, dentro de um fence, como outro repo escreve a cadeia não
    // tem cadeia nenhuma. Antes do fix isto reprovava com R5-cadeia (8.371 tokens
    // de custo inventado) num repo conforme — o falso positivo que faz o operador
    // desligar o check.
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
    // Um repo real (`@AGENTS.md` na linha 1) aparecia ao mesmo tempo em
    // "escopo carregado" e em "apontados e NÃO cobrados" — relatório se
    // contradizendo na mesma tela.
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
 * Orçamento vN — Fase 6 da auditoria de contexto (2026-09-11).
 *
 * Três coisas que estes testes seguram, nesta ordem de importância:
 *  1. AUSÊNCIA DE TELEMETRIA NÃO REPROVA. O mecanismo (i) depende de M18, que é
 *     PARCIAL. Se a regra de roteamento estourar por falta do arquivo, os 18 repos da
 *     frota ficam vermelhos no dia 1 — e um gate vermelho por construção é um gate
 *     desligado.
 *  2. O TETO DE 5% REPROVA DE VERDADE quando `--roteamento-estrito` está ligado, e
 *     passa quando o KPI cabe. Regra que só avisa não é regra.
 *  3. ORÇ-4 separa índice GLOBAL de `.claude/agents` do repo: reprovar `clients/x` por
 *     causa de um arquivo de `~/.claude/agents` é mudar veredito de repo de cliente por
 *     config global (item 4 do escopo da Fase 7).
 * ──────────────────────────────────────────────────────────────────────────── */

/** roda o check com o log de roteamento apontado por env (autoritativa) */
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

/** n execuções de um tipo, com natureza estrutural e tier explícitos */
function execs(n, extra) {
  return Array.from({ length: n }, () => ({ agente: 'Explore', ...extra }));
}

describe('escopo:check — orçamento vN: versão e cenário', () => {
  it('publica a versão de calibração e o cenário do repo', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const r = roda(dir);
    assert.equal(r.orcamentoVN.versaoCalibracao, '2.1.268');
    // fixture em tmpdir não é da frota: cenário nulo, e a linha de ORÇ-1 não sai
    assert.equal(r.orcamentoVN.cenario, null);
    assert.equal(r.orcamentoVN.orc1.length, 5, 'os 5 cenários do orçamento');
    assert.equal(r.orcamentoVN.orc4.tetoDuro, 2550);
    assert.equal(r.orcamentoVN.roteamento.tetoKpi3, 0.05);
  });

  it('com AUC_FROTA_DIR apontando a raiz da frota, o cenário sai pelo lugar do repo', () => {
    // a raiz da frota não é caminho fixo no script: vem da env, e sem ela o cenário é nulo (teste acima)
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
  // rev-12: o ramo local era FAIL por padrão e reprovava repo da frota no dia em que a
  // regra nasceu — e `<repo>/.claude/agents/` aceita symlink para o índice global, logo
  // mudança global podia reprovar repo de cliente. WARN por padrão, FAIL só no estrito.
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
    // o índice global custa igual em todo repo da frota: reprovar `clients/x` por um
    // arquivo de `~/.claude/agents` é mudar veredito de repo de cliente por config global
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
    // sem isto o `oracle` media 2 B de description e passava por qualquer teto
    const dir = repoFixture({
      'CLAUDE.md': claudeMd(),
      '.claude/agents/bloco.md': `---\nname: bloco\ndescription: >-\n  ${'palavra '.repeat(60)}\ntools: Bash\n---\n\ncorpo\n`,
    });
    // no estrito, porque depois de rev-12 o ramo local é WARN por padrão — o que este
    // teste guarda é a MEDIÇÃO da description, não a severidade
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
    ]; // 6/20 = 30,0%, a ordem de grandeza dos 29,2% medidos em 30 d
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
    ]; // 1/100 = 1,0%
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
    // a régua única de 823 tok (contrato de formato, 20 linhas) acusaria as 10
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
 * Ramos de R9 e do orçamento vN que o review lv7 achou descobertos — todos de
 * primeira classe: são os alarmes que dizem que a MEDIÇÃO está quebrada, não o repo.
 * ──────────────────────────────────────────────────────────────────────────── */
describe('escopo:check — R9: a telemetria acusando a si mesma', () => {
  it('`fonte: indisponivel` acima de 5% é o alarme mais grave — reprova no estrito', () => {
    const dir = repoFixture({ 'CLAUDE.md': claudeMd() });
    const linhas = [
      ...execs(2, { fonte: 'indisponivel', tier: 'BASE' }),
      ...execs(8, { fonte: 'transcript', tier: 'BASE' }),
    ]; // 2/10 = 20% contra teto de 5%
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
  // HOME falso: os números de ORÇ-1 dependem da versão do Claude Code, e ler a versão
  // REAL da máquina faria o teste passar hoje e falhar no dia do próximo update.
  // `repoFixture` é só um `mkdtemp` com arquivos dentro — serve de HOME de fixture.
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
 * Robustez do portão — rev-lv7 (CRÍTICO).
 *
 * `docs/ai/metrics/roteamento.jsonl` é log CANÔNICO e COMPARTILHADO da frota: é lido
 * pelo `escopo:check` de todo repo da casa. `JSON.parse` só garante sintaxe, e `null`,
 * `[]` e `3` são JSON válido — passavam pelo `try` e estouravam adiante em
 * `l.natureza_estrutural`. Uma linha ruim escrita pelo hook derrubava o gate em 18
 * repos, com stack trace, sem JSON de saída e com exit 1 (o mesmo de "regra reprovou").
 * ──────────────────────────────────────────────────────────────────────────── */

/** roda o check com linhas CRUAS no log — o que o `JSON.stringify` do helper acima não alcança */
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
    // a execução boa continua no denominador: 1/1 MECÂNICA em TOPO > teto, e no estrito reprova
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
 * Walker de `.claude/agents` — rev-lv7 (MÉDIO).
 *
 * O walker tem duas políticas DIFERENTES de propósito, e nenhuma das duas tinha teste:
 *  - symlink de ARQUIVO É seguido (3 dos 9 agents da casa são symlink para
 *    outro repo; `e.isFile()` é falso neles e o índice perdia um terço);
 *  - symlink de DIRETÓRIO NÃO é seguido (senão abre ciclo — e quem o segurava era o
 *    `ELOOP` do SO caindo num `catch` genérico — e varre árvore fora do escopo).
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
    symlinkSync(join(dir, 'fora'), join(dir, '.claude/agents/atalho')); // aponta pra fora da árvore
    symlinkSync(join(dir, '.claude/agents'), join(dir, '.claude/agents/ciclo')); // ciclo puro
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
    // CLAUDE.md como DIRETÓRIO: `existsSync` passa e o `readFileSync` de `escopoCarregado`
    // estoura EISDIR. É o gatilho determinístico mais barato para provar a rede do topo.
    const dir = mkdtempSync(join(tmpdir(), 'escopo-check-eisdir-'));
    temporarios.push(dir);
    mkdirSync(join(dir, 'CLAUDE.md'), { recursive: true });
    const r = spawnSync(process.execPath, [CHECK, dir, '--json'], { encoding: 'utf8' });
    assert.equal(r.status, 2, 'erro do gate não pode se passar por FAIL de regra (exit 1)');
    assert.match(r.stderr, /escopo:check — erro inesperado:/);
    assert.ok(!/\n\s+at /.test(r.stderr), `stack trace vazou: ${r.stderr}`);
  });
});
