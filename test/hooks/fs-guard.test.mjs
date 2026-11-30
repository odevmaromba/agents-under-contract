/**
 * Regression test of the `hooks/fs-guard.mjs` hook (PreToolUse).
 *
 * The hook is the last barrier before `rm -rf`, force push on main and a write
 * to `.env`. Test the REAL behavior (process + stdin JSON + stdout JSON),
 * not reimplemented logic: the contract with Claude Code is the process.
 *
 * Bypass cases came from adversarial review (2026-08-18): `/bin/rm`, `\rm`,
 * `rm -rf /*` (glob at the root), `git -C <path> push --force` and `git push origin
 * +main` (a refspec with `+` is a force with no flag at all).
 */
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';

const HOOK = resolve(dirname(fileURLToPath(import.meta.url)), '../../hooks/fs-guard.mjs');
const HOME = homedir();
const DEV = join(HOME, 'dev');

/** Runs the hook and returns the decision (`allow` when it stays silent). */
function run(payload) {
  const out = execFileSync(process.execPath, [HOOK], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
  });
  if (!out.trim()) return { decision: 'allow', reason: '' };
  const parsed = JSON.parse(out);
  return {
    decision: parsed.hookSpecificOutput.permissionDecision,
    reason: parsed.hookSpecificOutput.permissionDecisionReason,
  };
}

const bash = (command, cwd = DEV) => run({ tool_name: 'Bash', tool_input: { command }, cwd });
const edit = (file_path) => run({ tool_name: 'Edit', tool_input: { file_path }, cwd: DEV });

describe('fs-guard — rm recursivo', () => {
  it('deixa passar rm recursivo dentro de ~/dev e /tmp', () => {
    assert.equal(bash(`rm -rf ${DEV}/acme/algum-repo/node_modules`).decision, 'allow');
    assert.equal(bash('rm -rf /tmp/build-cache').decision, 'allow');
    assert.equal(bash('rm -rf ./node_modules').decision, 'allow');
  });

  it('deixa passar rm NÃO recursivo em qualquer lugar', () => {
    assert.equal(bash('rm /etc/algo').decision, 'allow');
    assert.equal(bash('rm -f ~/Downloads/x.zip').decision, 'allow');
  });

  it('bloqueia rm recursivo fora de ~/dev e /tmp', () => {
    for (const cmd of ['rm -rf ~/Documents', 'rm -rf /etc', 'rm -R /Users/outro/coisa', 'rm -fr ~/Notes']) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
  });

  it('bloqueia apagar a própria raiz permitida', () => {
    assert.equal(bash('rm -rf ~/dev').decision, 'deny');
    assert.equal(bash('rm -rf /tmp').decision, 'deny');
  });

  it('bloqueia glob na raiz do filesystem (regressão: probe virava cwd)', () => {
    // Before the fix, `p.slice(0, lastIndexOf('/', globAt))` returned '' for `/*`,
    // `resolve('')` became the cwd and, with the agent inside ~/dev, that PASSED.
    for (const cmd of ['rm -rf /*', 'rm -rf /*.log', 'rm -rf /?bin']) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
  });

  it('bloqueia fuga pelo nome do comando', () => {
    for (const cmd of ['/bin/rm -rf /etc', '\\rm -rf ~/Documents', '"rm" -rf /etc', 'sudo rm -rf /etc']) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
  });

  it('bloqueia rm recursivo sem alvo identificável (inclui xargs)', () => {
    assert.equal(bash('find / -name x | xargs rm -rf').decision, 'deny');
    assert.equal(bash('rm -rf').decision, 'deny');
  });

  it('bloqueia alvo variável — não dá pra verificar o que a variável contém', () => {
    assert.equal(bash('rm -rf "$TARGET"').decision, 'deny');
    assert.equal(bash('rm -rf `pwd`/x').decision, 'deny');
  });

  it('inspeciona todos os segmentos, não só o primeiro', () => {
    assert.equal(bash('pnpm build && rm -rf /etc').decision, 'deny');
    assert.equal(bash('echo ok; rm -rf ~/Library').decision, 'deny');
  });

  // Bypasses confirmed by running the hook in the lv7 review of 2026-08-18 — all
  // returned `allow` before this block existed.
  it('bloqueia caixa alta do binário (APFS case-insensitive: /bin/RM é /bin/rm)', () => {
    assert.equal(bash('RM -rf ~/Documents').decision, 'deny');
    assert.equal(bash('GIT push --force origin master').decision, 'deny');
  });

  it('bloqueia rm dentro de substituição de comando', () => {
    assert.equal(bash('echo $(rm -rf ~/Documents)').decision, 'deny');
    assert.equal(bash('true `rm -rf ~/Documents`').decision, 'deny');
  });

  it('bloqueia rm dentro de bash -c', () => {
    assert.equal(bash('bash -c "rm -rf ~/Documents"').decision, 'deny');
    assert.equal(bash("sh -c 'rm -rf /etc'").decision, 'deny');
  });

  it('bloqueia xargs COM flag (o idiom normal, não só `xargs rm`)', () => {
    assert.equal(bash('find / -name "*.pem" -print0 | xargs -0 -I{} rm -rf {}').decision, 'deny');
    assert.equal(bash('find /tmp -name x | xargs -n1 rm -rf').decision, 'deny');
  });

  it('não confunde xargs inofensivo com deleção', () => {
    assert.equal(bash('find . -name "*.mjs" | xargs -I{} echo {}').decision, 'allow');
  });

  it('bloqueia atribuição inline antes do comando', () => {
    assert.equal(bash('FOO=bar rm -rf ~/Documents').decision, 'deny');
    assert.equal(bash('env -i rm -rf ~/Documents').decision, 'deny');
    assert.equal(bash('GIT_TERMINAL_PROMPT=0 git push --force origin main').decision, 'deny');
  });

  it('bloqueia agrupamento (subshell e brace group)', () => {
    assert.equal(bash('(rm -rf ~/Documents)').decision, 'deny');
    assert.equal(bash('{ rm -rf ~/Documents; }').decision, 'deny');
  });

  it('separa por & solo, não só por &&', () => {
    assert.equal(bash('echo oi & rm -rf ~/Documents').decision, 'deny');
  });

  it('não dispara com o comando citado dentro de heredoc literal (regressão)', () => {
    const doc = "cat <<'EOF' > nota.md\ncuidado com `rm -rf ~/Documents` fora do escopo\nEOF";
    assert.equal(bash(doc).decision, 'allow');
  });

  it('CONTINUA disparando em heredoc sem aspas (ali o shell expande de verdade)', () => {
    assert.equal(bash('cat <<EOF\n`rm -rf ~/Documents`\nEOF').decision, 'deny');
  });
});

describe('fs-guard — deleção recursiva que não se chama rm', () => {
  it('bloqueia find com -delete e -exec rm fora do escopo', () => {
    assert.equal(bash('find ~/Documents -mindepth 1 -delete').decision, 'deny');
    assert.equal(bash('find /etc -name "*.conf" -exec rm -rf {} +').decision, 'deny');
  });

  it('bloqueia git clean fora do escopo e deixa passar dentro', () => {
    assert.equal(bash('git clean -fdx ~/Documents').decision, 'deny');
    assert.equal(bash(`git clean -fd ${DEV}/acme/repo/tmpdir`).decision, 'allow');
  });

  it('bloqueia rsync --delete apontando pra fora do escopo', () => {
    assert.equal(bash('rsync -a --delete /tmp/vazio/ ~/Documents/').decision, 'deny');
    assert.equal(bash('rsync -a /tmp/a/ /tmp/b/').decision, 'allow');
  });

  it('bloqueia deleção recursiva em código inline de interpretador', () => {
    assert.equal(bash('node -e "require(\'fs\').rmSync(\'/etc\',{recursive:true})"').decision, 'deny');
    assert.equal(bash('python3 -c "import shutil; shutil.rmtree(\'/etc\')"').decision, 'deny');
  });

  it('não incomoda interpretador rodando script normal', () => {
    assert.equal(bash('node scripts/escopo-check.mjs .').decision, 'allow');
    assert.equal(bash('python3 -c "print(1)"').decision, 'allow');
  });
});

describe('fs-guard — force push em main/master', () => {
  it('bloqueia force push explícito em main/master', () => {
    for (const cmd of [
      'git push --force origin main',
      'git push -f origin master',
      'git push --force-with-lease origin main',
      'git push -f origin HEAD:main',
    ]) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
  });

  it('o deny cita um doc de git que existe (PD10)', () => {
    const r = bash('git push --force origin main');
    assert.match(r.reason, /\(git-workflow\.md\)/);
    assert.ok(existsSync(resolve(dirname(HOOK), '../docs/git-workflow.md')));
  });

  it('bloqueia refspec com + (force sem flag)', () => {
    assert.equal(bash('git push origin +main').decision, 'deny');
    assert.equal(bash('git push origin +HEAD:master').decision, 'deny');
  });

  it('bloqueia com opção global do git antes do subcomando', () => {
    assert.equal(bash('git -C /qualquer/repo push --force origin main').decision, 'deny');
    assert.equal(bash('git -c user.name=x push -f origin main').decision, 'deny');
  });

  it('deixa passar force push em branch que não é main/master', () => {
    assert.equal(bash('git push --force origin feat/algo').decision, 'allow');
    assert.equal(bash('git push origin +feat/algo').decision, 'allow');
  });

  it('deixa passar push normal em main (isso é papel do pr-gate, não deste hook)', () => {
    assert.equal(bash('git push origin main').decision, 'allow');
  });

  it('não confunde flag parecida com force', () => {
    assert.equal(bash('git push --follow-tags origin main').decision, 'allow');
  });

  it('olha TODOS os refspecs, não só o primeiro', () => {
    assert.equal(bash('git push --force origin feature master').decision, 'deny');
    assert.equal(bash('git push origin feature +master').decision, 'deny');
  });

  it('normaliza refs/heads/ e HEAD no destino (2026-09-22: passava pelos dois hooks)', () => {
    for (const cmd of [
      'git push --force origin HEAD:refs/heads/master',
      'git push --force origin refs/heads/main',
      'git push -f origin +refs/heads/master',
    ]) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
    assert.equal(bash('git push -f origin HEAD:refs/heads/feat/x').decision, 'allow');
  });

  it('não confunde -o<valor> (--push-option colado) com -f', () => {
    assert.equal(bash('git push -ofoo origin main').decision, 'allow'); // normal push: the job of the pr-gate
    assert.equal(bash('git push -fu origin main').decision, 'deny');
  });

  it('flag com valor separado (-o x) não desloca o remote: sem refspec, o alvo é o branch atual', () => {
    const repo = mkdtempSync(join(tmpdir(), 'fs-guard-master-'));
    mkdirSync(join(repo, '.git'));
    writeFileSync(join(repo, '.git', 'HEAD'), 'ref: refs/heads/master\n');
    try {
      assert.equal(bash('git push -o ci.skip --force origin', repo).decision, 'deny');
      assert.equal(bash('git push --push-option x -f origin', repo).decision, 'deny');
      assert.equal(bash('git push -o x origin +feat/y', repo).decision, 'allow');
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('send-pack é push: force em main/master também é negado', () => {
    assert.equal(bash('git send-pack --force /tmp/x master').decision, 'deny');
    assert.equal(bash('git send-pack /tmp/x +main').decision, 'deny');
    assert.equal(bash('git send-pack --force /tmp/x feat/y').decision, 'allow');
  });
});

describe('fs-guard — escrita em .env', () => {
  it('pede confirmação em redirect, tee e sed -i', () => {
    for (const cmd of ['echo X=1 > .env', 'echo X=1 >> .env.local', 'cat x | tee .env', "sed -i '' s/a/b/ .env"]) {
      assert.equal(bash(cmd).decision, 'ask', cmd);
    }
  });

  it('pede confirmação em cp/mv que sobrescreve .env e em vercel env', () => {
    assert.equal(bash('cp .env.local .env').decision, 'ask');
    assert.equal(bash('vercel env add DATABASE_URL production').decision, 'ask');
  });

  it('não incomoda com .env.example', () => {
    assert.equal(bash('cp .env.example .env.example.bak').decision, 'allow');
    assert.equal(edit('/Users/x/repo/.env.example').decision, 'allow');
  });

  it('pede confirmação ao editar .env pelo tool de edição', () => {
    assert.equal(edit('/Users/x/repo/.env').decision, 'ask');
    assert.equal(edit('/Users/x/repo/.env.production').decision, 'ask');
  });

  it('não incomoda em arquivo comum', () => {
    assert.equal(edit('/Users/x/repo/src/index.ts').decision, 'allow');
    assert.equal(bash('echo oi > README.md').decision, 'allow');
  });
});

describe('fs-guard — contrato do hook', () => {
  it('AUC_HOOKS_OFF=1 desliga tudo', () => {
    const out = execFileSync(process.execPath, [HOOK], {
      input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'rm -rf /etc' }, cwd: DEV }),
      encoding: 'utf8',
      env: { ...process.env, AUC_HOOKS_OFF: '1' },
    });
    assert.equal(out.trim(), '');
  });

  it('entrada inválida não quebra a sessão', () => {
    const out = execFileSync(process.execPath, [HOOK], { input: 'nao é json', encoding: 'utf8' });
    assert.equal(out.trim(), '');
  });

  it('tool fora do escopo passa direto', () => {
    assert.equal(run({ tool_name: 'Read', tool_input: { file_path: '/x/.env' } }).decision, 'allow');
  });
});

describe('fs-guard — shell do MCP lean-ctx coberto (audit 2026-10-05 MC-01)', () => {
  const lean = (tool_input, tool_name = 'mcp__lean-ctx__ctx_shell') => run({ tool_name, tool_input, cwd: DEV });

  it('ctx_shell e shell passam pelos mesmos guards do Bash', () => {
    for (const tool of ['mcp__lean-ctx__ctx_shell', 'mcp__lean-ctx__shell']) {
      assert.equal(lean({ command: 'rm -rf ~/Documents', cwd: DEV }, tool).decision, 'deny', tool);
      assert.equal(lean({ command: 'git push --force origin main', cwd: DEV }, tool).decision, 'deny', tool);
      assert.equal(lean({ command: 'echo X=1 > .env', cwd: DEV }, tool).decision, 'ask', tool);
      assert.equal(lean({ command: 'rm -rf /tmp/build-cache', cwd: DEV }, tool).decision, 'allow', tool);
    }
  });

  it('`cwd` da tool vale como base dos alvos relativos', () => {
    assert.equal(lean({ command: 'rm -rf node_modules', cwd: join(DEV, 'algum-repo') }).decision, 'allow');
    assert.equal(lean({ command: 'rm -rf Documents', cwd: HOME }).decision, 'deny');
  });

  it('sem `cwd` o dir do lean-ctx é desconhecido: alvo relativo e force push sem refspec negam', () => {
    assert.equal(lean({ command: 'rm -rf node_modules' }).decision, 'deny');
    assert.equal(lean({ command: 'git clean -fdx' }).decision, 'deny');
    assert.equal(lean({ command: 'git push --force' }).decision, 'deny');
    assert.equal(lean({ command: 'git push --force origin feat/x' }).decision, 'allow');
    assert.equal(lean({ command: `rm -rf ${DEV}/algum-repo/dist` }).decision, 'allow');
  });

  it('`env.HOME` da tool torna o `~` do alvo inverificável', () => {
    assert.equal(lean({ command: 'rm -rf ~/dev/x', cwd: DEV, env: { HOME: '/' } }).decision, 'deny');
  });
});

describe('fs-guard — cobre o que os deny rm-glob do settings.json cobriam (audit 2026-10-05 HS-07)', () => {
  it('nega a raiz, o HOME inteiro e fora do escopo', () => {
    for (const cmd of ['rm -rf /*', 'rm -rf ~/*', 'rm -rf $HOME/*', 'rm -rf "$HOME"/*', 'rm -rf /usr/x', 'rm -rf ~', 'rm -rf /']) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
  });

  it('libera a limpeza legítima de scratchpad e worktree que os globs negavam', () => {
    for (const cmd of [
      'rm -rf /private/tmp/claude-501/sessao/scratchpad/build',
      'rm -rf /tmp/verif-fds-1',
      `rm -rf ${DEV}/acme/products/x/.claude/worktrees/y`,
    ]) {
      assert.equal(bash(cmd).decision, 'allow', cmd);
    }
  });
});

describe('fs-guard — ctx_call do lean-ctx (lv7 T1 2026-10-05 H1)', () => {
  it('ctx_call com name ctx_shell/shell passa pelos mesmos guards', () => {
    for (const name of ['ctx_shell', 'shell']) {
      const call = (args) => run({ tool_name: 'mcp__lean-ctx__ctx_call', tool_input: { name, arguments: args }, cwd: DEV });
      assert.equal(call({ command: 'rm -rf ~/Documents', cwd: DEV }).decision, 'deny', name);
      assert.equal(call({ command: 'git push --force origin main', cwd: DEV }).decision, 'deny', name);
      assert.equal(call({ command: 'rm -rf node_modules' }).decision, 'deny', `${name} sem cwd`);
      assert.equal(call({ command: 'rm -rf /tmp/build-cache', cwd: DEV }).decision, 'allow', name);
    }
  });
});

describe('fs-guard — ctx_call com argumentos achatados (re-review N1)', () => {
  it('{name: ctx_shell, command} passa pelos mesmos guards', () => {
    const call = (extra) => run({ tool_name: 'mcp__lean-ctx__ctx_call', tool_input: { name: 'ctx_shell', ...extra }, cwd: DEV });
    assert.equal(call({ command: 'rm -rf ~/Documents', cwd: DEV }).decision, 'deny');
    assert.equal(call({ command: 'rm -rf node_modules' }).decision, 'deny', 'sem cwd');
    assert.equal(call({ command: 'rm -rf /tmp/build-cache', cwd: DEV }).decision, 'allow');
  });
});

describe('fs-guard — wrappers que rodam o resto como comando e refspec glob (lv7 T2 2026-10-05)', () => {
  it('BYPASS: rtk proxy/run/err, lean-ctx -c/raw, runners e fish não escondem o rm', () => {
    for (const cmd of [
      'rtk proxy rm -rf ~/Documents',
      "rtk run 'rm -rf ~/Documents'",
      'rtk run rm -rf ~/Documents',
      'rtk -v err -- rm -rf ~/Documents',
      'lean-ctx -c "rm -rf ~/Documents"',
      'lcx raw "rm -rf ~/Documents"',
      'npx rm -rf ~/Documents',
      'uv run rm -rf ~/Documents',
      'fish -c "rm -rf ~/Documents"',
    ]) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
    for (const cmd of ['rtk proxy ls', 'rtk run echo hi', 'npx prettier --check .', 'rtk test pnpm test']) {
      assert.equal(bash(cmd).decision, 'allow', cmd);
    }
  });

  it('BYPASS: push --force com refspec glob/brace nega (o shell expande pra master)', () => {
    for (const cmd of ['git push --force origin ?aster', 'git push --force origin mast[e]r', 'git push -f origin ma{st,}er']) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
    assert.equal(bash('rtk proxy git push --force origin master').decision, 'deny');
  });
});

describe('fs-guard — `lean-ctx -c`/`rtk run -c` sem aspas (re-review lv7 T2 E1)', () => {
  it('BYPASS: valor do -c e o resto viram UM comando, flag depois do -c inclusive', () => {
    for (const cmd of [
      'lean-ctx -c rm -rf ~/Documents',
      'lean-ctx -c rm -rf -- ~/Documents',
      'lcx --command=rm -rf ~/Documents',
      'rtk run -c rm -rf ~/Documents',
      'lean-ctx -c git push --force origin master',
    ]) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
    for (const cmd of ['lean-ctx -c echo A B C', 'rtk run -c ls']) {
      assert.equal(bash(cmd).decision, 'allow', cmd);
    }
  });
});

describe('fs-guard — flag do lean-ctx antes ou depois do -c (re-review lv7 T2 R1)', () => {
  it('BYPASS: `--raw` não vira a cabeça do comando', () => {
    for (const cmd of [
      'lean-ctx -c --raw rm -rf ~/Documents',
      'lean-ctx -c --raw git push --force origin master',
      'lean-ctx --raw -c rm -rf ~/Documents',
      "lean-ctx -c --raw bash -c 'rm -rf ~/Documents'",
    ]) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
    assert.equal(bash('lean-ctx -c --raw ls').decision, 'allow');
  });
});

describe('fs-guard — token com `;` depois do -c não é flag (re-review lv7 T2 rodada 4)', () => {
  it('BYPASS: ` -x;rm -rf ~/x` dentro do rtk run/lean-ctx -c', () => {
    for (const cmd of ['rtk run " -x;rm -rf ~/Documents"', 'rtk run -c " -;rm -rf ~/Documents"', 'lean-ctx -c " -x;rm -rf ~/Documents"']) {
      assert.equal(bash(cmd).decision, 'deny', cmd);
    }
  });
});
