#!/usr/bin/env node
/**
 * PreToolUse (Bash | Edit | Write | MultiEdit | lean-ctx MCP shell) — filesystem guards.
 *
 * Three jobs (silent when nothing applies):
 *  1. recursive deletion outside ~/dev and /tmp -> deny (fail-closed on an indeterminate target)
 *  2. write to .env* (Bash or edit tool) -> ask (human confirmation)
 *  3. git push --force on main/master -> deny with an explicit reason
 *
 * HONEST SCOPE of job 1: covers `rm -r`, `find -delete`/`-exec rm`, `git clean -fd`,
 * `rsync --delete` and an interpreter with destructive inline code (`node -e fs.rmSync`,
 * `python3 -c shutil.rmtree`, ...). It is NOT a sandbox: a custom binary, a script already
 * saved on disk or a syscall via FFI get through. The guard reduces the common accident, it does not
 * stop an agent determined to delete things.
 *
 * Complements (does not replace) pr-gate.sh: that one handles the lv7 gate, direct push to
 * main/master and READING of secrets via Bash. Here it is WRITING + deletion.
 *
 * Contract (official docs, CC 2.1.234): exit 0 + JSON
 *   { hookSpecificOutput: { hookEventName: "PreToolUse",
 *                           permissionDecision: "allow"|"deny"|"ask",
 *                           permissionDecisionReason: string } }
 *
 * lean-ctx MCP shell (`mcp__lean-ctx__ctx_shell` / `mcp__lean-ctx__shell`, audit 2026-10-05
 * MC-01): same surface as Bash, outside the `Bash(...)` deny rules. `cwd` and `env` are
 * tool parameters; without `cwd` lean-ctx runs in a dir persisted between calls that the hook does not
 * see, so a relative deletion target and a force push without a refspec become deny.
 *
 * Pause: export AUC_HOOKS_OFF=1
 */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, isAbsolute, resolve } from 'node:path';

const HOME = homedir();
const ALLOWED_RM_ROOTS = [`${HOME}/dev`, '/tmp', '/private/tmp', '/var/folders'];
const ENV_FILE = /(^|[/\\])\.env(\.[A-Za-z0-9_-]+)?$/;

/** prefixes that only wrap the real command (`sudo rm`, `xargs rm`, `env FOO=1 rm`) */
const PREFIXOS = /^(sudo|doas|rtk|command|env|nice|time|timeout|nohup|stdbuf|xargs|builtin|exec)$/;

/**
 * Prefix flags that consume the next token as a value. Per prefix, not a
 * single list: `env -i` has NO value (and `-i` in the list ate the following `rm`,
 * letting `env -i rm -rf ~/x` through).
 */
const FLAG_COM_VALOR = {
  xargs: /^-(I|n|P|s|L|E|d|a)$/,
  env: /^-(u|C|S)$/,
  timeout: /^-(s|k)$/,
  nice: /^-n$/,
  stdbuf: /^-(i|o|e)$/,
};

/** destructive calls in inline interpreter code */
const DESTRUTIVO_INLINE =
  /(shutil\.rmtree|os\.removedirs|os\.rmdir|rmtree|rmSync|rmdirSync|unlinkSync|FileUtils\.rm_r|File\.delete|remove_tree)/;

const INTERPRETADOR = /^(node|deno|bun|python|python2|python3|perl|ruby|php|osascript)$/;

/**
 * Wrappers that run the rest as a command without the `wrapper cmd...` form (lv7 T2 item 4, T1 N1):
 * `rtk proxy|err|test|summary <cmd>`, `rtk run <args>` / `-c <str>` and `lean-ctx|lcx -c|raw <str>`
 * (they become `sh -c`), and the package runners (`npx`, `pnpm exec`, `uv run`...). Without unwrapping,
 * `rtk proxy rm -rf ~/x` had `proxy` as the command and slipped through. Same table as pr-gate.sh.
 */
const RTK_EXEC = new Set(['proxy', 'err', 'test', 'summary']);
const RUNNERS = {
  pnpm: ['exec', 'dlx'],
  npm: ['exec', 'x'],
  yarn: ['exec', 'dlx'],
  bun: ['x', 'exec'],
  uv: ['run'],
  mise: ['exec', 'x'],
  bundle: ['exec'],
  poetry: ['run'],
  pipx: ['run'],
  npx: null,
  pnpx: null,
  bunx: null,
  uvx: null,
  xcrun: null,
};

const LEAN_SHELL = /^mcp__lean-ctx__(ctx_shell|shell)$/;
/** lean-ctx shell without `cwd`: the real dir is the one persisted by lean-ctx, invisible here */
let CWD_INCERTO = false;
/** `env.HOME` of the tool: the `~` of the command is not the HOME of this process */
let HOME_INCERTO = false;

function decide(decision, reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: decision,
        permissionDecisionReason: reason,
      },
    }),
  );
  process.exit(0);
}

function pass() {
  process.exit(0);
}

/**
 * Content of `$( ... )` and of backticks becomes its own segment: `echo $(rm -rf ~/x)`
 * runs the rm all the same, and looking only at token 0 of the outer segment (`echo`) sees nothing.
 */
function substituicoes(cmd) {
  const out = [];
  for (let i = 0; i < cmd.length; i++) {
    if (cmd[i] === '$' && cmd[i + 1] === '(') {
      let depth = 1;
      let j = i + 2;
      while (j < cmd.length && depth > 0) {
        if (cmd[j] === '(') depth++;
        else if (cmd[j] === ')') depth--;
        if (depth > 0) j++;
      }
      const inner = cmd.slice(i + 2, j);
      if (inner.trim()) out.push(inner);
      i = j;
    }
  }
  for (const b of cmd.match(/`[^`]*`/g) ?? []) {
    const inner = b.slice(1, -1);
    if (inner.trim()) out.push(inner);
  }
  return out;
}

/**
 * Splits the line into executable segments (;, &&, ||, |, lone &, newline) +
 * substitutions. The lone `&` was added because `echo oi & rm -rf ~/x` left the rm
 * outside position 0 of the single segment and the guard saw nothing.
 */
/**
 * Heredoc body with a quoted delimiter (`<<'EOF'`) is literal text, not a
 * command: writing a doc that QUOTES `rm -rf ~/x` must not trigger the guard.
 * Heredoc WITHOUT quotes is still analyzed — there the shell really expands.
 */
function semHeredocLiteral(cmd) {
  const res = [];
  let delim = null;
  for (const ln of cmd.split('\n')) {
    if (delim !== null) {
      if (ln.trim() === delim) delim = null;
      continue;
    }
    res.push(ln);
    const m = ln.match(/<<-?\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1/);
    if (m) delim = m[2];
  }
  return res.join('\n');
}

function separaSegmentos(cmd) {
  // quote-aware split: `python3 -c "import x; x.rmtree(...)"` has `;` INSIDE
  // the string, and cutting there separated the `-c` from the destructive code.
  const out = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '\n' || ch === ';') {
      out.push(cur);
      cur = '';
      continue;
    }
    if (ch === '&' || ch === '|') {
      out.push(cur);
      cur = '';
      if (cmd[i + 1] === ch) i++;
      continue;
    }
    cur += ch;
  }
  out.push(cur);
  return out.map((s) => s.trim()).filter(Boolean);
}

function segments(cmd, profundidade = 0) {
  const base = separaSegmentos(cmd);
  if (profundidade >= 3) return base;
  const subs = substituicoes(cmd).flatMap((s) => segments(s, profundidade + 1));
  // `bash -c "rm -rf ~/x"`: the real command is the string, not `bash`
  const wrapped = base.flatMap((seg) => {
    const t = tokenize(seg);
    const { i } = comandoReal(t);
    if (!/^(bash|sh|zsh|dash|ksh|fish|csh|tcsh)$/.test(nomeDoComando(t[i]))) return [];
    const idx = t.findIndex((x, k) => k > i && /^-[a-z]*c$/.test(x));
    const inner = idx === -1 ? '' : t[idx + 1];
    return inner ? segments(inner, profundidade + 1) : [];
  });
  return [...base, ...subs, ...wrapped];
}

/** tokenizes respecting single/double quotes */
function tokenize(seg) {
  const out = [];
  let cur = '';
  let quote = null;
  for (const ch of seg) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) out.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur) out.push(cur);
  // subshell/group: `(rm -rf x)` and `{ rm -rf x; }` glued the delimiter to the command
  // name (`"(rm"`), and the guard never recognized the `rm`.
  return desembrulha(
    out
      .map((t) => (/^[({[\]})]+$/.test(t) ? '' : t.replace(/^[({]+/, '').replace(/[)}]+$/, '')))
      .filter(Boolean),
  );
}

/** args of `rtk run` / `lean-ctx raw|-c` -> the program the shell runs (value of -c or joined positionals) */
function comoShC(resto) {
  let partes = [];
  let n = 0;
  while (n < resto.length && resto[n].startsWith('-')) {
    const a = resto[n];
    if (a === '--') {
      n++;
      break;
    }
    // after the -c EVERYTHING is command, flags included: `lean-ctx -c rm -rf ~/x` runs `rm -rf ~/x`
    if (a === '-c' || a === '--command') {
      partes = resto.slice(n + 1);
      n = resto.length;
      break;
    }
    const m = /^(?:--command=|-c)(.+)$/s.exec(a);
    if (m) {
      partes = [m[1], ...resto.slice(n + 1)];
      n = resto.length;
      break;
    }
    n++;
  }
  if (n < resto.length) partes = resto.slice(n);
  // everything by space, like lean-ctx: `lean-ctx -c rm -rf ~/x` runs `rm -rf ~/x` (lv7 T2 E1). A flag at
  // the START belongs to the wrapper: `lean-ctx -c --raw rm -rf ~/x` runs `rm -rf ~/x` (R1). Without knowing
  // whether the wrapper re-quotes the args, both readings go, one per line: `-c bash -c "rm -rf ~/x"` joined raw
  // becomes `bash -c rm -rf ~/x` and re-quoted as `bash -c 'rm -rf ~/x'`.
  // only a PURE FLAG leaves: with `-\S*` the token ` -x;rm -rf ~/x` counted as a flag and the rm vanished (round 4)
  const semFlagIni = (prog) => {
    const p = prog.replace(/^\s*(?:-[\w-]*(?:=[\w./-]*)?(?:\s+|$))+/, '');
    return p.trim() ? p : prog;
  };
  const q = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`);
  const plano = semFlagIni(partes.join(' '));
  const citado = semFlagIni([...partes.slice(0, 1), ...partes.slice(1).map(q)].join(' '));
  return plano === citado ? plano : `${plano}\n${citado}`;
}

function pulaFlags(t, k) {
  while (k < t.length && t[k].startsWith('-') && t[k] !== '--') k++;
  return k < t.length && t[k] === '--' ? k + 1 : k;
}

function desembrulha(tokens) {
  let t = tokens;
  let i = 0;
  while (i < t.length) {
    const nm = nomeDoComando(t[i]);
    const j = i + 1;
    if (nm === 'rtk') {
      let s = j;
      while (s < t.length && t[s].startsWith('-') && t[s] !== '--') s++;
      if (RTK_EXEC.has(t[s])) {
        t = [...t.slice(0, i), ...t.slice(pulaFlags(t, s + 1))];
        continue;
      }
      if (t[s] === 'run') return [...t.slice(0, i), 'sh', '-c', comoShC(t.slice(s + 1))];
    } else if ((nm === 'lean-ctx' || nm === 'lcx') && j < t.length) {
      const ehC = (x) => /^(?:-c|--command)(=|$)|^-c./.test(x);
      let k = j;
      while (k < t.length && t[k].startsWith('-') && !ehC(t[k])) k++; // `lean-ctx --raw -c ...`
      if (k < t.length && ehC(t[k])) return [...t.slice(0, i), 'sh', '-c', comoShC(t.slice(k))];
      if (['raw', 'exec', 'run'].includes(t[k])) return [...t.slice(0, i), 'sh', '-c', comoShC(t.slice(k + 1))];
    } else if (Object.hasOwn(RUNNERS, nm)) {
      const subs = RUNNERS[nm];
      if (subs === null || subs.includes(t[j])) {
        const k = pulaFlags(t, subs === null ? j : j + 1);
        if (k < t.length) {
          t = [...t.slice(0, i), ...t.slice(k)];
          continue;
        }
      }
    }
    i++;
  }
  return t;
}

function isUnder(target, root) {
  const r = resolve(root);
  const t = resolve(target);
  return t === r || t.startsWith(`${r}/`);
}

/**
 * Command name without the classic escapes: `/bin/rm`, `\rm` (alias bypass),
 * quotes (`"rm"`, stripped by the tokenizer) and case (`RM` — on case-insensitive APFS
 * `/bin/RM` is the same binary as `/bin/rm`, verified on the machine).
 */
function nomeDoComando(token) {
  return basename((token ?? '').replace(/^\\/, '')).toLowerCase();
}

/**
 * Walks through the prefixes to the real command. Returns its index and whether it came via
 * `xargs` — in that case the target arrives through stdin and there is nothing to check.
 */
function comandoReal(tokens) {
  let i = 0;
  let viaXargs = false;
  const pulaAtribuicoes = () => {
    // `FOO=bar rm -rf ~/x` — inline assignment is standard syntax, not a trick,
    // and without this the guard did not even get to look at the command name.
    while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) i++;
  };
  pulaAtribuicoes();
  while (i < tokens.length) {
    const nome = nomeDoComando(tokens[i]);
    if (!PREFIXOS.test(nome)) break;
    if (nome === 'xargs') viaXargs = true;
    const comValor = FLAG_COM_VALOR[nome];
    i++;
    while (i < tokens.length && tokens[i].startsWith('-')) {
      const flag = tokens[i];
      i++;
      if (comValor?.test(flag) && i < tokens.length && !tokens[i].startsWith('-')) i++;
    }
    pulaAtribuicoes();
  }
  return { i, viaXargs, nome: nomeDoComando(tokens[i]) };
}

/**
 * Is the deletion target inside the allowed scope? Returns a deny reason or null.
 * `rotulo` goes into the message so the agent knows which command triggered it.
 */
function verificaAlvos(operands, cwd, rotulo) {
  if (!operands.length) {
    return {
      decision: 'deny',
      reason: `${rotulo} sem alvo identificavel. Reescreva com o caminho explicito.`,
    };
  }
  for (const raw of operands) {
    if (/[$`]/.test(raw)) {
      return {
        decision: 'deny',
        reason: `${rotulo} com alvo variavel ("${raw}") nao e verificavel. Use o caminho literal — delecao recursiva so passa dentro de ~/dev ou /tmp.`,
      };
    }
    if (HOME_INCERTO && raw.startsWith('~')) {
      return {
        decision: 'deny',
        reason: `${rotulo} com ~ ("${raw}") e HOME trocado pelo env da tool: o alvo real nao e verificavel. Use o caminho absoluto.`,
      };
    }
    let p = raw.startsWith('~') ? HOME + raw.slice(1) : raw;
    if (!isAbsolute(p)) {
      if (CWD_INCERTO) {
        return {
          decision: 'deny',
          reason: `${rotulo} com alvo relativo ("${raw}") e cwd desconhecido (shell do lean-ctx sem \`cwd\`). Passe cwd explicito ou use caminho absoluto.`,
        };
      }
      p = resolve(cwd || process.cwd(), p);
    }

    // glob pattern: validates the literal parent directory.
    // `cut <= 0` = glob at the root (`/*`, `/tmp*`): without this guard the slice returned an
    // empty string, `resolve('')` became the cwd and `rm -rf /*` slipped through when the
    // agent was inside ~/dev. The root is always a forbidden target.
    const globAt = p.search(/[*?[]/);
    const cut = globAt === -1 ? -1 : p.lastIndexOf('/', globAt);
    const probe = globAt === -1 ? p : cut <= 0 ? '/' : p.slice(0, cut);
    if (!ALLOWED_RM_ROOTS.some((root) => isUnder(probe, root))) {
      return {
        decision: 'deny',
        reason: `${rotulo} fora do escopo permitido (${raw}). Permitido apenas dentro de ~/dev e /tmp — reversivel, versionado ou descartavel.`,
      };
    }
    // deleting the allowed root itself is disproportionate
    if (ALLOWED_RM_ROOTS.some((root) => resolve(probe) === resolve(root))) {
      return {
        decision: 'deny',
        reason: `${rotulo} na raiz "${raw}" apagaria todos os projetos. Aponte para um repo/pasta especifica.`,
      };
    }
  }
  return null;
}

function checkRm(seg, cwd) {
  const tokens = tokenize(seg);
  const { i, viaXargs, nome } = comandoReal(tokens);
  if (nome !== 'rm') return null;

  const rest = tokens.slice(i + 1);
  const recursive = rest.some(
    (t) =>
      /^-{1,2}[a-zA-Z]*$/.test(t) &&
      (/^--recursive$/.test(t) || (t.startsWith('-') && !t.startsWith('--') && /[rR]/.test(t))),
  );
  if (!recursive) return null;

  if (viaXargs) {
    return {
      decision: 'deny',
      reason:
        'rm recursivo alimentado por xargs: o alvo vem do stdin e nao existe pra ser verificado antes. Rode o rm com o caminho literal.',
    };
  }
  return verificaAlvos(rest.filter((t) => !t.startsWith('-')), cwd, 'rm recursivo');
}

/**
 * Recursive deletion that is not called `rm`. Verified on the machine: without this,
 * `find ~/Documents -delete`, `git clean -fdx ~/Documents`, `rsync -a --delete` and
 * `node -e "fs.rmSync(...,{recursive:true})"` slipped through with the guard believing it
 * was protecting the disk.
 */
function checkDelecaoAlternativa(seg, cwd) {
  const tokens = tokenize(seg);
  const { i, viaXargs, nome } = comandoReal(tokens);
  const rest = tokens.slice(i + 1);
  const operandos = rest.filter((t) => !t.startsWith('-'));

  if (nome === 'find') {
    const idxExec = rest.findIndex((t) => /^-(exec|execdir|ok|okdir)$/.test(t));
    if (idxExec !== -1) {
      const alvo = nomeDoComando(rest[idxExec + 1] ?? '');
      if (!/^(rm|rmdir|unlink|shred|srm|trash|mv)$/.test(alvo)) return null;
    } else if (!rest.some((t) => /^-delete$/.test(t))) {
      return null;
    }
    // find operands before the first predicate = search roots
    const raizes = [];
    for (const t of rest) {
      if (t.startsWith('-')) break;
      raizes.push(t);
    }
    return verificaAlvos(raizes, cwd, 'find com delecao');
  }

  if (nome === 'git' && operandos[0] === 'clean') {
    const forca = rest.some((t) => /^-{1,2}[a-zA-Z]*$/.test(t) && /[fdx]/.test(t.replace(/^-+/, '')));
    if (!forca) return null;
    const alvos = operandos.slice(1);
    return verificaAlvos(alvos.length ? alvos : [CWD_INCERTO ? '.' : cwd || process.cwd()], cwd, 'git clean');
  }

  if (nome === 'rsync' && rest.some((t) => /^--delete(-[a-z]+)?$/.test(t))) {
    const destino = operandos.at(-1);
    return verificaAlvos(destino ? [destino] : [], cwd, 'rsync --delete (espelha e apaga o destino)');
  }

  if (INTERPRETADOR.test(nome)) {
    const inline = rest.some((t) => /^-{1,2}(e|c|r|eval|E)$/.test(t));
    if (inline && DESTRUTIVO_INLINE.test(seg)) {
      return {
        decision: 'deny',
        reason:
          'delecao recursiva dentro de codigo inline de interpretador nao e verificavel antes de rodar. Use `rm -rf <caminho literal>`, que o guard sabe conferir.',
      };
    }
  }

  if (viaXargs && /^(rmdir|unlink|shred|srm|trash)$/.test(nome)) {
    return {
      decision: 'deny',
      reason: `${nome} alimentado por xargs: o alvo vem do stdin e nao existe pra ser verificado antes.`,
    };
  }
  return null;
}

function checkEnvWrite(cmd) {
  const masked = cmd.replaceAll('.env.example', '__ENV_EXAMPLE__');
  const writesEnv =
    /(>>?|tee(\s+-a)?\s+)\s*['"]?[^\s'"|;&]*\.env(\.[A-Za-z0-9_-]+)?\b/.test(masked) ||
    /\bsed\s+(-[a-zA-Z]*i[a-zA-Z]*|--in-place)\b[^|;&]*\.env(\.[A-Za-z0-9_-]+)?\b/.test(masked) ||
    // without the `(\s|$)` at the end, `dd if=/dev/zero of=.env bs=1024` escaped only because it had a
    // flag after the target.
    /\b(cp|mv|install|truncate|dd)\b[^|;&]*[\s=]['"]?[^\s'"|;&]*\.env(\.[A-Za-z0-9_-]+)?(\s|$)/.test(masked) ||
    /\b(vercel env (add|rm|remove)|neonctl.*--env)\b/.test(masked);
  if (!writesEnv) return null;
  return {
    decision: 'ask',
    reason:
      'Escrita em .env* (segredo de ambiente). Confirme: um valor errado aqui derruba ambiente ou vaza credencial.',
  };
}

/** current branch — `git symbolic-ref` because in a worktree `.git` is a file, not a directory */
function branchAtual(cwd) {
  const r = spawnSync('git', ['-C', cwd || process.cwd(), 'symbolic-ref', '--short', 'HEAD'], {
    encoding: 'utf8',
    timeout: 2000,
  });
  if (r.status === 0) return (r.stdout ?? '').trim();
  try {
    return readFileSync(resolve(cwd || process.cwd(), '.git/HEAD'), 'utf8')
      .trim()
      .replace('ref: refs/heads/', '');
  } catch {
    return '';
  }
}

const BRANCH_INDETERMINADO = '\u0000indeterminado';
/** current branch, or marker when the real cwd of the command is unknown */
function branchDoCwd(cwd) {
  return CWD_INCERTO ? BRANCH_INDETERMINADO : branchAtual(cwd);
}

/** does the git alias point to push? (`git config alias.p push` + `git p --force`) */
function aliasEhPush(cwd, sub) {
  if (!/^[A-Za-z0-9_-]+$/.test(sub)) return false;
  const r = spawnSync('git', ['-C', cwd || process.cwd(), 'config', '--get', `alias.${sub}`], {
    encoding: 'utf8',
    timeout: 2000,
  });
  if (r.status !== 0) return false;
  return /(^|[\s!;&|])push(\s|$)/.test((r.stdout ?? '').trim());
}

/**
 * Force push on main/master. Tokenized per segment (not a regex on the whole line)
 * because `git -C /outro/repo push --force` and `git push origin +main` — a refspec
 * with `+` IS force, with no flag at all — escaped string detection.
 */
function checkForcePushMain(seg, cwd) {
  const tokens = tokenize(seg);
  const { i } = comandoReal(tokens);
  if (nomeDoComando(tokens[i]) !== 'git') return null;
  let j = i + 1;
  // git global options before the subcommand: -C <path>, -c k=v, --git-dir=...
  while (j < tokens.length) {
    if (tokens[j] === '-C' || tokens[j] === '-c') {
      j += 2;
      continue;
    }
    if (tokens[j].startsWith('--')) {
      j++;
      continue;
    }
    break;
  }
  const sub = tokens[j];
  if (!sub) return null;

  const rest = tokens.slice(j + 1);
  // Only the short boolean push flags form a cluster (`-fu`): `-o<valor>` glued
  // (`-ofoo`) contains `f` and was read as force — deny with the wrong reason here, and the
  // pr-gate (which delegated force to here) skipped the branch guard. Same class there.
  const flagForce = rest.some(
    (t) => /^--force(-with-lease)?(=.*)?$/.test(t) || /^-[vqnfdu46]*f[vqnfdu46]*$/.test(t),
  );
  // flag that consumes the next token (`-o ci.skip`, `--push-option x`, `--receive-pack p`):
  // the value fell into the remote slot and `git push -o ci.skip --force origin` standing on master
  // slipped through (2026-09-22). Same list in pr-gate.sh (COM_VALOR).
  const COM_VALOR = new Set(['-o', '--push-option', '--receive-pack', '--exec', '--repo']);
  const operandos = [];
  for (let k = 0; k < rest.length; k++) {
    if (COM_VALOR.has(rest[k])) {
      k++;
      continue;
    }
    if (!rest[k].startsWith('-')) operandos.push(rest[k]);
  }
  const refspecs = operandos.slice(1); // [0] = remote
  const refspecForce = refspecs.some((r) => r.startsWith('+'));
  if (!flagForce && !refspecForce) return null;
  // only resolves the alias when there is already a force mark — avoids a spawn on every `git status`
  // `send-pack` pushes without the word push (2026-09-22): same destination grammar + refs
  if (sub !== 'push' && sub !== 'send-pack' && !aliasEhPush(cwd, sub)) return null;

  // ALL the refspecs, not only the first: `git push --force origin feature master`
  // forces both, and looking only at [0] let master through.
  const alvos = refspecs
    .filter((r) => flagForce || r.startsWith('+'))
    .map((r) => {
      const semMais = r.replace(/^\+/, '');
      const dst = semMais.includes(':') ? semMais.split(':').pop() : semMais;
      // `refs/heads/master` == `master`; `HEAD`/`@` is the current branch. Without this,
      // `git push --force origin HEAD:refs/heads/master` slipped through BOTH hooks
      // (2026-09-22): pr-gate delegated force to here, and here it was not normalized.
      const nome = dst.replace(/^refs\/heads\//, '');
      return nome === 'HEAD' || nome === '@' ? branchDoCwd(cwd) : nome;
    });
  if (!alvos.length || alvos.every((b) => !b)) alvos.push(branchDoCwd(cwd));
  if (alvos.includes(BRANCH_INDETERMINADO)) {
    return {
      decision: 'deny',
      reason:
        'push --force sem refspec explicito com cwd desconhecido (shell do lean-ctx sem `cwd`): o branch real nao e verificavel. Use git push --force origin <branch>.',
    };
  }

  // `git push --force origin ?aster` with a file `master` in the dir: the shell expands the glob (lv7 T2 item 3)
  const glob = alvos.find((b) => /[*?[{]/.test(b));
  if (glob) {
    return {
      decision: 'deny',
      reason: `push --force com refspec glob/brace ('${glob}'): o shell expande contra os arquivos do diretorio e pode virar main/master. Use o nome literal do branch.`,
    };
  }
  const proibida = alvos.find((b) => /^(main|master)$/.test(b));
  if (proibida) {
    return {
      decision: 'deny',
      reason: `push --force em '${proibida}' bloqueado: reescreve historico compartilhado. Abra PR a partir de uma branch (git-workflow.md).`,
    };
  }
  return null;
}

function main() {
  if (process.env.AUC_HOOKS_OFF === '1') pass();

  let input;
  try {
    input = JSON.parse(readFileSync(0, 'utf8'));
  } catch {
    pass();
  }

  let tool = input.tool_name ?? '';
  let ti = input.tool_input;
  // `ctx_call` is the generic invoker of lean-ctx: `{name: "ctx_shell", arguments: {command}}` is the
  // same shell through another door (lv7 T1 H1). The server also accepts the flattened arguments
  // (`{name, command}`, re-review N1). A script in `code` (ctx_execute) is denied by pr-gate.
  if (tool === 'mcp__lean-ctx__ctx_call' && ti && typeof ti === 'object') {
    const { name, arguments: aninhados, ...achatados } = ti;
    const args = aninhados && typeof aninhados === 'object' ? aninhados : achatados;
    if (name === 'ctx_shell' || name === 'shell') {
      tool = `mcp__lean-ctx__${name}`;
      ti = args;
    }
  }
  const cwd = input.cwd ?? process.cwd();

  if (/^(Edit|Write|MultiEdit|NotebookEdit)$/.test(tool)) {
    const file = input.tool_input?.file_path ?? input.tool_input?.notebook_path ?? '';
    if (file && ENV_FILE.test(file) && !file.endsWith('.env.example')) {
      decide(
        'ask',
        `Edicao de ${file} (segredo de ambiente). Confirme antes: valor errado derruba ambiente ou vaza credencial.`,
      );
    }
    pass();
  }

  const lean = LEAN_SHELL.test(tool);
  if (tool !== 'Bash' && !lean) pass();
  const cmd = ti?.command ?? '';
  if (!cmd || typeof cmd !== 'string') pass();

  let dir = cwd;
  if (lean) {
    const tcwd = ti?.cwd;
    if (typeof tcwd === 'string' && tcwd.trim() && !/[$`*?[]/.test(tcwd)) {
      dir = resolve(cwd, tcwd.startsWith('~') ? HOME + tcwd.slice(1) : tcwd);
    } else {
      CWD_INCERTO = true;
    }
    const tenv = ti?.env;
    if (tenv && typeof tenv === 'object' && Object.hasOwn(tenv, 'HOME')) HOME_INCERTO = true;
  }

  const limpo = semHeredocLiteral(cmd);
  const env = checkEnvWrite(limpo);
  if (env) decide(env.decision, env.reason);
  for (const seg of segments(limpo)) {
    for (const r of [
      checkForcePushMain(seg, dir),
      checkRm(seg, dir),
      checkDelecaoAlternativa(seg, dir),
    ]) {
      if (r) decide(r.decision, r.reason);
    }
  }
  pass();
}

main();
