#!/usr/bin/env node
/**
 * PreToolUse (Bash | Edit | Write | MultiEdit | shell do MCP lean-ctx) — guardas de filesystem.
 *
 * Tres jobs (silencioso quando nada se aplica):
 *  1. delecao recursiva fora de ~/dev e /tmp -> deny (fail-closed em alvo indeterminavel)
 *  2. escrita em .env* (Bash ou tool de edicao) -> ask (confirmacao humana)
 *  3. git push --force em main/master -> deny com motivo explicito
 *
 * ESCOPO HONESTO do job 1: cobre `rm -r`, `find -delete`/`-exec rm`, `git clean -fd`,
 * `rsync --delete` e interpretador com codigo inline destrutivo (`node -e fs.rmSync`,
 * `python3 -c shutil.rmtree`, ...). NAO e sandbox: um binario proprio, um script ja
 * gravado em disco ou uma syscall via FFI passam. O guard reduz o acidente comum, nao
 * detem um agente decidido a apagar coisa.
 *
 * Complementa (nao substitui) pr-gate.sh: aquele cuida do gate lv7, push direto em
 * main/master e LEITURA de secrets via Bash. Aqui e ESCRITA + delecao.
 *
 * Contrato (docs oficiais, CC 2.1.234): exit 0 + JSON
 *   { hookSpecificOutput: { hookEventName: "PreToolUse",
 *                           permissionDecision: "allow"|"deny"|"ask",
 *                           permissionDecisionReason: string } }
 *
 * Shell do MCP lean-ctx (`mcp__lean-ctx__ctx_shell` / `mcp__lean-ctx__shell`, audit 2026-10-05
 * MC-01): mesma superficie do Bash, por fora das deny rules `Bash(...)`. `cwd` e `env` sao
 * parametros da tool; sem `cwd` o lean-ctx roda num dir persistido entre chamadas que o hook nao
 * ve, entao alvo relativo de delecao e force push sem refspec viram deny.
 *
 * Pausar: export AUC_HOOKS_OFF=1
 */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, isAbsolute, resolve } from 'node:path';

const HOME = homedir();
const ALLOWED_RM_ROOTS = [`${HOME}/dev`, '/tmp', '/private/tmp', '/var/folders'];
const ENV_FILE = /(^|[/\\])\.env(\.[A-Za-z0-9_-]+)?$/;

/** prefixos que apenas embrulham o comando real (`sudo rm`, `xargs rm`, `env FOO=1 rm`) */
const PREFIXOS = /^(sudo|doas|rtk|command|env|nice|time|timeout|nohup|stdbuf|xargs|builtin|exec)$/;

/**
 * Flags de prefixo que consomem o token seguinte como valor. Por prefixo, nao
 * lista unica: `env -i` NAO tem valor (e `-i` na lista comia o `rm` seguinte,
 * deixando `env -i rm -rf ~/x` passar).
 */
const FLAG_COM_VALOR = {
  xargs: /^-(I|n|P|s|L|E|d|a)$/,
  env: /^-(u|C|S)$/,
  timeout: /^-(s|k)$/,
  nice: /^-n$/,
  stdbuf: /^-(i|o|e)$/,
};

/** chamadas destrutivas em codigo inline de interpretador */
const DESTRUTIVO_INLINE =
  /(shutil\.rmtree|os\.removedirs|os\.rmdir|rmtree|rmSync|rmdirSync|unlinkSync|FileUtils\.rm_r|File\.delete|remove_tree)/;

const INTERPRETADOR = /^(node|deno|bun|python|python2|python3|perl|ruby|php|osascript)$/;

/**
 * Wrappers que rodam o resto como comando sem a forma `wrapper cmd...` (lv7 T2 item 4, T1 N1):
 * `rtk proxy|err|test|summary <cmd>`, `rtk run <args>` / `-c <str>` e `lean-ctx|lcx -c|raw <str>`
 * (viram `sh -c`), e os runners de pacote (`npx`, `pnpm exec`, `uv run`...). Sem desembrulhar,
 * `rtk proxy rm -rf ~/x` tinha `proxy` como comando e passava. Mesma tabela do pr-gate.sh.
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
/** shell do lean-ctx sem `cwd`: o dir real e o persistido pelo lean-ctx, invisivel aqui */
let CWD_INCERTO = false;
/** `env.HOME` da tool: o `~` do comando nao e o HOME deste processo */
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
 * Conteudo de `$( ... )` e de crases vira segmento proprio: `echo $(rm -rf ~/x)`
 * executa o rm igual, e olhar so o token 0 do segmento externo (`echo`) nao ve nada.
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
 * Quebra a linha em segmentos executaveis (;, &&, ||, |, & solo, newline) +
 * substituicoes. O `&` solo entrou porque `echo oi & rm -rf ~/x` deixava o rm
 * fora da posicao 0 do unico segmento e o guard nao via nada.
 */
/**
 * Corpo de heredoc com delimitador entre aspas (`<<'EOF'`) e texto literal, nao
 * comando: escrever um doc que CITA `rm -rf ~/x` nao pode disparar o guard.
 * Heredoc SEM aspas continua analisado — ali o shell expande de verdade.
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
  // split ciente de aspas: `python3 -c "import x; x.rmtree(...)"` tem `;` DENTRO
  // da string, e cortar ali separava o `-c` do codigo destrutivo.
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
  // `bash -c "rm -rf ~/x"`: o comando real e a string, nao o `bash`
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

/** tokeniza respeitando aspas simples/duplas */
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
  // subshell/grupo: `(rm -rf x)` e `{ rm -rf x; }` colavam o delimitador no nome
  // do comando (`"(rm"`), e o guard nunca reconhecia o `rm`.
  return desembrulha(
    out
      .map((t) => (/^[({[\]})]+$/.test(t) ? '' : t.replace(/^[({]+/, '').replace(/[)}]+$/, '')))
      .filter(Boolean),
  );
}

/** args de `rtk run` / `lean-ctx raw|-c` -> o programa que o shell roda (valor de -c ou posicionais juntados) */
function comoShC(resto) {
  let partes = [];
  let n = 0;
  while (n < resto.length && resto[n].startsWith('-')) {
    const a = resto[n];
    if (a === '--') {
      n++;
      break;
    }
    // depois do -c TUDO e comando, flag inclusive: `lean-ctx -c rm -rf ~/x` roda `rm -rf ~/x`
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
  // tudo por espaco, como o lean-ctx: `lean-ctx -c rm -rf ~/x` roda `rm -rf ~/x` (lv7 T2 E1). Flag no
  // COMECO e do wrapper: `lean-ctx -c --raw rm -rf ~/x` roda `rm -rf ~/x` (R1). Sem saber se o wrapper
  // re-quota os args, as duas leituras vão, uma por linha: `-c bash -c "rm -rf ~/x"` junta cru como
  // `bash -c rm -rf ~/x` e re-quotado como `bash -c 'rm -rf ~/x'`.
  // só FLAG PURA sai: com `-\S*` o token ` -x;rm -rf ~/x` contava como flag e o rm sumia (rodada 4)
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
 * Nome do comando sem as fugas classicas: `/bin/rm`, `\rm` (bypass de alias),
 * aspas (`"rm"`, tiradas pelo tokenizer) e caixa (`RM` — em APFS case-insensitive
 * `/bin/RM` e o mesmo binario que `/bin/rm`, verificado na maquina).
 */
function nomeDoComando(token) {
  return basename((token ?? '').replace(/^\\/, '')).toLowerCase();
}

/**
 * Anda pelos prefixos ate o comando real. Devolve o indice dele e se veio por
 * `xargs` — nesse caso o alvo chega pelo stdin e nao ha o que verificar.
 */
function comandoReal(tokens) {
  let i = 0;
  let viaXargs = false;
  const pulaAtribuicoes = () => {
    // `FOO=bar rm -rf ~/x` — atribuicao inline e sintaxe padrao, nao truque,
    // e sem isto o guard nem chegava a olhar o nome do comando.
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
 * Alvo de delecao dentro do escopo permitido? Devolve motivo de deny ou null.
 * `rotulo` entra na mensagem pro agente saber qual comando disparou.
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

    // padrao com glob: valida o diretorio-pai literal.
    // `cut <= 0` = glob na raiz (`/*`, `/tmp*`): sem esse guarda o slice devolvia
    // string vazia, `resolve('')` virava o cwd e `rm -rf /*` passava quando o
    // agente estava dentro de ~/dev. Raiz e sempre alvo proibido.
    const globAt = p.search(/[*?[]/);
    const cut = globAt === -1 ? -1 : p.lastIndexOf('/', globAt);
    const probe = globAt === -1 ? p : cut <= 0 ? '/' : p.slice(0, cut);
    if (!ALLOWED_RM_ROOTS.some((root) => isUnder(probe, root))) {
      return {
        decision: 'deny',
        reason: `${rotulo} fora do escopo permitido (${raw}). Permitido apenas dentro de ~/dev e /tmp — reversivel, versionado ou descartavel.`,
      };
    }
    // apagar a propria raiz permitida e desproporcional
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
 * Delecao recursiva que nao se chama `rm`. Verificado na maquina: sem isto,
 * `find ~/Documents -delete`, `git clean -fdx ~/Documents`, `rsync -a --delete` e
 * `node -e "fs.rmSync(...,{recursive:true})"` passavam com o guard achando que
 * estava protegendo o disco.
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
    // operandos do find antes do primeiro predicado = raizes da busca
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
    // sem o `(\s|$)` no fim, `dd if=/dev/zero of=.env bs=1024` escapava so por ter
    // flag depois do alvo.
    /\b(cp|mv|install|truncate|dd)\b[^|;&]*[\s=]['"]?[^\s'"|;&]*\.env(\.[A-Za-z0-9_-]+)?(\s|$)/.test(masked) ||
    /\b(vercel env (add|rm|remove)|neonctl.*--env)\b/.test(masked);
  if (!writesEnv) return null;
  return {
    decision: 'ask',
    reason:
      'Escrita em .env* (segredo de ambiente). Confirme: um valor errado aqui derruba ambiente ou vaza credencial.',
  };
}

/** branch atual — `git symbolic-ref` porque em worktree o `.git` e arquivo, nao diretorio */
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
/** branch atual, ou marcador quando o cwd real do comando e desconhecido */
function branchDoCwd(cwd) {
  return CWD_INCERTO ? BRANCH_INDETERMINADO : branchAtual(cwd);
}

/** alias do git aponta pra push? (`git config alias.p push` + `git p --force`) */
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
 * Force push em main/master. Tokenizado por segmento (nao regex na linha toda)
 * porque `git -C /outro/repo push --force` e `git push origin +main` — refspec
 * com `+` E force, sem flag nenhuma — escapavam da deteccao por string.
 */
function checkForcePushMain(seg, cwd) {
  const tokens = tokenize(seg);
  const { i } = comandoReal(tokens);
  if (nomeDoComando(tokens[i]) !== 'git') return null;
  let j = i + 1;
  // opcoes globais do git antes do subcomando: -C <path>, -c k=v, --git-dir=...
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
  // So as flags curtas booleanas do push formam cluster (`-fu`): `-o<valor>` colado
  // (`-ofoo`) contem `f` e era lido como force — deny com motivo errado aqui, e o
  // pr-gate (que delegava force pra ca) pulava o branch guard. Mesma classe la.
  const flagForce = rest.some(
    (t) => /^--force(-with-lease)?(=.*)?$/.test(t) || /^-[vqnfdu46]*f[vqnfdu46]*$/.test(t),
  );
  // flag que consome o token seguinte (`-o ci.skip`, `--push-option x`, `--receive-pack p`):
  // o valor caia na vaga do remote e `git push -o ci.skip --force origin` parado em master
  // passava (2026-09-22). Mesma lista em pr-gate.sh (COM_VALOR).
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
  // so resolve alias quando ja ha marca de force — evita spawn em todo `git status`
  // `send-pack` empurra sem a palavra push (2026-09-22): mesma gramatica de destino + refs
  if (sub !== 'push' && sub !== 'send-pack' && !aliasEhPush(cwd, sub)) return null;

  // TODOS os refspecs, nao so o primeiro: `git push --force origin feature master`
  // forca as duas, e olhar so [0] deixava o master passar.
  const alvos = refspecs
    .filter((r) => flagForce || r.startsWith('+'))
    .map((r) => {
      const semMais = r.replace(/^\+/, '');
      const dst = semMais.includes(':') ? semMais.split(':').pop() : semMais;
      // `refs/heads/master` == `master`; `HEAD`/`@` e o branch atual. Sem isto,
      // `git push --force origin HEAD:refs/heads/master` passava pelos DOIS hooks
      // (2026-09-22): o pr-gate delegava force pra ca, e ca nao normalizava.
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

  // `git push --force origin ?aster` com um arquivo `master` no dir: o shell expande o glob (lv7 T2 item 3)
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
  // `ctx_call` e o invocador generico do lean-ctx: `{name: "ctx_shell", arguments: {command}}` e o
  // mesmo shell por outra porta (lv7 T1 H1). O servidor tambem aceita os argumentos achatados
  // (`{name, command}`, re-review N1). Script em `code` (ctx_execute) o pr-gate nega.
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
