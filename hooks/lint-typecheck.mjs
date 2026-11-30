#!/usr/bin/env node
/**
 * Gate local de lint + typecheck, em dois eventos (audit 2026-10-05 HS-06/CB-09):
 *
 *  - PostToolUse (Edit|Write|MultiEdit), sem flag: ESLint SO no arquivo editado. Arquivo .ts/.tsx de
 *    projeto com typecheck entra numa fila por sessao — o tsc nao roda aqui.
 *  - Stop (`lint-typecheck.mjs --stop`): uma vez por turno, consome a fila e roda `tsc --noEmit
 *    --incremental` uma vez por projeto, com diagnostico filtrado pros arquivos editados no turno.
 *
 * Por que: o tsc no PostToolUse estourava o budget de ~5-10s na maioria das edicoes (~8s por Edit, 73%
 * sem diagnostico nenhum) e, morto pelo timeout, nem gravava o tsbuildinfo — o cache incremental nunca
 * esquentava. No Stop ele tem budget pra terminar e o cache passa a valer.
 *
 * Contrato (docs oficiais):
 *  - stdin: JSON { session_id, tool_name, tool_input, cwd, stop_hook_active, ... }
 *  - PostToolUse: exit 0 silencioso = nada a corrigir; exit 2 + stderr = feedback pro agente
 *  - Stop: exit 0 silencioso = pode encerrar; JSON { decision: "block", reason } = o agente corrige
 *    antes de encerrar. Com `stop_hook_active` (ja esta continuando por causa de um Stop hook) nao
 *    bloqueia de novo: avisa o usuario via `systemMessage` — sem loop infinito.
 *
 * Regras de custo (anti-ruido, anti-lentidao):
 *  - so roda em projeto Node com os scripts declarados no package.json + node_modules presente
 *  - eslint via --format=json (o ESLint 9 tirou unix/compact do core; json segue no core do 8 ao 10).
 *    eslint que sai != 0 sem diagnostico parseavel vira nota visivel, nunca silencio
 *  - estouro do lint e silencioso: "pulado" sem erro nenhum era ruido em quase toda edicao (CB-09)
 *  - erro de tipo so em arquivo NAO editado no turno (pre-existente) e silencioso
 *  - tsc que nao checou os arquivos do turno avisa no Stop (systemMessage, nao bloqueia), nunca fica
 *    em silencio: exit != 0 sem nenhum `error TSnnnn` (crash, modulo faltando, OOM, saida vazia) ou
 *    com erro que faz o tsc pular o semantico: global/de config (sem local ou no tsconfig: TS2688,
 *    TS18003, TS5102) ou de sintaxe em arquivo fora do turno (TS1185 de merge mal resolvido). Sem
 *    diagnostico nenhum, a causa e o exit code, o sinal ou o errno
 *  - tsconfig "solution" (`"files": []` + `references`, template do Vite): `tsc -p` nele sai 0 sem checar
 *    nada, entao cada arquivo vai pro primeiro projeto que o inclui entre os que o `tsc -b` alcanca
 *    (refs transitivas, solution aninhada inclusive; `tsc --showConfig`)
 *  - TS6305 (import de projeto referenciado sem build) no arquivo do turno avisa, nao bloqueia: nao se
 *    conserta com Edit, e com `tsc -b`
 *  - tsbuildinfo, fila e lock em <tmpdir>/auc-hooks-<uid> (0700, nao suja o repo); lock por
 *    projeto. Dir inutilizavel (de outro usuario, symlink) desliga so fila/lock/tsc: o lint roda sem lock
 *    e o .ts que nao entrou na fila vira nota no PostToolUse — o Stop nao ve a edicao, so ele sabe dela
 *
 * Nada da fila se perde (lv7 T1 2026-10-05): projeto que o Stop nao conseguiu checar (lock de outra
 * sessao, budget gasto em outro projeto, tsc frio acima do budget) volta pra fila e e checado no
 * proximo Stop. Stop morto no meio (Esc, kill) deixa a fila tomada pra tras e o proximo Stop da sessao
 * a adota. tsc frio acima do budget nao recomeca do zero a cada turno: sai um tsc em background
 * sem timeout que termina e grava o tsbuildinfo, e o usuario e avisado uma vez. Projeto que so roda
 * sem --incremental (TS5xxx que cita a flag) nao tem cache pra aquecer: acima do budget ele sai do Stop
 * por 30 min, com um aviso, em vez de estourar o budget todo turno.
 *
 * Ordem de deploy: o bloco Stop (`--stop`, timeout 90) tem que estar no settings.json ANTES deste
 * arquivo chegar no checkout (o ~/.claude/hooks e symlink). Sem ele a fila enche e o tsc nao roda.
 * A versao anterior do hook recebe o Stop sem tool_name e sai 0, entao ligar antes e seguro.
 *
 * Sandbox (lv7 T2): hook roda FORA do sandbox do Bash, e node_modules/.bin/eslint,
 * node_modules/.bin/tsc e eslint.config.* sao codigo que o agente escreve. Sem isso, um shim plantado
 * leria .env/~/.ssh/Keychain com o acesso total do hook e devolveria o segredo como "diagnostico"
 * (stderr do lint e reason do Stop chegam ao agente). Entao todo eslint/tsc roda em `sandbox-exec`:
 *  - perfil deny-default (base do @anthropic-ai/sandbox-runtime 0.0.78, o mesmo motor do sandbox do
 *    Bash do CC), sem rede nenhuma e sem os servicos mach do Keychain (mais estrito que o srt);
 *  - leitura negada nos Read(...) de permissions.deny + sandbox.filesystem.denyRead de todas as fontes
 *    que o CC mescla (usuario, local, managed; do projeto — package.json mais proximo e CLAUDE_PROJECT_DIR —
 *    so deny), allowRead reabrindo por cima (mesma precedencia do CC) e um piso fixo (DENY_PISO) por
 *    ultimo, que nenhum allowRead reabre;
 *  - escrita so dentro de <cache>/sbx-<hash da raiz> (TMPDIR deles + tsbuildinfo), nunca o proprio dir:
 *    o shim nao planta .git/hooks, .claude/settings*.json nem rc de shell pra rodar depois fora do
 *    sandbox, nem troca o sbx por symlink;
 *  - env so com ENV_PASSA: GH_TOKEN e afins do processo do CC nao descem pro filho;
 *  - timeout mata com SIGKILL o grupo inteiro; o warm tem vigia com teto de parede (WARM_MAX_MS).
 * Falha sem diagnostico (sinal, config, deny) vira aviso "nao rodou" — nunca silencio. Sem sandbox-exec
 * (nao-macOS) o hook nao roda nada e avisa 1x por sessao no Stop: gate sem sandbox nao existe.
 * Limites conhecidos (os mesmos do sandbox do Bash): deny e por caminho, entao hardlink pra segredo
 * criado FORA do sandbox fura (dentro dele `ln` de arquivo negado e negado); e processo que sai do
 * grupo (setsid) sobrevive ao kill, mas segue preso no mesmo perfil — sem rede, leitura sob deny,
 * escrita so no sbx —, nada alem do que o Bash sandboxed do agente ja sobe em background.
 *
 * Pausar: export AUC_HOOKS_OFF=1  (ou remover os blocos PostToolUse/Stop do settings.json)
 */

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir, userInfo } from 'node:os';
import { basename, dirname, isAbsolute, join, normalize, relative, resolve, sep } from 'node:path';

const LINT_BUDGET_MS = 5_000;
// override so pra teste (a suite nao espera 60s pra exercitar o estouro)
const STOP_BUDGET_MS = Number(process.env.AUC_TSC_BUDGET_MS) || 60_000;
const LOCK_WAIT_MS = 10_000;
const SHOWCONFIG_MS = 5_000; // `tsc --showConfig` de uma ref de solution: nao checa tipo, ~0,3s no sandbox
const LOCK_MAX_MS = 30 * 60 * 1000; // dono vivo ha mais que isso: pid reciclado ou tsc travado
const LOCK_VAZIO_MS = 2_000; // lock vazio = criado (wx) e o pid ainda nao foi escrito
const LENTO_MS = 30 * 60 * 1000;
const FILA_STALE_MS = 24 * 60 * 60 * 1000;
// eslint --format=json traz o source do arquivo com problema: o default de 1MB do spawnSync
// estoura (ENOBUFS) em arquivo grande e o lint some como "pulado"
const MAX_BUFFER = 64 * 1024 * 1024;
const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs)$/;
const TS_EXT = /\.(ts|tsx)$/;
const SKIP_DIR = /(^|[\\/])(node_modules|\.next|\.turbo|dist|build|coverage|out|\.git)([\\/]|$)/;

const t0 = Date.now();
// uid no nome: em /tmp compartilhado (Linux) o dir de outro usuario nao derruba o deste
const cacheDir = join(tmpdir(), `auc-hooks-${process.getuid?.() ?? 'u'}`);

function readInput() {
  try {
    return JSON.parse(readFileSync(0, 'utf8'));
  } catch {
    return null;
  }
}

function targetFile(input) {
  const ti = input.tool_input ?? {};
  return ti.file_path ?? ti.notebook_path ?? ti.path ?? null;
}

function findProjectRoot(startDir) {
  const stop = resolve(homedir());
  let dir = resolve(startDir);
  // `stop + sep`: sem o separador, /Users/foo casava /Users/foobar (e a fila valida raiz por aqui)
  while (dir.startsWith(stop + sep)) {
    if (existsSync(join(dir, 'package.json'))) return dir;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function readScripts(root) {
  try {
    return JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).scripts ?? {};
  } catch {
    return {};
  }
}

// ---------------------------------------------------------------- sandbox

const SANDBOX_EXEC = '/usr/bin/sandbox-exec';
const MANAGED_SETTINGS = '/Library/Application Support/ClaudeCode/managed-settings.json';
const ENV_PASSA = ['PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'TZ'];
// teto de parede do tsc de warm (sobrevive ao hook, sem timeout de spawnSync); env so pode encurtar (teste)
const WARM_MAX_PADRAO_MS = 10 * 60 * 1000;
const WARM_MAX_MS = Math.min(Number(process.env.AUC_WARM_MAX_MS) || WARM_MAX_PADRAO_MS, WARM_MAX_PADRAO_MS);

// Piso (sintaxe de regra Read(...) do CC): vale com settings ilegivel, e vai DEPOIS do allowRead no
// perfil — nenhum re-allow reabre. Segredo que mora em arquivo conhecido desta maquina (lv7 T2).
const DENY_PISO = [
  '//**/.env*',
  '//**/*.env',
  '//**/.dev.vars',
  '**/*.pem',
  '**/*.key',
  '**/*.p12',
  '**/*.pfx',
  '**/id_rsa*',
  '**/id_ed25519*',
  '**/id_ecdsa*',
  '**/id_dsa*',
  '**/.credentials*',
  '**/.git/config', // token na URL do remote
  '**/.npmrc', // _authToken de registry privado (projeto e ~)
  '**/.yarnrc.yml',
  '**/.pypirc',
  '~/.ssh/**',
  '~/.aws/**',
  '~/.gnupg/**',
  '~/.kube/**',
  '~/.docker/**',
  '~/.config/gh/**',
  '~/.config/neonctl/**',
  '~/.config/gcloud/**',
  '~/.config/vercel/**',
  '~/.fly/**',
  '~/.netrc',
  '~/.pgpass',
  '~/.git-credentials',
  '~/.claude.json', // env de MCP server
  '~/.codex/auth.json',
  '~/.cargo/credentials*',
  '~/.config/op/**',
  '~/.azure/**',
  '~/Library/Preferences/pnpm/rc',
  '~/.zsh_history',
  '~/.zsh_sessions/**',
  '~/.bash_history',
  '~/Library/Keychains/**',
  '~/Library/Application Support/com.vercel.cli/**',
  '~/Library/Application Support/Bitwarden CLI/**',
];

// Base deny-default derivada do generateSandboxProfile de @anthropic-ai/sandbox-runtime 0.0.78
// (Copyright Anthropic PBC, Apache License 2.0 — https://www.apache.org/licenses/LICENSE-2.0).
// Diferencas propositais, todas mais estritas:
//  - sem com.apple.SecurityServer / com.apple.securityd.xpc: Keychain via IPC (o deny de
//    ~/Library/Keychains so barra o arquivo) — `security find-generic-password` nao chega no securityd;
//  - `(deny process-info*)` como ULTIMA regra do perfil (ver perfil()): so com o allow do srt, sysctl
//    KERN_PROCARGS2 le o env de outro processo do usuario — o do hook e o do CC (GH_TOKEN etc.). O deny
//    no fim fecha isso e mantem o processo vivo; deny SEM o allow antes mata node/python com SIGTRAP.
//    Medido no macOS 26 com node, eslint e tsc reais;
//  - sem servicos de UI (audio, fontes, launchservices).
// Sem regra de rede: deny default = nem TCP, nem DNS, nem unix socket.
const PERFIL_BASE = `(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow mach-priv-task-port (target same-sandbox))
(allow user-preference-read)
(allow mach-lookup
  (global-name "com.apple.logd")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.bsd.dirhelper"))
(allow ipc-posix-shm)
(allow ipc-posix-sem)
(allow iokit-get-properties)
(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))
(allow sysctl-read
  (sysctl-name "hw.activecpu") (sysctl-name "hw.busfrequency_compat") (sysctl-name "hw.byteorder")
  (sysctl-name "hw.cacheconfig") (sysctl-name "hw.cachelinesize_compat") (sysctl-name "hw.cpufamily")
  (sysctl-name "hw.cpufrequency") (sysctl-name "hw.cpufrequency_compat") (sysctl-name "hw.cputype")
  (sysctl-name "hw.l1dcachesize_compat") (sysctl-name "hw.l1icachesize_compat")
  (sysctl-name "hw.l2cachesize_compat") (sysctl-name "hw.l3cachesize_compat") (sysctl-name "hw.logicalcpu")
  (sysctl-name "hw.logicalcpu_max") (sysctl-name "hw.machine") (sysctl-name "hw.memsize") (sysctl-name "hw.ncpu")
  (sysctl-name "hw.nperflevels") (sysctl-name "hw.packages") (sysctl-name "hw.pagesize_compat")
  (sysctl-name "hw.pagesize") (sysctl-name "hw.physicalcpu") (sysctl-name "hw.physicalcpu_max")
  (sysctl-name "hw.tbfrequency_compat") (sysctl-name "hw.vectorunit") (sysctl-name "kern.argmax")
  (sysctl-name "kern.bootargs") (sysctl-name "kern.hostname") (sysctl-name "kern.maxfiles")
  (sysctl-name "kern.maxfilesperproc") (sysctl-name "kern.maxproc") (sysctl-name "kern.ngroups")
  (sysctl-name "kern.osproductversion") (sysctl-name "kern.osrelease") (sysctl-name "kern.ostype")
  (sysctl-name "kern.osvariant_status") (sysctl-name "kern.osversion") (sysctl-name "kern.secure_kernel")
  (sysctl-name "kern.tcsm_available") (sysctl-name "kern.tcsm_enable") (sysctl-name "kern.usrstack64")
  (sysctl-name "kern.version") (sysctl-name "kern.willshutdown") (sysctl-name "machdep.cpu.brand_string")
  (sysctl-name "machdep.ptrauth_enabled") (sysctl-name "security.mac.lockdown_mode_state")
  (sysctl-name "sysctl.proc_cputype") (sysctl-name "vm.loadavg")
  (sysctl-name-prefix "hw.optional.arm") (sysctl-name-prefix "hw.optional.armv8_")
  (sysctl-name-prefix "hw.perflevel") (sysctl-name-prefix "kern.proc.all") (sysctl-name-prefix "kern.proc.pgrp.")
  (sysctl-name-prefix "kern.proc.pid.") (sysctl-name-prefix "machdep.cpu.") (sysctl-name-prefix "net.routetable."))
(allow sysctl-write (sysctl-name "kern.tcsm_enable"))
(allow file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom")
  (literal "/dev/dtracehelper") (literal "/dev/tty"))`;

/** Seatbelt compara o caminho REAL: /tmp e /var sao firmlinks pra /private/... */
function canonico(p) {
  try {
    return realpathSync.native(p);
  } catch {
    return p.replace(/^\/(tmp|var|etc)(?=\/|$)/, '/private/$1');
  }
}

/** glob -> regex SBPL. `(/.*)?$` no fim: padrao que casa um dir cobre o conteudo (gitignore, como no CC) */
function globParaRegex(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*' && glob[i + 1] === '*') {
      const barra = glob[i + 2] === '/';
      re += barra ? '(.*/)?' : '.*';
      i += barra ? 2 : 1;
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^$(){}|[\]\\]/g, '\\$&');
  }
  return `^${re}(/.*)?$`;
}

/**
 * Prefixo -> caminho(s) absoluto(s). Regra Read(...) de permissions: `//` absoluto, `/` relativo ao
 * settings (deny cobre tambem a raiz do projeto: a doc do CC ja disse as duas coisas). sandbox.filesystem:
 * `/` absoluto. `~/` vale pro $HOME e pro home real da conta (HOME trocado nao abre o piso). Sem prefixo
 * e relativo ao projeto no CC: deny vira "em qualquer lugar" (mais estrito); allow fica no dir do settings.
 */
function absolutos(glob, { configDir, raizes, casas, permissao = false, deny = false }) {
  if (glob.startsWith('//')) return [glob.slice(1)];
  if (glob.startsWith('~/')) return casas.map((casa) => join(casa, glob.slice(2)));
  if (glob.startsWith('/')) {
    if (!permissao) return [glob];
    return deny ? [join(configDir, glob), ...raizes.map((r) => join(r, glob))] : [join(configDir, glob)];
  }
  const rel = glob.replace(/^\.\//, '');
  return deny ? [`/**/${rel.replace(/^\*\*\//, '')}`] : [join(configDir, rel)];
}

function filtroSbpl(abs) {
  const limpo = abs.replace(/(.)\/+$/, '$1'); // `secrets/` = o dir
  const dirInteiro = /^([^*?]+)\/\*\*$/.exec(limpo);
  if (dirInteiro) return `(subpath ${JSON.stringify(canonico(dirInteiro[1]))})`;
  if (!/[*?]/.test(limpo)) return `(subpath ${JSON.stringify(canonico(limpo))})`;
  // prefixo literal ate o 1o curinga tambem vira caminho real: //tmp/x/*.txt casa /private/tmp/x/a.txt
  const corte = limpo.lastIndexOf('/', limpo.search(/[*?]/));
  const real = corte > 0 ? canonico(limpo.slice(0, corte)) + limpo.slice(corte) : limpo;
  return `(regex ${JSON.stringify(globParaRegex(real))})`;
}

/** .claude/ e tsconfig do projeto sao gravaveis pelo agente: FIFO ali travaria o hook no open/read ate o
 *  timeout do CC (lv7 T2). O_NONBLOCK no open + so arquivo regular de ate 1MB; o resto vale '' */
function lerTexto(p) {
  let fd;
  try {
    fd = openSync(p, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK);
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 1024 * 1024) return '';
    return readFileSync(fd, 'utf8');
  } catch {
    return '';
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** settings ilegivel vale {} (o piso continua) */
function lerJson(p) {
  try {
    return JSON.parse(lerTexto(p)) ?? {};
  } catch {
    return {};
  }
}

/**
 * Read denies das mesmas fontes que o CC mescla pro sandbox do Bash: usuario (settings + local), managed
 * e projeto. Projeto e gravavel pelo agente: dele so entra deny (deny so restringe). allowRead so das
 * fontes confiaveis. Piso a parte, pra ir por ultimo.
 */
function regrasDeLeitura(root) {
  const dirEnv = process.env.CLAUDE_CONFIG_DIR;
  const configDir = dirEnv && isAbsolute(dirEnv) ? dirEnv : join(homedir(), '.claude');
  let casaReal = null;
  try {
    casaReal = userInfo().homedir;
  } catch {}
  // projeto = o do package.json mais proximo e o aberto no CC (monorepo: o .claude/ fica na raiz do repo)
  const dirProjeto = process.env.CLAUDE_PROJECT_DIR;
  const raizes = [...new Set([root, dirProjeto && isAbsolute(dirProjeto) ? dirProjeto : null].filter(Boolean))];
  const ctx = { configDir, raizes, casas: [...new Set([homedir(), casaReal].filter(Boolean))] };
  const textos = (lista) => (Array.isArray(lista) ? lista.filter((x) => typeof x === 'string' && x) : []);
  const confiaveis = [join(configDir, 'settings.json'), join(configDir, 'settings.local.json'), MANAGED_SETTINGS].map(lerJson);
  const doProjeto = raizes.flatMap((r) => ['settings.json', 'settings.local.json'].map((f) => lerJson(join(r, '.claude', f))));
  const deny = [];
  for (const s of [...confiaveis, ...doProjeto]) {
    for (const regra of textos(s.permissions?.deny)) {
      const m = /^Read\((.+)\)$/.exec(regra);
      if (m) deny.push(...absolutos(m[1], { ...ctx, permissao: true, deny: true }));
    }
    for (const g of textos(s.sandbox?.filesystem?.denyRead)) deny.push(...absolutos(g, { ...ctx, deny: true }));
  }
  const allow = confiaveis.flatMap((s) => textos(s.sandbox?.filesystem?.allowRead).flatMap((g) => absolutos(g, ctx)));
  const piso = DENY_PISO.flatMap((g) => absolutos(g, { ...ctx, permissao: true, deny: true }));
  return { deny, allow, piso };
}

/** perfil completo: base + leitura (allow geral, deny, re-allow, piso) + escrita so no sbx */
function perfil(sbx, root) {
  const { deny, allow, piso } = regrasDeLeitura(root);
  const leitura = (acao, globs) => (globs.length ? [`(${acao} file-read* ${[...new Set(globs.map(filtroSbpl))].join(' ')})`] : []);
  return [
    PERFIL_BASE,
    '(allow file-read*)',
    ...leitura('deny', deny),
    ...leitura('allow', allow), // allowRead reabre o deny do settings (mesma precedencia do CC)...
    ...leitura('deny', piso), // ...mas nunca o piso: vem depois (last match wins)
    // stat de diretorio (nao readdir) pro realpath atravessar regiao negada, como no srt
    '(allow file-read-metadata (vnode-type DIRECTORY))',
    `(allow file-write* (literal "/dev/null")${sbx ? ` (subpath ${JSON.stringify(sbx)})` : ''})`,
    // o proprio sbx nao: apagado e recriado como symlink, viraria escrita fora dele (ver sbxDe)
    ...(sbx ? [`(deny file-write* (literal ${JSON.stringify(sbx)}))`] : []),
    '(deny process-info*)', // ultima de proposito: ver PERFIL_BASE
  ].join('\n');
}

/** comando + env do filho: eslint/tsc do projeto nunca rodam com o acesso nem com o env do hook */
function emSandbox(bin, args, sbx, root) {
  const env = {};
  for (const k of ENV_PASSA) if (process.env[k]) env[k] = process.env[k];
  if (sbx) env.TMPDIR = `${sbx}/`;
  return { cmd: SANDBOX_EXEC, argv: ['-p', perfil(sbx, root), bin, ...args], env };
}

// Unico lugar gravavel do filho: <cache>/sbx-<hash da raiz>, como caminho real (o perfil compara real).
// O perfil leva o caminho ESPERADO, nunca o realpath do sbx: trocado por symlink entre o lstat e o
// realpath (lv7 T2), o perfil daria escrita no alvo. Seatbelt resolve o symlink na hora da escrita,
// entao um symlink posto depois do check so leva a EPERM.
function sbxDe(root) {
  const nome = `sbx-${hashDe(root)}`;
  const dir = join(cacheDir, nome);
  try {
    mkdirSync(dir, { mode: 0o700 });
  } catch (err) {
    if (err.code !== 'EEXIST') return null;
  }
  try {
    const st = lstatSync(dir);
    if (!st.isDirectory() || st.isSymbolicLink()) return null;
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return null;
    return join(realpathSync.native(cacheDir), nome);
  } catch {
    return null;
  }
}

function mataGrupo(pid) {
  if (!(pid > 1)) return; // kill(-0) mataria o grupo do proprio hook
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {}
}

function run(bin, args, cwd, timeout, sbx) {
  const { cmd, argv, env } = emSandbox(bin, args, sbx, cwd);
  // SIGKILL: shim que ignora SIGTERM prendia o hook ate o timeout do CC (lv7 T2). Grupo proprio
  // (detached) pra matar no fim os netos que ficaram (`sleep &`): o timeout so atinge o filho direto.
  const r = spawnSync(cmd, argv, {
    cwd,
    env,
    timeout,
    killSignal: 'SIGKILL',
    detached: true,
    maxBuffer: MAX_BUFFER,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  mataGrupo(r.pid);
  if (r.error?.code === 'ETIMEDOUT') return { ok: false, timedOut: true, out: '' };
  if (r.status === 0 && !r.error) return { ok: true, out: r.stdout ?? '' }; // --showConfig le o stdout
  // ENOBUFS (saida > MAX_BUFFER) tambem chega com o killSignal, mas nao e timeout: o que veio e diagnostico
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`.trim();
  // causa quando a saida nao diz nada: errno do spawn, sinal (SIGKILL do OOM killer, shim que se mata)
  // ou o exit code. A parte do out: so aviso do Node no stderr tambem nao diz nada
  const falha = r.error?.code ?? (r.signal ? `morto por ${r.signal}` : `exit ${r.status}`);
  return { ok: false, out, falha };
}

/**
 * Saida do eslint --format=json (stdout+stderr do run) -> { diag, motivo }.
 * O JSON e uma linha so (console.log): achado linha a linha pra sobreviver a warning do Node/plugin
 * no stderr. diag sai no formato do antigo unix (file:line:col: msg [Error|Warning/rule]), erro antes
 * de warning pro corte em 15 nao esconder erro. motivo = 1a linha util do resto (causa de um crash);
 * sem nenhuma, a falha do run (exit code, sinal, errno).
 */
function eslintSaida(out, falha = 'sem saida') {
  let results = null;
  let jsonInvalido = false;
  const resto = [];
  for (const l of out.split('\n')) {
    const s = l.trim();
    if (/^(\[\s*[{\]]|\{")/.test(s)) {
      // so o array de resultados do eslint (itens com filePath) conta; outro JSON nao vira "causa"
      try {
        const v = JSON.parse(s);
        const ok = Array.isArray(v) && v.every((res) => typeof res?.filePath === 'string');
        if (ok && !results?.length) results = v;
      } catch {
        jsonInvalido = true;
      }
      continue;
    }
    // banner de crash ("Oops! Something went wrong!", "ESLint: 9.x") e warning do Node nao dizem a causa
    if (s && !/^(Oops! Something went wrong|ESLint: \d|\(node:\d+\)|\(Use `node )/.test(s)) resto.push(s);
  }
  const diag = (results ?? [])
    .flatMap((res) => (Array.isArray(res.messages) ? res.messages : []).map((m) => ({ ...m, filePath: res.filePath })))
    .filter((m) => typeof m.message === 'string')
    .sort((a, b) => (b.severity === 2) - (a.severity === 2))
    .map((m) => {
      const msg = String(m.message).replace(/\s*\n\s*/g, ' ');
      const tipo = `${m.severity === 2 ? 'Error' : 'Warning'}${m.ruleId ? `/${m.ruleId}` : ''}`;
      return `${m.filePath}:${m.line ?? 0}:${m.column ?? 0}: ${msg} [${tipo}]`;
    });
  return { diag, motivo: (resto[0] ?? (jsonInvalido ? 'saida json invalida' : falha)).slice(0, 160) };
}

/**
 * tsc que sai != 0 sem nenhum `error TSnnnn` nao chegou a checar (crash, modulo faltando, OOM).
 * Motivo = a linha do erro (`Error: Cannot find module`, `FATAL ERROR: ... heap out of memory`); sem
 * ela (throw de string/objeto, rejection), a 1a linha fora da moldura do throw do Node — `arquivo:linha`
 * e o trecho de codigo acima do `^` — e fora do aviso do Node (`(node:N) ...`, `(Use \`node ...`).
 * Sem nenhuma, a falha do run (exit code, sinal, errno).
 */
function tscMotivo(out, falha = 'sem saida') {
  const linhas = out.split('\n').map((l) => l.trim()).filter(Boolean);
  const erro = linhas.find((l) => /^(FATAL ERROR|\w*Error)\b/.test(l));
  const circunflexo = (l) => /^\^+$/.test(l ?? '');
  const util = linhas.find(
    (l, i) =>
      !circunflexo(l) && !circunflexo(linhas[i + 1]) && !circunflexo(linhas[i + 2]) && !/^\((node:\d+\)|Use `node )/.test(l),
  );
  return (erro ?? util ?? falha).slice(0, 160);
}

/** fila e lock decidem qual binario roda: o dir tem que ser NOSSO e fechado (em Linux o /tmp e de todos).
 *  null = pronto; senao o motivo, que vai pra nota do PostToolUse */
function cacheInutilizavel() {
  try {
    mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    const st = lstatSync(cacheDir);
    if (st.isSymbolicLink()) return 'symlink';
    if (!st.isDirectory()) return 'nao e diretorio';
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return `dono uid ${st.uid}`;
    if ((st.mode & 0o077) !== 0) chmodSync(cacheDir, 0o700); // dir criado por versao antiga (0755)
    return null;
  } catch (err) {
    return String(err.code ?? err.message);
  }
}

const dorme = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(ms, 0));

function vivo(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}

/** dono do lock: { pid, warm } ou null se o lock nao existe / ja morreu */
function donoDoLock(path) {
  try {
    const conteudo = readFileSync(path, 'utf8').trim();
    // vazio e recente: outro hook acabou de criar (wx) e vai escrever o pid. Roubar aqui = dois tsc.
    if (!conteudo) return Date.now() - statSync(path).mtimeMs < LOCK_VAZIO_MS ? { pid: 0, warm: false } : null;
    const [a, b] = conteudo.split(' ');
    const warm = a === 'warm';
    const pid = Number(warm ? b : a);
    if (!pid || !vivo(pid) || Date.now() - statSync(path).mtimeMs > LOCK_MAX_MS) return null;
    return { pid, warm };
  } catch {
    return null;
  }
}

/** lock atomico (O_EXCL): check-then-write deixava dois hooks rodarem juntos. Dono morto = roubavel. */
function acquireLock(path) {
  for (let tentativa = 0; tentativa < 2; tentativa++) {
    try {
      writeFileSync(path, String(process.pid), { flag: 'wx' });
      return true;
    } catch (err) {
      if (err.code !== 'EEXIST') return true; // lock e otimizacao, nao correcao: falha de FS => segue
      if (donoDoLock(path)) return false;
      try {
        unlinkSync(path);
      } catch {}
    }
  }
  return false;
}

function releaseLock(path) {
  try {
    unlinkSync(path);
  } catch {}
}

const hashDe = (texto) => createHash('sha1').update(texto).digest('hex').slice(0, 12);
const filaDa = (input) => join(cacheDir, `fila-${hashDe(String(input.session_id ?? 'sem-sessao'))}.jsonl`);

/** projeto com typecheck declarado + tsc instalado + tsconfig: a mesma regra do tsc antigo */
function tsconfigDe(root) {
  if (!readScripts(root).typecheck) return null;
  if (!existsSync(join(root, 'node_modules', '.bin', 'tsc'))) return null;
  return ['tsconfig.json', 'tsconfig.build.json'].find((f) => existsSync(join(root, f))) ?? null;
}

// ---------------------------------------------------------------- PostToolUse

function postToolUse(input) {
  if (!/^(Edit|Write|MultiEdit|NotebookEdit)$/.test(input.tool_name ?? '')) return 0;

  const file = targetFile(input);
  if (!file || !CODE_EXT.test(file) || SKIP_DIR.test(file)) return 0;
  if (!existsSync(file)) return 0;

  const root = findProjectRoot(dirname(resolve(file)));
  if (!root) return 0;
  if (!existsSync(join(root, 'node_modules'))) return 0;

  const scripts = readScripts(root);
  const rel = relative(root, resolve(file));
  const cacheErro = cacheInutilizavel();

  // typecheck fica pro Stop: so enfileira. Append de uma linha curta e atomico (O_APPEND), entao
  // edicoes paralelas nao perdem entrada. Edicao fora da fila o Stop nunca ve: nota, nunca silencio.
  let semFila = null;
  if (TS_EXT.test(file) && tsconfigDe(root)) {
    if (cacheErro) semFila = `dir de cache ${cacheDir} inutilizavel (${cacheErro})`;
    else {
      try {
        appendFileSync(filaDa(input), `${JSON.stringify({ root, rel })}\n`);
      } catch (err) {
        semFila = `fila ${filaDa(input)} inacessivel (${err.code ?? err.message})`;
      }
    }
  }
  const nota =
    semFila && `[gate local] typecheck nao vai checar ${rel}: ${semFila}\nRode \`cd ${root} && pnpm typecheck\` antes de encerrar.`;

  const eslintBin = join(root, 'node_modules', '.bin', 'eslint');
  if (!scripts.lint || !existsSync(eslintBin)) return avisa(nota);

  // sem dir de cache confiavel roda sem lock: lint duplicado custa CPU, lint pulado custa o gate.
  // Sem sbx o eslint roda sem nenhuma escrita (so /dev/null) — ainda no sandbox.
  const lock = cacheErro ? null : join(cacheDir, `${hashDe(root)}.lint.lock`);
  if (lock && !acquireLock(lock)) return avisa(nota);
  let r;
  try {
    r = run(eslintBin, ['--format=json', '--no-warn-ignored', rel], root, LINT_BUDGET_MS, cacheErro ? null : sbxDe(root));
  } finally {
    if (lock) releaseLock(lock);
  }
  if (r.ok || r.timedOut) return avisa(nota); // estouro sem erro conhecido: silencio (CB-09)

  // exit 1 = diagnostico; exit 2 = eslint quebrado (config, plugin, flag): avisa sem bloquear
  const { diag, motivo } = eslintSaida(r.out, r.falha);
  if (!diag.length) return avisa(`[gate local] eslint nao rodou: ${motivo}`, nota);
  // exit 2 descarta o stdout: a nota do typecheck vai junto no stderr
  process.stderr.write(
    [
      `[gate local] A edicao em ${rel} nao passa no lint. Corrija antes de seguir:`,
      `ESLint (${rel}):\n${diag.slice(0, 15).join('\n')}`,
      `Verificacao: cd ${root} && pnpm lint`,
      nota,
    ]
      .filter(Boolean)
      .join('\n\n'),
  );
  return 2;
}

/** nota pro agente sem bloquear (exit 0 + additionalContext); sem nota nenhuma, silencio */
function avisa(...notas) {
  const texto = notas.filter(Boolean).join('\n');
  if (texto) {
    process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: texto } }));
  }
  return 0;
}

// ---------------------------------------------------------------- Stop

/**
 * Consome a fila da sessao: rename atomico, entao um append concorrente cai na fila NOVA. A tomada
 * (`fila-<sessao>.jsonl.<pid>`) so e apagada no fim do Stop, por quem chama: Stop morto no meio (Esc,
 * kill) deixa ela pra tras e o proximo Stop da sessao adota a de dono morto. Antes ela sumia logo apos
 * a leitura e a edicao se perdia calada — o FILA_STALE_MS so limpa arquivo, nao devolve edicao.
 */
function consomeFila(input) {
  const fila = filaDa(input);
  const prefixo = `${basename(fila)}.`;
  const tomadas = [];
  let nomes = [];
  try {
    nomes = readdirSync(cacheDir);
  } catch {}
  for (const nome of nomes) {
    const sufixo = nome.startsWith(prefixo) ? nome.slice(prefixo.length) : '';
    const pid = /^\d+$/.test(sufixo) ? Number(sufixo) : 0;
    // dono vivo = outro Stop desta sessao ainda no meio. O nosso pid ainda nao tomou nada: e de um morto
    if (pid && (pid === process.pid || !vivo(pid))) tomadas.push(join(cacheDir, nome));
  }
  const porRaiz = new Map();
  const le = (tomada) => {
    try {
      for (const linha of readFileSync(tomada, 'utf8').split('\n')) {
        try {
          const { root, rel } = JSON.parse(linha);
          if (typeof root !== 'string' || typeof rel !== 'string') continue;
          // a fila decide qual node_modules/.bin/tsc roda: so aceita o que o PostToolUse gravaria
          // (raiz de projeto real dentro do home, arquivo dentro dela)
          if (findProjectRoot(root) !== root || isAbsolute(rel) || normalize(rel).startsWith('..')) continue;
          if (!porRaiz.has(root)) porRaiz.set(root, new Set());
          porRaiz.get(root).add(normalize(rel));
        } catch {}
      }
    } catch {}
  };
  // orfas antes do rename: a de pid igual ao nosso seria sobrescrita por ele
  for (const orfa of tomadas) le(orfa);
  const tomada = `${fila}.${process.pid}`;
  try {
    renameSync(fila, tomada);
    if (!tomadas.includes(tomada)) tomadas.push(tomada);
    le(tomada);
  } catch {}
  return { porRaiz, tomadas };
}

/** projeto nao checado neste Stop volta pra fila: o proximo Stop tenta de novo */
function reenfileira(input, root, rels) {
  try {
    appendFileSync(filaDa(input), [...rels].map((rel) => `${JSON.stringify({ root, rel })}\n`).join(''));
  } catch {}
}

/** fila de sessao que nunca teve Stop (crash, subagent com outra sessao) nao acumula pra sempre */
function limpaFilasVelhas() {
  let nomes = [];
  try {
    nomes = readdirSync(cacheDir);
  } catch {}
  for (const nome of nomes) {
    if (!/^(fila|sem-sandbox)-/.test(nome)) continue;
    try {
      const p = join(cacheDir, nome);
      if (Date.now() - statSync(p).mtimeMs > FILA_STALE_MS) unlinkSync(p);
    } catch {} // corrida com outro Stop nao aborta a limpeza das outras
  }
}

// Vigia do warm (codigo fixo, fora do sandbox): sobe o tsc sandboxed num grupo proprio e mata o grupo
// em WARM_MAX_MS ou quando o tsc sai. Sem ele, um tsc plantado que forca o timeout virava daemon que
// sobrevive a sessao (lv7 T2). O sandboxed nao sinaliza o vigia (signal so same-sandbox).
const VIGIA = `const [ms, cmd, ...args] = process.argv.slice(1);
const c = require('node:child_process').spawn(cmd, args, { detached: true, stdio: 'ignore' });
const mata = () => { try { process.kill(-c.pid, 'SIGKILL'); } catch {} };
const t = setTimeout(mata, Number(ms));
c.on('exit', () => { clearTimeout(t); mata(); });
c.on('error', () => process.exit(1));`;

/** tsc frio acima do budget: morto pelo timeout ele nao grava o tsbuildinfo e o cache nunca esquenta.
 *  Roda um em background (teto WARM_MAX_MS), com o vigia como dono do lock ate terminar (`warm <pid>`). */
function aquece(lock, tscBin, args, root, sbx) {
  try {
    const { cmd, argv, env } = emSandbox(tscBin, args, sbx, root);
    const filho = spawn(process.execPath, ['-e', VIGIA, String(WARM_MAX_MS), cmd, ...argv], {
      cwd: root,
      env,
      detached: true,
      stdio: 'ignore',
    });
    filho.on('error', () => {});
    filho.unref();
    if (!filho.pid) return false;
    writeFileSync(lock, `warm ${filho.pid}`);
    return true;
  } catch {
    return false;
  }
}

const DIAG = /^(.+?)\(\d+,\d+\): error TS\d+/;
// Erro causado pelas flags que o hook poe cita `--incremental`/`--tsBuildInfoFile` (TS5074; TS5053 e TS5023
// em TS antigo) ou o tsbuildinfo (TS5033: nao grava, com disco cheio ou dir no lugar). TS5xxx de config
// (TS5110, TS5023, TS5069 no tsconfig) sai igual sem elas: o 2o tsc so gastava budget (~2s num projeto
// de 340 arquivos, tsc 5.9.3) pra devolver a mesma linha.
const TS5_DO_INCREMENTAL = /error TS5\d{3}:.*('(--)?(incremental|tsBuildInfoFile)'|[./]tsbuildinfo')/;
// Codigos do parser/scanner (erro de sintaxe), nao o range TS1xxx inteiro: TS1192, TS1259, TS1479 sao
// semanticos, nao fazem o tsc pular nada e virariam aviso eterno em projeto com erro pre-existente.
// Derivada do typescript 5.9.3 (lv7 T1 2026-10-06): codigos referenciados no Parser/scanner do
// typescript.js que nao aparecem em createTypeChecker nem em createBinder, conferidos com ~85 arquivos
// quebrados no tsc real. TS2657 (2 raizes JSX) e do parser apesar do 2xxx. TS1003/1005/1110/1136 tem
// sites raros no checker: no pior caso, um aviso a mais. Regerar assim quando o TypeScript subir.
const SINTAXE = new RegExp(
  `error TS(${[
    1002, 1003, 1005, 1010, 1011, 1012, 1068, 1109, 1110, 1124, 1125, 1126, 1127, 1128, 1129, 1130, 1131, 1132,
    1134, 1135, 1136, 1137, 1138, 1144, 1145, 1146, 1160, 1161, 1185, 1351, 1381, 1382, 1434, 1435, 1437, 1438,
    1439, 1472, 2657, 17002, 17008, 17014, 17015,
  ].join('|')}):`,
);

// Tsc que nao checou os arquivos do turno avisa, nunca fica em silencio. Nao volta pra fila: tsc
// quebrado quebra de novo, e reenfileirar rodaria (um OOM, ate o budget) todo Stop, com ou sem .ts
// editado. O proximo .ts editado tenta de novo.
const naoRodou = (root, motivo) =>
  `[gate local] typecheck de ${root} nao rodou: ${motivo}\n` +
  `Arquivos deste turno nao checados; rode \`cd ${root} && pnpm typecheck\`.`;

/**
 * Config "solution" (`"files": []` + `references`, o template do Vite): `tsc -p` sai 0 sem checar nada.
 * Cada arquivo do turno vai pro primeiro projeto que o inclui entre os que o `tsc -b` da raiz alcanca,
 * em profundidade: refs na ordem declarada e, depois de cada uma, as refs dela ainda nao vistas (solution
 * aninhada, raiz -> ./web -> web/tsconfig.app.json; lib so referenciada pelo app). Ref ja listada antes
 * (pela raiz ou outra ref) fica onde apareceu primeiro; a ordem nao e a de build do `tsc -b`, que poe
 * dependencia antes. Arquivo em duas refs e checado so na primeira dessa ordem.
 * Quem resolve extends/include/exclude e o proprio tsc: `--showConfig` lista os arquivos sem checar tipo.
 * Arquivo que nenhuma ref inclui fica calado, como arquivo fora do include de um tsconfig comum (o
 * `tsc -b` do projeto tambem nao o checa).
 * -> { grupos: Map<config, Set<rel>>, pendentes: Set<rel> (sem budget, voltam pra fila), aviso }
 */
function projetosDoTurno(root, tsconfig, rels) {
  const comum = { grupos: new Map([[tsconfig, rels]]), pendentes: new Set(), aviso: null };
  // sem "references" nem chama o tsc (o caso comum: Next, lib)
  if (!lerTexto(join(root, tsconfig)).includes('"references"')) return comum;
  const tscBin = join(root, 'node_modules', '.bin', 'tsc');
  const sbx = sbxDe(root);
  // fatal = o tsc nem respondeu; sem fatal, ele leu a config e reportou o erro dela (TS5023, TS18003)
  const mostra = (cfg) => {
    const timeout = Math.min(SHOWCONFIG_MS, STOP_BUDGET_MS - (Date.now() - t0) - 1_500);
    // menos de 1s nao e timeout de verdade: estourar viraria "nao rodou" falso e tiraria o arquivo da fila
    if (timeout < 1_000) return { semBudget: true };
    const r = run(tscBin, ['--showConfig', '-p', cfg], root, timeout, sbx);
    if (r.timedOut) return { falha: 'timeout', fatal: true };
    if (!r.ok) return { falha: tscMotivo(r.out.replaceAll(`${root}${sep}`, ''), r.falha) };
    try {
      return { json: JSON.parse(r.out) };
    } catch {
      return { falha: 'saida json invalida', fatal: true };
    }
  };
  const raiz = mostra(tsconfig);
  if (raiz.semBudget) return { ...comum, grupos: new Map(), pendentes: rels };
  // raiz sem resposta: o `tsc -p` de uma solution sairia 0 calado. Raiz com erro de config: o `tsc -p` reporta
  if (raiz.fatal) return { ...comum, grupos: new Map(), aviso: naoRodou(root, `--showConfig -p ${tsconfig}: ${raiz.falha}`) };
  if (!raiz.json?.references?.length || raiz.json.files?.length) return comum;
  // `--showConfig` devolve o path da ref como escrito: relativo ao dir da config que a declara. Mesma
  // regra do tsc: path que nao e .json e o diretorio do tsconfig.json
  const refsDe = (cfg, json) =>
    (Array.isArray(json?.references) ? json.references : []).map((ref) => {
      const p = resolve(root, dirname(cfg), String(ref?.path));
      return relative(root, p.endsWith('.json') ? p : join(p, 'tsconfig.json'));
    });
  const grupos = new Map();
  const faltam = new Set(rels);
  const fila = refsDe(tsconfig, raiz.json);
  // ciclo de refs (o tsc recusa, mas o hook nao pode rodar em loop) e ref repetida nao voltam pra fila
  const vistas = new Set([normalize(tsconfig), ...fila]);
  let erro = null;
  let semBudget = false;
  while (fila.length && faltam.size) {
    const cfg = fila.shift();
    const r = mostra(cfg);
    if (r.semBudget) {
      semBudget = true;
      break;
    }
    // ref quebrada nao derruba as outras: o arquivo pode estar numa ref seguinte. Ref que nem responde
    // (timeout) para o laco: as seguintes so queimariam mais budget
    if (r.falha) {
      erro ??= `--showConfig -p ${cfg}: ${r.falha}`;
      if (r.fatal) break;
      continue;
    }
    const inclui = new Set((Array.isArray(r.json?.files) ? r.json.files : []).map((f) => resolve(root, dirname(cfg), String(f))));
    const doCfg = [...faltam].filter((rel) => inclui.has(resolve(root, rel)));
    if (doCfg.length) grupos.set(cfg, new Set(doCfg));
    for (const rel of doCfg) faltam.delete(rel);
    // refs desta ainda nao vistas vem logo depois dela, antes das irmas que faltam (busca em profundidade)
    const novas = refsDe(cfg, r.json).filter((c) => !vistas.has(c));
    for (const c of novas) vistas.add(c);
    fila.unshift(...novas);
  }
  if (!faltam.size) return { grupos, pendentes: new Set(), aviso: null };
  if (semBudget) return { grupos, pendentes: faltam, aviso: null };
  return { grupos, pendentes: new Set(), aviso: erro && naoRodou(root, erro) };
}

/**
 * { erros, pendente, aviso }: pendente = nao deu pra checar agora, volta pra fila. principal = o tsconfig
 * da raiz; ref de solution tem tsbuildinfo e marca de lento proprios (um so por raiz invalidaria o cache
 * a cada troca de ref).
 */
function typecheck(root, config, rels, principal = true) {
  const nada = { erros: [], pendente: false, aviso: null };
  const chave = principal ? hashDe(root) : hashDe(join(root, config));
  const nome = principal ? root : join(root, config);
  // projeto marcado lento (so roda sem --incremental e estoura o budget): fora do Stop por LENTO_MS
  const lento = join(cacheDir, `${chave}.lento`);
  try {
    if (Date.now() - statSync(lento).mtimeMs < LENTO_MS) return nada;
  } catch {}
  const lock = join(cacheDir, `${hashDe(root)}.lock`);
  // outra sessao checando o mesmo projeto: espera um pouco (o tsc dela costuma acabar) antes de
  // devolver pra fila. Lock de warm em curso: nem espera, o cache ainda esta sendo construido.
  let pegou = acquireLock(lock);
  while (!pegou && !donoDoLock(lock)?.warm && Date.now() - t0 < LOCK_WAIT_MS) {
    dorme(250);
    pegou = acquireLock(lock);
  }
  if (!pegou) return { ...nada, pendente: true };
  const restante = STOP_BUDGET_MS - (Date.now() - t0);
  if (restante < 1_500) {
    releaseLock(lock);
    return { ...nada, pendente: true };
  }
  // tsbuildinfo mora no sbx: e o unico lugar onde o tsc (sandboxed) pode escrever
  const sbx = sbxDe(root);
  if (!sbx) {
    releaseLock(lock);
    return { ...nada, aviso: naoRodou(root, `dir de trabalho do sandbox inutilizavel (${cacheDir}/sbx-${hashDe(root)})`) };
  }
  const tscBin = join(root, 'node_modules', '.bin', 'tsc');
  // nome da ref termina em `.tsbuildinfo`: e o que o TS5_DO_INCREMENTAL reconhece num TS5033
  const buildInfo = join(sbx, principal ? 'tsbuildinfo' : `${chave}.tsbuildinfo`);
  const args = ['--noEmit', '--pretty', 'false', '--incremental', '--tsBuildInfoFile', buildInfo, '-p', config];
  let r;
  let incremental = true;
  let budgetCheio = true;
  let lockDoWarm = false;
  try {
    r = run(tscBin, args, root, restante, sbx);
    if (!r.ok && !r.timedOut && TS5_DO_INCREMENTAL.test(r.out)) {
      // o tsc recusou as flags do incremental -> fallback sem elas. Timeout 0 seria
      // "sem timeout" no spawnSync: o minimo e 1ms (estoura na hora).
      incremental = false;
      const resto = STOP_BUDGET_MS - (Date.now() - t0);
      // outro projeto do mesmo Stop gastou o budget: estourar aqui nao prova que este e lento (N7)
      budgetCheio = resto >= STOP_BUDGET_MS * 0.75;
      r = run(tscBin, ['--noEmit', '--pretty', 'false', '-p', config], root, Math.max(resto, 1), sbx);
    }
    // so o incremental tem cache pra aquecer: um warm do fallback morreria no TS5xxx e o stall voltava
    if (r.timedOut && incremental) lockDoWarm = aquece(lock, tscBin, args, root, sbx);
  } finally {
    if (!lockDoWarm) releaseLock(lock);
  }
  if (r.timedOut && !incremental && !budgetCheio) return { ...nada, pendente: true };
  if (r.timedOut && !incremental) {
    try {
      writeFileSync(lento, '');
    } catch {}
    return {
      ...nada,
      aviso:
        `[gate local] tsc de ${nome} so roda sem --incremental (tsconfig) e passou de ` +
        `${Math.round(STOP_BUDGET_MS / 1000)}s. Typecheck no Stop desligado por 30 min nesse projeto; ` +
        `rode \`cd ${root} && pnpm typecheck\` a mao.`,
    };
  }
  if (r.timedOut) {
    return {
      ...nada,
      pendente: true,
      aviso: lockDoWarm
        ? `[gate local] tsc de ${nome} passou de ${Math.round(STOP_BUDGET_MS / 1000)}s (cache frio). Aquecendo em ` +
          'background; os arquivos deste turno sao checados no proximo Stop.'
        : null,
    };
  }
  if (r.ok) return nada;
  const linhas = r.out.split('\n');
  // exit != 0 sem nenhum `error TSnnnn`: crash, modulo faltando, OOM, saida vazia
  if (!linhas.some((l) => /error TS\d+/.test(l))) return { ...nada, aviso: naoRodou(root, tscMotivo(r.out, r.falha)) };
  // com --pretty false a linha de fonte e `caminho(l,c): error TSnnnn`: compara o CAMINHO, nao substring
  // (`index.ts` casava `src/deep/index.ts`, `a.ts` casava `a.tsx`). Local num .json e config, nao fonte.
  const fonte = (l) => {
    const m = DIAG.exec(l);
    return m && !/\.json$/i.test(m[1]) ? m[1] : null;
  };
  const doTurno = (f) => rels.has(normalize(relative(root, resolve(root, f))));
  const noTurno = (l) => {
    const f = fonte(l);
    return f !== null && doTurno(f);
  };
  // TS6305 = import de projeto referenciado ainda sem build. O local e quem importa, mas o agente nao
  // conserta com Edit (e `tsc -b`) e o tsc checa o resto assim mesmo (5.9.3): aviso, nunca bloqueio
  const semBuild = (l) => /error TS6305\b/.test(l);
  const erros = linhas.filter((l) => noTurno(l) && !semBuild(l));
  const imports = linhas.filter((l) => noTurno(l) && semBuild(l)).length;
  // o tsc pula a checagem semantica de TODOS os arquivos com erro global ou de config (sem local, ou no
  // tsconfig: TS2688, TS18003, TS5102) ou com erro de sintaxe em qualquer arquivo. Fora do turno, os
  // arquivos do turno nao foram checados, mesmo sem erro neles (no turno, o proprio erro ja bloqueia).
  const pulou = linhas.find((l) => {
    if (!/error TS\d+/.test(l)) return false;
    const f = fonte(l);
    return f === null || (SINTAXE.test(l) && !doTurno(f));
  });
  const avisos = [
    pulou && naoRodou(root, pulou.trim().slice(0, 160)),
    imports &&
      `[gate local] ${imports} import(s) de projeto referenciado sem build (TS6305) em ${nome}: os tipos que ` +
        `vem dele nao foram checados; rode \`tsc -b\`.`,
  ].filter(Boolean);
  return { ...nada, erros, aviso: avisos.join('\n') || null };
}

function stop(input) {
  // sem dir nao ha fila pra ler, e o Stop nao sabe se o turno editou .ts: a nota sai no PostToolUse
  if (cacheInutilizavel()) return 0;
  const { porRaiz, tomadas } = consomeFila(input);
  limpaFilasVelhas();
  const code = checaTurno(input, porRaiz);
  // so no fim: o que nao foi checado ja voltou pra fila e o resultado ja saiu no stdout. Excecao no
  // checaTurno pula isto de proposito: a tomada fica e o proximo Stop adota.
  for (const t of tomadas) {
    try {
      unlinkSync(t);
    } catch {}
  }
  return code;
}

function checaTurno(input, porRaiz) {
  if (!porRaiz.size) return 0;

  const problemas = [];
  const avisos = [];
  for (const [root, rels] of porRaiz) {
    const tsconfig = tsconfigDe(root);
    if (!tsconfig) continue;
    const { grupos, pendentes, aviso: avisoRefs } = projetosDoTurno(root, tsconfig, rels);
    if (pendentes.size) reenfileira(input, root, pendentes);
    if (avisoRefs) avisos.push(avisoRefs);
    for (const [config, doConfig] of grupos) {
      const { erros, pendente, aviso } = typecheck(root, config, doConfig, config === tsconfig);
      if (pendente) reenfileira(input, root, doConfig);
      // refs da mesma raiz repetem o mesmo "nao rodou" (sbx inutilizavel, tsc quebrado): sai uma vez
      if (aviso && !avisos.includes(aviso)) avisos.push(aviso);
      // refs da mesma raiz saem num bloco so: a Verificacao e por raiz
      const doRoot = problemas.find((p) => p.root === root);
      if (doRoot) doRoot.erros.push(...erros);
      else if (erros.length) problemas.push({ root, erros });
    }
  }
  if (!problemas.length) {
    if (avisos.length) process.stdout.write(JSON.stringify({ systemMessage: avisos.join('\n') }));
    return 0;
  }

  const corpo = [
    ...problemas.map(
      ({ root, erros }) => `tsc (${root}):\n${erros.slice(0, 15).join('\n')}\nVerificacao: cd ${root} && pnpm typecheck`,
    ),
    ...avisos,
  ].join('\n\n');
  if (input.stop_hook_active) {
    // ja esta continuando por causa de um Stop hook: bloquear de novo arrisca loop. Avisa o usuario.
    const total = problemas.reduce((n, p) => n + p.erros.length, 0);
    process.stdout.write(
      JSON.stringify({
        systemMessage: `[gate local] tsc ainda acusa ${total} erro(s) nos arquivos editados neste turno:\n\n${corpo}`,
      }),
    );
    return 0;
  }
  process.stdout.write(
    JSON.stringify({
      decision: 'block',
      reason: `[gate local] As edicoes deste turno nao passam no typecheck. Corrija antes de encerrar:\n\n${corpo}`,
    }),
  );
  return 0;
}

/** sem sandbox o hook nao roda codigo do projeto; o gate inteiro sai do ar, entao avisa 1x por sessao */
function avisaSemSandbox(input) {
  if (cacheInutilizavel()) return 0;
  try {
    // wx = O_EXCL: ja avisou nesta sessao (e nao segue symlink)
    writeFileSync(join(cacheDir, `sem-sandbox-${hashDe(String(input.session_id ?? 'sem-sessao'))}`), '', { flag: 'wx' });
  } catch {
    return 0;
  }
  process.stdout.write(
    JSON.stringify({ systemMessage: `[gate local] lint/typecheck desligados: sem ${SANDBOX_EXEC} o hook nao roda eslint/tsc` }),
  );
  return 0;
}

function main() {
  if (process.env.AUC_HOOKS_OFF === '1') return 0;
  const input = readInput();
  if (!input) return 0;
  const isStop = process.argv.includes('--stop');
  // AUC_SEM_SANDBOX=1 finge que nao ha sandbox-exec (teste do ramo Linux no mac): so desliga, nunca
  // faz o hook rodar eslint/tsc fora do sandbox
  const semSandbox = process.env.AUC_SEM_SANDBOX === '1' || !existsSync(SANDBOX_EXEC);
  if (semSandbox) return isStop ? avisaSemSandbox(input) : 0;
  return isStop ? stop(input) : postToolUse(input);
}

process.exit(main());
