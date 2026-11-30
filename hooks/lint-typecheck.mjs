#!/usr/bin/env node
/**
 * Local lint + typecheck gate, on two events (audit 2026-10-05 HS-06/CB-09):
 *
 *  - PostToolUse (Edit|Write|MultiEdit), no flag: ESLint ONLY on the edited file. A .ts/.tsx file from a
 *    project with typecheck goes into a per-session queue — tsc does not run here.
 *  - Stop (`lint-typecheck.mjs --stop`): once per turn, consumes the queue and runs `tsc --noEmit
 *    --incremental` once per project, with the diagnostics filtered to the files edited in the turn.
 *
 * Why: tsc in PostToolUse blew the ~5-10s budget on most edits (~8s per Edit, 73% with no diagnostic at
 * all) and, killed by the timeout, did not even write the tsbuildinfo — the incremental cache never
 * warmed up. On Stop it has the budget to finish and the cache starts to count.
 *
 * Contract (official docs):
 *  - stdin: JSON { session_id, tool_name, tool_input, cwd, stop_hook_active, ... }
 *  - PostToolUse: silent exit 0 = nothing to fix; exit 2 + stderr = feedback to the agent
 *  - Stop: silent exit 0 = may finish; JSON { decision: "block", reason } = the agent fixes before
 *    finishing. With `stop_hook_active` (already continuing because of a Stop hook) it does not block
 *    again: warns the user via `systemMessage` — no infinite loop.
 *
 * Cost rules (anti-noise, anti-slowness):
 *  - only runs in a Node project with the scripts declared in package.json + node_modules present
 *  - eslint via --format=json (ESLint 9 removed unix/compact from the core; json stays in the core from 8 to 10).
 *    eslint that exits != 0 with no parseable diagnostic becomes a visible note, never silence
 *  - lint timeout is silent: "skipped" with no error at all was noise on almost every edit (CB-09)
 *  - type error only in a file NOT edited in the turn (pre-existing) is silent
 *  - tsc that did not check the files of the turn warns on Stop (systemMessage, does not block), never stays
 *    silent: exit != 0 with no `error TSnnnn` at all (crash, missing module, OOM, empty output) or
 *    with an error that makes tsc skip the semantic pass: global/config (no location or in the tsconfig: TS2688,
 *    TS18003, TS5102) or syntax in a file outside the turn (TS1185 from a badly resolved merge). With no
 *    diagnostic at all, the cause is the exit code, the signal or the errno
 *  - "solution" tsconfig (`"files": []` + `references`, Vite template): `tsc -p` on it exits 0 without checking
 *    anything, so each file goes to the first project that includes it among those that `tsc -b` reaches
 *    (transitive refs, nested solution included; `tsc --showConfig`)
 *  - TS6305 (import of a referenced project without a build) in a file of the turn warns, does not block: it
 *    is not fixed with Edit, but with `tsc -b`
 *  - tsbuildinfo, queue and lock in <tmpdir>/auc-hooks-<uid> (0700, does not dirty the repo); lock per
 *    project. Unusable dir (from another user, symlink) turns off only queue/lock/tsc: lint runs without a lock
 *    and the .ts that missed the queue becomes a PostToolUse note — Stop never sees the edit, only PostToolUse knows of it
 *
 * Nothing in the queue is lost (lv7 T1 2026-10-05): a project that Stop could not check (lock from another
 * session, budget spent on another project, cold tsc above the budget) goes back to the queue and is checked on the
 * next Stop. A Stop killed midway (Esc, kill) leaves the claimed queue behind and the next Stop of the session
 * adopts it. A cold tsc above the budget does not start from zero every turn: a tsc is started in the background
 * with no timeout that finishes and writes the tsbuildinfo, and the user is warned once. A project that only runs
 * without --incremental (TS5xxx that cites the flag) has no cache to warm: above the budget it is left out of Stop
 * for 30 min, with a warning, instead of blowing the budget every turn.
 *
 * Deploy order: the Stop block (`--stop`, timeout 90) has to be in settings.json BEFORE this
 * file reaches the checkout (~/.claude/hooks is a symlink). Without it the queue fills up and tsc does not run.
 * The previous version of the hook receives Stop without tool_name and exits 0, so turning it on first is safe.
 *
 * Sandbox (lv7 T2): the hook runs OUTSIDE the Bash sandbox, and node_modules/.bin/eslint,
 * node_modules/.bin/tsc and eslint.config.* are code that the agent writes. Without this, a planted shim
 * would read .env/~/.ssh/Keychain with the full access of the hook and return the secret as "diagnostic"
 * (lint stderr and the Stop reason reach the agent). So every eslint/tsc runs in `sandbox-exec`:
 *  - deny-default profile (base of @anthropic-ai/sandbox-runtime 0.0.78, the same engine as the CC Bash
 *    sandbox), with no network at all and without the Keychain mach services (stricter than srt);
 *  - read denied on the Read(...) of permissions.deny + sandbox.filesystem.denyRead of all the sources
 *    that CC merges (user, local, managed; from the project — nearest package.json and CLAUDE_PROJECT_DIR —
 *    deny only), allowRead reopening on top (same precedence as CC) and a fixed floor (DENY_PISO) last,
 *    which no allowRead reopens;
 *  - write only inside <cache>/sbx-<hash of the root> (their TMPDIR + tsbuildinfo), never the dir itself:
 *    the shim does not plant .git/hooks, .claude/settings*.json or a shell rc to run later outside the
 *    sandbox, nor swap the sbx for a symlink;
 *  - env only with ENV_PASSA: GH_TOKEN and the like from the CC process do not go down to the child;
 *  - timeout kills the whole group with SIGKILL; the warm has a watchdog with a wall ceiling (WARM_MAX_MS).
 * A failure with no diagnostic (signal, config, deny) becomes a "nao rodou" warning — never silence. Without sandbox-exec
 * (non-macOS) the hook runs nothing and warns 1x per session on Stop: a gate without a sandbox does not exist.
 * Known limits (the same as the Bash sandbox): deny is by path, so a hardlink to a secret
 * created OUTSIDE the sandbox is a hole (inside it `ln` of a denied file is denied); and a process that leaves the
 * group (setsid) survives the kill, but stays stuck in the same profile — no network, read under deny,
 * write only in the sbx —, nothing beyond what the sandboxed Bash of the agent already puts in the background.
 *
 * Pause: export AUC_HOOKS_OFF=1  (or remove the PostToolUse/Stop blocks from settings.json)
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
// override only for tests (the suite does not wait 60s to exercise the timeout)
const STOP_BUDGET_MS = Number(process.env.AUC_TSC_BUDGET_MS) || 60_000;
const LOCK_WAIT_MS = 10_000;
const SHOWCONFIG_MS = 5_000; // `tsc --showConfig` of a solution ref: does not check types, ~0.3s in the sandbox
const LOCK_MAX_MS = 30 * 60 * 1000; // owner alive for longer than this: recycled pid or hung tsc
const LOCK_VAZIO_MS = 2_000; // empty lock = created (wx) and the pid was not written yet
const LENTO_MS = 30 * 60 * 1000;
const FILA_STALE_MS = 24 * 60 * 60 * 1000;
// eslint --format=json brings the source of the file with a problem: the default 1MB of spawnSync
// blows (ENOBUFS) on a large file and the lint vanishes as "skipped"
const MAX_BUFFER = 64 * 1024 * 1024;
const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs)$/;
const TS_EXT = /\.(ts|tsx)$/;
const SKIP_DIR = /(^|[\\/])(node_modules|\.next|\.turbo|dist|build|coverage|out|\.git)([\\/]|$)/;

const t0 = Date.now();
// uid in the name: in a shared /tmp (Linux) the dir of another user does not take down this one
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
  // `stop + sep`: without the separator, /Users/foo matched /Users/foobar (and the queue validates root here)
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
// wall ceiling of the warm tsc (outlives the hook, no spawnSync timeout); env can only shorten it (test)
const WARM_MAX_PADRAO_MS = 10 * 60 * 1000;
const WARM_MAX_MS = Math.min(Number(process.env.AUC_WARM_MAX_MS) || WARM_MAX_PADRAO_MS, WARM_MAX_PADRAO_MS);

// Floor (CC Read(...) rule syntax): holds with unreadable settings, and goes AFTER allowRead in the
// profile — no re-allow reopens it. Secret that lives in a known file of this machine (lv7 T2).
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
  '**/.git/config', // token in the remote URL
  '**/.npmrc', // _authToken of a private registry (project and ~)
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
  '~/.claude.json', // MCP server env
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

// Deny-default base derived from generateSandboxProfile of @anthropic-ai/sandbox-runtime 0.0.78
// (Copyright Anthropic PBC, Apache License 2.0 — https://www.apache.org/licenses/LICENSE-2.0).
// Deliberate differences, all stricter:
//  - without com.apple.SecurityServer / com.apple.securityd.xpc: Keychain via IPC (the deny of
//    ~/Library/Keychains only blocks the file) — `security find-generic-password` does not reach securityd;
//  - `(deny process-info*)` as the LAST rule of the profile (see perfil()): with only the srt allow, sysctl
//    KERN_PROCARGS2 reads the env of another process of the user — the hook one and the CC one (GH_TOKEN etc.). The deny
//    at the end closes this and keeps the process alive; deny WITHOUT the allow before it kills node/python with SIGTRAP.
//    Measured on macOS 26 with real node, eslint and tsc;
//  - without UI services (audio, fonts, launchservices).
// No network rule: deny default = no TCP, no DNS, no unix socket.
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

/** Seatbelt compares the REAL path: /tmp and /var are firmlinks to /private/... */
function canonico(p) {
  try {
    return realpathSync.native(p);
  } catch {
    return p.replace(/^\/(tmp|var|etc)(?=\/|$)/, '/private/$1');
  }
}

/** glob -> SBPL regex. `(/.*)?$` at the end: a pattern that matches a dir covers the content (gitignore, as in CC) */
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
 * Prefix -> absolute path(s). Read(...) rule of permissions: `//` absolute, `/` relative to the
 * settings (deny also covers the project root: the CC doc has said both things). sandbox.filesystem:
 * `/` absolute. `~/` holds for $HOME and for the real home of the account (a changed HOME does not open the floor).
 * Without a prefix it is relative to the project in CC: deny becomes "anywhere" (stricter); allow stays in the settings dir.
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
  const limpo = abs.replace(/(.)\/+$/, '$1'); // `secrets/` = the dir
  const dirInteiro = /^([^*?]+)\/\*\*$/.exec(limpo);
  if (dirInteiro) return `(subpath ${JSON.stringify(canonico(dirInteiro[1]))})`;
  if (!/[*?]/.test(limpo)) return `(subpath ${JSON.stringify(canonico(limpo))})`;
  // literal prefix up to the 1st wildcard also becomes a real path: //tmp/x/*.txt matches /private/tmp/x/a.txt
  const corte = limpo.lastIndexOf('/', limpo.search(/[*?]/));
  const real = corte > 0 ? canonico(limpo.slice(0, corte)) + limpo.slice(corte) : limpo;
  return `(regex ${JSON.stringify(globParaRegex(real))})`;
}

/** .claude/ and the project tsconfig are writable by the agent: a FIFO there would hang the hook on open/read until the
 *  CC timeout (lv7 T2). O_NONBLOCK on open + only a regular file of up to 1MB; the rest counts as '' */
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

/** unreadable settings count as {} (the floor remains) */
function lerJson(p) {
  try {
    return JSON.parse(lerTexto(p)) ?? {};
  } catch {
    return {};
  }
}

/**
 * Read denies from the same sources that CC merges for the Bash sandbox: user (settings + local), managed
 * and project. Project is writable by the agent: only deny comes from it (deny only restricts). allowRead only from
 * trusted sources. Floor separate, so it goes last.
 */
function regrasDeLeitura(root) {
  const dirEnv = process.env.CLAUDE_CONFIG_DIR;
  const configDir = dirEnv && isAbsolute(dirEnv) ? dirEnv : join(homedir(), '.claude');
  let casaReal = null;
  try {
    casaReal = userInfo().homedir;
  } catch {}
  // project = the one of the nearest package.json and the one opened in CC (monorepo: .claude/ lives at the repo root)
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

/** full profile: base + read (general allow, deny, re-allow, floor) + write only in the sbx */
function perfil(sbx, root) {
  const { deny, allow, piso } = regrasDeLeitura(root);
  const leitura = (acao, globs) => (globs.length ? [`(${acao} file-read* ${[...new Set(globs.map(filtroSbpl))].join(' ')})`] : []);
  return [
    PERFIL_BASE,
    '(allow file-read*)',
    ...leitura('deny', deny),
    ...leitura('allow', allow), // allowRead reopens the deny of the settings (same precedence as CC)...
    ...leitura('deny', piso), // ...but never the floor: it comes after (last match wins)
    // stat of a directory (not readdir) so realpath crosses a denied region, as in srt
    '(allow file-read-metadata (vnode-type DIRECTORY))',
    `(allow file-write* (literal "/dev/null")${sbx ? ` (subpath ${JSON.stringify(sbx)})` : ''})`,
    // not the sbx itself: deleted and recreated as a symlink, it would become a write outside it (see sbxDe)
    ...(sbx ? [`(deny file-write* (literal ${JSON.stringify(sbx)}))`] : []),
    '(deny process-info*)', // last on purpose: see PERFIL_BASE
  ].join('\n');
}

/** command + env of the child: the eslint/tsc of the project never run with the access or the env of the hook */
function emSandbox(bin, args, sbx, root) {
  const env = {};
  for (const k of ENV_PASSA) if (process.env[k]) env[k] = process.env[k];
  if (sbx) env.TMPDIR = `${sbx}/`;
  return { cmd: SANDBOX_EXEC, argv: ['-p', perfil(sbx, root), bin, ...args], env };
}

// Only writable place of the child: <cache>/sbx-<hash of the root>, as a real path (profile compares real).
// The profile carries the EXPECTED path, never the realpath of the sbx: swapped for a symlink between the lstat and
// the realpath (lv7 T2), the profile would grant write on the target. Seatbelt resolves the symlink at write time,
// so a symlink placed after the check only leads to EPERM.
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
  if (!(pid > 1)) return; // kill(-0) would kill the group of the hook itself
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {}
}

function run(bin, args, cwd, timeout, sbx) {
  const { cmd, argv, env } = emSandbox(bin, args, sbx, cwd);
  // SIGKILL: a shim that ignores SIGTERM held the hook until the CC timeout (lv7 T2). Own group
  // (detached) to kill at the end the grandchildren left behind (`sleep &`): the timeout only reaches the direct child.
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
  if (r.status === 0 && !r.error) return { ok: true, out: r.stdout ?? '' }; // --showConfig reads the stdout
  // ENOBUFS (output > MAX_BUFFER) also arrives with the killSignal, but is not a timeout: what came is diagnostic
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`.trim();
  // cause when the output says nothing: spawn errno, signal (SIGKILL from the OOM killer, a shim that kills itself)
  // or the exit code. The out part: only a Node warning on stderr also says nothing
  const falha = r.error?.code ?? (r.signal ? `morto por ${r.signal}` : `exit ${r.status}`);
  return { ok: false, out, falha };
}

/**
 * Output of eslint --format=json (stdout+stderr of the run) -> { diag, motivo }.
 * The JSON is a single line (console.log): found line by line to survive a Node/plugin warning
 * on stderr. diag comes out in the format of the old unix (file:line:col: msg [Error|Warning/rule]), error before
 * warning so the cut at 15 does not hide an error. motivo = 1st useful line of the rest (cause of a crash);
 * with none, the failure of the run (exit code, signal, errno).
 */
function eslintSaida(out, falha = 'sem saida') {
  let results = null;
  let jsonInvalido = false;
  const resto = [];
  for (const l of out.split('\n')) {
    const s = l.trim();
    if (/^(\[\s*[{\]]|\{")/.test(s)) {
      // only the array of eslint results (items with filePath) counts; another JSON does not become a "cause"
      try {
        const v = JSON.parse(s);
        const ok = Array.isArray(v) && v.every((res) => typeof res?.filePath === 'string');
        if (ok && !results?.length) results = v;
      } catch {
        jsonInvalido = true;
      }
      continue;
    }
    // crash banner ("Oops! Something went wrong!", "ESLint: 9.x") and Node warning do not say the cause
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
 * tsc that exits != 0 with no `error TSnnnn` did not get to check (crash, missing module, OOM).
 * Reason = the error line (`Error: Cannot find module`, `FATAL ERROR: ... heap out of memory`); without
 * it (throw of a string/object, rejection), the 1st line outside the frame of the Node throw — `arquivo:linha`
 * and the code snippet above the `^` — and outside the Node warning (`(node:N) ...`, `(Use \`node ...`).
 * With none, the failure of the run (exit code, signal, errno).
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

/** queue and lock decide which binary runs: the dir has to be OURS and closed (on Linux /tmp belongs to everyone).
 *  null = ready; otherwise the reason, which goes to the PostToolUse note */
function cacheInutilizavel() {
  try {
    mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    const st = lstatSync(cacheDir);
    if (st.isSymbolicLink()) return 'symlink';
    if (!st.isDirectory()) return 'nao e diretorio';
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return `dono uid ${st.uid}`;
    if ((st.mode & 0o077) !== 0) chmodSync(cacheDir, 0o700); // dir created by an old version (0755)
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

/** lock owner: { pid, warm } or null if the lock does not exist / already died */
function donoDoLock(path) {
  try {
    const conteudo = readFileSync(path, 'utf8').trim();
    // empty and recent: another hook just created it (wx) and will write the pid. Stealing here = two tsc.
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

/** atomic lock (O_EXCL): check-then-write let two hooks run together. Dead owner = stealable. */
function acquireLock(path) {
  for (let tentativa = 0; tentativa < 2; tentativa++) {
    try {
      writeFileSync(path, String(process.pid), { flag: 'wx' });
      return true;
    } catch (err) {
      if (err.code !== 'EEXIST') return true; // lock is an optimization, not correctness: FS failure => go on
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

/** project with typecheck declared + tsc installed + tsconfig: the same rule as the old tsc */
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

  // typecheck is left for Stop: only enqueues. Append of a short line is atomic (O_APPEND), so
  // parallel edits do not lose an entry. An edit outside the queue is never seen by Stop: note, never silence.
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

  // without a trusted cache dir it runs without a lock: duplicate lint costs CPU, skipped lint costs the gate.
  // Without the sbx eslint runs with no write at all (only /dev/null) — still in the sandbox.
  const lock = cacheErro ? null : join(cacheDir, `${hashDe(root)}.lint.lock`);
  if (lock && !acquireLock(lock)) return avisa(nota);
  let r;
  try {
    r = run(eslintBin, ['--format=json', '--no-warn-ignored', rel], root, LINT_BUDGET_MS, cacheErro ? null : sbxDe(root));
  } finally {
    if (lock) releaseLock(lock);
  }
  if (r.ok || r.timedOut) return avisa(nota); // timeout with no known error: silence (CB-09)

  // exit 1 = diagnostic; exit 2 = broken eslint (config, plugin, flag): warns without blocking
  const { diag, motivo } = eslintSaida(r.out, r.falha);
  if (!diag.length) return avisa(`[gate local] eslint nao rodou: ${motivo}`, nota);
  // exit 2 discards the stdout: the typecheck note goes along on stderr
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

/** note to the agent without blocking (exit 0 + additionalContext); with no note at all, silence */
function avisa(...notas) {
  const texto = notas.filter(Boolean).join('\n');
  if (texto) {
    process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: texto } }));
  }
  return 0;
}

// ---------------------------------------------------------------- Stop

/**
 * Consumes the session queue: atomic rename, so a concurrent append lands in the NEW queue. The claimed file
 * (`fila-<sessao>.jsonl.<pid>`) is only deleted at the end of Stop, by the caller: a Stop killed midway (Esc,
 * kill) leaves it behind and the next Stop of the session adopts the one with a dead owner. Before, it vanished
 * right after the read and the edit was lost silently — FILA_STALE_MS only cleans a file, never returns an edit.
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
    // live owner = another Stop of this session still midway. Our pid has not taken anything yet: it is from a dead one
    if (pid && (pid === process.pid || !vivo(pid))) tomadas.push(join(cacheDir, nome));
  }
  const porRaiz = new Map();
  const le = (tomada) => {
    try {
      for (const linha of readFileSync(tomada, 'utf8').split('\n')) {
        try {
          const { root, rel } = JSON.parse(linha);
          if (typeof root !== 'string' || typeof rel !== 'string') continue;
          // the queue decides which node_modules/.bin/tsc runs: it only accepts what PostToolUse would write
          // (real project root inside the home, file inside it)
          if (findProjectRoot(root) !== root || isAbsolute(rel) || normalize(rel).startsWith('..')) continue;
          if (!porRaiz.has(root)) porRaiz.set(root, new Set());
          porRaiz.get(root).add(normalize(rel));
        } catch {}
      }
    } catch {}
  };
  // orphans before the rename: the one with a pid equal to ours would be overwritten by it
  for (const orfa of tomadas) le(orfa);
  const tomada = `${fila}.${process.pid}`;
  try {
    renameSync(fila, tomada);
    if (!tomadas.includes(tomada)) tomadas.push(tomada);
    le(tomada);
  } catch {}
  return { porRaiz, tomadas };
}

/** project not checked in this Stop goes back to the queue: the next Stop tries again */
function reenfileira(input, root, rels) {
  try {
    appendFileSync(filaDa(input), [...rels].map((rel) => `${JSON.stringify({ root, rel })}\n`).join(''));
  } catch {}
}

/** queue of a session that never had a Stop (crash, subagent with another session) does not accumulate forever */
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
    } catch {} // race with another Stop does not abort the cleanup of the others
  }
}

// Warm watchdog (fixed code, outside the sandbox): starts the sandboxed tsc in its own group and kills the group
// at WARM_MAX_MS or when tsc exits. Without it, a planted tsc that forces the timeout became a daemon that
// outlives the session (lv7 T2). The sandboxed one does not signal the watchdog (signal only same-sandbox).
const VIGIA = `const [ms, cmd, ...args] = process.argv.slice(1);
const c = require('node:child_process').spawn(cmd, args, { detached: true, stdio: 'ignore' });
const mata = () => { try { process.kill(-c.pid, 'SIGKILL'); } catch {} };
const t = setTimeout(mata, Number(ms));
c.on('exit', () => { clearTimeout(t); mata(); });
c.on('error', () => process.exit(1));`;

/** cold tsc above the budget: killed by the timeout it does not write the tsbuildinfo and the cache never warms up.
 *  Runs one in the background (ceiling WARM_MAX_MS), with the watchdog as lock owner until it finishes (`warm <pid>`). */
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
// Error caused by the flags that the hook adds cites `--incremental`/`--tsBuildInfoFile` (TS5074; TS5053 and TS5023
// on old TS) or the tsbuildinfo (TS5033: does not write, with a full disk or a dir in its place). Config TS5xxx
// (TS5110, TS5023, TS5069 in the tsconfig) comes out the same without them: the 2nd tsc only spent budget (~2s in
// a project of 340 files, tsc 5.9.3) to return the same line.
const TS5_DO_INCREMENTAL = /error TS5\d{3}:.*('(--)?(incremental|tsBuildInfoFile)'|[./]tsbuildinfo')/;
// Codes of the parser/scanner (syntax error), not the whole TS1xxx range: TS1192, TS1259, TS1479 are
// semantic, do not make tsc skip anything and would become an eternal warning in a project with a pre-existing error.
// Derived from typescript 5.9.3 (lv7 T1 2026-10-06): codes referenced in the Parser/scanner of
// typescript.js that do not appear in createTypeChecker nor in createBinder, checked against ~85 broken
// files on the real tsc. TS2657 (2 JSX roots) is from the parser despite the 2xxx. TS1003/1005/1110/1136 have
// rare sites in the checker: in the worst case, one extra warning. Regenerate this way when TypeScript goes up.
const SINTAXE = new RegExp(
  `error TS(${[
    1002, 1003, 1005, 1010, 1011, 1012, 1068, 1109, 1110, 1124, 1125, 1126, 1127, 1128, 1129, 1130, 1131, 1132,
    1134, 1135, 1136, 1137, 1138, 1144, 1145, 1146, 1160, 1161, 1185, 1351, 1381, 1382, 1434, 1435, 1437, 1438,
    1439, 1472, 2657, 17002, 17008, 17014, 17015,
  ].join('|')}):`,
);

// Tsc that did not check the files of the turn warns, never stays silent. It does not go back to the queue: a broken
// tsc breaks again, and re-enqueuing would run (an OOM, up to the budget) on every Stop, with or without an edited
// .ts. The next edited .ts tries again.
const naoRodou = (root, motivo) =>
  `[gate local] typecheck de ${root} nao rodou: ${motivo}\n` +
  `Arquivos deste turno nao checados; rode \`cd ${root} && pnpm typecheck\`.`;

/**
 * "solution" config (`"files": []` + `references`, the Vite template): `tsc -p` exits 0 without checking anything.
 * Each file of the turn goes to the first project that includes it among those that the `tsc -b` of the root reaches,
 * depth-first: refs in the declared order and, after each one, its refs not yet seen (nested
 * solution, root -> ./web -> web/tsconfig.app.json; lib only referenced by the app). A ref already listed before
 * (by the root or another ref) stays where it appeared first; the order is not the build order of `tsc -b`, which puts
 * the dependency first. A file in two refs is checked only in the first of this order.
 * Who resolves extends/include/exclude is tsc itself: `--showConfig` lists the files without checking types.
 * A file that no ref includes stays quiet, like a file outside the include of an ordinary tsconfig (the
 * `tsc -b` of the project does not check it either).
 * -> { grupos: Map<config, Set<rel>>, pendentes: Set<rel> (no budget, go back to the queue), aviso }
 */
function projetosDoTurno(root, tsconfig, rels) {
  const comum = { grupos: new Map([[tsconfig, rels]]), pendentes: new Set(), aviso: null };
  // without "references" it does not even call tsc (the common case: Next, lib)
  if (!lerTexto(join(root, tsconfig)).includes('"references"')) return comum;
  const tscBin = join(root, 'node_modules', '.bin', 'tsc');
  const sbx = sbxDe(root);
  // fatal = tsc did not even respond; without fatal, it read the config and reported its error (TS5023, TS18003)
  const mostra = (cfg) => {
    const timeout = Math.min(SHOWCONFIG_MS, STOP_BUDGET_MS - (Date.now() - t0) - 1_500);
    // less than 1s is not a real timeout: blowing it would become a false "nao rodou" and take the file out of the queue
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
  // root without a response: the `tsc -p` of a solution would exit 0 silently. Root with a config error: the `tsc -p` reports
  if (raiz.fatal) return { ...comum, grupos: new Map(), aviso: naoRodou(root, `--showConfig -p ${tsconfig}: ${raiz.falha}`) };
  if (!raiz.json?.references?.length || raiz.json.files?.length) return comum;
  // `--showConfig` returns the path of the ref as written: relative to the dir of the config that declares it. Same
  // rule as tsc: a path that is not .json is the directory of tsconfig.json
  const refsDe = (cfg, json) =>
    (Array.isArray(json?.references) ? json.references : []).map((ref) => {
      const p = resolve(root, dirname(cfg), String(ref?.path));
      return relative(root, p.endsWith('.json') ? p : join(p, 'tsconfig.json'));
    });
  const grupos = new Map();
  const faltam = new Set(rels);
  const fila = refsDe(tsconfig, raiz.json);
  // ref cycle (tsc refuses it, but the hook cannot run in a loop) and repeated ref do not go back to the queue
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
    // a broken ref does not take down the others: the file may be in a following ref. A ref that does not even respond
    // (timeout) stops the loop: the following ones would only burn more budget
    if (r.falha) {
      erro ??= `--showConfig -p ${cfg}: ${r.falha}`;
      if (r.fatal) break;
      continue;
    }
    const inclui = new Set((Array.isArray(r.json?.files) ? r.json.files : []).map((f) => resolve(root, dirname(cfg), String(f))));
    const doCfg = [...faltam].filter((rel) => inclui.has(resolve(root, rel)));
    if (doCfg.length) grupos.set(cfg, new Set(doCfg));
    for (const rel of doCfg) faltam.delete(rel);
    // refs of this one not yet seen come right after it, before the remaining siblings (depth-first search)
    const novas = refsDe(cfg, r.json).filter((c) => !vistas.has(c));
    for (const c of novas) vistas.add(c);
    fila.unshift(...novas);
  }
  if (!faltam.size) return { grupos, pendentes: new Set(), aviso: null };
  if (semBudget) return { grupos, pendentes: faltam, aviso: null };
  return { grupos, pendentes: new Set(), aviso: erro && naoRodou(root, erro) };
}

/**
 * { erros, pendente, aviso }: pendente = could not be checked now, goes back to the queue. principal = the tsconfig
 * of the root; a solution ref has its own tsbuildinfo and slow mark (a single one per root would invalidate the cache
 * on every change of ref).
 */
function typecheck(root, config, rels, principal = true) {
  const nada = { erros: [], pendente: false, aviso: null };
  const chave = principal ? hashDe(root) : hashDe(join(root, config));
  const nome = principal ? root : join(root, config);
  // project marked slow (only runs without --incremental and blows the budget): out of Stop for LENTO_MS
  const lento = join(cacheDir, `${chave}.lento`);
  try {
    if (Date.now() - statSync(lento).mtimeMs < LENTO_MS) return nada;
  } catch {}
  const lock = join(cacheDir, `${hashDe(root)}.lock`);
  // another session checking the same project: waits a bit (its tsc usually finishes) before
  // giving it back to the queue. Warm lock in progress: does not even wait, the cache is still being built.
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
  // tsbuildinfo lives in the sbx: it is the only place where tsc (sandboxed) can write
  const sbx = sbxDe(root);
  if (!sbx) {
    releaseLock(lock);
    return { ...nada, aviso: naoRodou(root, `dir de trabalho do sandbox inutilizavel (${cacheDir}/sbx-${hashDe(root)})`) };
  }
  const tscBin = join(root, 'node_modules', '.bin', 'tsc');
  // name of the ref ends in `.tsbuildinfo`: it is what TS5_DO_INCREMENTAL recognizes in a TS5033
  const buildInfo = join(sbx, principal ? 'tsbuildinfo' : `${chave}.tsbuildinfo`);
  const args = ['--noEmit', '--pretty', 'false', '--incremental', '--tsBuildInfoFile', buildInfo, '-p', config];
  let r;
  let incremental = true;
  let budgetCheio = true;
  let lockDoWarm = false;
  try {
    r = run(tscBin, args, root, restante, sbx);
    if (!r.ok && !r.timedOut && TS5_DO_INCREMENTAL.test(r.out)) {
      // tsc refused the incremental flags -> fallback without them. Timeout 0 would be
      // "no timeout" in spawnSync: the minimum is 1ms (blows right away).
      incremental = false;
      const resto = STOP_BUDGET_MS - (Date.now() - t0);
      // another project of the same Stop spent the budget: blowing it here does not prove this one is slow (N7)
      budgetCheio = resto >= STOP_BUDGET_MS * 0.75;
      r = run(tscBin, ['--noEmit', '--pretty', 'false', '-p', config], root, Math.max(resto, 1), sbx);
    }
    // only the incremental has a cache to warm: a warm of the fallback would die on TS5xxx and the stall would come back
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
  // exit != 0 with no `error TSnnnn`: crash, missing module, OOM, empty output
  if (!linhas.some((l) => /error TS\d+/.test(l))) return { ...nada, aviso: naoRodou(root, tscMotivo(r.out, r.falha)) };
  // with --pretty false the source line is `caminho(l,c): error TSnnnn`: compares the PATH, not a substring
  // (`index.ts` matched `src/deep/index.ts`, `a.ts` matched `a.tsx`). A location in a .json is config, not source.
  const fonte = (l) => {
    const m = DIAG.exec(l);
    return m && !/\.json$/i.test(m[1]) ? m[1] : null;
  };
  const doTurno = (f) => rels.has(normalize(relative(root, resolve(root, f))));
  const noTurno = (l) => {
    const f = fonte(l);
    return f !== null && doTurno(f);
  };
  // TS6305 = import of a referenced project with no build yet. The location is the importer, but the agent does not
  // fix it with Edit (it is `tsc -b`) and tsc checks the rest anyway (5.9.3): warning, never a block
  const semBuild = (l) => /error TS6305\b/.test(l);
  const erros = linhas.filter((l) => noTurno(l) && !semBuild(l));
  const imports = linhas.filter((l) => noTurno(l) && semBuild(l)).length;
  // tsc skips the semantic check of ALL files when there is a global or config error (no location, or in the
  // tsconfig: TS2688, TS18003, TS5102) or a syntax error in any file. With the error outside the turn, the files
  // of the turn were not checked, even with no error in them (in the turn, the error itself already blocks).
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
  // no dir, no queue to read, and Stop does not know if the turn edited .ts: the note comes out in PostToolUse
  if (cacheInutilizavel()) return 0;
  const { porRaiz, tomadas } = consomeFila(input);
  limpaFilasVelhas();
  const code = checaTurno(input, porRaiz);
  // only at the end: what was not checked already went back to the queue and the result already went to stdout.
  // An exception in checaTurno skips this on purpose: the claimed file stays and the next Stop adopts it.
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
      // refs of the same root repeat the same "nao rodou" (unusable sbx, broken tsc): it comes out once
      if (aviso && !avisos.includes(aviso)) avisos.push(aviso);
      // refs of the same root come out in a single block: the Verificacao is per root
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
    // already continuing because of a Stop hook: blocking again risks a loop. Warns the user.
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

/** without a sandbox the hook does not run project code; the whole gate goes offline, so it warns 1x per session */
function avisaSemSandbox(input) {
  if (cacheInutilizavel()) return 0;
  try {
    // wx = O_EXCL: already warned in this session (and does not follow a symlink)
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
  // AUC_SEM_SANDBOX=1 pretends there is no sandbox-exec (test of the Linux branch on mac): it only turns off, never
  // makes the hook run eslint/tsc outside the sandbox
  const semSandbox = process.env.AUC_SEM_SANDBOX === '1' || !existsSync(SANDBOX_EXEC);
  if (semSandbox) return isStop ? avisaSemSandbox(input) : 0;
  return isStop ? stop(input) : postToolUse(input);
}

process.exit(main());
