#!/usr/bin/env bash
# PreToolUse guard (L5, DETERMINISTIC). Four jobs, silent (exit 0) otherwise:
#  1. PR gate: block PR creation (gh pr create / gh api .../pulls POST / MCP
#     create_pull_request / REST and GraphQL without gh: curl, wget, httpie, inline code of an
#     interpreter / gh called from inside the interpreter program or script) until the lv7 sentinel of the
#     repo+branch (/tmp/auc-review-ok.d/<sha256(raiz|ramo)[:24]>, D9) exists AND matches
#     the reviewed work (repo + branch + diff hash). ONE-SHOT: consumed when
#     the gate passes — one review per PR (re-issue of the same call: see D9). The gate only DENIES: when it passes, it stays quiet and the
#     normal permission flow decides the line. Never emits allow (see end of the script).
#  2. Branch guard: deny `git push` targeting main/master (git-workflow.md:
#     everything via PR), force included — fs-guard.mjs also denies: defense in depth.
#     `gh repo create --push` is always denied: gh pushes the HEAD of the --source (or does
#     `--mirror`, if bare), a target the gate does not prove; `git push -u origin <branch>` proves it.
#  3. Secret-read guard: deny Bash reads of .env*/keys/credentials — closes the
#     bypass around the native Read(.env*) deny (cat/rtk read are Bash, not Read).
#     Defense in depth, FROZEN: the boundary is the Bash sandbox (see "Boundary
#     with the sandbox" below). A new read route goes to the denyRead of the sandbox config, not here.
#  4. `--arm`: called by hand (`bash pr-gate.sh --arm`), writes its token into the sentinel of the repo+branch
#     of the cwd. It is the ONLY way to arm the gate — `touch` no longer works.
#
# Detection runs TOKENIZED in python3 (shlex), not by substring: `git 'push'`,
# `git  push`, `/usr/local/bin/gh pr create`, `\gh pr create` and `bash -c "gh pr
# create"` slipped through the `case *"git push"*`, and the loose match of
# verb+file denied a command that only MENTIONED a secret (lv7 review 2026-08-18,
# all reproduced by running the hook).
#
# --- D1 (real false positive): effective dir comes from the COMMAND, not from the session -------
# The branch guard resolved the branch in the cwd of the SESSION. `cd /outro/repo && git push`
# in a repo on a feature branch was denied with "Push direto em master bloqueado"
# only because the session was sitting in a repo on master. Now the hook follows
# `cd` (relative, chained, with `;`, with quotes) and `git -C <path>` — using the
# same shlex tokenizer that already existed — and resolves the branch THERE.
# Indeterminate (unexpanded variable, glob, `cd -`, nonexistent dir) KEEPS the
# last resolved dir — it does not go back to the session. In real bash a failing `cd` does not
# undo the previous one when the segments are separated by `;`, so resetting here
# allowed a push to master. With no resolved `cd`, the dir is the session one.
#
# --- D8: the lv7 sentinel stops being a global boolean -------------------------
# /tmp/auc-review-ok was only file presence: reviewing in repo A allowed opening a PR
# in repo B (and any diff in A itself) until the first consumption. Now the allow
# requires the sentinel to match `repo|branch|hash(diff)` of the dir where the PR is
# being opened. A single way to arm: the token inside the sentinel itself,
# written by `bash pr-gate.sh --arm` run from inside the reviewed repo.
# The sentinel NO longer accepts an empty file (the old `touch /tmp/auc-review-ok`). The
# version with a stamp in a separate file tried to preserve that habit and the security
# review knocked it down: the stamp was written when the hook merely ANALYZED the
# `touch` in PreToolUse, that is BEFORE (and independent of) the user approval —
# with an empty sentinel left over from a previous cycle, a DENIED `touch` already
# allowed a PR of a diff never reviewed. Now the full token has to be inside the
# sentinel itself, and whoever writes it is `pr-gate.sh --arm`, which only exists if the
# shell really executed.
#
# --- D9 (2026-11-20): one sentinel per repo+branch, and the rtk re-issue ------
# With 9 sessions in parallel worktrees, the global sentinel was a single file: the --arm of one session
# overwrote the other and its PR was denied as "OUTRO trabalho". Now each raiz|ramo has
# its own file in /tmp/auc-review-ok.d/ (name = sha256(raiz|ramo)[:24]; a worktree has its own root). The
# dir has to be OURS, non-symlink and 0700 (only the --arm creates it); the files are opened by the fd of the
# dir with the same protections as before (O_NOFOLLOW, owner, regular). What allows is still the
# EXACT match of the whole token `raiz|ramo|hash(diff)` — the file name only chooses which one to read.
# A line with two PRs stays denied even with both works armed (one sentinel, one PR).
#
# Re-issue: rtk-rewrite.sh runs in PARALLEL to this hook and returns `updatedInput` with
# `rtk gh pr create ...`. In auto mode the app refuses the rewritten call without a verdict and tells it to
# re-issue — but this hook already consumed the sentinel in the analysis (the consumption is in PreToolUse, before
# knowing whether the call runs). The re-issue was denied as "lv7 review nao rodou". Minimal rule: when
# consuming via Bash, it writes `<chave>.usado` with the token, the time, the hash of the call (cwd + command without
# the `rtk ` that the rewrite inserts, horizontal whitespace collapsed) and how many `rtk ` it had.
# With no sentinel, it lets through ONCE (erases the record) the call with the SAME exact token, the SAME hash,
# MORE `rtk ` than the consumed one (the rewritten form, which the app accepts) and up to GRACA_S seconds later.
# Why it does not reopen the hole: the one-shot exists so that NOT reviewed work does not become a PR, and here the
# token (diff) is the same; the SAME call repeated is denied as before; a different command (another --base,
# another title, another line) is denied; MCP and the lean-ctx shell (no rtk) have no grace; and if the 1st call really ran (rtk off), the re-issue
# asks gh for the same head+base, which it refuses as a duplicate PR. The record is ours, 0600, in a dir
# 0700: only whoever already consumes the sentinel writes it.
#
# Duplicates ~40 lines of tokenizer from fs-guard.mjs on purpose: this hook already
# depends on python3 for the JSON and is called as `bash pr-gate.sh` in
# settings.json — sharing code would require a symlink and new wiring to
# save less than the risk of the gate failing to load costs.
#
# Does NOT honor AUC_HOOKS_OFF, unlike the other hooks: the way past
# the gate is to run the lv7 and arm the sentinel, not to turn the gate off.
#
# --- Real fail-closed (audit 2026-10-05 HS-04) ---------------------------
# A hook that exceeds the timeout (5s in settings.json) or exits with rc != 0/2 is a
# NON-blocking error: the tool call went on as if the gate did not exist. Two holes:
# pathological parse/slow git (timeout) and a syntax error in the working tree (the hook is
# a symlink to the checkout). Now: git with a 2s timeout (exceeding = deny), a 3.5s watchdog
# in Python (SIGALRM with default action kills even inside a regex in C) and the bash
# wrapper at the end converts ANY exit != 0 of the Python into deny.
#
# --- Boundary with the sandbox (2026-10-06) ---------------------
# A string denylist does not close secret reads nor an obfuscated command: each round of T2 found a
# new route. With the Bash sandbox on (Seatbelt), two guarantees come from the OS, not from this hook:
#  - denyRead: the paths in the denyRead list (.env*, ~/.ssh, ~/.aws, ~/.config/gh, keychain etc.) give
#    EPERM to any reader, copy, link, name assembled at runtime or script written before. ONLY what
#    the list denies: a pattern relative to the cwd (`*.pem`, `*.key`, `id_rsa*` without `//**/`) does not hold
#    outside the cwd, and a name outside it (a project `.npmrc`, `auth.json` outside .codex) stays with only the
#    denylist here. A hole of those is closed in the list, not here;
#  - no GitHub credential in there (gh does not even start, git/ssh without auth, GH_TOKEN out): push and
#    PR done by any path die in the sandbox.
# Both presuppose that the sandbox does not write to the hooks: they run OUTSIDE it, without a prompt, on the next
# call. denyWrite on hooks/ of this repo and on ~/.claude/hooks is part of the boundary.
# What is left is the retry OUTSIDE the sandbox, which the ask rule `Bash(dangerouslyDisableSandbox:true)`
# shows to a human in every mode (including auto/bypass). This hook runs on it too and covers the
# direct form. Old T2 findings closed by the sandbox, no new pattern here: zsh glob qualifier
# that executes (`*(e:..:)`, `*(+cmd)`); `.env` read by recursion/copy/file/execution
# (`grep -r`, `rg -g`, `find -exec`, `cp .env /dev/stdout`, `tar`, `sh .env`, `./.env`); readers
# outside READ_VERBS, xargs with builtin, dynamic name or by env; names outside SENSIVEL
# (`.envrc`, `~/.aws/*`, `~/.config/gh/*`, ...); a program that runs a command (`awk system()`,
# `vim -c !`); script by fd dup (`exec 3<<<..; sh <&3`); `gh codespace ssh -- git push`;
# GitLab (`glab`, `push -o merge_request.create`: no host nor credential in the allowlist);
# `ctx_call`/`ctx_compose` of lean-ctx (mcp-read-guard of the same config); self-armed `--arm` (the sandbox does not
# write to /tmp/auc-review-ok.d). Known residual: a git blob (`git show HEAD:.env`) is not a path.
# Without that config in place (sandbox off), these findings apply again.
#
# Covered routes: Bash, mcp__github__create_pull_request and the lean-ctx MCP shell
# (mcp__lean-ctx__ctx_shell / mcp__lean-ctx__shell — reads tool_input.command; MC-01).
# Audit refs: HS-01/02/03/04, GAP-LV7-RESET, GAP-PUSH-MAIN, GAP-MCP-PR-BYPASS, D1, D8, D9,
# 2026-10-05: HS-04, P1-09, MC-01
set -euo pipefail

PR_GATE_PY='
import fnmatch, glob, hashlib, itertools, json, os, posixpath, re, shlex, signal, stat, subprocess, sys, time
import urllib.parse

MODO_ARM = len(sys.argv) > 1 and sys.argv[1] == "--arm"
# `--arm` runs by hand: no time budget and with a more patient git.
GIT_TIMEOUT_S = 30 if MODO_ARM else 2

SENTINEL_DIR = "/tmp/auc-review-ok.d"
# window for the re-issue of the SAME call after the consumption (see "D9" in the header)
GRACA_S = 60
READ_VERBS = {"cat","head","tail","less","more","bat","strings","grep","rg","sed","awk",
              "cut","sort","base64","xxd","od","source","nl","tac","rev","column","jq","yq",
              "gawk","mawk","nawk","gsed","ggrep"}
# 1st operand is a pattern/filter, not a file
PATTERN_FIRST = {"grep","rg","sed","awk","jq","yq","gawk","mawk","nawk","gsed","ggrep"}
# awk/sed/grep/rg/jq: which token is the PROGRAM/pattern depends on the flags (`-e`, `--expression=`, `--source`,
# `-f arq`, `-v f=.env`, `-A 3`). A denylist of constructs that open files does not converge: `sed \x271!r .env\x27`,
# `\x27/a/Ir .env\x27`, the `e` flag of `s///e`, `awk -v f=.env`, ARGV and `@include` slipped through (lv7 T2 round 5).
# `_pf_partes` splits by POSITION (program texts, files read, values of other flags).
_PF_FAM = {"awk": "awk", "gawk": "awk", "mawk": "awk", "nawk": "awk", "sed": "sed", "gsed": "sed",
           "grep": "grep", "ggrep": "grep", "rg": "rg", "jq": "jq", "yq": "jq"}
# short letters that consume a value: (program text, file, other value). ONLY letters that SURELY take a value:
# marking too many throws the file in the place of the pattern (`grep -r KEY .env` with the `-r` eating `KEY`).
_PF_CURTA = {"awk": ("e", "fEil", "vFW"), "sed": ("e", "f", "l"), "grep": ("e", "f", "ABCmdD"),
             "rg": ("e", "f", "ABCmgtTjMrE")}
_PF_LONGA = {"awk": ({"source"}, {"file", "exec", "include", "load"}, {"assign", "field-separator"}),
             "sed": ({"expression"}, {"file"}, {"line-length"}),
             "grep": ({"regexp"}, {"file"}, {"after-context", "before-context", "context", "max-count"}),
             "rg": ({"regexp"}, {"file"}, {"after-context", "before-context", "context", "max-count", "glob",
                                           "type", "type-not", "threads", "replace", "encoding"})}
# sed program that neither opens a file nor runs a command: only `s///` (no e/w flag), `y///` and
# one-letter commands, with a simple address. Outside that (r R e w W F a i c, `{}`, delimiter `\c`) with a
# sensitive literal = deny. When in doubt the regex does not match and denies: it only costs a false positive.
_SED_END1 = r"(?:\d+(?:~\d+)?|\$|/(?:[^/\\\n]|\\.)*/[IM]*)"
_SED_END = _SED_END1 + r"(?:\s*,\s*(?:" + _SED_END1 + r"|[+~]\d+))?\s*!?\s*"
_SED_SEGURO = re.compile(
    r"\s*(?:(?:" + _SED_END + r")?(?:"
    r"s(?P<d>[^\s\w\\])(?:(?!(?P=d))[^\\\n]|\\.)*(?P=d)(?:(?!(?P=d))[^\\\n]|\\.)*(?P=d)[gpiImM0-9]*"
    r"|y(?P<y>[^\s\w\\])(?:(?!(?P=y))[^\\\n]|\\.)*(?P=y)(?:(?!(?P=y))[^\\\n]|\\.)*(?P=y)"
    r"|[dpPDNngGhHxz=]|[lqQ]\s*\d*|\{|\})\s*(?:[;\n]\s*|$|(?=\})|(?<=\{)))+", re.S)
# yq opens a file through its own program (`load_str(".env")`, `load`, `load_base64`, `load_props`, `load_xml`).
# ONLY text with load*( is checked: `jq \x27.env\x27 package.json` and `yq \x27.env\x27 x.yml` are an object path.
_YQ_LOAD = re.compile(r"load\w*\s*\(")
# awk only reads a file named in the program by getline, ARGV/ARGC (new operand), system/pipe (shell) or
# @include/@load (gawk). With none of them, `.env` in the program is text/regex (`awk \x27/.env/\x27 README.md`).
_AWK_ABRE = re.compile(r"getline|system|\||ARGV|ARGC|@include|@load")
_AWK_SHELL = re.compile(r"system|\|")
# name by family: `python3.14`/`pypy3`/`/opt/homebrew/bin/python3.14` (the Homebrew python3 is 3.14),
# `nodejs`/`tsx`/`ts-node`, `lua`/`rscript`/`julia`. The set of 10 exact names left any
# version with a suffix outside the interpreter guard (lv7 T2 N2). `nome()` already returns lowercase.
_INTERP_RX = re.compile(r"(python|pypy)[0-9.]*|node(js)?|deno|bun|tsx|ts-node|perl[0-9.]*|ruby[0-9.]*"
                        r"|php[0-9.]*|osascript|lua(jit)?[0-9.]*|rscript|julia")

class _Interpretadores:
    def __contains__(self, nm):
        return bool(nm) and _INTERP_RX.fullmatch(nm) is not None

INTERPRETERS = _Interpretadores()

def _familia(nm):
    for pre, fam in (("python", "python3"), ("pypy", "python3"), ("node", "node"), ("tsx", "node"),
                     ("ts-node", "node"), ("perl", "perl"), ("ruby", "ruby"), ("php", "php"), ("lua", "lua")):
        if nm.startswith(pre):
            return fam
    return nm
# inline code flag PER interpreter, loose or at the end of a cluster (`-pe`, `-ne`, `-Ic`). The previous single
# regex treated `node -r`/`ruby -r` (require of a FILE) and `node -c` (checks a FILE) as code:
# `node -r ./.e* x.js` escaped the glob and node printed the .env line in the SyntaxError (lv7 T2 E2).
_FLAG_NODE = r"-[pe]{1,2}|--(eval|print)(=.*)?"
FLAG_CODIGO = {"python": r"-[A-Za-z]*c", "python2": r"-[A-Za-z]*c", "python3": r"-[A-Za-z]*c",
               "node": _FLAG_NODE, "bun": _FLAG_NODE, "deno": _FLAG_NODE, "perl": r"-[A-Za-z]*[eE]",
               "ruby": r"-[A-Za-z]*e", "php": r"-[rBRE]", "osascript": r"-e", "lua": r"-e",
               "rscript": r"-e", "julia": r"-e|--eval"}
# interpreter flags that take a separate VALUE (`node -r mod -e ...`): the value is not the 1st operand
FLAG_VALOR = {"-r", "--require", "--import", "--loader", "--experimental-loader", "-W", "-X", "-I", "-M"}

def flag_codigo(cabeca, a):
    rx = FLAG_CODIGO.get(_familia(cabeca))
    return bool(rx) and re.fullmatch(rx, a, re.S) is not None

# `<.e*>` is the glob operator of perl (T2 E2)
CHAMA_SHELL = re.compile(r"system|popen|exec|spawn|subprocess|child_process|shell|`|%x|qx|passthru|"
                         r"proc_open|Open3|do shell script|glob\b|globSync|Dir\[|<[^<>]*[*?][^<>]*>", re.I)
EXFIL = {"curl","wget","scp","rsync","nc","ncat"}
SHELLS = {"bash","sh","zsh","dash","ksh","fish","csh","tcsh"}
CATCHALL_FORA = {"git", "gh", "echo", "printf", "xargs", "find", "eval", "source", ".", "[", "[[", "test"}
# requires a NAME before the extension: a bare `.key` is a jq filter, `server.key` is a secret
# IGNORECASE: APFS is case-insensitive, `cat .ENV` opens the .env (lv7 T2 item 5). `.ssh/<qualquer>` except
# config/known_hosts/authorized_keys/*.pub: a key with its own name (`~/.ssh/github`) has no extension.
SENSIVEL = re.compile(r"(^|/)\.env(\.[A-Za-z0-9_-]+)?$|[^/]+\.(pem|key|credentials|p12|pfx)$"
                      r"|(^|/)(id_rsa|id_ed25519|id_ecdsa|auth\.json|\.netrc|\.npmrc)$"
                      r"|(^|/)\.aws/credentials$"
                      r"|(^|/)\.ssh/(?!(config|known_hosts(\.old)?|authorized_keys)$)(?![^/]*\.pub$)[^/]+$",
                      re.IGNORECASE)
# sed accepts the name GLUED to the command (`r.env`, `1r.env`, `Rid_rsa`, `w.npmrc`): SENSIVEL anchors the name on
# `^` or `/` and the piece `1r.env` did not match (round 6). For a NOT safe sed program, the name counts loose.
_SENS_SOLTO = re.compile(SENSIVEL.pattern.replace("(^|/)", ""), re.IGNORECASE)

# Indirection (P1-09): the read guard only saw a LITERAL argument. `f=.env.test; grep X "$f"`,
# `for f in .env.local; do cat "$f"; done` and `cat $(ls .env*)` read the secret with no decision at all.
# State of the WHOLE LINE (including bodies of bash -c/eval): "lit" = some sensitive literal appears;
# "lig" = a sensitive literal was BOUND to a variable (assignment, export/local, for/select-in, array,
# read/mapfile, printf -v, `env` of the tool). Best-effort: a string denylist does not close the class
# (interpreter, base64, list file); the real defense is not having prod credentials on disk.
# "toks": the sensitive literals themselves, so xargs discounts the pattern of grep itself (lv7 T1 M2).
SENS = {"lit": False, "lig": False, "toks": []}

# Concrete secret names to match a glob by fnmatch. Replacing the wildcard with "", "x", ".x", "env"
# does not cover a glob that cuts the name in the middle: `.e*`, `.en?.local`, `.[e]nv.local` (lv7 T1 2026-10-05).
SECRET_NOMES = (".env", ".env.local", ".env.development", ".env.development.local", ".env.production",
                ".env.production.local", ".env.test", ".env.test.local", ".env.staging", ".env.prod",
                ".env.dev", ".netrc", ".npmrc", "id_rsa", "id_ed25519", "id_ecdsa", "auth.json")

def _glob_sensivel(p, so_ponto=False):
    """glob that MAY match a secret, by the fixed list. so_ponto=True (the caller expanded on disk): only the
    names with a dot (.env*, .netrc, .npmrc) — the rest stays with the real expansion, otherwise `cat src/auth.*`
    became a false positive of auth.json (lv7 T2 item 6)."""
    if not re.search(r"[*?\[]", p):
        return False
    if any(SENSIVEL.search(re.sub(r"\[[^\]]*\]|[*?]+", rep, p)) for rep in ("", "x", ".x", "env")):
        return True
    base = p.rstrip("/").rsplit("/", 1)[-1]
    lit = re.split(r"[*?\[]", base, maxsplit=1)[0]
    # fnmatch does not know `[^x]` (negation in bash) nor the POSIX class `[[:alpha:]]`: `.[^x]nv.local`
    # slipped through. Every bracket expression becomes `?` (over-approximates 1 char: safe).
    base_fn = re.sub(r"\[(?:\[:[a-z]+:\]|[^\]])+\]", "?", base)
    for alvo in SECRET_NOMES:
        # bash without dotglob: a wildcard never matches the leading `.`, so a name with a dot only matches a glob that
        # STARTS with a literal `.`. A name without a dot requires a literal prefix >= 2, otherwise `*` and `*.json`
        # (common and legitimate) would match id_rsa/auth.json and become a false positive.
        if alvo.startswith(".") and not base.startswith("."):
            continue
        if not alvo.startswith(".") and (so_ponto or len(lit) < 2):
            continue
        if fnmatch.fnmatchcase(alvo, base_fn.lower()):     # SECRET_NOMES is lowercase; APFS ignores case
            return True
    return False


def _glob_no_disco(p, base):
    """expands the glob against the disk, as the shell would, and returns the sensitive names it catches:
    covers `cat i*`, `cat *_rsa`, `cat ~/.ssh/??_*` and `~/.aws/cred*`, which the fixed list does not catch without
    a false positive (lv7 T2 item 6). None = no way to expand (uncertain dir, error): the caller uses the list."""
    if not re.search(r"[*?\[]", p):
        return None
    alvo = os.path.expanduser(p)
    if not os.path.isabs(alvo):
        if not base:
            return None
        alvo = os.path.join(base, alvo)
    fixo = []
    for parte in alvo.split("/"):
        if re.search(r"[*?\[]", parte):
            break
        fixo.append(parte)
    if not os.path.isdir("/".join(fixo) or "/"):
        return None       # dir does not exist yet (may be born on the same line): the disk proves nothing
    try:
        achados = list(itertools.islice(glob.iglob(alvo), 500))
    except Exception:
        return None
    return [a for a in achados if SENSIVEL.search(a)]

def _eh_template(p):
    """`.env.example` is a versioned template: exempts only the file ITSELF. The exemption by substring read the
    secret via `cat x.env.example/../.env`, with `mkdir x.env.example` before (lv7 T2 E3)."""
    p = (p or "").rstrip("/")
    return p.rsplit("/", 1)[-1].lower() == ".env.example" and ".." not in p.split("/")

# splits the names inside an arg/code: everything that does not go into a path. The old list (quotes,
# parentheses, bracket, comma, space, `;` and backtick) left `cat<.env` (os.system) and `"<.env"` (open
# of perl) whole, and SENSIVEL anchors at the start of the name (lv7 T2 E5). `[`/`]` stay in the piece: the
# whole glob is tested before.
PEDACO_SEP = r"[^A-Za-z0-9_./~*?\[\]-]+"

def parece_sensivel(p):
    """literal that points (or, as a glob, MAY point) to a secret. `.env.example` is a template."""
    if not p or _eh_template(p):
        return False
    if re.fullmatch(r"(\.[A-Za-z_][A-Za-z0-9_]*){2,}", p) and not re.match(r"\.env(\.|$)", p, re.I):
        return False      # `.data.key` is a jq/object path, not a file
    return bool(SENSIVEL.search(p)) or _glob_sensivel(p)

def pecas(tok):
    # without cutting at the last `@` before: a `#@` at the end of inline code threw away the code and the literal
    # (lv7 T2 N1). The split already cuts at `@` and at `<` (`-d@.env`, `cat<.env`).
    return [x for x in re.split(r"[\x27\"(),;=\s@<]+", (tok or "").strip()) if x]

_PRAZO = {"on": False}       # time budget armed (see ORCAMENTO_S)

def _desarma():
    """Decision made / analysis finished. The flag alone is not enough: with the timer still running, a
    SIGALRM at interpreter finalization (handler already back to SIG_DFL) kills the process after
    the deny is printed -> rc -14, which the harness treats as a non-blocking error (lv7 T1 2026-10-05).
    Without SIG_IGN: a signal already fired falls into the handler, which with the flag down does nothing."""
    _PRAZO["on"] = False
    if hasattr(signal, "setitimer"):
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)

def out(decision, reason=None):
    _desarma()                 # before the print: a late SIGALRM does not print a 2nd JSON
    payload = {"hookEventName": "PreToolUse", "permissionDecision": decision}
    if reason:
        payload["permissionDecisionReason"] = reason
    print(json.dumps({"hookSpecificOutput": payload}), flush=True)
    sys.exit(0)

def deny(reason):
    out("deny", reason)

_GIT_MEMO = {}

def git_out(d, args, timeout=None, ctx=None):
    """`ctx` = {"c": ["-c", "k=v", ...], "env": {...}} of the analyzed command: the subprocess reads the
    SAME config that the real git will read (`-c`, `include.path`, HOME, XDG_CONFIG_HOME,
    GIT_CONFIG_*). Reimplementing the config resolution by hand let `git -c include.path=f push`
    and `HOME=/x git push` through (2026-09-22).
    Timeout DENIES (HS-04): returning \x22\x22 made a half-read config (e.g.: remote.<r>.push)
    fall to the default and allow the push; and the old timeout (5s) was the very budget of the hook.
    Memoized by (dir, args, ctx): the analysis is static (nothing runs between the queries), and a
    long line repeated the same subprocess per segment until it passed the timeout of the hook."""
    ctx = ctx or {}
    chave = (d, tuple(args), tuple(ctx.get("c") or []), tuple(sorted((ctx.get("env") or {}).items())))
    if chave in _GIT_MEMO:
        return _GIT_MEMO[chave]
    env = dict(os.environ)
    env.update(ctx.get("env") or {})
    try:
        r = subprocess.run(["git", "-C", d or "."] + list(ctx.get("c") or []) + args, capture_output=True,
                           text=True, errors="replace", timeout=min(timeout or GIT_TIMEOUT_S, GIT_TIMEOUT_S),
                           env=env)
        _GIT_MEMO[chave] = r.stdout.strip() if r.returncode == 0 else ""
        return _GIT_MEMO[chave]
    except subprocess.TimeoutExpired:
        if MODO_ARM:
            sys.stderr.write("lv7: git demorou demais em " + (d or ".") + "\n")
            sys.exit(1)
        deny("git demorou mais de " + str(GIT_TIMEOUT_S) + "s em \x27" + (d or ".") + "\x27 e o gate nao "
             "conseguiu provar o alvo. Fail-closed de proposito: tente de novo ou rode os passos separados.")
    except Exception:
        return ""             # timeout/error does not enter the memo

# ---------- effective dir of the command (D1) ----------

def resolver_dir(base, alvo, incerto=False, home="", til=True):
    """Resolves <alvo> against <base>. Returns None when it is NOT possible to determine without
    executing anything — and whoever calls treats None as an indeterminate destination (fail-closed):
    - `$VAR`/`${..}`/substitution/glob: the hook does NOT have the shell environment. Expanding with the env
      of the hook process resolved `git -C "$PWD"` in the cwd of the SESSION, not in that of the previous `cd`;
    - `~` with HOME changed in the line (`home=None`), `~user`/`~+`/`~-`, or `til=False` (the shell only
      expands `~` at the start of the word: in `--source=~/x` it arrives literal);
    - relative over an uncertain base (`incerto`): the base may be another repo;
    - nonexistent dir;
    - `..` crossing a symlink: the shell `cd` is LOGICAL (`M/l/..` = M), the chdir of git/gh is
      PHYSICAL (`M/l/..` = parent of the target of `l`). When the two diverge, nobody knows which one holds.
    Returns the LOGICAL path (normpath): it is the $PWD that the shell keeps for the next `cd ..`."""
    if not alvo or SUBST in alvo or re.search(r"[$`*?\[\]{}]", alvo):
        return None
    if alvo.startswith("~"):
        if home == "":
            home = os.path.expanduser("~")
        if not til or not home or not (alvo == "~" or alvo.startswith("~/")):
            return None
        alvo = home + alvo[1:]
    if not os.path.isabs(alvo):
        if incerto:
            return None
        alvo = os.path.join(base or ".", alvo)
    logico = os.path.normpath(alvo)
    if not os.path.isdir(logico) or os.path.realpath(logico) != os.path.realpath(alvo):
        return None
    return logico

_CD_FLAG = re.compile(r"-[LPe@qs]+")   # -L/-P/-e/-@ (bash), -q/-s (zsh): do not change the target

def aplicar_cd(base, args, incerto=False, home="", cdpath=False, pushd=False):
    """`cd`/`pushd`/`chdir` changes the dir of the FOLLOWING segments (`cd x && git push`). None =
    only the shell resolves: `cd -` (OLDPWD), `-N`/`+N` (zsh stack), `pushd -n`/unknown flag,
    bare `pushd` (swaps the top of the stack), 2 operands (zsh `cd velho novo` substitutes in $PWD),
    and a BARE relative name with CDPATH active (bash searches CDPATH BEFORE the cwd)."""
    ops, i = [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--" and not ops:
            ops += args[i:]   # after `--` everything is an operand, including a dir that starts with `-`
            break
        if a == "-":
            return None
        if not ops and len(a) > 1 and a[0] in "-+":
            if a[0] == "-" and _CD_FLAG.fullmatch(a):
                continue
            return None
        ops.append(a)
    if not ops:
        return None if pushd else resolver_dir(base, "~", incerto, home)
    if len(ops) > 1:
        return None
    alvo = ops[0]
    if cdpath and not alvo.startswith(("/", "~")) and not re.match(r"\.\.?(/|$)", alvo):
        return None
    return resolver_dir(base, alvo, incerto, home)

# ---------- lv7 sentinel (D8) ----------

def abrir_dir_sentinel(criar=False):
    """fd of the sentinels dir (D9), only if it is a real dir (O_NOFOLLOW), OURS and with no
    group/other bit. /tmp is world-writable with the sticky bit: another user can create the dir before us
    (wrong owner -> refuses, fail-closed) but cannot rename or erase ours. Every access to the files
    goes through the fd (dir_fd), so swapping the path after this check does not change the dir read.
    `criar` only in --arm: the PreToolUse never writes. Returns None = absent/not trustworthy."""
    if criar:
        try:
            os.mkdir(SENTINEL_DIR, 0o700)
        except FileExistsError:
            pass
        except OSError:
            return None
    try:
        fd = os.open(SENTINEL_DIR, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not (st.st_mode & 0o077):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None

def chave(token):
    """Name of the sentinel of a work: sha256(raiz|ramo)[:24]. A worktree or branch = one file, and
    the --arm of one session no longer overwrites that of another (D9). The hash of the diff is left out on purpose:
    re-arming the same branch with a new diff REPLACES the old token. A collision only swaps one sentinel for the
    other: what allows is the exact match of the whole token, not the file name."""
    return hashlib.sha256(token.rsplit("|", 1)[0].encode("utf-8", "replace")).hexdigest()[:24]

def ler_seguro(nome, dfd):
    """Reads a file from the sentinels dir only if it is regular, NOT a symlink (O_NOFOLLOW) and OURS.
    Covers the classic attack of world-writable /tmp: another user plants the
    sentinel (or a symlink to a file they control) and opens the gate.
    O_NONBLOCK: open(O_RDONLY) on a fifo planted at the path waited for a writer, and the deny only
    came out via the time budget (3.5 s, wrong reason, ~1.5 s of margin until the 5 s kill of the harness). With the
    flag the open returns right away and the fstat refuses; on a regular file nothing changes (2026-10-06).
    Returns None = absent/not trustworthy; \x22\x22 = exists and is empty."""
    if dfd is None:
        return None
    try:
        fd = os.open(nome, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return None
        return os.read(fd, 8192).decode("utf-8", "replace").strip()
    except OSError:
        return None
    finally:
        os.close(fd)

def escrever_seguro(nome, texto, dfd):
    """Writes only to a regular, non-symlink and OURS file, checking the owner BEFORE
    truncating. Covers the sentinel becoming a write/truncate primitive on a file of
    another user. Returns True only when it really wrote.
    O_NONBLOCK: a fifo without a reader fails with ENXIO instead of hanging the --arm, which runs outside the time
    budget (with a reader, the fstat refuses)."""
    if dfd is None:
        return False
    try:
        fd = os.open(nome, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0), 0o600, dir_fd=dfd)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return False
        os.ftruncate(fd, 0)
        os.write(fd, texto.encode("utf-8"))
        return True
    except OSError:
        return False
    finally:
        os.close(fd)

def contexto_lv7(d):
    """Identity of the reviewed work: repo + branch + content hash (top commit +
    uncommitted diff + untracked). Covers D8 in both directions: the sentinel
    of repo A does not open a PR in repo B, and a commit/edit after the review invalidates the
    review. Without a repo there is no context (\x22\x22) — and a sentinel without context is
    exactly the global boolean that we are killing."""
    raiz = git_out(d, ["rev-parse", "--show-toplevel"])
    if not raiz:
        return ""
    ramo = git_out(d, ["symbolic-ref", "--short", "HEAD"]) or "DETACHED"
    topo = git_out(d, ["rev-parse", "HEAD"]) or "SEM-COMMIT"
    sujo = git_out(d, ["diff", "HEAD"]) + "\n" + git_out(d, ["ls-files", "--others", "--exclude-standard"])
    dig = hashlib.sha256((topo + "\x00" + sujo).encode("utf-8", "replace")).hexdigest()
    return raiz + "|" + ramo + "|" + dig[:16]

def curto(token):
    p = (token or "").split("|")
    if len(p) != 3:
        return "vazio" if not token else "invalido"
    return os.path.basename(p[0]) + "@" + p[1] + "#" + p[2][:8]

_RTK_TOK = re.compile(r"(?<![^\s;&|()])rtk[ \t]+")

def assinatura_chamada():
    """(hash, n) of the tool call that consumes the sentinel, so the grace (D9) accepts only the RE-ISSUE of it in the
    form of the rtk-rewrite. The rewrite puts `rtk ` in front of the commands (`cd x && rtk gh pr create ...`)
    and trims whitespace at the ends: the hash is of the command without those `rtk `, with HORIZONTAL WHITESPACE collapsed
    (line break NOT: in the shell it separates commands, and `gh pr create\n--base x` would become another call), and `n`
    counts the `rtk `. Bash only: the rtk-rewrite only has a Bash matcher, so the lean-ctx shell and MCP are never
    rewritten and have no grace (None).
    It does not decide anything alone: the re-issued line goes through the whole analysis again and the token has to
    match exactly."""
    if tool != "Bash":
        return None
    corpo = re.sub(r"[ \t]+", " ", _RTK_TOK.sub("", cmd)).strip()
    h = hashlib.sha256((cwd + "\x00" + corpo).encode("utf-8", "replace")).hexdigest()
    return h, len(_RTK_TOK.findall(cmd))

def graca(token, dfd):
    """Re-issue of the call that just consumed the sentinel: same exact token, same command except for
    the `rtk ` of the rewrite, MORE `rtk ` than the consumed one had (it is the rewritten form, which the app accepts;
    the SAME call repeated stays one-shot) and at most GRACA_S seconds later.
    Returns (valid, reason for the no)."""
    reg = (ler_seguro(chave(token) + ".usado", dfd) or "").split("\n")
    if len(reg) != 4 or reg[0] != token:
        return False, ""
    try:
        idade, n_antes = time.time() - int(reg[1]), int(reg[3])
    except ValueError:
        return False, ""
    if idade < 0 or idade > GRACA_S:
        return False, ("o sentinel deste trabalho foi consumido ha " + str(int(idade)) + "s, fora da janela de "
                       "reemissao (" + str(GRACA_S) + "s). Rearme:  bash ~/.claude/hooks/pr-gate.sh --arm")
    agora = assinatura_chamada()
    if agora is not None and reg[2] == agora[0] and agora[1] > n_antes:
        return True, ""
    if agora is not None and reg[2] == agora[0]:
        return False, ("esta MESMA chamada ja consumiu o sentinel ha " + str(int(idade)) + "s (one-shot). Se o "
                       "app a recusou porque o rtk a reescreveu, reemita ja na forma reescrita, com `rtk ` na "
                       "frente do gh e o resto igual: passa uma vez, sem rearmar.")
    return False, ("o sentinel deste trabalho foi consumido por OUTRA chamada ha " + str(int(idade)) + "s "
                   "(one-shot: uma revisao, um PR). Novo PR exige lv7 e  bash ~/.claude/hooks/pr-gate.sh --arm")

def _reivindicar(nome, dfd):
    """Atomic claim of `nome`: rename to a UNIQUE name and only then unlink. Parallel tool calls that
    read the SAME valid sentinel compete here and only one wins (lv7 T2 2026-10-05). The claim was the
    unlink itself, and on APFS two parallel unlinks of the same name came out both successful
    (lv7 T2 2026-11-20: ~6-15/40 rounds with 2 PRs per review, on HEAD too); rename: 0 in 80.
    A `*.c<pid>.<rand>` is left over if the hook dies midway: harmless, the sentinel was already spent."""
    alvo = nome + ".c" + str(os.getpid()) + "." + os.urandom(4).hex()
    os.rename(nome, alvo, src_dir_fd=dfd, dst_dir_fd=dfd)
    try:
        os.unlink(alvo, dir_fd=dfd)
    except OSError:
        pass

def consumir(token, via):
    """one-shot: the next PR requires a new lv7 (claim in _reivindicar). Consuming the sentinel writes the `.usado`
    record (token, time, call) of the grace; going through the grace claims the record, so the
    re-issue is also one-shot."""
    dfd = abrir_dir_sentinel()
    if dfd is None:
        return False
    try:
        k = chave(token)
        if via == "graca":
            _reivindicar(k + ".usado", dfd)
            return True
        _reivindicar(k, dfd)
        assin = assinatura_chamada()
        if assin is not None:
            escrever_seguro(k + ".usado", "\n".join([token, str(int(time.time())), assin[0], str(assin[1])]), dfd)
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)

# dirs whose PR gate passed on this line. The consumption of the sentinel only happens at the END of the script,
# after ALL the segments: leaving at the 1st `gh pr create` (out() does sys.exit) let the rest of the line through
# without analysis — `gh pr create; git push origin main` -> allow (lv7 T2 2026-10-04).
PR_LIBERADO = []
# PR that passed the gate in ANY reading of the line (continuation in quotes, lexical pass). Decides the
# consumption at the end; PR_LIBERADO stays per reading and only counts "more than one PR". Discarding the PR of
# a reading left the sentinel unconsumed when only that reading saw the PR (lv7 round 4, N4).
PR_VISTO = []
# `pr-gate.sh --arm` on the SAME line as a PR: the sentinel is consumed here, in the analysis, and the --arm
# runs AFTER and re-arms — the next PR goes out without review (`gh pr create; bash pr-gate.sh --arm`,
# lv7 T2 2026-10-05). Accumulates across the passes, like PR_VISTO.
REARME = []

def pr_gate(d, incerto=False):
    if PR_LIBERADO:
        deny("lv7: um sentinel libera UM PR e esta linha abre mais de um. Abra um por vez, com lv7 "
             "(e  bash ~/.claude/hooks/pr-gate.sh --arm) para cada.")
    if BASE_INCERTA:
        deny("lv7: o shell do lean-ctx roda num cwd proprio (persistido entre chamadas) que o gate nao "
             "ve, entao nao da pra provar em que repo o PR sera aberto. Passe `cwd` explicito ou use o Bash.")
    if incerto:
        # the sentinel would match the dir that the gate THINKS, and gh would open the PR of another repo/branch
        deny("lv7: o PR seria aberto num dir que so o shell resolve (`cd` condicional/em subshell/"
             "com variavel, GIT_DIR/GIT_WORK_TREE na linha): o gate nao prova que e o trabalho "
             "revisado. Abra o PR com `cd /caminho/literal && gh pr create`.")
    atual = contexto_lv7(d)
    if not atual:
        deny("lv7 review nao rodou para repo nenhum: nao deu pra identificar o repo em \x27" +
             (d or ".") + "\x27 (git rev-parse falhou). O sentinel so libera PR amarrado a "
             "repo+branch+diff — abra o PR de dentro do repo revisado.")
    dfd = abrir_dir_sentinel()
    try:
        guardado = ler_seguro(chave(atual), dfd)
        via = "sentinel"
        if not guardado:
            vale, porque = graca(atual, dfd)
            if not vale:
                if porque:
                    deny("lv7 (" + curto(atual) + "): " + porque)
                deny("lv7 review nao rodou para " + curto(atual) + ". Rode o gate (T0 CI + T1 subagent + T2 "
                     "conforme escopo; resolver >=MEDIUM) ANTES de abrir o PR, e arme o sentinel de dentro do "
                     "repo revisado:  bash ~/.claude/hooks/pr-gate.sh --arm")
            via = "graca"
        elif guardado != atual:
            deny("Sentinel do lv7 e de OUTRO trabalho (sentinel: " + curto(guardado) + " / aqui: " +
                 curto(atual) + "). Revisao vale pro repo+branch+diff que foi revisado: rode o lv7 de novo "
                 "sobre o diff atual e  bash ~/.claude/hooks/pr-gate.sh --arm  de dentro deste repo.")
    finally:
        if dfd is not None:
            os.close(dfd)
    PR_LIBERADO.append(atual)     # does NOT decide here: a later segment can still deny (see the end)
    PR_VISTO.append((atual, via))

# ---------- tokenizer ----------

def _abre_heredoc(s, i):
    """s[i:] starts with `<<` (not `<<<`). Reads operator + WORD like bash: up to an unquoted metacharacter,
    with removal of quotes/backslash (`<<END-1`, `<<"E"OF`, `<<\\EOF`). Returns
    (fim, delim, citado, tira_tab) or None (no word)."""
    n, j = len(s), i + 2
    tab = s[j:j + 1] == "-"
    if tab:
        j += 1
    while j < n and s[j] in " \t":
        j += 1
    w, citado = [], False
    while j < n and s[j] not in " \t\n;&|()<>":
        c = s[j]
        if c == _BS:
            if s[j + 1:j + 2] == _NL:
                j += 2; continue      # `<<EO\<LF>F`: continuation, the word is EOF (unquoted)
            w.append(s[j + 1:j + 2]); citado = True; j += 2; continue
        if c in (_SQ, _DQ):
            k = s.find(c, j + 1)
            k = n if k == -1 else k
            w.append(s[j + 1:k]); citado = True; j = k + 1; continue
        if c in "$" + _BT:
            _AMBIGUO.append(s[i:j + 2])   # `<<${<LF>}`: bash reads `${..}` (multi-line) as a WORD
        w.append(c); j += 1
    if not w and not citado:
        return None
    if s[j:j + 1] == "(":
        _AMBIGUO.append(s[i:j + 1])   # `<<EOF(..`: zsh follows the WORD into a glob group (multi-line)
    return j, "".join(w), citado, tab

def _meio_palavra(s, j):
    """s[j] is glued to a word: the char before is not a metacharacter, or is an escaped one (`\\(`).
    `=(` at the start of a word is zsh process-subst, does not count."""
    if j == 0:
        return False
    if s[j - 1] == "=" and not _meio_palavra(s, j - 1):
        return False
    if s[j - 1] not in " \t\n;&|()<>":
        return True
    b = j - 1
    while b > 0 and s[b - 1] == _BS:
        b -= 1
    return (j - 1 - b) % 2 == 1

def _grupo_heredoc(s, j):
    """s[j] == "(" glued to a word: zsh reads `x(..)` as a pattern group, where `<<` does not open a
    heredoc and the group crosses lines; bash gives a syntax error and RUNS the next line. True if a
    `<<` appears before the group closes: nobody knows which lines are body (`<(]=(<<EOF); git push`)."""
    prof, k, n = 0, j, len(s)
    while k < n:
        ch = s[k]
        if ch == _BS:
            k += 2; continue
        if ch in (_SQ, _DQ, _BT) or (ch == "$" and s[k + 1:k + 2] in ("(", "{")):
            k = _fim(s, k); continue     # `arr=($(cat <<EOF..))`: the heredoc belongs to the $( ), not to the group
        if s.startswith("<<<", k):
            k += 3; continue
        if s.startswith("<<", k):
            return True
        if ch == "(":
            prof += 1
        elif ch == ")":
            prof -= 1
            if prof == 0:
                return False
        k += 1
    return False

# Heredoc inside $( )/<( )/>( ) that each shell closes in a different place (round 2 of lv7): opening with the
# `)` on the SAME line (`$(cat <<EOF)`: bash reads the body of the FOLLOWING lines, zsh leaves it empty and
# RUNS them) and line `EOF x)`/`EOFX)`/`EOF )` (bash 5 closes at the delimiter and reads the rest as shell,
# zsh stays in the body). The gate does not choose: it notes it here and the end of the analysis denies.
_AMBIGUO = []

def _pula_corpos(s, j, pend):
    """inside $( ): skips the bodies of the pending heredocs starting from the line at j. End = line
    equal to the delimiter; `EOF)` also closes (bash closes the substitution at the `)`, zsh refuses the
    line). A line that starts with the delimiter and has `)` further on: bash reading (closes) + _AMBIGUO."""
    n = len(s)
    for delim, _cit, tab in pend:
        while j < n:
            k = s.find(_NL, j)
            linha = s[j:] if k == -1 else s[j:k]
            l2 = linha.lstrip("\t") if tab else linha
            if l2 == delim:
                j = n if k == -1 else k + 1
                break
            if delim and l2.startswith(delim) and ")" in l2[len(delim):]:
                if not l2[len(delim):].startswith(")"):
                    _AMBIGUO.append(linha)
                return j + (len(linha) - len(l2)) + len(delim)
            j = n if k == -1 else k + 1
    return j

# Reading by bash 3.2 (/bin/sh and /bin/bash of macOS) of $( ) with heredoc: counts quotes and parentheses
# EVEN inside the body — `$(cat <<EOF<LF>x)<LF>git push ..<LF>EOF<LF>)` closes at `x)` and runs the push.
# Taking the SMALLEST closing in a single pass only exposed a tail that starts in the middle of the body, where a
# quote of the text swallowed the real push (round 3 of lv7). Now: _DIVERGE notes that the readings
# disagree and the end of the analysis runs everything again with _LEXICO on; denies if ANY pass denies.
_LEXICO = []
_DIVERGE = []
_EM_LEXICO = []   # inside a lexical scan: nested ones too (3.2 does not see heredoc anywhere)

def _fim_ansi(s, i):
    """s[i:] starts with $<SQ>: index right AFTER the <SQ> that closes (backslash escapes: $<SQ>\\<SQ>)<SQ>
    is ONE quote and one parenthesis, not the end of the $( ))."""
    j, n = i + 2, len(s)
    while j < n and s[j] != _SQ:
        j += 2 if s[j] == _BS else 1
    return min(n, j + 1)

def _varre_paren(s, p, zsh, arit, lexico):
    """(fim, heredoc_visto, aritmetica_valida) — see _fecha_paren."""
    n, j, prof, pend, hd = len(s), p + 1, 1, [], False
    dupla, interno = arit and s[p + 1:p + 2] == "(", -1
    while j < n:
        d = s[j]
        if d == _BS:
            j += 2; continue
        if d == _NL and pend:
            j = _pula_corpos(s, j + 1, pend); pend = []; continue
        if not arit and d == "#" and s[j - 1] in " \t\n;&|()":
            k = s.find(_NL, j)
            j = n if k == -1 else k
            continue
        if d == "$" and s[j + 1:j + 2] == _SQ:
            j = _fim_ansi(s, j); continue
        if d in (_SQ, _DQ, _BT) or (d == "$" and s[j + 1:j + 2] in ("(", "{")):
            j = _fim(s, j, zsh); continue
        if not arit and not lexico:
            if d == "(" and _meio_palavra(s, j) and _grupo_heredoc(s, j):
                _AMBIGUO.append(s[j:j + 40])
            if s.startswith("<<<", j):
                j += 3; continue
            if s.startswith("<<", j):
                h = _abre_heredoc(s, j)
                if h:
                    pend.append(h[1:]); hd = True; j = h[0]; continue
            if s.startswith("((", j):
                j = _fecha_paren(s, j, zsh, True); continue
        if d == "(":
            prof += 1
        elif d == ")":
            prof -= 1
            if prof == 1 and interno == -1:
                interno = j
            if prof == 0:
                if dupla and interno != j - 1:
                    break                      # `$((cd x); git push ..)`: does not close with `))`
                if pend:
                    _AMBIGUO.append(s[p:j + 1])    # `$(cat <<EOF)`: body in the lines outside? (see _AMBIGUO)
                return j + 1, hd, True
        j += 1
    if dupla:
        # without `))` bash and zsh read `$( (..) ..)`: substitution with a subshell, NOT arithmetic
        _f2, _hd2, _ok2 = _varre_paren(s, p, zsh, False, lexico)
        return _f2, hd or _hd2, False
    return n, hd, True

def _fecha_paren(s, p, zsh=False, arit=False, lexico=False):
    """s[p] == "(" (after $ < > =, or the 1st of `((`). Index right AFTER the ) that closes, reading the body
    like bash: quotes/backtick/$( )/${ }/$<SQ>..<SQ> nest (round 15 A), `# ..` comments to the end of the
    line and heredoc body is skipped — `"$(cat <<\x27EOF\x27 .. don\x27t .. EOF)"`: the quote in the TEXT opened
    a span that swallowed the rest of the line, push included. arit ($(( )), (( ))): `<<` is shift, not
    heredoc — and only holds if it closes with `))`. lexico=True is the bash 3.2 reading (see _LEXICO)."""
    if lexico or _EM_LEXICO:
        _EM_LEXICO.append(1)
        try:
            return _varre_paren(s, p, zsh, arit, True)[0]
        finally:
            _EM_LEXICO.pop()
    fim, hd, _ok = _varre_paren(s, p, zsh, arit, False)
    if hd:
        lex = _fecha_paren(s, p, zsh, arit, True)
        if lex != fim and lex < len(s):        # lex without closing: 3.2 gives a syntax error and nothing runs
            _DIVERGE.append(s[p:lex])
            if _LEXICO:
                return lex
    return fim

def _aritmetica(s, p):
    """s[p:p+2] == "((": index after the `))` if it is real arithmetic; None = `( (..) ..)`."""
    fim, _hd, ok = _varre_paren(s, p, False, True, bool(_EM_LEXICO))
    return fim if ok else None

def _fim(s, i, zsh=False, dq=False):
    """index right AFTER the construct that opens at s[i] (quotes, backtick, $( )/<( )/>( )/=( ), ${ }),
    nesting like the shell: inside "..." and ${ } a $( )/${ }/backtick opens a new context (the
    `"$(echo \x27"\x27)"` misaligned the quotes and hid the following `; git push`). zsh=True: zsh counts a bare
    `{` inside ${ } and, between double quotes, the single quote there is literal — bash does not. Whoever
    splits compares the two readings (see _fluxo). No closing -> len(s)."""
    n, c = len(s), s[i]
    if c == _SQ:
        j = s.find(_SQ, i + 1)
        return n if j == -1 else j + 1
    if c == _BT:
        j = i + 1
        while j < n and s[j] != _BT:
            j += 2 if s[j] == _BS else 1
        return min(n, j + 1)
    if c == _DQ:
        j = i + 1
        while j < n:
            d = s[j]
            if d == _BS:
                j += 2; continue
            if d == _DQ:
                return j + 1
            if d == _BT or (d == "$" and s[j + 1:j + 2] in ("(", "{")):
                j = _fim(s, j, zsh, True); continue
            j += 1
        return n
    if c == "$" and s[i + 1:i + 2] == "{":
        j, prof = i + 2, 1
        while j < n:
            d = s[j]
            if d == _BS:
                j += 2; continue
            if d == "$" and s[j + 1:j + 2] == _SQ and not dq:
                j = _fim_ansi(s, j); continue
            if (d in (_DQ, _BT) or (d == _SQ and not (zsh and dq))
                    or (d == "$" and s[j + 1:j + 2] in ("(", "{"))):
                j = _fim(s, j, zsh, dq); continue
            if d == "{" and zsh:
                prof += 1
            elif d == "}":
                prof -= 1
                if prof == 0:
                    return j + 1
            j += 1
        return n
    if s[i + 1:i + 2] == "(":
        return _fecha_paren(s, i + 1, zsh, s.startswith("$((", i))
    return i + 1

def _span(s, i):
    """(end, diverges): end = the SMALLEST of the bash/zsh closings (exposes more text to the analysis)."""
    jb, jz = _fim(s, i), _fim(s, i, True)
    return min(jb, jz), jb != jz

def _manter_so_subst(texto):
    """in an UNQUOTED heredoc body the shell only expands substitutions: keeps $(...) / <(...) /
    >(...) / backtick / ${...} (which may run git push) and erases the rest — so a LITERAL `git push`
    written in a generated script becomes data (allow) but $(git push) remains analyzable (deny). Each kept
    piece goes as an ARGUMENT of `:` on its own line: the substitution runs (the body stays analyzed),
    but the OUTPUT is heredoc data, never a command. Loose, `$(hostname)` became the head of a command and
    `${USER} $(hostname)` a dynamic-name command (false deny in `cat > f <<EOF`)."""
    out, i, n = [], 0, len(texto)

    def guarda(pedaco):
        out.append(_NL + ": " + pedaco + _NL)
    while i < n:
        c = texto[i]
        if c == _BS:
            # `\$(`/`\${`/`\``: literal in the body. Without this the unclosed `$(` went into the analysis text and
            # swallowed the lines AFTER the heredoc (push included)
            out.append(_NL if texto[i + 1:i + 2] == _NL else " "); i += 2; continue
        if c in "$<>" and texto[i + 1:i + 2] == "(":
            j = _fecha_paren(texto, i + 1, False, texto.startswith("$((", i))
            if texto[j - 1:j] != ")":
                _AMBIGUO.append(texto[i:i + 40])   # `$(` without `)` in the body: the shell errors and goes on
                break
            guarda(texto[i:j]); i = j; continue
        if c == _BT:
            j = texto.find(_BT, i + 1)
            if j == -1:
                break
            guarda(texto[i:j + 1]); i = j + 1; continue
        if c == "$" and texto[i + 1:i + 2] == "{":
            j = _fim(texto, i)
            if texto[j - 1:j] != "}":
                _AMBIGUO.append(texto[i:i + 40])
                break
            guarda(texto[i:j]); i = j; continue
        out.append(_NL if c == _NL else " "); i += 1
    return "".join(out)

def _barra_impar(s, k):
    """s[k] is LF preceded by an ODD run of backslashes: line continuation."""
    b = k
    while b > 0 and s[b - 1] == _BS:
        b -= 1
    return (k - b) % 2 == 1

def _corpo_topo(cmd, i, delim, citado, tab):
    """top-level heredoc body starting from i: (start of the delimiter line, end of it) or
    (len, None) with no delimiter. Closes only on a line EXACTLY equal (see _heredoc_partes)."""
    n = len(cmd)
    while i < n:
        k = cmd.find(_NL, i)
        while not citado and k != -1 and _barra_impar(cmd, k):
            k = cmd.find(_NL, k + 1)        # LOGICAL line (continuation in the unquoted body)
        linha = cmd[i:] if k == -1 else cmd[i:k]
        if not citado:
            linha = _junta_continuacao(linha)
        prox = n if k == -1 else k + 1
        l2 = linha.lstrip("\t") if tab else linha
        if l2 == delim:
            return i, prox
        i = prox
    return n, None

def _heredoc_partes(cmd):
    """cuts cmd into [("t", shell text, _) | ("c", raw body, quoted)] reading heredoc like the
    shell: opening only OUTSIDE quotes (round 14), of ${ } and of arithmetic — `echo $((1<<n))` and
    `${x:-<<EOF}` do not open a heredoc, and treating them as one swallowed the following lines (push
    included); `<<<` is a here-string; delimiter is the whole WORD (`<<END-1`); several heredocs
    on the same line (`cat <<A <<B`) have bodies in sequence; closes on a line EXACTLY equal to the
    delimiter (`<<-`: without left tabs) — `  EOF` does not close, nor does `EOF)` (at the top both shells
    stay in the body: `EOF)\x27` opened a quote and hid the push after the real EOF). UNQUOTED body
    has backslash+LF as continuation: `EO\\<LF>F` closes. $( )/<( )/>( ) go in whole: a heredoc in
    there belongs to the substitution (_fecha_paren), not to the top."""
    partes, buf, pend, i, n = [], [], [], 0, len(cmd)

    def solta():
        if buf:
            partes.append(("t", "".join(buf), False))
            buf.clear()

    while i < n:
        c = cmd[i]
        if c == _BS:
            buf.append(cmd[i:i + 2]); i += 2; continue
        if c in (_SQ, _DQ, _BT) or (c == "$" and cmd[i + 1:i + 2] == "{"):
            j = _fim(cmd, i)
            _jz = _fim(cmd, i, True)
            if _jz != j and ("<<" in cmd[min(j, _jz):] or pend):
                # `${y:-{} <<EOF`: bash closes at the 1st `}` and opens the heredoc, zsh nests the `{` and runs the "body"
                # as a command. Neither reading is safe to discard the body (lv7 T2 round 12)
                _AMBIGUO.append(cmd[i:i + 40])
            buf.append(cmd[i:j]); i = j; continue
        if c == "(" and _meio_palavra(cmd, i) and _grupo_heredoc(cmd, i):
            _AMBIGUO.append(cmd[i:i + 40])
        if cmd.startswith("$((", i) or cmd.startswith("((", i):
            j = _aritmetica(cmd, i + 1 if c == "$" else i)
            if j is not None:
                buf.append(cmd[i:j]); i = j; continue
        if cmd.startswith("$[", i):
            j = cmd.find("]", i)
            j = n if j == -1 else j + 1
            buf.append(cmd[i:j]); i = j; continue
        if c in "$<>" and cmd[i + 1:i + 2] == "(":
            j, _dv = _span(cmd, i)
            if _dv and ("<<" in cmd[j:] or pend):
                _AMBIGUO.append(cmd[i:i + 40])      # $( )/<( ): bash and zsh close in different places and there is a heredoc afterwards
            buf.append(cmd[i:j]); i = j; continue
        if cmd.startswith("<<<", i):
            buf.append("<<<"); i += 3; continue
        if cmd.startswith("<<", i):
            h = _abre_heredoc(cmd, i)
            if h:
                buf.append(cmd[i:h[0]]); i = h[0]; pend.append(h[1:]); continue
        if c == _NL and pend:
            buf.append(c); i += 1
            for delim, citado, tab in pend:
                solta()
                ini = i
                i, prox = _corpo_topo(cmd, i, delim, citado, tab)
                partes.append(("c", cmd[ini:i], citado))
                if prox is not None:
                    buf.append(cmd[i:prox]); i = prox
            pend = []
            continue
        buf.append(c); i += 1
    solta()
    return partes

def _heredocs(cmd, modo):
    """removes heredoc body (see _heredoc_partes). modo=todos: discards every body (pipe-sink
    analysis). modo=literal: quoted delim -> discards; unquoted delim -> keeps only substitutions."""
    out = []
    for tipo, txt, citado in _heredoc_partes(cmd):
        if tipo == "t":
            out.append(txt)
        elif modo == "literal" and not citado:
            sub = _manter_so_subst(txt)
            if sub.strip():
                out.append(sub.rstrip(_NL) + _NL)
    return "".join(out)

def sem_heredoc_literal(cmd):
    return _heredocs(cmd, "literal")

def sem_heredoc_todos(cmd):
    return _heredocs(cmd, "todos")

def _heredoc_interp_sensivel(cmd):
    """heredoc body read by an interpreter is CODE (`python3 - <<PY` with open(".env"), `cat <<JS |
    node`): sem_heredoc_literal discards the body before the analysis, so the read guard never
    saw it (lv7 T2 E5). Opener line without an interpreter = data (generated script, PR body). Returns the
    sensitive name found, or None."""
    for m in re.finditer(r"(?<!<)<<(?!<)-?\s*([\x27\x22]?)([A-Za-z_][A-Za-z0-9_]*)\1", cmd):
        ini = cmd.rfind(_NL, 0, m.start()) + 1
        fim = cmd.find(_NL, m.end())
        if fim == -1:
            continue
        if not any(nome(w) in INTERPRETERS for w in re.split(r"[\s;&|()]+", cmd[ini:fim]) if w):
            continue
        corpo = []
        for linha in cmd[fim + 1:].split(_NL):
            if linha.strip() == m.group(2):
                break
            corpo.append(linha)
        txt = _NL.join(corpo)
        com_glob = bool(CHAMA_SHELL.search(txt))
        for p in re.split(PEDACO_SEP, txt):
            if p and not _eh_template(p) and (SENSIVEL.search(p) or (com_glob and _glob_sensivel(p))):
                return p
    return None

# `function f {`, `function f g {`, `function {` (zsh, anonymous: runs right away): the `{` opens the body
_FUNC_KW = re.compile(r"function(?:\s+[^\s;&|(){}<>]+)*")
# words that can precede `[[` as a compound command (outside that `[[` is an argument, see _fluxo)
_ANTES_COND = {"if", "elif", "while", "until", "then", "do", "else", "!", "time"}
# ...and `(`/`((` of a command: `case x in (a)`, `for ((..))`, `coproc (..)`. After another word the `(` is a
# zsh glob/bash extglob (or a syntax error)
_ANTES_PAREN = _ANTES_COND | {"in", "for", "coproc", "function"}

def segmentos(cmd):
    """quote-aware split on ; & | newline AND on the group operators ( ) { }.
    Without the groups, `(git push origin master)` and `{ git push ...; }` became ONE token
    whose head was never `git`, and the branch guard did not even run (2026-09-22)."""
    res, cur = [], ""
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if ch == "\\":
            cur += ch                                     # escape: `\;` `\&` `\|` become literals, they do not separate
            if i + 1 < len(cmd):
                cur += cmd[i + 1]; i += 2; continue
            i += 1; continue
        elif (ch in "\"\x27`" or ((ch == "$" or ch in "<>") and cmd[i + 1:i + 2] == "(")
              or (ch == "$" and cmd[i + 1:i + 2] == "{")):
            k = _span(cmd, i)[0]
            cur += cmd[i:k]; i = k; continue             # quotes, backtick, $(...)/<(...)/>(...), ${...} opaque; subshell ( ) splits
        elif ch in ";\n":
            res.append(cur); cur = ""
        elif ch in "&|":
            res.append(cur); cur = ""
            if i + 1 < len(cmd) and cmd[i + 1] == ch:
                i += 1
        elif ch in "()":
            # subshell: `(git push ...)`, `(cd x && ...)`, glued `(git`
            res.append(cur); cur = ""
        elif (ch == "{" and (cur.strip() == "" or _FUNC_KW.fullmatch(cur.strip()))
              and i + 1 < len(cmd) and cmd[i + 1] in " \t\n"):
            # opens group `{ ... ; }` (the bash `{` requires a space after it)
            res.append(cur); cur = ""
        elif ch == "}" and (cur.strip() == "" or cur.rstrip().endswith(";")):
            res.append(cur); cur = ""
        else:
            cur += ch
        i += 1
    res.append(cur)
    return [s.strip() for s in res if s.strip()]

# `<`/`>` inside quotes or escaped become these markers before shlex, which loses the quote: `git push origin
# \x27>x:master\x27` and `cd \x27>x\x27` are OPERANDS, and sem_redir threw them away as a redirect (lv7 T2 round 11)
# all the characters that form an operator (`>\x27&\x27` glued became a raw `>&` and ate the next word as a target)
_LIT = {ch: chr(0xE000 + k) for k, ch in enumerate("<>&|!-")}
_LIT_INV = {v: k for k, v in _LIT.items()}
_LIT_RE = re.compile("[" + "".join(_LIT.values()) + "]")


class _Redir(str):
    """word that the shell reads as a redirect: the operator (`>`, `2>&`, `<<<`, `{fd}>`...) came OUTSIDE quotes.
    Marked per token, read from the raw token (before undoing the markers): one set per text collided (`echo
    \x27>x\x27; gh >x pr create`) and `gh >"a>b" pr create` became a whole literal (lv7 T2 round 12). `op` = size
    of the operator; `puro` = the target is the next word."""
    op = 0
    puro = False


def _rq(a):
    """shlex.quote to re-dispatch words. A real redirect goes back with the raw operator and the quoted target
    (`xargs gh >"x y" pr create` -> `gh >\x27x y\x27 pr create`); quoted whole it would become an OPERAND. A word that
    did not come from tokens() (variable value, `$(command -v ..)`) is always quoted: the shell does not re-read a redirect
    in the result of an expansion (`s=\x27git push origin >x:master\x27; $s` pushes to master)."""
    if isinstance(a, _Redir):
        return a[:a.op] + (shlex.quote(a[a.op:]) if a[a.op:] else "")
    return shlex.quote(a)

_FD_NOMEADO = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")   # `{fd}>x`: redirect prefix, like the `2` of `2>x`

def _solta_redir(seg):
    """`cat<.env`, `grep KEY<.env`, `git push origin master>/dev/null`: the shell separates the redirect glued to the word,
    shlex does not. The whole word became the head (`cat<.env` is not a reader) or the
    refspec (`master>/dev/null` is not master) and no guard saw the target (lv7 T2 round 5). Puts a space
    before the `<`/`>` outside quotes; fd number (`2>`), compound operator (`>>`, `<<`, `>&`) and `<(` stay."""
    out, quote, pal, i, n = [], None, "", 0, len(seg)
    lit = _LIT
    while i < n:
        ch = seg[i]
        if quote:
            out.append(lit.get(ch, ch))
            if ch == "\\" and quote == "\"" and i + 1 < n:
                out.append(lit.get(seg[i + 1], seg[i + 1])); i += 2; continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch + lit.get(seg[i + 1], seg[i + 1])); pal += "x"; i += 2; continue
        if ch == "`":
            j = seg.find("`", i + 1)
            j = n - 1 if j == -1 else j
            out.append(seg[i:j + 1]); pal += "x"; i = j + 1; continue
        if ch == "$" and i + 1 < n and seg[i + 1] in "({":
            j = _fecha_paren(seg, i + 1, False, seg.startswith("$((", i)) if seg[i + 1] == "(" \
                else (seg.find("}", i) + 1 or n)
            out.append(seg[i:j]); pal += "x"; i = j; continue
        if ch in "\"\x27":
            quote = ch
        elif ch == "&" and i + 1 < n and seg[i + 1] == ">" and pal and pal[-1] not in "<>&|" \
                and not _FD_NOMEADO.fullmatch(pal):
            # `master&>/dev/null` is `&>` (stdout+stderr), not background: the old `segmentos` cut at the
            # `&` and denied by accident, the `_fluxo` from master does not cut (lv7 T2 round 8)
            out.append(" ")
            pal = ""
        elif ch in "<>" and pal and not pal.isdigit() and not _FD_NOMEADO.fullmatch(pal) \
                and pal[-1] not in "<>&|" and not (i + 1 < n and seg[i + 1] == "("):
            out.append(" ")
            pal = ""
        pal = "" if ch.isspace() else pal + ch
        out.append(ch)
        i += 1
    return "".join(out)

def tokens(seg):
    if _LIT_RE.search(seg):
        # the markers belong to the gate: written by the user, they would be restored as `<`/`>` and the gate would read a
        # different path from the one the shell opens (`cd "\ue001x"` read as `cd ">x"`; lv7 T2 round 12)
        deny("Caractere de uso interno do gate (U+E000 a U+E005) no comando: o gate nao o le como o shell. "
             "Rode o comando sem ele.")
    _redir = "<" in seg or ">" in seg
    if _redir:
        seg = _solta_redir(seg)
    try:
        t = shlex.split(seg, posix=True)
    except ValueError:
        t = seg.split()
    if _redir:
        _t = []
        for tk in t:
            m = _REDIR.match(tk)          # raw: `<`/`>` from a quote or escape became a marker and do not match
            if _LIT_RE.search(tk):
                tk = _LIT_RE.sub(lambda x: _LIT_INV[x.group(0)], tk)
            if m:
                tk = _Redir(tk)
                tk.op, tk.puro = m.end(), m.end() == len(tk)
            _t.append(tk)
        t = _t
    return _desembrulha(t)

# Wrappers that run the rest as a command without the form `wrapper cmd...` (lv7 T2 item 4, T1 N1):
# `rtk proxy|err|test|summary <cmd>`, `rtk run <args>` / `-c <str>` (sh -c of the joined args),
# `lean-ctx|lcx -c <str>` / `raw <str>` and the package runners (`pnpm exec`, `npx`, `uv run`...). Without
# unwrapping, the head became `proxy`/`run`/`exec` and no guard saw the real git/gh/cat. It is a denylist:
# the catch-all for wrapped git/gh (in principal()) covers the rest of the class.
RTK_EXEC = {"proxy", "err", "test", "summary"}
# rtk subcommands that PRINT the file: `rtk read .env` shows the secret, and rtk-rewrite swaps `cat`
# for `rtk read`. They become `cat` for the read guard (lv7 T2 E6). grep/rg/find/curl/wget already fall into the
# native reader/exfil: `rtk` is a WRAPPER and gets out of the way.
RTK_LEITOR = {"read", "smart", "log", "diff", "json"}
# runner -> subcommands that run the rest (None: the rest directly). Own name: the master RUNNERS (set,
# git/gh re-dispatch in _seg_corpo) shadowed this dict in the merge. The ENV_RUNNERS (mise, direnv...)
# stay out: they load an environment from a file and the _seg_corpo block treats them as an unknown env.
RUNNER_SUBS = {"pnpm": {"exec", "dlx"}, "npm": {"exec", "x"}, "yarn": {"exec", "dlx"}, "bun": {"x", "exec"},
               "uv": {"run"}, "bundle": {"exec"}, "poetry": {"run"}, "pipx": {"run"},
               "npx": None, "pnpx": None, "bunx": None, "uvx": None, "xcrun": None}
# uv/uvx flags with a SEPARATE value: without skipping the value, `uv run --with requests pr.py` made the head
# `requests` and pr.py vanished from block 1b (lv7 T1 re-verify EC003). The glued form (`--with=x`) already passed.
_UV_VALOR = {"--with", "--with-editable", "--with-requirements", "--python", "-p", "--project", "--directory",
             "--env-file", "--extra", "--no-extra", "--group", "--no-group", "--only-group", "--package", "--from",
             "--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f",
             "--refresh-package", "--reinstall-package", "--upgrade-package", "-P", "--config-file", "--cache-dir",
             "--color", "--python-preference", "--resolution", "--prerelease", "--exclude-newer",
             "--index-strategy", "--keyring-provider", "--link-mode", "--config-setting", "-C"}

def _como_sh_c(resto):
    """args of `rtk run` / `lean-ctx raw|-c` -> the program the shell runs: the value of -c/--command
    and the positionals, ALL joined by space. lean-ctx does this (`lean-ctx -c echo A B C` prints
    `A B C`): joining with a line break separated `git` from `push origin master` and the push escaped
    (lv7 T2 E1)."""
    partes, n = [], 0
    while n < len(resto) and resto[n].startswith("-"):
        a = resto[n]
        if a == "--":
            n += 1
            break
        # after the -c ALL is command, flag included: `lean-ctx -c rm -rf ~/x` runs `rm -rf ~/x`
        if a in ("-c", "--command"):
            partes = resto[n + 1:]
            n = len(resto)
            break
        m = re.match(r"(?:--command=|-c)(.+)$", a, re.S)
        if m:
            partes = [m.group(1)] + resto[n + 1:]
            n = len(resto)
            break
        n += 1
    if n < len(resto):
        partes = resto[n:]
    # flag at the START of the assembled command and of the wrapper, not the command: `lean-ctx -c --raw cat .env` runs
    # `cat .env` (the --raw only turns off compression). Without removing it, the head became `--raw` and nothing was
    # analyzed (lv7 T2 R1, regression of E1).
    # Only a PURE FLAG goes: with `-\S*` the token ` -x;cat .env` counted as a flag and the `cat` vanished from the
    # analysis, and `rtk run` throws the string into a `sh -c` (re-review T2 round 4). Left empty = removes nothing.
    def _sem_flag_ini(prog):
        p = re.sub(r"^\s*(?:-[\w-]*(?:=[\w./-]*)?(?:\s+|$))+", "", prog)
        return p if p.strip() else prog
    plano = _sem_flag_ini(" ".join(partes))
    # the gate does not know whether the wrapper re-quotes the args when joining: `-c --raw bash -c "cat .env"`
    # becomes `bash -c cat .env` in the raw join and `bash -c "cat .env"` re-quoted. Both readings, one per line.
    citado = _sem_flag_ini(" ".join(partes[:1] + [_rq(p) for p in partes[1:]]))
    return plano if citado == plano else plano + "\n" + citado

def _desembrulha(t):
    i = 0
    while i < len(t):
        nm, j = nome(t[i]), i + 1
        if nm == "rtk":
            while j < len(t) and t[j].startswith("-") and t[j] != "--":
                j += 1
            sub = t[j] if j < len(t) else ""
            if sub in RTK_EXEC:
                k = j + 1
                while k < len(t) and t[k].startswith("-") and t[k] != "--":
                    k += 1
                if k < len(t) and t[k] == "--":
                    k += 1
                t = t[:i] + t[k:]
                continue
            if sub == "run":
                return t[:i] + ["sh", "-c", _como_sh_c(t[j + 1:])]
            if sub in RTK_LEITOR:
                t = t[:i] + ["cat"] + t[j + 1:]
                i += 1
                continue
        elif nm in ("lean-ctx", "lcx") and j < len(t):
            # wrapper flag BEFORE the -c/raw (`lean-ctx --raw -c ...`) does not hide the command
            while j < len(t) and t[j].startswith("-") and not re.match(r"(?:-c|--command)(=|$)|-c.", t[j]):
                j += 1
            if j < len(t) and re.match(r"(?:-c|--command)(=|$)|-c.", t[j]):
                return t[:i] + ["sh", "-c", _como_sh_c(t[j:])]
            if j < len(t) and t[j] in ("raw", "exec", "run"):
                return t[:i] + ["sh", "-c", _como_sh_c(t[j + 1:])]
        elif nm in RUNNER_SUBS:
            subs = RUNNER_SUBS[nm]
            if subs is None or (j < len(t) and t[j] in subs):
                k = j if subs is None else j + 1
                # `npx -c "git push"`/`npm exec --call=..`: the value is shell code. Searches up to the `--`, not
                # only in the flag prefix: a flag with a value before it (`npx -p x --call=..`, `--registry r`) stopped the
                # scan at the value (lv7 T2 round 9). After the -c ALL is command (`pnpm exec -c git push
                # origin master`: in pnpm the -c is boolean and the command is the positionals), and what comes before it
                # too: with a head before the -c (`npx eslint -c x.js`), the -c may belong to the command and not to the runner,
                # so both readings run
                _fim = t.index("--", k) if "--" in t[k:] else len(t)
                _x = next((x for x in range(k, _fim) if (t[x] in _RUNNER_C and x + 1 < len(t))
                           or _RUNNER_C_COLADO.match(t[x])), None)
                if _x is not None:
                    _mc = None if t[_x] in _RUNNER_C else _RUNNER_C_COLADO.match(t[_x])
                    _corpo = t[_x + 1:] if _mc is None else \
                        [_mc.group(1) if _mc.group(1) is not None else _mc.group(2)] + t[_x + 1:]
                    _k2 = k
                    while _k2 < _x and t[_k2].startswith("-"):
                        _k2 += 1
                    # the WHOLE command, -c included: `uv run python -c "open(..)"` is the -c of python
                    _antes = " ".join(_rq(a) for a in t[_k2:]) if _k2 < _x else ""
                    return t[:i] + ["sh", "-c", (_antes + _NL if _antes else "") + " ".join(sem_redir(_corpo))]
                while k < len(t) and t[k].startswith("-") and t[k] != "--":
                    k += 2 if nm in ("uv", "uvx") and t[k] in _UV_VALOR else 1
                if k < len(t) and t[k] == "--":
                    k += 1
                if k < len(t):
                    t = t[:i] + t[k:]
                    continue
        i += 1
    return t

# `--call=<corpo>`/`--command=`/`--run=`/`-c=<corpo>`/`-c<corpo>` (lv7 T2 round 8: only the separate form matched)
_RUNNER_C_COLADO = re.compile(r"(?:--call|--command|--run)=(.*)|-c=?(.+)", re.S)
_RUNNER_C = ("-c", "--call", "--command", "--run")

def nome(tok):
    _t = (tok or "").lstrip("\\=")
    if re.fullmatch(r"\$\{[^{}]*\}", _t) or re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", _t):
        # ONLY a pure ${...} or pure $VAR escapes the basename: the internal / of ${SHELL##*/} made
        # basename return } (keyword) and the skip-loop of _shell_le_stdin ate the head. But
        # $HOME/bin/bash, ${HOME}/bin/bat etc ARE paths -> normal basename (otherwise the guard for
        # secret/interpreter/shell lost the real head). round 16 F19 vs round 17 item 3/item 12.
        return _t.lower()
    return os.path.basename(_t).lower()

def substituicoes(cmd, so_exec=False):
    # bodies that EXECUTE: $(...), <(...), >(...), backtick and (unless so_exec) ${x:-cmd}/:=/:+/:?.
    # Quote-aware: inside SINGLE quotes nothing expands. so_exec=True (used by the pipe sink) does NOT return
    # the param-expansion default: ${x:-/bin/sh} alone is never fed by a pipe, so treating it as stage 0
    # was a false positive (round 15 B: exec ${SHELL:-...}).
    achados, i, q, n = [], 0, None, len(cmd)
    while i < n:
        c = cmd[i]
        if q == _SQ:
            if c == _SQ:
                q = None
            i += 1; continue
        if c == _BS and i + 1 < n:
            i += 2; continue
        if c == _SQ and q is None:
            q = _SQ; i += 1; continue
        if c == _DQ:
            q = None if q == _DQ else _DQ; i += 1; continue
        if c in "$<>" and cmd[i + 1:i + 2] == "(" and (c == "$" or q is None):   # `"<("` is literal
            _ja = _aritmetica(cmd, i + 1) if cmd.startswith("$((", i) else None
            if _ja is not None:
                # $(( )) is arithmetic: only the nested substitution runs. Returning the body made `$(date +%s)`
                # become a command head (`echo $(( $(date +%s) % 60 ))`, `echo $(( $n + 1 ))` denied)
                achados += substituicoes(cmd[i + 3:_ja - 2], so_exec)
                i = _ja; continue
            j = _fecha_paren(cmd, i + 1, False, cmd.startswith("$((", i))   # $(( )): `<<` is shift
            # unclosed: the body goes to the end (the [:j-1] ate the `r` of `master`)
            achados.append(cmd[i + 2:j - 1] if cmd[j - 1:j] == ")" else cmd[i + 2:j]); i = j; continue
        if c == _BT:
            j = cmd.find(_BT, i + 1)
            if j == -1:
                break
            achados.append(cmd[i + 1:j]); i = j + 1; continue
        if c == "$" and cmd[i + 1:i + 2] == "{":
            m = re.match(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-=+?])([^{}]*)\}", cmd[i:])
            if m:
                if not so_exec:
                    # unquoted default in the HEAD suffers word-split: `${x:-git<LF>push origin master}`
                    # becomes `git push origin master` in bash -> newline/tab of the default become a space
                    _df = m.group(1)
                    achados.append(_df if ("$(" in _df or _BT in _df) else re.sub(r"[\n\t]", " ", _df))
                i += m.end(); continue
        i += 1
    return [a for a in achados if a.strip()]

def _fluxo(cmd):
    """Like `segmentos`, but also returns the OPERATORS between them: [("s", texto) | ("op", x)],
    x in ; & && || | ( ) { }. The `cd`/export/GIT_DIR of a segment only applies to the following ones if the shell
    definitely ran it: `false && cd F; git push`, `(cd F); git push`, `cd F | cat`, `cd F &`
    run the push in the OLD dir. `segmentos` threw the operator away and the gate applied the cd anyway.
    `>&`/`<&`/`&>` are redirects, not background (`cd x >/dev/null 2>&1 && git push`).
    Quotes/backtick/$( )/${ } are opaque (`echo ${x:-;cd F;:}` is ONE word, not three commands); if
    bash and zsh close them in different places, it cuts at the smaller and marks ("x", None): uncertain state.
    `[[ .. ]]` is an expression: && || | ( ) and LF inside it do not cut (see _ANTES_COND)."""
    res, cur, i, n, diverge = [], "", 0, len(cmd), False
    cond, pc = False, 0   # inside [[ ]] / ( opened in it

    def red_fim(sufs):
        # `cur` ends in an UNescaped redirect operator? (`\>|`/`\>&`: the `>` is literal and the `|`/`&`
        # that comes after is a real pipe/background). Counts the `\` before the operator: even = not escaped.
        for sf in sufs:
            if cur.endswith(sf):
                base = cur[:len(cur) - len(sf)]
                if (len(base) - len(base.rstrip(_BS))) % 2 == 0:
                    return True
        return False

    def palavra_depois(k):
        # `if [[ x ]] then git push ..`, `while (( x )) do ..` (bash 5 and zsh): the word after the close is already a
        # command. Redirect (`]]>f`, `2>/dev/null`) belongs to the [[/(( itself
        while k < n and cmd[k] in " \t":
            k += 1
        return k < n and cmd[k] not in ";&|)}" + _NL and \
            not re.match(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?[<>]", cmd[k:])

    def corta(op):
        nonlocal cur, cond
        if cur.strip():
            res.append(("s", cur.strip()))
        cur, cond = "", False     # any cut ends the [[ (`[[ a; git push ..`: error in the shell, cuts early)
        if op:
            res.append(("op", op))

    while i < n:
        ch = cmd[i]
        if ch == _BS:
            cur += cmd[i:i + 2]; i += 2; continue
        elif (ch in (_SQ, _DQ, _BT) or ((ch == "$" or ch in "<>") and cmd[i + 1:i + 2] == "(")
              or (ch == "$" and cmd[i + 1:i + 2] == "{")):
            k, _dv = _span(cmd, i)
            diverge = diverge or _dv
            cur += cmd[i:k]; i = k; continue
        elif cond and cmd.startswith("]]", i):
            # closes at ANY `]]` (`(a)]]`, `]]>f`): closing early only goes back to cutting, never hides a command
            cur += "]]"; cond = False; i += 2
            # only `]]` followed by a space is a close with a command after it; glued (`[[:upper:]]*`, `]]x`) is the same
            # word in both shells: cutting there made the `*` become a head with glob (`[[ $x == [[:upper:]]* ]]`)
            if cmd[i:i + 1] in (" ", "\t") and palavra_depois(i):
                corta(";")
            continue
        elif cond and ch == ")" and pc == 0:
            corta(")")         # `)` without an open `(` in the [[ closes something else (case pattern `[[ )`)
        elif cond and (ch in "|()" or ch == _NL or cmd.startswith("&&", i)):
            # `[[ -n "$x" && "$x" == y ]]`, `[[ $v =~ ^v([0-9]+) ]]`: cutting made `"$x" == y ]]` become a command.
            # A command in there is a syntax error in both shells; $( ) in the [[ is still analyzed
            pc += (ch == "(") - (ch == ")")
            _op = cmd[i:i + 2] if cmd[i:i + 2] in ("&&", "||") else ch
            cur += _op; i += len(_op); continue
        elif (cmd.startswith("[[", i) and cmd[i + 2:i + 3] in ("", " ", "\t", _NL)
              and all(w in _ANTES_COND for w in cur.split())):
            cur += "[["; cond, pc = True, 0; i += 2; continue
        elif (cmd.startswith("((", i) and all(w in _ANTES_PAREN for w in cur.split())
              and _aritmetica(cmd, i) is not None):
            # `(( x = (1+2)*3 ))`, `for ((i=0;..))`: command arithmetic is opaque, like `$(( ))` (cutting at the inner `(`
            # made `* 3` become a head with glob). zsh finds the `))` ignoring quotes, bash does not: if they
            # diverge, the rest of the line runs in one shell and in the other it is arithmetic
            j = _aritmetica(cmd, i)
            jz, dz = i + 1, 1
            while jz < n and dz:
                dz += (cmd[jz] == "(") - (cmd[jz] == ")"); jz += 1
            if jz != j:
                deny("(( )) com aspa ou parentese que bash e zsh fecham em lugares diferentes: o resto da linha "
                     "pode rodar como comando num deles. Escreva o (( )) sem aspas.")
            cur += cmd[i:j]; i = j
            if palavra_depois(i):
                corta(";")
            continue
        elif ch == "&" and (red_fim((">", "<")) or cmd[i + 1:i + 2] == ">"):
            cur += ch                                  # 2>&1, >&2, <&3, &>f, &>>f
        elif ch == ";":
            corta(";")
            while i + 1 < n and cmd[i + 1] in ";&":    # ;; ;& ;;& of case
                i += 1
        elif ch == _NL:
            corta(";")
        elif ch == "&":
            if cmd[i + 1:i + 2] == "&":
                corta("&&"); i += 1
            else:
                corta("&")
                if cmd[i + 1:i + 2] == "!":            # `&!` (zsh: background + disown) is ONE operator:
                    i += 1                             # `echo a &!git push` runs the git push
        elif ch == "|" and red_fim((">", ">&")):
            cur += ch                                  # >| (overwrites with noclobber): redirect
        elif ch == "|":
            if cmd[i + 1:i + 2] == "|":
                corta("||"); i += 1
            else:
                corta("|")
                if cmd[i + 1:i + 2] == "&":            # |& = pipe of stdout+stderr
                    i += 1
        elif ch in "()":
            if (ch == "(" and cur.strip() and cur[-1] != "=" and not re.match(r"\(\s*\)", cmd[i:])
                    and (not cur[-1].isspace() or cur.split()[-1] not in _ANTES_PAREN)):
                # ( glued or after a word: in zsh it is a glob (`/usr/bin/(git|x)`, `git(.)`, `origin
                # (master|x)`), in bash extglob `@(..)`; otherwise a syntax error. Excluded: `a=(`, `f()`, `function f ()`,
                # $( <( (( and subshell after a keyword (`if (`, `in (`, `time (`)
                deny("( depois de uma palavra (/usr/bin/(git|x), git(.), origin (master|x), @(...)): no zsh e "
                     "no extglob do bash e glob que o shell expande contra o disco, e o gate nao sabe o "
                     "resultado. Escreva o nome literal.")
            corta(ch)
        elif (ch == "{" and (cur.strip() == "" or _FUNC_KW.fullmatch(cur.strip()))
              and cmd[i + 1:i + 2] in (" ", "\t", _NL)):
            corta("{")             # `function f { git push ..; }`: the `{` was an arg of f and the body vanished
        elif ch == "}" and cur.strip() == "":
            corta("}")
        else:
            cur += ch
        i += 1
    corta(None)
    return ([("x", None)] if diverge else []) + res

def _arvore(fl):
    """Recursive descent parser of `_fluxo`: lista = [(andor, sep)], andor = [(op, pipeline)],
    pipeline = [comando], comando = ("s", texto) | ("sub", lista) | ("grupo", lista)
    | ("arr", texto_da_atribuicao, lista_de_elementos).
    Returns (lista, torto): torto = syntax that the parser does not model (`f() {..}`, `a=(..)`, `case x
    in a)`, unbalanced parentheses) -> the caller treats every state as uncertain."""
    pos, torto = [0], [any(k == "x" for k, _v in fl)]
    fl = [e for e in fl if e[0] != "x"]

    def olha():
        return fl[pos[0]] if pos[0] < len(fl) else (None, None)

    def lista(fecha):
        itens = []
        while pos[0] < len(fl):
            k, v = olha()
            if k == "op" and v == fecha:
                break
            if k == "op" and v in (";", "&"):
                pos[0] += 1; continue
            if k == "op" and v in (")", "}"):
                torto[0] = True; pos[0] += 1; continue
            ao = andor()
            sep = ";"
            if olha() == ("op", "&"):
                sep = "&"; pos[0] += 1
            elif olha() == ("op", ";"):
                pos[0] += 1
            itens.append((ao, sep))
        return itens

    def andor():
        pls = [(None, pipeline())]
        while olha()[0] == "op" and olha()[1] in ("&&", "||"):
            op = olha()[1]; pos[0] += 1
            pls.append((op, pipeline()))
        return pls

    def pipeline():
        cmds = [comando()]
        while olha() == ("op", "|"):
            pos[0] += 1
            cmds.append(comando())
        return cmds

    def comando():
        k, v = olha()
        if k == "op" and v in ("(", "{"):
            pos[0] += 1
            fim = ")" if v == "(" else "}"
            corpo = lista(fim)
            if olha() == ("op", fim):
                pos[0] += 1
            else:
                torto[0] = True
            no = ("sub" if v == "(" else "grupo", corpo)
        elif k == "s":
            pos[0] += 1
            no = ("s", v)
            if olha() == ("op", "(") and re.search(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=$", v):
                # `a=( .. )`/`a+=( .. )`: the elements are WORDS (the substitutions run, the output is
                # data). Before, it became a subshell and a `$( )` in an element passed for a command head.
                pos[0] += 1
                corpo = lista(")")
                if olha() == ("op", ")"):
                    pos[0] += 1
                torto[0] = True   # stays outside the model, as before: uncertain state in the rest of the line
                no = ("arr", v, corpo)
        else:
            torto[0] = True       # operator with no command before it (`&& x`, `| x`) or end of input
            if k is not None:
                pos[0] += 1
            return ("vazio",)
        if olha()[0] == "s" or olha() in (("op", "("), ("op", "{")):
            torto[0] = True       # juxtaposition without an operator: `f() {..}`, `a=(x y)`, `() { .. }` of zsh
        return no

    return lista(None), torto[0]

# first word of a segment that opens/closes a compound command: what comes inside is conditional
# (`if x; then cd F; fi`). The parser does not model it -> uncertain state in there (see _controle).
# Closes only by the RAW word: `\x27fi\x27`/`\fi`/`"done"` are plain commands to the shell, and counting them
# as a close took the `cd` inside the if out of the uncertainty. `end` (closes foreach in zsh) stays
# out: in bash it is a plain command, and without it the rest of the line only gets more uncertain (fail-closed).
ABRE_CTL = {"if", "while", "until", "for", "select", "case", "foreach"}
FECHA_CTL = {"fi", "done", "esac"}

def sem_flags(args):
    return [a for a in args if not a.startswith("-")]

def branch_atual(d):
    # without --short: with a tag `master` beside the branch, --short returns `heads/master` and the
    # `git push origin HEAD` on master slipped through (same fix as the gh repo create guard)
    return re.sub(r"^refs/heads/", "", git_out(d, ["symbolic-ref", "HEAD"], timeout=2))

def cfg(d, chave, ctx=None, todos=False):
    return git_out(d, ["config", "--get-all" if todos else "--get", chave], 2, ctx)

COM_VALOR = {"-o", "--push-option", "--receive-pack", "--exec", "--repo"}
# GLOBAL git options (before the subcommand) that consume the next token
GIT_OPT_VAL = {"-C", "-c", "--git-dir", "--work-tree", "--namespace",
               "--super-prefix", "--config-env", "--attr-source"}

# Wrappers and the flags of each that consume the next token (`nice -n 10`, `env -u X`).
# Without consuming the flag, `env -i git push` let `cabeca` become `-i` and NO guard ran.
WRAPPERS = {"sudo", "doas", "command", "env", "nice", "time", "rtk", "nohup",
            "stdbuf", "timeout", "gtimeout", "builtin", "exec",
            "caffeinate", "arch", "setsid", "ionice", "chrt", "taskset",
            "noglob", "nocorrect", "repeat"}
WRAP_FLAG_VAL = {
    "env": re.compile(r"^-(u|C|P)$|^--(unset|chdir|argv0)$"),
    "nice": re.compile(r"^-n$|^--adjustment$"),
    "time": re.compile(r"^-(o|f)$|^--(output|format)$"),
    "timeout": re.compile(r"^-(s|k)$|^--(signal|kill-after)$"),
    "stdbuf": re.compile(r"^-(i|o|e)$|^--(input|output|error)$"),
    "xargs": re.compile(r"^-(I|J|R|S|n|P|s|L|E|d|a)$|^--(max-args|max-procs|max-chars|max-lines|eof|delimiter|arg-file)$"),
    "sudo": re.compile(r"^-(u|g|C|h|p|r|t|T|U|D)$|^--(chdir|user|group|host|prompt|role|type|close-from|command-timeout|other-user)$"),
    "doas": re.compile(r"^-(u|C)$"),
    "arch": re.compile(r"^-arch$"),
    "ionice": re.compile(r"^-(c|n|p)$"),
    "chrt": re.compile(r"^-p$"),
    "taskset": re.compile(r"^-(c|p)$"),
    "caffeinate": re.compile(r"^-(t|w)$"),
    "exec": re.compile(r"^-a$"),
}
_NUNCA = re.compile(r"$^")
# letters of SHORT flags that take a value, to read a cluster like getopt (GNU and BSD/macOS)
WRAP_LETRAS = {"env": "uCPSaLU", "sudo": "CDghpRrtTUu", "doas": "uC", "nice": "n", "time": "of",
               "timeout": "sk", "stdbuf": "ioe", "xargs": "IJRSnPsLEda", "ionice": "cnp",
               "caffeinate": "tw", "exec": "a"}

def _cluster(nm, flag):
    """short wrapper flag read like getopt: [(letter, value)], value None = no value, "" = the
    NEXT token. `env -iu X` = -i and -u X; `env -ui X` = -u with value `i` (X is already the command);
    `sudo -nu root` = -n and -u root. Without this the X/root became the head and the push passed (round 2)."""
    lt = WRAP_LETRAS.get(nm, "")
    if not lt or not re.fullmatch(r"-[^-].*", flag, re.S):
        return None
    res = []
    for q in range(1, len(flag)):
        if flag[q] in lt:
            res.append((flag[q], flag[q + 1:]))
            break
        res.append((flag[q], None))
    return res

def _wrap_consome(nm, flag):
    """is the FOLLOWING token the value of this flag of wrapper `nm`?"""
    if WRAP_FLAG_VAL.get(nm, _NUNCA).match(flag):
        return True
    cl = _cluster(nm, flag)
    return bool(cl) and cl[-1][1] == ""

def _wrap_codigo(nm, flag):
    """wrapper flag whose VALUE is a command to analyze (not opaque): env -S/--split-string runs the
    string. Returns the glued value, "" = next token, None = it is not."""
    if nm != "env":
        return None
    m = re.fullmatch(r"--split-string(?:=(.*))?", flag, re.S)
    if m:
        return m.group(1) or ""
    cl = _cluster(nm, flag)
    if cl and cl[-1][0] == "S":
        return cl[-1][1]
    return None

# Global git options (before the subcommand) whose value is the NEXT token (spaced form).
# `git --namespace foo push` made `foo` become the subcommand and the guard was skipped (2026-09-22).
# `--exec-path`/`--html-path` are NOT included: without `=` they print and exit, they do not consume a token.
VALUED_GLOBAL = {"--namespace", "--config-env", "--attr-source", "--super-prefix"}

# Allowlist: local/read-only git subcommands that do NOT push to a remote. A resolved verb
# (post-alias) outside this list that is not an explicit push -> deny. A blocklist
# lost every round (send-pack, subtree, town, machete...); an allowlist closes the unknown.
SAFE_GIT = {
    "status", "log", "diff", "show", "commit", "add", "checkout", "switch", "branch",
    "fetch", "pull", "stash", "rebase", "merge", "reset", "restore", "tag", "config",
    "remote", "rev-parse", "symbolic-ref", "describe", "blame", "cat-file", "ls-files",
    "ls-tree", "ls-remote", "clean", "worktree", "bisect", "cherry-pick", "revert",
    "reflog", "gc", "fsck", "init", "clone", "apply", "am", "format-patch", "mv", "rm",
    "grep", "shortlog", "notes", "submodule", "whatchanged", "annotate", "archive",
    "bundle", "count-objects", "diff-tree", "for-each-ref", "update-index", "update-ref",
    "verify-commit", "verify-tag", "name-rev", "merge-base", "check-ignore", "check-attr",
    "hash-object", "maintenance", "range-diff", "sparse-checkout", "version", "help",
    # common read/plumbing — denying these turned the gate off (false positive, 2026-09-22):
    "rev-list", "diff-index", "diff-files", "show-ref", "show-branch", "cherry",
    "merge-tree", "commit-tree", "write-tree", "read-tree", "mktree", "patch-id",
    "var", "interpret-trailers", "mailinfo", "mailsplit", "stripspace", "check-mailmap",
    "verify-pack", "index-pack", "pack-objects", "unpack-objects", "pack-refs",
    "prune-packed", "check-ref-format", "get-tar-commit-id", "diff", "column",
    "repack", "prune", "commit-graph", "multi-pack-index", "replace", "fast-export",
    "merge-file", "checkout-index", "update-server-info", "diff-tree",
}

# command carriers: git executes an external command named by these envs/keys during an
# otherwise-safe verb (editor, pager, external diff/ssh/hook/textconv/filter). A `git push` there is
# triggered by GIT, does not become a Bash tool call, and escapes the gate — same class as `rebase --exec`,
# only via -c/env instead of a flag. They only count when they come IN the command (inline prefix, export on the
# same line, or -c): the hook never reads the OS environment, only the command string.
CARRIER_ENV = {"GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_EXTERNAL_DIFF", "GIT_PAGER",
               "GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND", "GIT_ASKPASS", "GIT_EXEC_PATH",
               "EDITOR", "VISUAL"}
# var that becomes a COMMAND also outside git (pager/editor of bat, less, man, crontab..): env_linha only
# models it when the head is git, so on a non-git head it counts as a write (see _cita_git_fora_env)
ENV_COMANDO = CARRIER_ENV | {"PAGER", "MANPAGER", "BAT_PAGER", "GH_PAGER", "LESSOPEN", "LESSCLOSE"}
CARRIER_CFG = {"sequence.editor", "core.editor", "core.pager", "core.fsmonitor",
               "core.hookspath", "core.sshcommand", "core.askpass", "diff.external",
               "gpg.program", "credential.helper"}
CARRIER_CFG_RE = re.compile(r"^(pager\..+|credential\..+\.helper|.+\.textconv|.+\.command"
                            r"|difftool\..+\.cmd|mergetool\..+\.cmd"
                            r"|gpg\..+\.(program|defaultkeycommand)"
                            r"|filter\..+\.(clean|smudge|process))$")
# boolean or empty config/env value does NOT name a command: core.fsmonitor=true, GIT_EDITOR= etc.
BOOL_VALS = {"true", "false", "on", "off", "1", "0", "yes", "no", ""}
SUBST = "_GATE_SUBST_"   # sentinel with no space for $() and `` — keeps head/target in sync


def val_booleano(v):
    return (v or "").strip().lower() in BOOL_VALS


def is_carrier_key(chave):
    return chave in CARRIER_CFG or bool(CARRIER_CFG_RE.match(chave))


def mascara_subst(seg):
    """swaps balanced $(...) and `...` for SUBST before tokenizing: without this the space INSIDE
    a substitution (`X=\x60echo a b\x60 git push`) breaks the assignment token and the `git` head
    vanishes, skipping the whole guard (round 7). The substitution body is analyzed separately.
    Quote-aware like substituicoes: in `X=\x27$(\x27 git push origin master` the `$(` is LITERAL, and
    read as an unclosed substitution it swallowed head and args to the end of the segment (lv7 T2 round 10).
    Inside double quotes only `$(` and backtick expand, `<(`/`>(` do not. An opener without a close masks only
    itself: the rest stays visible (substituicoes still analyzes the body to the end)."""
    out, i, n, q = [], 0, len(seg), None
    while i < n:
        c = seg[i]
        if q == _SQ:
            out.append(c); i += 1
            if c == _SQ:
                q = None
            continue
        if c == _BS and i + 1 < n:
            out.append(seg[i:i + 2]); i += 2; continue
        if q is None and c == "$" and seg[i + 1:i + 2] == _SQ:   # $\x27..\x27 (ANSI-C): escaped `\x27` does not close
            j = i + 2
            while j < n and seg[j] != _SQ:
                j += 2 if seg[j] == _BS else 1
            out.append(seg[i:j + 1]); i = j + 1; continue
        if c == _SQ and q is None:
            q = _SQ; out.append(c); i += 1; continue
        if c == _DQ:
            q = None if q == _DQ else _DQ
            out.append(c); i += 1; continue
        if (c == "$" or (c in "<>" and q is None)) and seg[i + 1:i + 2] == "(":
            j = _fecha_paren(seg, i + 1, False, seg.startswith("$((", i))
            out.append(SUBST)
            i = j if seg[j - 1:j] == ")" else i + 2
            continue
        if c == _BT:
            j = seg.find(_BT, i + 1)
            out.append(SUBST)
            i = j + 1 if j != -1 else i + 1
            continue
        out.append(c); i += 1
    return "".join(out)


# `<<<`, `<<`/`<<-`, `<>`, `>|`/`>!` (zsh), `&>`/`&>>`, dup `<&`/`>&`, with prefix `N` or `{var}` (named fd of
# bash/zsh). Missing one, the loose target (`gh <<< x pr create`) was left over as a word (lv7 T2 round 9)
_REDIR = re.compile(r"^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:&>>?|<<<|<<-?|<>|<&|>>|>&|>|<)(?:[|!]|&[|!]?)?")


def sem_redir(toks):
    """removes redirect operators (and the target) so they do not count as an argument:
    `git config core.editor 2>/dev/null` is a READ, not a carrier write (round 7)."""
    out, i = [], 0
    while i < len(toks):
        tk = toks[i]
        if isinstance(tk, _Redir):      # only a real redirect (outside quotes; see _Redir)
            # pure operator (`>`, `2>`, `>>`, `<`, `2>&`) eats the target; glued (`2>/dev/null`, `>f`, `2>&1`) only itself
            i += 2 if tk.puro else 1
            continue
        out.append(tk); i += 1
    return out

_AUSENTE = object()

# builtins that declare/assign a variable (the `export` was the only one read)
DECLARADORES = {"export", "declare", "typeset", "local", "readonly", "integer", "float"}
# POSIX special builtins: in `sh` (POSIX mode) the prefix `X=v :` PERSISTS after them
ESPECIAIS = {":", ".", "source", "eval", "exec", "export", "readonly", "set", "shift", "times",
             "trap", "unset", "break", "continue", "exit", "return", "declare", "typeset", "local"}
# run the following args as a command (see the block in _seg_corpo). The ENV_RUNNERS still load
# an environment from a file (.envrc, mise.toml, flake): GIT_DIR/HOME/carrier may come from there.
ENV_RUNNERS = {"direnv", "mise", "rtx", "devbox", "nix", "nix-shell", "conda", "pixi"}
RUNNERS = {"npx", "bunx", "pnpx", "xcrun", "watch", "script", "flock", "unbuffer", "chronic",
           "asdf", "poetry", "uv", "pipenv", "bundle", "hatch", "rye", "pdm"} | ENV_RUNNERS
# global/system git config: `printf "[push]\\n default = matching" >> ~/.gitconfig` changes the
# implicit push just like a `git config --global`
# re.I: macOS APFS is case-insensitive — `cp m .GIT/HEAD` and `~/.GITCONFIG` are the real ones
_GITCFG = re.compile(r"gitconfig|(^|/)git/config(?![A-Za-z0-9_-])", re.I)
_GITCFG_DIR = re.compile(r"(^|/)\.config/git(/|$)", re.I)

# `.git` path component (`.git`, `.git/HEAD`, `x/.git/config`, `\x27.git/HEAD\x27` inside code),
# not `.github`/`.gitignore`/`repo.git`
_GITMETA = re.compile(r"(?<![A-Za-z0-9_.-])\.git(?![A-Za-z0-9_-])", re.I)
_GITMETA_DIR = re.compile(r"(^|/)\.git(/|$)", re.I)
# verbs that write a file via the operand: with a dynamic operand ($G/HEAD), the target may be the .git
WRITE_VERBS = {"cp", "mv", "ln", "install", "tee", "dd", "rsync", "ditto", "sed", "gsed", "perl",
               "ruby", "python", "python3", "node", "awk", "gawk", "truncate", "rm", "ed", "ex",
               "sponge", "patch", "tar", "unzip"}


_REDIR_SAIDA = re.compile(r"^([0-9]+|&)?(>>|>\||<>|>)(&?)")


def _redir_escreve_git(toks, cwd):
    """some WRITE redirect (`>`, `>>`, `>|`, `&>`, `N<>`) of the segment may land in the
    .git: target with a `.git` component, target that only the shell resolves (`> \x22$(git rev-parse --git-dir)/HEAD\x22`,
    `>$G`, glob), or cwd inside the .git. Applies to ANY segment, including redirect-only ones
    (`exec 3>.git/HEAD`, then `echo .. >&3`). fd-dup (`2>&1`, `>&-`) is not a file."""
    for i, tk in enumerate(toks):
        m = _REDIR_SAIDA.match(tk)
        if not m:
            continue
        alvo = toks[i + 1] if (tk == m.group(0) and i + 1 < len(toks)) else tk[m.end():]
        if m.group(3) and re.fullmatch(r"[0-9]*-?", alvo):
            continue
        if (_GITMETA.search(alvo) or _GITCFG.search(alvo) or _GITMETA_DIR.search(cwd or "")
                or _GITCFG_DIR.search(cwd or "") or SUBST in alvo or "$" in alvo or _BT in alvo
                or re.search(r"[*?\[]", alvo)):
            return True
    return False


# pure readers: mentioning `.git`/gitconfig in them writes nothing (`cat ~/.gitconfig; git push`,
# `ls .git && git push`). Outside this list (cp, sed -i, unknown script...) the mention counts as a write.
# No xxd/base64/file/sort/tree: some flag writes a file (`xxd -r x .git/HEAD`, `sort -o`)
# No bat/less/more: they run a command (`bat --pager \x27cp m .git/HEAD\x27`, `!cmd`, LESSOPEN)
_LEITORES = {"cat", "head", "tail", "strings", "grep", "egrep", "fgrep", "cut",
             "od", "nl", "tac", "rev", "column", "ls", "stat", "wc", "du", "echo", "test", "[",
             "realpath", "readlink", "basename", "dirname", "diff", "cmp", "shasum", "sha256sum",
             "md5", "md5sum"}
_DOTGLOB = []   # dotglob/globdots turned on somewhere in the line: `*` now matches `.git`
# environment vars that point outside the .git (a `$TMPDIR/x` operand of a write verb does not reach it)
_ENV_SEGURO = {"TMPDIR", "TMP", "TEMP", "HOME", "PWD", "CLAUDE_PROJECT_DIR"}
# names in _ENV_SEGURO that the line may have changed (see _env_tocado): these do not count as safe
_ENV_TOCADO = set()
_FOR = chr(0)     # separator of the words of `for X in a b`: each iteration takes ONE (see the head $X)

def _env_tocado(cmd):
    """names in _ENV_SEGURO that appear outside `$X`/`${X}` (assignment, prefix `X=v sh -c`, export,
    read, env X=, declare -n r=X, `${X:=..}`), with quotes and backslashes removed first (`export T""MPDIR=..`).
    Environment file (source, ., direnv/mise.., dotenv/op/doppler) or eval: all of them. Without this
    `TMPDIR=F/.git sh -c \x27cp m $TMPDIR/HEAD\x27; git push` passed (round 3 of lv7)."""
    nt = re.sub("[" + _SQ + _DQ + r"\\]", "", cmd or "")
    # in COMMAND position (after ;&|(){} LF, prefixes X=v and wrappers): `git add .` does not count
    if re.search(r"(?:^|[;&|(){}\n])\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|(?:sudo|env|command|builtin|exec|nice|"
                 r"time|nohup)\s+)*(?:source|\.|eval|" + "|".join(sorted(ENV_RUNNERS))
                 + r"|dotenv|dotenvx|op|doppler)(?=\s|$)", nt):
        return set(_ENV_SEGURO)
    return {v for v in _ENV_SEGURO
            if re.search(r"(?<![A-Za-z0-9_$])(?<!\$\{)" + v + r"(?![A-Za-z0-9_])", nt)
            or re.search(r"\$\{" + v + r":?=", nt)}

def _glob_cru(seg):
    """glob OUTSIDE quotes in the raw text that may match `.git` (`tee .g?t/HEAD`, `cp x .*/HEAD`): only a
    path component that STARTS with `.` and has a glob, a zsh qualifier (`*(D)`) or dotglob/globdots
    on in the line — without this `*`/`?`/`[` do not match a name with a leading dot and `src/*.ts` never reaches
    the .git (the gate denied `sed -i .. src/*.ts && git push`, round 2 of lv7). Raw because shlex
    strips the quotes and `sed \x27s/a*//\x27` would look like a glob."""
    i, n = 0, len(seg)
    comp, glob, perigo = [], [False], [False]

    def fecha_comp():
        if comp and comp[0][0] == "." and any(g for _c, g in comp):
            perigo[0] = True
        comp.clear()

    def fecha_palavra():
        fecha_comp()
        glob[0] = False

    while i < n:
        c = seg[i]
        if c == _BS:
            comp.append((seg[i + 1:i + 2], False)); i += 2; continue
        if c in (_SQ, _DQ):
            j = _fim(seg, i)
            for ch in seg[i + 1:j - 1]:
                if ch == "/":
                    fecha_comp()
                else:
                    comp.append((ch, False))
            i = j; continue
        if c == _BT or (c in "$<>" and seg[i + 1:i + 2] == "(") or (c == "$" and seg[i + 1:i + 2] == "{"):
            comp.append(("x", False)); i = _fim(seg, i); continue
        if c in "*?[":
            glob[0] = True; comp.append((c, True))
            if _DOTGLOB:
                return True
        elif c == "(" and glob[0]:
            return True                  # `*(D)`: zsh qualifier (D = includes dotfiles)
        elif c == "/":
            fecha_comp()
        elif c in " \t\n;&|<>":
            fecha_palavra()
        else:
            comp.append((c, False))
        i += 1
    fecha_palavra()
    return perigo[0]

def _expansoes_cruas(seg):
    """names of $VAR/${VAR..} outside single quotes in the raw text; "" = special or
    indirect parameter ($1, $@, ${!x}, ${#x}). $( )/backtick are left out (see substituicoes)."""
    res, i, n, dq = [], 0, len(seg), False
    while i < n:
        c = seg[i]
        if c == _BS:
            i += 2; continue
        if c == _DQ:
            dq = not dq; i += 1; continue
        if c == _SQ and not dq:              # inside "..." the single quote is literal
            j = seg.find(_SQ, i + 1)
            i = n if j == -1 else j + 1; continue
        if c == _BT or (c in "$<>" and seg[i + 1:i + 2] == "("):
            i = _fim(seg, i); continue
        if c == "$":
            m = re.match(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))", seg[i:])
            if m:
                res.append(m.group(1) or m.group(2))
            elif re.match(r"\$(?:[0-9@*#?!$-]|\{)", seg[i:]):
                res.append("")
        i += 1
    return res


def operandos_push(resto):
    """positionals of the push, skipping a flag that consumes the next token (`-o ci.skip`,
    `--push-option x`, `--receive-pack p`, `--repo r`). `sem_flags` only saw `-x`: the value fell
    in the remote slot and the real remote became a refspec — `git push -o ci.skip origin` sitting on
    master passed (2026-09-22)."""
    saida, i = [], 0
    while i < len(resto):
        if resto[i] in COM_VALOR:
            i += 2
            continue
        if not resto[i].startswith("-"):
            saida.append(resto[i])
        i += 1
    return saida

def alias_de(d, sub, ctx=None):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", sub or ""):
        return ""
    return cfg(d, "alias." + sub, ctx)

def destino_implicito(d, remoto, ctx=None):
    """`git push` without refspec is NOT just the current branch: `remote.<r>.push` and `push.default`
    (matching/upstream) change the target with nothing on the command line (2026-09-22). Returns the
    refspecs git will use; ["*"] when it is every branch (matching)."""
    atual = branch_atual(d)
    if not remoto:
        remoto = ((cfg(d, "branch." + atual + ".pushRemote", ctx) if atual else "")
                  or cfg(d, "remote.pushDefault", ctx)
                  or (cfg(d, "branch." + atual + ".remote", ctx) if atual else "")
                  or "origin")
    push_cfg = cfg(d, "remote." + remoto + ".push", ctx, todos=True)
    if push_cfg:
        return [r for r in push_cfg.split("\n") if r]
    modo = cfg(d, "push.default", ctx) or "simple"
    if modo == "matching":
        return ["*"]
    if modo in ("upstream", "tracking") and atual:
        # push in upstream mode uses `branch.<b>.merge` directly, not the remote-tracking ref
        merge = cfg(d, "branch." + atual + ".merge", ctx)
        if merge:
            return [merge]        # `refs/heads/master` is normalized later
    return [atual] if atual else []

# `--arm` writes the lv7 token for the repo of the cwd. It is not PreToolUse: the user runs it
# by hand, AFTER the review, and the command only exists if the shell really ran it —
# and that is what closes the hole of the stamp written before approval.
if len(sys.argv) > 1 and sys.argv[1] == "--arm":
    ctx = contexto_lv7(os.getcwd())
    if not ctx:
        sys.stderr.write("lv7: nao estou num repo git — rode de dentro do repo revisado\n")
        sys.exit(1)
    _dfd = abrir_dir_sentinel(criar=True)
    _ok = escrever_seguro(chave(ctx), ctx, _dfd)
    if _dfd is not None:
        os.close(_dfd)
    if not _ok:
        sys.stderr.write("lv7: nao consegui gravar o sentinel em " + SENTINEL_DIR + " com seguranca (o dir tem "
                         "que ser nosso, modo 0700, e o arquivo regular)\n")
        sys.exit(1)
    sys.stdout.write("lv7 armado para " + curto(ctx) + "\n")
    sys.exit(0)

# Shell of the lean-ctx MCP (MC-01): same surface as Bash, outside the `Bash(...)` deny rules. Reads
# `command` the same; `cwd` and `env` are parameters OF THE TOOL. Without `cwd` lean-ctx uses a dir persisted between
# calls that the hook does not see -> BASE_INCERTA: push without explicit refspec and PR deny. `env` enters the
# line state as an `export` (GIT_DIR, HOME, carriers, var tied to a secret).
LEAN_SHELL = {"mcp__lean-ctx__ctx_shell", "mcp__lean-ctx__shell"}
# `ctx_call` is the generic invoker of lean-ctx: `{name: "ctx_shell", arguments: {command}}` is the same
# shell through another door, and `ctx_execute` (script in `code`) does not even have its own tool (lv7 T1 H1).
LEAN_CALL = "mcp__lean-ctx__ctx_call"
LEAN_EXEC = "mcp__lean-ctx__ctx_execute"   # outside the default profile, but the server accepts the direct call
BASE_INCERTA = False
HERDADO_TOOL = {}

# Time budget: settings.json runs this hook with "timeout": 5, and a hook killed by timeout does NOT
# block — the tool call goes on. A long line (many segments, each with a git subprocess) went past
# that. Exceeded -> fail-closed deny BEFORE the harness kills the hook. The --arm (manual) stays out.
# PR_GATE_BUDGET_S exists only for the tests and only LOWERS the ceiling: invalid/greater/<=0 is ignored.
ORCAMENTO_S = 3.5
LIMITE_CPU_S = 3.8          # hard kill by CPU, below the 5s of the harness
try:
    if 0 < float(os.environ.get("PR_GATE_BUDGET_S", "")) < ORCAMENTO_S:
        ORCAMENTO_S = float(os.environ["PR_GATE_BUDGET_S"])
except ValueError:
    pass

def _estouro(_sig, _frm):
    if _PRAZO["on"]:
        try:
            deny("analise do gate excedeu o orcamento de tempo (" + str(ORCAMENTO_S) + " s; o harness mata "
                 "o hook em 5 s e hook morto nao bloqueia). Fail-closed: divida o comando em chamadas "
                 "menores. Num gh pr create, o lento e o hash do diff do repo (git diff HEAD).")
        except SystemExit:
            os._exit(0)   # JSON already out (flush): without unwinding, a stuck child git does not hold up the exit

if hasattr(signal, "setitimer"):
    try:
        signal.signal(signal.SIGALRM, _estouro)
        _PRAZO["on"] = True
        signal.setitimer(signal.ITIMER_REAL, ORCAMENTO_S)
        # Hard kill (HS-04): the handler above is Python and does not run while the process is stuck in C
        # code (catastrophic regex). The CPU timer with DEFAULT action kills the process in there, and the bash
        # wrapper (end of the file) turns the death (SIGVTALRM, rc 154) into deny.
        signal.signal(signal.SIGVTALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_VIRTUAL, LIMITE_CPU_S)
    except Exception:
        _PRAZO["on"] = False   # no timer: the wrapper still denies whatever dies or exits != 0

# Real fail-closed: in the hooks contract, RC=1 is a "non-blocking error" and the
# tool call goes on as if the hook did not exist. A traceback from empty stdin or
# tool_input with an unexpected shape, therefore, LET IT THROUGH. The whole body below runs
# inside this try.
try:
    data = json.load(sys.stdin)
    if not isinstance(data, dict):
        raise ValueError("payload nao e objeto")
    tool = data.get("tool_name", "") or ""
    ti = data.get("tool_input") or {}
    if tool == LEAN_EXEC:
        deny("ctx_execute do lean-ctx roda script por fora do Bash e o gate nao analisa o script. "
             "Rode o comando pelo Bash.")
    if tool == LEAN_CALL and isinstance(ti, dict):
        _alvo = ti.get("name")
        # the server accepts NESTED arguments (`arguments: {command}`) and FLATTENED ones
        # (`{name, command}`): without looking at both, `{name: "ctx_execute", code}` passed (re-review N1)
        _plano = {k: v for k, v in ti.items() if k not in ("name", "arguments")}
        _targs = ti.get("arguments")
        if _targs is None:
            _targs = _plano
        elif any(k in _plano for k in ("command", "code", "cwd", "env")):
            # version 3.10.5 ignores the flattened one when there are `arguments` (verified in re-review T1), but the gate
            # does not bet on the version: flattened cwd/env change the push target (lv7 T2 item 7)
            deny("ctx_call com command/code/cwd/env aninhado E achatado: o gate nao sabe qual o lean-ctx usa.")
        if _alvo == "ctx_execute":
            deny("ctx_execute do lean-ctx (via ctx_call) roda script por fora do Bash e o gate nao analisa "
                 "o script. Rode o comando pelo Bash.")
        if _alvo in ("ctx_shell", "shell"):
            if not isinstance(_targs, dict):
                raise ValueError("ctx_call de shell sem arguments")
            tool, ti = "mcp__lean-ctx__" + _alvo, _targs
        elif isinstance(_targs, dict) and ("command" in _targs or "code" in _targs):
            deny("ctx_call com command/code (" + str(_alvo)[:40] + ") executa codigo por fora do Bash e o gate "
                 "nao analisa o script. Rode o comando pelo Bash.")
    # non-string command (list, object) slipped through as "" (lv7 T1 L1)
    if tool == "Bash" or tool in LEAN_SHELL:
        if not isinstance(ti, dict) or not isinstance(ti.get("command", ""), (str, type(None))):
            raise ValueError("tool_input.command nao e string")
    cmd = (ti.get("command", "") or "") if isinstance(ti, dict) else ""
    cwd = data.get("cwd", "") or "."
    if tool in LEAN_SHELL and isinstance(ti, dict):
        _tcwd = ti.get("cwd")
        if isinstance(_tcwd, str) and _tcwd.strip():
            _rc = resolver_dir(cwd, _tcwd)
            BASE_INCERTA = _rc is None
            cwd = _rc or cwd
        else:
            BASE_INCERTA = True
        _tenv = ti.get("env")
        if isinstance(_tenv, dict) and _tenv:
            _ev = {str(k): str(v) for k, v in _tenv.items()}
            BASE_INCERTA = BASE_INCERTA or ("HOME" in _ev)     # the `~` of the command becomes another dir
            HERDADO_TOOL = {
                "env_linha": {k: v for k, v in _ev.items()
                              if k in ("HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR") or k.startswith("GIT_")
                              or k in CARRIER_ENV},
                "vars_linha": {k: v for k, v in _ev.items() if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k)},
            }
            if any(parece_sensivel(p) for v in _ev.values() for p in pecas(v)):
                SENS["lit"] = SENS["lig"] = True
                SENS["toks"].append("<env da tool>")
except SystemExit:
    raise
except Exception as e:
    deny("gate falhou ao ler o payload do hook (" + type(e).__name__ + "). "
         "Fail-closed de proposito: gate que nao consegue decidir nao libera.")
# whole line of the tool call: in the recursion (`s=gh; $s api graphql --input - <<EOF`, env -S, bash -c) the body
# of the heredoc that becomes the stdin is not in the `cmd` of the segment
LINHA_TOPO = cmd

def estagios_pipe(cmd):
    """splits into pipe stages (only `|`, not `||`), aware of quotes/subst/backtick/escape."""
    res, cur, quote, i = [], "", None, 0
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            if ch == "\\" and quote == "\"" and i + 1 < len(cmd):
                cur += ch + cmd[i + 1]; i += 2; continue     # escaped \" inside "..."
            cur += ch
            if ch == quote:
                quote = None
        elif ch == "\\":
            cur += ch
            if i + 1 < len(cmd):
                cur += cmd[i + 1]; i += 2; continue
            i += 1; continue
        elif ch in "\"\x27":
            quote = ch; cur += ch
        elif ch == "`":
            j = cmd.find("`", i + 1); j = len(cmd) - 1 if j == -1 else j
            cur += cmd[i:j + 1]; i = j + 1; continue
        elif (ch == "$" or ch in "<>") and i + 1 < len(cmd) and cmd[i + 1] == "(":
            k = _fecha_paren(cmd, i + 1, False, cmd.startswith("$((", i))
            cur += cmd[i:k]; i = k; continue
        elif ch == "|":
            if i + 1 < len(cmd) and cmd[i + 1] == "|":
                cur += "||"; i += 2; continue
            res.append(cur); cur = ""
        else:
            cur += ch
        i += 1
    res.append(cur)
    return res


# shell keywords that open/compose a compound command; the real command comes after.
# `if true; then git push...; fi` let the head become `then` and the guard did not even run (round 13).
KEYWORDS = {"if", "then", "else", "elif", "fi", "while", "until", "do", "done",
            "for", "select", "in", "case", "esac", "function", "coproc",
            "!", "{", "}"}

_SQ = chr(39)     # single quote
_DQ = chr(34)     # double quote
_BS = chr(92)     # backslash
_NL = chr(10)     # newline
_BT = chr(96)     # backtick

# body of $( )/backtick that only builds a PATH: the only case where the output of a substitution becomes the name
# of the command without denying (`"$(git rev-parse --show-toplevel)/x.sh"`, `$(command -v node) app.js`). The
# old check looked for push/pr in the body and was only lexical (lv7 T1 2026-10-05, M1).
_SUB_CAMINHO = re.compile(r"\s*(?:command\s+-v|which|type\s+-[pP]|dirname|basename|realpath|readlink"
                          r"|pwd|git\s+rev-parse\s+--(?:show-toplevel|git-dir|git-common-dir)"
                          r"|npm\s+(?:bin|root)|brew\s+--prefix)(?:\s+[^\s|;&<>$()" + _BT + r"]+)*\s*")
# of those above, the ones that print the path of a COMMAND: the head becomes that command, not a script
_SUB_BUSCA = re.compile(r"\s*(?:command\s+-v|which|type\s+-[pP])(?:\s|$)")
# value of a var that becomes a command (ENV_COMANDO) that the gate does not read literally: expansion, glob, backtick,
# or quotes and backslash that the `sh -c` of the pager/editor re-reads (`.g` + empty quotes + `it` becomes `.git`)
_DIN_ENV = "$*?[" + _BT + _SQ + chr(34) + chr(92)


def _nul_ansi_c():
    # bash cuts only the $<SQ>..<SQ> piece at the NUL; zsh keeps the NUL and execve cuts the whole word,
    # text glued after the quote included. Without a single reading -> deny (lv7 T1 2026-10-05, H2).
    deny("ANSI-C com byte NUL: bash e zsh cortam a palavra em lugares diferentes e o gate nao sabe "
         "qual comando roda. Escreva a palavra literal (read -d: use -d \"\").")

def _decode_ansi_c_corpo(body):
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c == _BS and i + 1 < len(body):
            nx = body[i + 1]
            if nx == "x":
                m = re.match(r"[0-9A-Fa-f]{1,2}", body[i + 2:i + 4])
                if m:
                    if int(m.group(0), 16) == 0:
                        _nul_ansi_c()
                    out.append(chr(int(m.group(0), 16))); i += 2 + len(m.group(0)); continue
            if nx in "01234567":
                m = re.match(r"[0-7]{1,3}", body[i + 1:i + 4])
                if int(m.group(0), 8) & 0xFF == 0:
                    _nul_ansi_c()
                out.append(chr(int(m.group(0), 8) & 0xFF)); i += 1 + len(m.group(0)); continue
            if nx in "uU":
                ln = 4 if nx == "u" else 8
                m = re.match(r"[0-9A-Fa-f]{1," + str(ln) + "}", body[i + 2:i + 2 + ln])
                if m:
                    if int(m.group(0), 16) == 0:
                        _nul_ansi_c()
                    try:
                        out.append(chr(int(m.group(0), 16)))
                    except (ValueError, OverflowError):
                        pass
                    i += 2 + len(m.group(0)); continue
            if nx == "c" or (nx == "C" and body[i + 2:i + 3] == "-"):
                # bash: backslash+c+X is control-X; zsh: backslash+c is the letter c, and backslash+C- is control (lv7 T1
                # 2026-10-05, H1). No legitimate command needs this -> deny instead of choosing.
                deny("ANSI-C com barra+c ou barra+C-: bash e zsh decodificam diferente e o gate nao sabe "
                     "qual comando roda. Escreva a palavra literal.")
            out.append(nx); i += 2; continue
        out.append(c); i += 1
    return "".join(out)


def _pre(cmd):
    """strips comments and decodes ANSI-C ($<SQ>\\x67it<SQ> -> <SQ>git<SQ>: bash decodes BEFORE finding the
    command, round 13) ONLY in shell text: heredoc body passes raw — the decode/quote of the
    body `cat <<\x27EOF\x27<LF>$\x27<LF>EOF<LF>git push ..` swallowed the following lines (round 3 of lv7).
    Inside $( )/<( )/>( ) the same applies, recursively. `#` comments at the START of a word: after space,
    ;&|, LF, `(` of subshell, `)` that closes subshell/case, `((..))` of command and continuation; glued
    (`$(x)#y`, `${V}#x`, `a=(1)#x`, `x\\<LF>#y`) is a word (bash 5 and 3.2, zsh)."""
    out, pend, pilha, i, n, ws = [], [], [], 0, len(cmd), True
    while i < n:
        c = cmd[i]
        if c == _BS:
            out.append(cmd[i:i + 2])
            if cmd[i + 1:i + 2] != _NL:
                ws = False                      # backslash+LF is a continuation: the ws before it stays in effect
            i += 2; continue
        if c == "$" and cmd[i + 1:i + 2] == _SQ:
            j = _fim_ansi(cmd, i)
            _fechou = j - 1 > i + 1 and cmd[j - 1] == _SQ and not _barra_impar(cmd + _NL, j - 1)
            dec = _decode_ansi_c_corpo(cmd[i + 2:j - 1] if _fechou else cmd[i + 2:j])
            out.append(_SQ + dec.replace(_SQ, _SQ + _BS + _SQ + _SQ) + _SQ)
            i = j; ws = False; continue
        if c == "$" and cmd[i + 1:i + 2] == _DQ:
            # $"..." (bash locale translation) is the string itself: `$"g"it p` runs `git p`. zsh reads
            # `$` literal (command `$git`, harmless): the bash reading stays
            i += 1; ws = False; continue
        if c in (_SQ, _DQ, _BT) or (c == "$" and cmd[i + 1:i + 2] == "{"):
            # the SMALLEST bash/zsh close, as in _fluxo: `"${y:-\x27}"` in bash opens a quote to the end of the text,
            # the `$\x27\\\x27\x27` after it was not decoded and the `; git push` vanished; zsh runs it (lv7 T2 round 11)
            j = _span(cmd, i)[0]
            out.append(cmd[i:j]); i = j; ws = False; continue
        if cmd.startswith("$[", i):
            j = cmd.find("]", i)
            j = n if j == -1 else j + 1
            out.append(cmd[i:j]); i = j; ws = False; continue
        if cmd.startswith("$((", i) or cmd.startswith("((", i):
            j = _aritmetica(cmd, i + 1 if c == "$" else i)
            if j is not None:
                out.append(cmd[i:j]); i = j
                ws = ws and c != "$"            # `((1))#x` comments; `$((1))#x` is a word
                continue
        if c in "$<>" and cmd[i + 1:i + 2] == "(":
            j = _span(cmd, i)[0]
            if cmd[j - 1:j] == ")" and j > i + 2:
                out.append(cmd[i:i + 2] + _pre(cmd[i + 2:j - 1]) + ")")
            else:
                out.append(cmd[i:i + 2] + _pre(cmd[i + 2:j]))
            i = j; ws = False; continue
        if cmd.startswith("<<<", i):
            out.append("<<<"); i += 3; ws = False; continue
        if cmd.startswith("<<", i):
            h = _abre_heredoc(cmd, i)
            if h:
                out.append(cmd[i:h[0]]); i = h[0]; pend.append(h[1:]); ws = False; continue
        if c == "#" and ws:
            k = cmd.find(_NL, i)
            i = n if k == -1 else k
            continue
        if c == _NL and pend:
            out.append(c); i += 1
            for delim, citado, tab in pend:
                ini = i
                i, prox = _corpo_topo(cmd, i, delim, citado, tab)
                out.append(cmd[ini:i])
                if prox is not None:
                    out.append(cmd[i:prox]); i = prox
            pend = []; ws = True
            continue
        if c == "(":
            pilha.append("s" if ws else "w")
        elif c == ")":
            ws = (pilha.pop() if pilha else "") != "w"     # subshell/case comment; `a=(1)#x` does not
            out.append(c); i += 1; continue
        elif c == "{" and ws and cmd[i + 1:i + 2] in (" ", "\t", _NL):
            out.append(c); i += 1; continue
        else:
            ws = c in " \t\n;&|"
        out.append(c); i += 1
    return "".join(out)

def _junta_continuacao(s, aspas=False):
    """joins backslash + LF (continuation) only when the run of backslashes before the LF is odd
    (the last backslash escapes the LF). Even run = literal backslashes + a real LF separator.
    aspas=True: does NOT join inside single quotes, where bash does not join either. Inside "...",
    $(...) and backtick open a new context (single quote applies again). The caller analyzes BOTH
    readings: this quote tracking does not see heredoc (an apostrophe in the body desyncs it)."""
    res, i, q, n = [], 0, None, len(s)
    while i < n:
        c = s[i]
        if aspas and q == _SQ:
            res.append(c)
            if c == _SQ:
                q = None
            i += 1; continue
        if c == "\\":
            j = i
            while j < n and s[j] == "\\":
                j += 1
            run = j - i
            if j < n and s[j] == "\n" and run % 2 == 1:
                res.append("\\" * (run - 1)); i = j + 1; continue
            res.append("\\" * run); i = j
            if aspas and run % 2 == 1 and j < n:
                res.append(s[j]); i = j + 1      # escaped char: an escaped quote does not open/close quotes
            continue
        if aspas:
            if c == _SQ and q is None:
                q = _SQ
            elif c == _DQ:
                q = None if q == _DQ else _DQ
            elif q == _DQ and c == "$" and s[i + 1:i + 2] == "(":
                k = _fecha_paren(s, i + 1)
                res.append("$(" + _junta_continuacao(s[i + 2:k - 1], True) + s[k - 1:k]); i = k; continue
            elif q == _DQ and c == _BT and s.find(_BT, i + 1) != -1:
                k = s.find(_BT, i + 1)
                res.append(_BT + _junta_continuacao(s[i + 1:k], True) + _BT); i = k + 1; continue
        res.append(c); i += 1
    return "".join(res)


def _norm_eqsubst(cmd):
    # zsh =(...) is process-substitution to a temp FILE: `sh =(echo x)` runs the file, same as
    # `sh <(echo x)`. For the static gate it is equivalent to <(...) -> normalizes to reuse all the
    # handling of <(). DO NOT touch arr=(...) / arr+=(...) / arr[i]=(...) (array assignment):
    # identifier/]/+ glued before the = gives away the assignment. Quote-aware. Heredoc body is
    # DATA: the shell does not run =(...)/<(...) there -> copies verbatim (round 17 item 13); the cut is the
    # same as _heredocs (`<<<`, `$((1<<n))`, `<<END-1` no longer misalign).
    return "".join(_norm_eqsubst_txt(txt) if tipo == "t" else txt
                   for tipo, txt, _c in _heredoc_partes(cmd))

def _norm_eqsubst_txt(cmd):
    out, i, q, n = [], 0, None, len(cmd)
    while i < n:
        c = cmd[i]
        if q == _SQ:
            out.append(c)
            if c == _SQ:
                q = None
            i += 1; continue
        if c == _BS and i + 1 < n:
            out.append(c); out.append(cmd[i + 1]); i += 2; continue
        if c == _SQ and q is None:   # single quote ONLY opens state outside double quote; inside "..."
            q = _SQ; out.append(c); i += 1; continue   # it is literal (round 17 item 0/item 2/item 5: without the
        if c == _DQ:                                    # guard q is None the state desynced)
            q = None if q == _DQ else _DQ; out.append(c); i += 1; continue
        if q is None and cmd[i:i + 3] == "${(":
            # zsh expansion flags ${(f)VAR}: the inner ( broke segments/tokens and the shell head
            # vanished. The flags transform the VALUE, not the shell-ness -> discarded for the gate
            # (round 17 item 6/item 7). ${(f)SHELL} -> ${SHELL}, ${(f)SHELL##*/} -> ${SHELL##*/}.
            j = cmd.find(")", i + 3)
            if j != -1:
                if re.search(r"[Ps]", cmd[i + 3:j]):
                    # (P) indirection by name and (s:x:) split by custom separator CHANGE what runs: they
                    # are not just a transformation of the value. `${!` falls into the special-parameter deny as a head
                    out.append("${!")
                else:
                    out.append("${")
                i = j + 1; continue
        if q is None and c == "=" and cmd[i + 1:i + 2] == "(":
            # only at the START of a word: in the middle (`\:-=(`, `a=(`, `--x=(`) zsh reads `(..)` as a glob
            # pattern, and turning it into `<(` opened a span that swallowed the following `; git push` (round 2 of lv7)
            _prev = out[-1] if out else ""
            if _prev == "" or _prev in " \t\n;&|()<>":
                out.append("<"); i += 1; continue   # =(  ->  <(
        out.append(c); i += 1
    return "".join(out)


def _stdin_redir_alvos(args):
    """targets of the stdin redirects `< alvo` / `<alvo` / `0< alvo` (tokens already went through
    mascara_subst, so <(...) becomes SUBST). All of them: in the shell the last wins, and the prefix (`< x bash`)
    goes into the list before the args."""
    alvos = []
    for ix, a in enumerate(args):
        if a in ("<", "0<") and ix + 1 < len(args):
            alvos.append(args[ix + 1])
        elif a.startswith("0<") and not a.startswith("0<<") and len(a) > 2:
            alvos.append(a[2:])
        elif a.startswith("<") and not a.startswith("<<") and len(a) > 1:
            alvos.append(a[1:])
    return alvos


def _sem_colchete(p, zsh=False):
    """fnmatch pattern of a shell glob, read like bash (zsh=False) or zsh 5.9. Bracket: `[` +
    optional `!`/`^` + optional literal `]` + members up to the `]`. Member: class `[:alpha:]` (`[=a=]`/`[.a.]`
    only in bash; zsh reads that `[` as a char), range `x-y` whose end is literal even if it is `[`
    (`[^[:upper:]a-[=g=]args` closes at the `]` after the `=g=` and runs xargs), or char. In zsh `[!]`/`[^]`
    empty already close and match any char (`/usr/bin/[!]it` runs git). Without `]` the `[` is literal; with no
    close in this reading but with a `]` later in the same word (a reading we do not model), it becomes a wildcard of
    1 char up to the last `]` (fail-closed). Bracket output: simple set (letter, digit, `.`, `_`,
    digit range) stays exact (`[Yy]*` does not match shell, `[b]*` matches bash); short negated (`[!a]`, `[^x]`,
    the empty zsh ones) becomes `?`, broad wildcard like the raw `?`; the rest becomes `[!/]`, any 1 char (a name
    has no `/`) that does not count as "only wildcard" (see _glob_pode). fnmatch reads `[^x]` as literal (in the
    shell it is negation), does not know `[[:alpha:]]`, and the name already comes lowercase (`[!G]` became `[!g]`)."""
    out, i, n = [], 0, len(p)
    while i < n:
        if p[i] == "[":
            j = i + 1
            if j < n and p[j] in "!^":
                j += 1
                if zsh and p[j:j + 1] == "]":
                    out.append("?"); i = j + 1; continue
            m0 = j
            if j < n and p[j] == "]":
                j += 1
            while j < n and p[j] != "]":
                if p[j] == "-" and j > m0 and j + 1 < n and p[j + 1] != "]":
                    j += 2; continue
                if p[j] == "[" and p[j + 1:j + 2] in ((":",) if zsh else (":", "=", ".")):
                    _fc = p.find(p[j + 1] + "]", j + 2)
                    if _fc != -1:
                        j = _fc + 2; continue
                j += 1
            if j < n:
                _mb = p[m0:j]
                if m0 > i + 1 and re.fullmatch(r"[A-Za-z0-9._]{1,2}", _mb):
                    out.append("?")
                elif (m0 == i + 1 and re.fullmatch(r"(?:[A-Za-z0-9._]|[0-9]-[0-9])+", _mb)
                      and all(a <= b for a, b in re.findall(r"([0-9])-([0-9])", _mb))):
                    out.append("[" + _mb + "]")
                else:
                    out.append("[!/]")
                i = j + 1; continue
            if p.rfind("]") > i:
                out.append("[!/]"); i = p.rfind("]") + 1; continue
        out.append(p[i]); i += 1
    return "".join(out)


def _glob_pode(nm, nomes, sem_curinga_puro=False):
    """the command name `nm` has a glob (*, ?, [..]) that may match one of the `nomes` (the shell replaces the glob
    with the file that matches on disk: /usr/bin/g[i]t becomes git, gi? becomes the git file of the cwd). Bracket
    goes through _sem_colchete (bash AND zsh reading) before fnmatch and the comparison is case-insensitive (APFS
    ignores case: /usr/bin/GIT runs git). sem_curinga_puro: reading of only `*`/`?` (`*`, `?*`, `[!a]*`)
    does not count (see _eh_shell_head)."""
    for _fn in {_sem_colchete(nm).lower(), _sem_colchete(nm, True).lower()}:
        if sem_curinga_puro and re.fullmatch(r"[*?]+", _fn):
            continue
        if re.search(r"[*?[]", _fn) and any(fnmatch.fnmatchcase(s, _fn) for s in nomes):
            return True
    return False

# names that the gate analyzes by command name: a glob in the head that may become one of them denies. A glob
# that matches none (`./scripts/*.sh --check`) passes
_NOMES_CABECA = ({"git", "gh", "cd", "pushd", "popd", "chdir", "xargs", "find", "read", "mapfile", "readarray",
                  "getopts", "vared", "printf", "print", "lean-ctx", "lcx", "git-push", "git-send-pack",
                  "git-http-push", "git-receive-pack", "git-subtree", "git-config", "python", "python2", "python3",
                  "pypy", "pypy3", "node", "nodejs", "deno", "bun", "tsx", "ts-node", "perl", "ruby", "php",
                  "osascript", "lua", "luajit", "rscript", "julia"}
                 | SHELLS | WRAPPERS | RUNNERS | set(RUNNER_SUBS) | READ_VERBS | EXFIL | DECLARADORES | ESPECIAIS)

def _leituras_env(head, vl):
    """head with $X/${X}/${X:-w} of a variable that the line did not touch (environment, operator value): empty it
    vanishes and the 1st argument becomes the command (`$X git p origin master` runs `git p`), and the literal default
    becomes the name (`${X:-git} p`, `gi${X:-t} p`, `${:-git}` of zsh). Returns the readings of the head (literal default;
    all empty) that differ from it; [] if some expansion is not one of those (var of the line, nested, special).
    Subscript and modifier count the same: a var/array that the line did not touch expands empty (`${arr[*]} git p`,
    `${arr[@]:-git} p`, `${!arr[@]}`, `${X%x}`, `${X/a/b}`, `${(z)X}`); `$arr[1]` without braces is a subscript in
    zsh (vanishes entirely) and a literal `[1]` in bash."""
    pecas = re.split(r"(\$\{[^{}$" + _BT + r"\[\]]*\[[^\]{}]*\][^{}$" + _BT + r"]*\}|\$\{[^{}$" + _BT + r"]*\}"
                     r"|\$[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?)", head)
    lit, vazia, zsh = [], [], []
    for ix, pc in enumerate(pecas):
        if ix % 2 == 0:
            if "$" in pc or _BT in pc:
                return []
            lit.append(pc); vazia.append(pc); zsh.append(pc); continue
        m = re.fullmatch(r"\$\{(?:\([^)]*\))?[=~^#]*!?([A-Za-z_][A-Za-z0-9_]*|[@*](?=\[))?(?:\[[^\]]*\])?(.*)\}"
                         r"|\$([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?", pc, re.S)
        if not m:
            return []
        nv = m.group(1) or m.group(3)
        _df = re.fullmatch(r":?[-=+](.*)", m.group(2) or "", re.S) if m.group(3) is None else None
        if (nv is None and _df is None) or (nv is not None and nv in vl):
            return []                           # `${1}`, `${@}`, `${#}`; var that the line gave a value to
        lit.append((_df.group(1) if _df else "") + (m.group(4) or "")); vazia.append(m.group(4) or ""); zsh.append("")
    return [x for x in dict.fromkeys(("".join(lit), "".join(vazia), "".join(zsh))) if x != head]

_ABRE_SUBSCRITO = re.compile(r"\$\{(?:\([^)]*\))?[=~^#]*!?(?:[A-Za-z_][A-Za-z0-9_]*|[@*])\[")

def _subscrito_opaco(head):
    """`${arr[${i}]}`, `${arr[$((i+1))]}` (in the masked head the `$(( ))` is already SUBST): subscript with nested
    expansion becomes `[@]`. An array that the line did not touch expands empty with any subscript, like `${arr[*]}`;
    _leituras_env only reads a subscript without `{ }` and `${arr[${i}]} git p` passed. What runs inside the
    subscript ($( ), arithmetic) is still analyzed as a substitution of the segment."""
    out, i, n = [], 0, len(head)
    while i < n:
        m = _ABRE_SUBSCRITO.match(head, i)
        if not m:
            out.append(head[i]); i += 1; continue
        j, prof = m.end(), 1
        while j < n and prof:
            if head.startswith("${", j):
                j = _fim(head, j); continue
            prof += (head[j] == "[") - (head[j] == "]")
            j += 1
        if prof:
            return head
        _sub = head[m.end():j - 1]
        out.append(m.group(0) + ("@" if ("$" in _sub or SUBST in _sub or _BT in _sub) else _sub) + "]")
        i = j
    return "".join(out)

def _eh_shell_head(tok):
    # stage head that RESOLVES to a shell: bare bash/sh, $SHELL/$BASH (shell vars) with or without a
    # modifier (${SHELL##*/} -> zsh), or default ${x:-bash} whose value is a shell (round 15/16).
    if nome(tok) in SHELLS:
        return True
    if "$" not in tok and _glob_pode(nome(tok), SHELLS, True):
        # /bin/ba?h, /bin/[z]sh, b*sh: the glob may land on a shell (pipe sink like the literal). Only wildcard
        # (`*`, case pattern `*)`/`[!a]*)` after `a|`) does not count: several files match and the shell
        # receives args. The test is on the name ALREADY without brackets: raw, `n|[Yy]*)` became a shell sink;
        # the simple set stays exact (`[Yy]*` does not match shell, `/bin/[b]*` stays a sink)
        return True
    if re.fullmatch(r"\$\{?(SHELL|BASH|ZSH_NAME|ZSH_ARGZERO)\}?", tok):
        return True
    if re.fullmatch(r"\$\{(SHELL|BASH)[^A-Za-z0-9_}][^}]*\}", tok):
        return True   # ${SHELL##*/}, ${SHELL:h}, ${BASH:t} etc -> basename is still a shell
    if re.fullmatch(r"\$\{\([^)]*\)(SHELL|BASH|ZSH_NAME|ZSH_ARGZERO)(?:[^A-Za-z0-9_}][^}]*)?\}", tok):
        return True   # ${(f)SHELL}, ${(f)SHELL##*/}: zsh expansion flags before the name (round 17 item 6/item 7)
    m = re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=+]([^{}]*)\}", tok)
    if m and nome(m.group(1).strip()) in SHELLS:
        return True
    return False

def _corpo_c(args):
    # body of -c of a shell: separate (-c CMD, or cluster -lc CMD) OR glued to the body in a single
    # token (-cCMD, as -c followed by a quoted string that the shell glues). Returns (body, found).
    # The glued form is only tested when the separate one does not match, so -cx (cluster) keeps consuming
    # the next token (round 17 item 4).
    for ii, a in enumerate(args):
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a):
            return (args[ii + 1] if ii + 1 < len(args) else ""), True
        if not a.startswith("--"):
            m = re.match(r"-[A-Za-z]*c(.+)$", a, re.S)
            if m:
                return m.group(1), True
    return "", False

def _shell_le_stdin(t, _prof=0):
    # t = tokens of ONE command. True if it is a shell that reads the program from stdin (bare, or -s), after
    # consuming wrappers/assignments -> invisible code sink. `command -v/-V bash` does NOT count (it only
    # prints the path). ONLY --version/--help (long forms that print and exit) count as non-sink:
    # -h/-V are NOT help/version (in bash -h is hashall; in zsh -V still READS stdin) (round 16 B).
    # Shell -c: the body inherits stdin, so it counts if a command in the body is one of these (`bash -c bash`).
    w, lookup = 0, False
    while w < len(t):
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[w]) and not t[w].startswith("-"):
            w += 1; continue
        _nm = nome(t[w])
        if _nm in KEYWORDS or _nm == "eval":
            w += 1; continue
        if _nm in WRAPPERS:
            w += 1
            while w < len(t) and t[w].startswith("-") and t[w] != "--":
                _flag = t[w]; w += 1
                if _nm == "command" and re.fullmatch(r"-[A-Za-z]*[vV][A-Za-z]*", _flag):
                    lookup = True
                if _wrap_consome(_nm, _flag) and w < len(t) and not t[w].startswith("-"):
                    w += 1
            if _nm in ("timeout", "gtimeout") and w < len(t) and not t[w].startswith("-") and t[w] != "--":
                w += 1
            while w < len(t) and re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", t[w]):
                w += 1
            if w < len(t) and t[w] == "--":
                w += 1
            continue
        break
    if lookup:
        return False
    # head that only the shell resolves (`$(command -v bash)`, backtick, `$X`) may be a shell reading the pipe
    # (lv7 T1 re-verify 2026-10-05, M1 residual b). Only here: the other uses of _eh_shell_head stay
    _opaca = w < len(t) and (SUBST in t[w] or _BT in t[w]
                             or bool(re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", t[w])))
    if w >= len(t) or not (_eh_shell_head(t[w]) or _opaca):
        return False
    _sa = sem_redir(t[w + 1:])
    if any(a in ("--version", "--help") for a in _sa):
        return False
    _tem_c = any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) for a in _sa)
    _tem_s = any(re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", a) for a in _sa if not re.search(r"c", a))
    _ops = [a for a in _sa if not a.startswith("-")]
    if _tem_c:
        _cb = _corpo_c(_sa)[0]
        return _prof < 3 and any(_shell_le_stdin(tokens(mascara_subst(_s)), _prof + 1)
                                 for _s in segmentos(_cb) if _s.strip())
    return not _ops or _tem_s

def _pula_subst(s, i):
    """if s[i] opens a substitution ($(...) / `...` / <(...) / >(...) / ${...}), returns the index
    right after its end; otherwise None. Keeps these regions OPAQUE in brace expansion (do not expand
    braces inside $(...) nor split a word at the inner space of a substitution)."""
    n = len(s)
    c = s[i]
    if c == _BT:
        j = s.find(_BT, i + 1)
        return n if j == -1 else j + 1
    if c in "$<>" and i + 1 < n and s[i + 1] == "(":
        return _fecha_paren(s, i + 1, False, s.startswith("$((", i))
    if c == "$" and i + 1 < n and s[i + 1] == "{":
        j = s.find("}", i + 2)
        return n if j == -1 else j + 1
    return None

def _seq_range(corpo):
    # sequence expansion {a..b} / {1..9} / {a..b..s} of bash/zsh. Returns (list, overflow).
    # (None, False) when it is not a sequence. Limit 256 -> overflow True (fail-closed in the caller).
    m = re.fullmatch(r"(-?[0-9]+)\.\.(-?[0-9]+)(?:\.\.(-?[0-9]+))?", corpo)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        step = abs(int(m.group(3))) if m.group(3) else 1
        if step == 0:
            step = 1
        pad = 0
        for g in (m.group(1), m.group(2)):
            _d = g[1:] if g.startswith("-") else g
            if len(_d) > 1 and _d[0] == "0":
                pad = max(pad, len(_d))
        rng = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
        vals = []
        for v in rng:
            if len(vals) > 256:
                return vals, True
            _s = str(abs(v)).zfill(pad) if pad else str(abs(v))
            vals.append(("-" if v < 0 else "") + _s)
        return vals, False
    m = re.fullmatch(r"([A-Za-z])\.\.([A-Za-z])(?:\.\.(-?[0-9]+))?", corpo)
    if m:
        a, b = ord(m.group(1)), ord(m.group(2))
        step = abs(int(m.group(3))) if m.group(3) else 1
        if step == 0:
            step = 1
        rng = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
        vals = [chr(v) for v in rng]
        if len(vals) > 256:
            return vals[:257], True
        return vals, False
    return None, False

def _expande_palavra(w):
    # brace expansion of ONE word: X{a,b}Y -> [XaY, XbY]; sequence X{a..c}Y -> [XaY,XbY,XcY]
    # (round 15 F). Aware of quotes and substitution. Cartesian; limit 1024 (fail-closed in the caller).
    i, q, n = 0, None, len(w)
    while i < n:
        c = w[i]
        if q:
            if c == q:
                q = None
            i += 1; continue
        if c == _SQ or c == _DQ:
            q = c; i += 1; continue
        salto = _pula_subst(w, i)
        if salto is not None:
            i = salto; continue
        if c == _BS and i + 1 < n:
            i += 2; continue
        if c == "{":
            d, j, partes, ult, tem = 1, i + 1, [], i + 1, False
            while j < n and d:
                cj = w[j]
                if cj == _SQ or cj == _DQ:
                    k = w.find(cj, j + 1)
                    j = n if k == -1 else k + 1
                    continue
                sj = _pula_subst(w, j)
                if sj is not None:
                    j = sj; continue
                if cj == "{":
                    d += 1
                elif cj == "}":
                    d -= 1
                    if d == 0:
                        break
                elif cj == "," and d == 1:
                    tem = True; partes.append(w[ult:j]); ult = j + 1
                j += 1
            if d == 0 and tem:
                partes.append(w[ult:j])
                pre, pos = w[:i], w[j + 1:]
                res = []
                for p in partes:
                    res += _expande_palavra(pre + p + pos)
                    if len(res) > 1024:
                        return res
                return res
            if d == 0 and not tem:
                _seq, _of = _seq_range(w[i + 1:j])
                if _seq is not None:
                    pre, pos = w[:i], w[j + 1:]
                    res = []
                    for p in _seq:
                        res += _expande_palavra(pre + p + pos)
                        if len(res) > 1024:
                            return res
                    return res
            i = j + 1 if d == 0 else i + 1
            continue
        i += 1
    return [w]

def _split_ws(s):
    """splits into words + separators (space/tab), aware of quotes, escape and substitution."""
    partes, cur, q, i, n = [], "", None, 0, len(s)
    while i < n:
        c = s[i]
        if q:
            cur += c
            if c == q:
                q = None
            i += 1; continue
        if c == _SQ or c == _DQ:
            q = c; cur += c; i += 1; continue
        salto = _pula_subst(s, i)
        if salto is not None:
            cur += s[i:salto]; i = salto; continue
        if c == _BS and i + 1 < n:
            cur += s[i:i + 2]; i += 2; continue
        if c == " " or c == "\t":
            partes.append(cur); partes.append(c); cur = ""; i += 1; continue
        cur += c; i += 1
    partes.append(cur)
    return partes

def expande_chaves(s):
    # expands ALL unquoted braces of a segment (group AND sequence), in-place. Returns
    # (text, overflow): overflow True = some word blew the limit (combinatorial blowup),
    # and the caller denies if there is a push in the segment (fail-closed, round 15 F).
    out, overflow = [], False
    for pedaco in _split_ws(s):
        if pedaco == " " or pedaco == "\t" or pedaco == "":
            out.append(pedaco)
        else:
            exp = _expande_palavra(pedaco)
            if len(exp) > 1024:
                overflow = True
            out.append(" ".join(exp))
    return "".join(out), overflow

def _sink_estagios(cmd, inicio):
    est = estagios_pipe(cmd)
    for idx in range(inicio, len(est)):
        for sub in segmentos(est[idx]):
            if _shell_le_stdin(tokens(mascara_subst(sub))):
                deny("um shell alimentado pelo stdin de um pipe/process-substitution (prod | bash, "
                     "cmd > >(bash)) le o programa do stdin, que o gate nao ve; um git push ali "
                     "escaparia. Rode o comando literal.")

def sink_shell_pipe(cmd):
    """A pipe stage after the 1st inherits the pipe stdin; a bare shell there reads the program from stdin
    (invisible to the gate). The body of a substitution / process-substitution (>(bash), <(...), $(...))
    is ENTIRELY fed by a pipe -> includes stage 0. Fail-closed: scans everything."""
    for _corpo in substituicoes(cmd, True):
        _corpo = sem_heredoc_todos(_corpo)    # `$(cat <<\x27EOF\x27 .. `bash` .. EOF)`: text, not a pipe
        _sink_estagios(_corpo, 0)
        sink_shell_pipe(_corpo)
    _sink_estagios(cmd, 1)

_GH_VAL_FLAGS = {"-R", "--repo", "-X", "--method", "-H", "--header", "-f", "--raw-field",
                 "-F", "--field", "--input", "-q", "--jq", "-t", "--template", "--hostname",
                 "--cache", "-p", "--preview"}

def _gh_metodo_body(args):
    # explicit HTTP method (-X/--method, joined or separate form) and whether there is a body-param
    # (-f/-F/--field/--raw-field/--input) — gh sends POST by default when there is a body-param.
    metodo, body = None, False
    for i, a in enumerate(args):
        if a in ("-X", "--method") and i + 1 < len(args):
            metodo = args[i + 1].upper()
        elif a.startswith("--method="):
            metodo = a.split("=", 1)[1].upper()
        elif a.startswith("-X") and len(a) > 2:
            metodo = a[2:].upper()
        if (a in ("-f", "-F", "--field", "--raw-field", "--input")
                or a.startswith(("-f", "-F", "--field=", "--raw-field=", "--input="))):
            body = True
    return metodo, body

# PR opened through REST/GraphQL WITHOUT gh: HTTP client or inline interpreter code hitting the
# creation endpoint (`.../repos/<o>/<r>/pulls`, with no number after). Inside the Bash sandbox
# there is no GitHub token and the raw POST dies with 401; what is left is the retry OUTSIDE the
# sandbox, which asks for human approval. The rule covers the visible fallback of that retry (the gate denies
# `gh pr create` and the agent tries `curl -X POST .../pulls`). Owner/repo in any form matches
# (`$REPO`, `${GITHUB_REPOSITORY}`, `$(gh repo view ..)`, `{r}` of an f-string); in the HTTP client arg
# the whole base in a variable matches too (`curl -X POST "$API/pulls"`: the method already filters). Left to the
# sandbox: whole URL in a variable (`curl -X POST "$U"`), `curl -K`, REST/SDK/GraphQL in a script saved
# earlier (`python3 pr.py`; the gh in it is read by _pr_no_programa), `xargs curl`, GraphQL body in a file and SDK
# outside octokit/PyGithub.
_PULLS_FIM = r"/pulls/?(?![\w.%/-])"      # collection: `/pulls/12` and `/pulls.json` do not match
_PULLS_BASE = r"/repos/[^\"\x27\n]{1,200}?|/repositories/[0-9]+"
_PULLS_COLECAO = re.compile(r"(?:" + _PULLS_BASE + r")" + _PULLS_FIM)
_PULLS_HTTP = re.compile(r"(?:" + _PULLS_BASE + r"|\$\{?\w+\}?)" + _PULLS_FIM)
_PR_SDK = re.compile(r"\bpulls\.create\s*\(|\bcreate_pull\s*\(")    # octokit, PyGithub
_PR_GRAPHQL = re.compile(r"createPullRequest\s*\(")    # the mutation; file/test name does not match

# PR opened by gh from INSIDE an interpreter program: a real batch of PRs came out of
# Python scripts (`subprocess.run(["gh", "pr", "create", ..])`; `def gh(*a): subprocess.run(["gh", *a])` +
# `gh("pr", "create", ..)`) and the gate did not see it (EC003). Matches by the SHAPE of who runs gh, not by the mention:
# argv with literal "pr", "create" in a program that has the literal "gh" (`spawnSync("gh", ["pr", "create"])`
# too), or the command string handed to something that runs a shell (`os.system("gh pr create")`,
# `execSync(`gh pr create`)`, `shlex.split(..)`, helper `sh(..)`/`run_cmd(..)`, `["bash", "-c", ".."]`).
# A loose mention does not match: print/echo, `.split("gh pr create")` of a log parser, the data of sonda-log.mjs and
# the `command: "gh pr create"` of pr-gate.test.mjs. A comment or docstring with the WHOLE form matches (asks for
# the lv7 without opening a PR; no file in the ecosystem has this today). Left to the sandbox: argv built in
# pieces (`a = ["gh", "pr"]; a += [sub]`), command in a variable before system(), helper with another name
# (`go("gh pr create")`), zx/bun template (`$` + backtick) and perl/ruby backtick/qx, script path with expansion
# (`python3 $TMPDIR/pr.py`: the sandbox TMPDIR is not the hook one), program through a file pipe (`cat pr.py
# | python3`), imported module (`python3 -m`, `import prs`), SHELL script (`bash pr.sh`, `./pr.sh`:
# a loose `gh pr create` there is the common case of text), REST/SDK/GraphQL in the FILE (a PR list by GET is
# common, and the test data cites all three; in the code of the line they still apply, see block 1b) and how many
# PRs a script opens (one sentinel lets the whole script through).
_PR_GH_ARGV = re.compile(r"([\x22\x27])pr\1\s*,\s*([\x22\x27])(?:create|new)\2")
_GH_LITERAL = re.compile(r"([\x22\x27])(?:[^\x22\x27\s]*/)?gh\1")    # "gh", "/opt/homebrew/bin/gh"
# `{0,200}`: without a limit, a 1 MiB line (`run("` + `gh ` x 340 thousand) cost 3.6 s of regex and fell into the watchdog
_GH_PR_STR = r"(?:[rRfFbBuU]{1,2})?[\x22\x27`]{1,3}[^\x22\x27`\n]{0,200}\bgh\b[^\x22\x27`\n]{0,200}\bpr\s+(?:create|new)\b"
_PR_GH_CHAMADA = re.compile(
    r"\b(?:shlex\.split|system|popen|Popen|exec(?:Sync|File\w*|a|vp?e?|lp?e?)?|spawn\w*|call|check_output"
    r"|check_call|getoutput|getstatusoutput|sh|shell|cmd|command|run\w*|\w+_(?:run|cmd|sh|shell|exec))"
    r"\s*\(\s*\[?\s*" + _GH_PR_STR + r"|([\x22\x27])-c\1\s*,\s*" + _GH_PR_STR)
# the detector only needs to find the call; the 3.5 s watchdog applies to the whole hook
_SCRIPT_MAX = 1 << 20
# program as the head itself (`./pr.py`, `uv run pr.py` unwrapped to the file): interpreter extension
# or a shebang that is not a shell one (the `--arm` is pr-gate.sh, which is never read here)
_EXT_SCRIPT = re.compile(r"\.(?:pyw?|[mc]?js|[mc]?ts|tsx|rb|pl|php|lua)$")
_EXT_SHELL = re.compile(r"\.(?:sh|bash|zsh|ksh|fish)$")
_SHEBANG = re.compile(r"#![ \t]*(\S+)(?:[ \t]+(?:-\S*[ \t]+)*(\S+))?")

def _pr_no_programa(txt):
    """interpreter program (code of the line: heredoc/stdin, or the script file) that runs
    `gh pr create`/`gh pr new`."""
    return bool(txt) and ((_PR_GH_ARGV.search(txt) is not None and _GH_LITERAL.search(txt) is not None)
                          or _PR_GH_CHAMADA.search(txt) is not None)

# flag with a separate value per family, only so _script_interp finds the file. In perl/ruby -W/-X take no
# value (`perl -W pr.pl`); in node/tsx -C/--conditions/--tsconfig/--env-file go in; in deno the permission ones
# (-W/-R/-N/-E/-S) and -r are boolean, the value only comes with `=`
_FLAG_VALOR_FAM = {"node": FLAG_VALOR | {"-C", "--conditions", "--tsconfig", "--env-file"},
                   "perl": FLAG_VALOR - {"-W", "-X"}, "ruby": FLAG_VALOR - {"-W", "-X"},
                   "deno": {"-c", "--config", "--import-map", "--lock", "--cert", "--location", "--seed"}}

def _script_interp(cabeca, args):
    """the FILE that `python3 [flags] x.py ..`/`node [flags] x.js ..` runs: the 1st operand after the flags.
    None when the program comes from a flag (`-c`/`-e`, `python3 -m mod`) or from stdin (`-`, no operand)."""
    fam = _familia(cabeca)
    valor = _FLAG_VALOR_FAM.get(fam, FLAG_VALOR)
    ops, i = sem_redir(args), 0
    if fam in ("deno", "bun") and ops[:1] == ["run"]:
        i = 1                                             # `deno run -A pr.ts`, `bun run pr.ts`
    while i < len(ops) and ops[i].startswith("-") and ops[i] != "-":
        a = ops[i]
        if a == "--":
            i += 1
            break
        if flag_codigo(cabeca, a):
            return None
        if fam == "python3" and not a.startswith("--"):
            # python cluster: the 1st of c/m/W/X takes the rest of the word or the next arg (`-uW ignore`,
            # `-Wignore`, `-mpytest`); -I is the isolated mode, boolean (`python3 -I x.py`)
            j = next((j for j, x in enumerate(a[1:], 1) if x in "cmWX"), None)
            if j is not None and a[j] in "cm":
                return None
            i += 2 if j == len(a) - 1 else 1
            continue
        i += 2 if a in valor or a == "--check-hash-based-pycs" else 1
    return ops[i] if i < len(ops) and ops[i] != "-" else None

def _escrito_na_linha(caminho, cmd):
    """the script `caminho` is the target of `>`/`>>`/`tee` in the line itself (`cat > pr.py <<PY .. PY; python3 pr.py`):
    the hook runs before the line, so the new content only exists in its text."""
    return re.search(r"(?:>>?|\btee\s+(?:-a\s+)?)\s*[\x22\x27]?(?:[^\s\x22\x27;&|<>]*/)?"
                     + re.escape(os.path.basename(caminho)) + r"(?![\w.-])", cmd) is not None

def _shebang_shell(txt):
    """the 1st line is a shell `#!` (`#!/bin/bash`, `#!/usr/bin/env -S bash -e`)."""
    m = _SHEBANG.match(txt)
    if not m:
        return False
    n = nome(m.group(1))
    return (nome(m.group(2) or "") if n == "env" else n) in SHELLS

def _le_script(base, caminho, incerto, home):
    """text (up to _SCRIPT_MAX) of the script `caminho`, resolved the way resolver_dir resolves a dir. None without
    proof of the path (expansion, glob, `~` with a changed HOME, relative over an uncertain dir) or without a regular file."""
    if not caminho or SUBST in caminho or re.search(r"[$`*?\[\]{}]", caminho):
        return None
    if caminho.startswith("~"):
        if home == "":
            home = os.path.expanduser("~")
        if not home or not caminho.startswith("~/"):
            return None
        caminho = home + caminho[1:]
    if not os.path.isabs(caminho):
        if incerto:
            return None
        caminho = os.path.join(base or ".", caminho)
    try:
        fd = os.open(caminho, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))   # a planted fifo does not hang the open
    except (OSError, ValueError):     # ValueError: NUL in the path
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, _SCRIPT_MAX).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)

HTTP_CLIENTES = {"curl", "curlie", "wget", "wget2", "http", "https", "xh", "xhs"}
_CURL_DADO = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json"}
_CURL_UPLOAD = {"-F", "--form", "--form-string", "-T", "--upload-file"}
# short curl letters that take a value (apart from d/F/T/X, handled separately): the rest of the cluster is the value
_CURL_CURTA_VAL = set("AbcCDeEHKmoPQrtuUwxyYz")

def _http_escreve(cabeca, args):
    """True if the HTTP client may send something that is not GET/HEAD. When in doubt, True: it only costs a false
    positive on a PR creation endpoint."""
    if cabeca == "curl":
        metodo, dado, upload, get = None, False, False, False
        i = 0
        while i < len(args):
            a = args[i]
            nm, igual, val = a.partition("=")
            if nm in ("-X", "--request"):
                if igual:
                    metodo = val.upper()
                elif i + 1 < len(args):
                    metodo = args[i + 1].upper()
                    i += 1
            elif a == "--get":
                get = True
            elif nm in _CURL_DADO or nm in _CURL_UPLOAD:
                dado = dado or nm in _CURL_DADO
                upload = upload or nm in _CURL_UPLOAD
                i += 0 if igual else 1   # the value (`-d -`, `-T -`) is not a flag
            elif re.match(r"-[A-Za-z]", a):
                c = a[1:]
                for j, ch in enumerate(c):
                    if ch == "G":
                        get = True
                        continue
                    if ch == "d":
                        dado = True
                    elif ch in "FT":
                        upload = True
                    elif ch == "X":
                        metodo = (c[j + 1:] or (args[i + 1] if i + 1 < len(args) else "")).upper()
                    elif ch not in _CURL_CURTA_VAL:
                        continue
                    if j == len(c) - 1:
                        i += 1          # letter with a value at the end of the cluster: the value is the next arg
                    break
            i += 1
        if metodo is not None:
            return metodo not in ("GET", "HEAD")
        return upload or (dado and not get)
    if cabeca in ("wget", "wget2"):
        for i, a in enumerate(args):
            nm, igual, val = a.partition("=")
            if nm in ("--post-data", "--post-file", "--body-data", "--body-file"):
                return True
            if nm == "--method":
                m = val if igual else (args[i + 1] if i + 1 < len(args) else "")
                if m.upper() not in ("GET", "HEAD"):
                    return True
        return False
    # httpie/xh/curlie: POST by default when there is a data item or a non-tty stdin (the case of the Bash
    # tool). Only lets through with a positional GET/HEAD method before the URL.
    for a in args:
        if _PULLS_HTTP.search(a):
            break
        if not a.startswith("-") and a.upper() in ("GET", "HEAD"):
            return False
    return True

def _gh_posicionais(args):
    # gh positionals, skipping the VALUE of EVERY known flag that takes a value (not only -R). Without this,
    # `gh api -X POST .../pulls` made the VALUE `POST` become the "path" and the PR gate was skipped
    # (round 16 H: serious regression of patch25). Position-independent.
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a in _GH_VAL_FLAGS and i + 1 < len(args):
            i += 2; continue
        if a.startswith("-"):
            i += 1; continue
        out.append(a); i += 1
    return out

def _gh_ambiguo(w):
    # word that only the shell resolves: substitution, variable or glob (`$F` may become `--push`). A glob
    # only counts in a token without a space: a space in the token = it was in quotes, where the shell does not expand.
    return SUBST in w or "$" in w or bool(re.search(r"[*?\[]", w) and not re.search(r"\s", w))

def _gh_eh_repo_create(pos):
    """`gh repo create`/`gh repo new` — or a subcommand that only the shell resolves (`gh repo $V`,
    `gh $X`, `gh repo [c]reate`): fail-closed, counts as create and the --push check decides."""
    return (pos[:2] in (["repo", "create"], ["repo", "new"])
            or (pos[:1] == ["repo"] and len(pos) >= 2 and _gh_ambiguo(pos[1]))
            or (len(pos) >= 1 and _gh_ambiguo(pos[0])))

def _gh_repo_push(args):
    """can `gh repo create --push` push? Over-approximates, fail-closed: ANY `--push` (even the
    value of `-d`, even after `--`), `--push=<nao-falso>` or ambiguous token. Needs neither the pflag
    parse nor resolving --source: with --push the gate always denies (see the gh block)."""
    push = False
    for a in args:
        if a == "--push" or _gh_ambiguo(a):
            push = True
        elif a.startswith("--push="):
            push = push or a.split("=", 1)[1].strip().lower() not in ("false", "f", "0")
    return push

# ---------- gh: config.yml aliases, extensions, cobra, gh api outside the text (port of fix/pr-gate-gh-bypasses) ----------

# gh 2.98: builtin top-level commands, with the cobra aliases and the help topics. First word
# outside this is a user alias (read from config.yml) or an EXTENSION (`gh-<nome>`: arbitrary code).
GH_TOP_CANON = {"cs": "codespace", "at": "attestation", "ext": "extension", "extensions": "extension",
                "rs": "ruleset", "agent": "agent-task", "agents": "agent-task", "agent-tasks": "agent-task",
                "skills": "skill", "a11y": "accessibility"}
# leaves (runnable): gh registers no alias under them nor over them, they skip config.yml
GH_TOP_FOLHA = {"api", "browse", "status", "completion", "copilot", "licenses", "version", "credits",
                "help", "accessibility", "actions", "environment", "exit-codes", "formatting", "mintty",
                "reference", "telemetry"}
GH_TOP = GH_TOP_FOLHA | set(GH_TOP_CANON) | {
    "agent-task", "alias", "attestation", "auth", "cache", "codespace", "config", "discussion",
    "extension", "gist", "gpg-key", "issue", "label", "org", "pr", "preview", "project", "release",
    "repo", "ruleset", "run", "search", "secret", "skill", "ssh-key", "variable", "workflow"}
# builtin subcommands of each group (gh 2.98: `gh reference` + cobra aliases). A word outside this
# under a group only runs if it is a config.yml alias, which the line itself may have just written.
GH_SUB = {k: set(v.split()) for k, v in {
    "agent-task": "create list view", "alias": "delete import list ls set",
    "attestation": "download trusted-root verify",
    "auth": "login logout refresh setup-git status switch token", "cache": "delete list ls",
    "codespace": "code cp create delete edit jupyter list logs ls ports rebuild ssh stop view",
    "codespace ports": "forward visibility", "config": "clear-cache get list ls set",
    "discussion": "comment create edit list ls view",
    "extension": "browse create exec install list ls remove search uninstall upgrade",
    "gist": "clone create delete edit list ls new rename view", "gpg-key": "add delete list ls",
    "issue": "close comment create delete develop edit list lock ls new pin reopen status transfer unlock "
             "unpin view",
    "label": "clone create delete edit list ls", "org": "list ls",
    "pr": "checkout checks close co comment create diff edit list lock ls merge new ready reopen revert "
          "review status unlock update-branch view",
    "preview": "prompter",
    "project": "close copy create delete edit field-create field-delete field-list item-add item-archive "
               "item-create item-delete item-edit item-list link list ls mark-template unlink view",
    "release": "create delete delete-asset download edit list ls new upload verify verify-asset view",
    "repo": "archive autolink clone create delete deploy-key edit fork gitignore license list ls new "
            "read-dir read-file rename set-default sync unarchive view",
    "repo autolink": "create delete list ls new view", "repo deploy-key": "add delete list ls",
    "repo gitignore": "list ls view", "repo license": "list ls view", "ruleset": "check list ls view",
    "run": "cancel delete download list ls rerun view watch", "search": "code commits issues prs repos",
    "secret": "delete list ls remove set", "skill": "add install list ls preview publish search show update",
    "ssh-key": "add delete list ls", "variable": "delete get list ls remove set",
    "workflow": "disable enable list ls run view"}.items()}
GH_ALIAS_PADRAO = {"co": ["pr checkout"]}   # what gh uses when config.yml is missing or empty

_YAML_ESC = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": _NL, "v": "\v", "f": "\f",
             "r": "\r", "e": "\x1b", " ": " ", "/": "/", _DQ: _DQ, _BS: _BS, "N": "\x85",
             "_": "\xa0", "L": " ", "P": " "}

def _yaml_sem_coment(s):
    # YAML comment: `#` at the start or after a space/tab (only called outside quotes)
    m = re.search(r"(^|[ \t])#", s)
    return s[:m.start()] if m else s

def _yaml_dobra(linhas):
    # line folding of a multiline scalar: a single break becomes a space, an empty line becomes LF
    out, vazias = "", 0
    for k, ln in enumerate(linhas):
        ln = ln.strip(" \t")
        if not ln:
            vazias += 1
            continue
        if k:
            out += (_NL * vazias) if vazias else " "
        vazias = 0
        out += ln
    return out

def _yaml_aspas(texto, q):
    """quoted scalar `q` starting at texto[0]; may cross lines (texto joins the
    continuations with LF). Returns (valor, resto_apos_a_aspa) or None if it does not close/invalid escape.
    Folds only the LITERAL line break (becomes a space; an empty line becomes LF) and only trims unescaped
    space/tab: escaped `\\n` and `\\t` stay (folding `"pr # x\\ncreate"` became `pr # x create`, and the `#`
    ate the `create` that gh runs; yaml.v3)."""
    linhas, cur, i, n = [], [], 1, len(texto)    # cur: [(char, escaped)]
    while i < n:
        c = texto[i]
        if q == _SQ and c == _SQ:
            if texto[i + 1:i + 2] == _SQ:
                cur.append((_SQ, True)); i += 2; continue
            break
        if q == _DQ and c == _DQ:
            break
        if c == _NL:
            linhas.append(cur); cur = []; i += 1; continue
        if q == _DQ and c == _BS and i + 1 < n:
            nx = texto[i + 1]
            if nx == _NL:                      # backslash at the end of the line: joins without a space
                i += 2
                while i < n and texto[i] in " \t":
                    i += 1
                continue
            ln = {"x": 2, "u": 4, "U": 8}.get(nx)
            if ln:
                h = texto[i + 2:i + 2 + ln]
                if not re.fullmatch(r"[0-9A-Fa-f]{" + str(ln) + "}", h):
                    return None
                cur.append((chr(int(h, 16)), True)); i += 2 + ln; continue
            if nx not in _YAML_ESC:
                return None
            cur.append((_YAML_ESC[nx], True)); i += 2; continue
        cur.append((c, False)); i += 1
    if i >= n:
        return None
    linhas.append(cur)
    partes = []
    for k, ln in enumerate(linhas):
        a, b = 0, len(ln)
        if k > 0:
            while a < b and not ln[a][1] and ln[a][0] in " \t":
                a += 1
        if k < len(linhas) - 1:
            while b > a and not ln[b - 1][1] and ln[b - 1][0] in " \t":
                b -= 1
        partes.append("".join(ch for ch, _e in ln[a:b]))
    corpo, vazias = partes[0], 0
    for k, p in enumerate(partes[1:], 1):
        if not p and k < len(partes) - 1:
            vazias += 1; continue
        corpo += (_NL * vazias) if vazias else " "
        corpo += p
        vazias = 0
    return corpo, texto[i + 1:]

def _yaml_valor(v0, cont):
    """value of `chave: v0`, with the continuation lines `cont` (more indented than the key)."""
    v = v0.lstrip(" \t")     # left side only: backslash+space at the end of the line is an ESCAPED space, which gh keeps
    if v[:1] in ("|", ">"):
        m = re.fullmatch(r"([|>])([+-]?)([1-9]?)([+-]?)[ \t]*(#.*)?", v)
        if not m:
            return None
        cheias = [c for c in cont if c.strip()]
        if not cheias:
            return ""
        ind = int(m.group(3)) if m.group(3) else min(len(c) - len(c.lstrip(" ")) for c in cheias)
        corpo = [c[ind:] for c in cont]
        while corpo and not corpo[-1].strip():
            corpo.pop()
        return _NL.join(corpo) if m.group(1) == "|" else _yaml_dobra(corpo)
    if v[:1] in (_SQ, _DQ):
        r = _yaml_aspas(_NL.join([v] + cont), v[0])
        if r is None or _yaml_sem_coment(r[1]).strip():
            return None
        return r[0]
    if v[:1] in ("&", "*", "!", "[", "{", "@", _BT, "%") or re.match(r"[-?:]([ \t]|$)", v):
        return None                            # anchor/tag/flow/sequence: outside the subset
    v = _yaml_sem_coment(v).strip(" \t")
    cont = [c for c in cont if not c.lstrip(" \t").startswith("#")]
    if not v:
        return None if any(c.strip() for c in cont) else ""   # nested map/list: outside
    if any(re.search(r":([ \t]|$)", _yaml_sem_coment(c)) for c in cont):
        return None                            # `k: v` in the continuation: badly indented map
    return _yaml_dobra([v] + [_yaml_sem_coment(c) for c in cont])

_YAML_TOPO = re.compile(r"(?:([A-Za-z0-9_][A-Za-z0-9_.-]*)|\x22([A-Za-z0-9_.-]*)\x22|\x27([A-Za-z0-9_.-]*)\x27)"
                        r"[ \t]*:(?:[ \t](.*))?")

def _yaml_aliases(texto):
    """config.yml aliases of gh: top-level `aliases:` block with `nome: escalar` pairs (plain, single/double
    quotes, |/>, multiline), what gh writes (yaml.v3, indent 4) and what is written by hand.
    Returns {name: [expansion, ...]} or None when the form escapes this (the caller decides fail-closed).
    Top level only with a SIMPLE key (_YAML_TOPO: plain [A-Za-z0-9_.-] or quoted without a backslash): yaml.v3
    decodes escapes in the key and gh 2.98 registers the alias of `"<barra>x61liases":`/`"aliase<barra>u0073":`,
    and reads the whole indented document (`  aliases:` with the pairs further in) — the line-by-line reading
    saw {} in all three. Also None: a line break that yaml.v3 accepts and the split by LF does not (lone CR,
    NEL, LS, PS), directive, tag, anchor, merge `<<`, complex key `?`, flow, 2nd document."""
    texto = texto.replace("\r" + _NL, _NL)
    if re.search("[\r\x85\u2028\u2029]", texto):
        return None
    linhas = texto.split(_NL)
    res, i, n, inicio, primeira = {}, 0, len(linhas), True, True
    while i < n:
        ln = linhas[i]
        if not ln.strip(" \t") or ln.lstrip(" \t").startswith("#"):
            i += 1; continue
        if ln[:1] in (" ", "\t"):
            if primeira:
                return None                    # indented document: the top-level map starts with indentation
            i += 1; continue                   # continuation/nested of the previous top-level key
        if inicio and re.fullmatch(r"---(?:[ \t]+#.*)?[ \t]*", ln):
            inicio = False; i += 1; continue
        inicio = primeira = False
        mt = _YAML_TOPO.fullmatch(ln)
        if not mt:
            return None                        # key with escape/tag/anchor/`?`/flow/`...`/`---`/`%`
        if next(g for g in mt.group(1, 2, 3) if g is not None) != "aliases":
            i += 1; continue
        resto = _yaml_sem_coment(mt.group(4) or "").strip(" \t")
        i += 1
        if resto == "{}":
            continue
        if resto:
            return None                        # flow map / anchor / tag
        ind = None
        while i < n:
            ln = linhas[i]
            if not ln.strip() or ln.lstrip(" \t").startswith("#"):
                i += 1; continue
            recuo = len(ln) - len(ln.lstrip(" "))
            if ln[recuo:recuo + 1] == "\t":
                return None                    # tab in the indentation: invalid YAML
            if recuo == 0:
                break
            if ind is None:
                ind = recuo
            if recuo != ind:
                return None
            corpo = ln[recuo:]
            if corpo[:1] in (_SQ, _DQ):
                r = _yaml_aspas(corpo, corpo[0])
                if r is None or not re.match(r"[ \t]*:([ \t]|$)", r[1]):
                    return None
                chave, v0 = r[0], re.sub(r"^[ \t]*:", "", r[1], count=1)
            else:
                mk = re.match(r"(.*?):([ \t].*|)$", corpo)
                if not mk or corpo[:1] in ("?", "-", "&", "*", "!", "[", "{", "|", ">", "@", _BT, "%"):
                    return None
                chave, v0 = mk.group(1).rstrip(" \t"), mk.group(2)
            i += 1
            cont = []
            while i < n:
                c = linhas[i]
                if c.strip() and (len(c) - len(c.lstrip(" "))) <= ind:
                    break
                cont.append(c); i += 1
            while cont and not cont[-1].strip():
                cont.pop()
            val = _yaml_valor(v0, cont)
            if val is None:
                return None
            res.setdefault(chave, []).append(val)
    return res

def _ler_regular(caminho, limite=1 << 20):
    """content of a REGULAR file (symlink followed), or None: fifo/device (/dev/stdin, /dev/fd/N read the
    stdin of the hook ITSELF; fifo hangs the open), unreadable, or larger than `limite` (truncating hid the end
    of the file, which gh reads whole). O_NONBLOCK: opening a fifo with no writer does not block."""
    try:
        fd = os.open(caminho, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        dados = b""
        while len(dados) <= limite:
            pedaco = os.read(fd, 1 << 16)
            if not pedaco:
                break
            dados += pedaco
        return None if len(dados) > limite else dados.decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)

def _gh_cfg_dirs(env_linha, d, d_incerto):
    """config dirs that gh may read (go-gh ConfigDir: GH_CONFIG_DIR > XDG_CONFIG_HOME/gh >
    HOME/.config/gh): the one from the hook environment AND the one with the vars of the line itself on top (the gate
    does not know which of the two the shell inherited, so it reads both). None = value only the shell resolves."""
    dirs = []
    for sobre in ({}, env_linha):
        env = dict(os.environ)
        for k in ("GH_CONFIG_DIR", "XDG_CONFIG_HOME", "HOME"):
            if k in sobre:
                v = sobre[k] or ""
                if SUBST in v or "$" in v or _BT in v:
                    return None
                env[k] = os.path.expanduser(v)
        v = env.get("GH_CONFIG_DIR") or ""
        if not v:
            v = (os.path.join(env["XDG_CONFIG_HOME"], "gh") if env.get("XDG_CONFIG_HOME")
                 else os.path.join(env.get("HOME") or os.path.expanduser("~"), ".config", "gh"))
        if not os.path.isabs(v):
            if d_incerto:
                return None
            v = os.path.join(d or ".", v)
        if v not in dirs:
            dirs.append(v)
    return dirs

def _gh_aliases(dirs):
    """{name: [expansion, ...]} joining the config.yml of each dir; None = some unreadable/outside the subset."""
    res = {}
    for d in dirs:
        p = os.path.join(d, "config.yml")
        texto = _ler_regular(p) if os.path.lexists(p) else ""
        if texto is None:
            return None
        texto = texto.lstrip("﻿")
        if not re.sub(r"(?m)^[ \t]*#.*$", "", texto).strip():
            al = GH_ALIAS_PADRAO
        else:
            al = _yaml_aliases(texto)
            if al is None:
                return None
        for k, v in al.items():
            res.setdefault(k, [])
            res[k] += [x for x in v if x not in res[k]]
    return res

def _gh_canon(w):
    return GH_TOP_CANON.get(w, w)

def _gh_pos_idx(args):
    # indexes of the positionals, same rule as _gh_posicionais
    idx, i = [], 0
    while i < len(args):
        if args[i] in _GH_VAL_FLAGS and i + 1 < len(args):
            i += 2; continue
        if not args[i].startswith("-"):
            idx.append(i)
        i += 1
    return idx

def _gh_cobra_pos(args):
    """command path that the gh cobra finds (Command.Find/stripFlags): a flag without `=`, outside
    -h/--help/--version, eats the next token whether it HAS a value or not: `gh --title pr pr create` runs
    `pr create`, and _gh_posicionais sees `pr pr create`. A flag with <=1 token after it ends it (stripFlags)."""
    out, i, n = [], 0, len(args)
    while i < n:
        a = args[i]; i += 1
        if a == "--":
            break
        if (a.startswith("--") or len(a) == 2) and a.startswith("-") and "=" not in a \
                and a not in ("-h", "--help", "--version"):
            if n - i <= 1:
                break
            i += 1; continue
        if a and not a.startswith("-"):
            out.append(a)
    return out

def _gh_split(s):
    """google/shlex.Split, what gh uses for the name and the alias expansion. Differs from the python shlex:
    inside double quotes the backslash escapes ANY char and vanishes (`"ma\\in"` = main) and `#` at the start of a
    word comments out to the end of the line. None = unclosed quote/escape (gh refuses the alias)."""
    out, cur, tem, i, n = [], [], False, 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t\r\n":
            if tem:
                out.append("".join(cur)); cur, tem = [], False
            i += 1; continue
        if c == "#" and not tem:
            j = s.find(_NL, i)
            i = n if j < 0 else j
            continue
        tem = True
        if c == _BS:
            if i + 1 >= n:
                return None
            cur.append(s[i + 1]); i += 2; continue
        if c == _SQ:
            j = s.find(_SQ, i + 1)
            if j < 0:
                return None
            cur.append(s[i + 1:j]); i = j + 1; continue
        if c == _DQ:
            i += 1
            while i < n and s[i] != _DQ:
                if s[i] == _BS:
                    if i + 1 >= n:
                        return None
                    i += 1
                cur.append(s[i]); i += 1
            if i >= n:
                return None
            i += 1; continue
        cur.append(c); i += 1
    if tem:
        out.append("".join(cur))
    return out

def _gh_alias_valido(w):
    # only skips what gh never registers: 1 word that is a top-level command, or nested under a leaf/nonexistent
    return bool(w) and not ((len(w) == 1 and w[0] in GH_TOP)
                            or (len(w) > 1 and (w[0] not in GH_TOP or w[0] in GH_TOP_FOLHA)))

def _gh_casa_palavra(k, pw, aw):
    # 0 = no match, 1 = literal match, 2 = matches because the positional is only resolved by the shell
    if (_gh_canon(pw) if k == 0 else pw) == (_gh_canon(aw) if k == 0 else aw):
        return 1
    return 2 if _gh_ambiguo(pw) else 0

def _gh_alias_casa(aliases, pos, aberto=False):
    """aliases whose name (words; the 1st canonicalized by the cobra aliases) is a prefix of the positionals:
    [(nome, n_palavras, expansoes, via_curinga)]. A positional that only the shell resolves matches any
    word (via_curinga). aberto=True (xargs): a name LONGER than the visible positionals matches if the
    start fits, because stdin completes the rest. Fail-closed union, does not reproduce all the validity of gh."""
    res = []
    for nm, exps in aliases.items():
        w = _gh_split(nm)
        if not _gh_alias_valido(w) or (len(w) > len(pos) and not aberto):
            continue
        cur, ok = len(w) > len(pos), True
        for k, aw in enumerate(w[:len(pos)]):
            c = _gh_casa_palavra(k, pos[k], aw)
            if not c:
                ok = False; break
            cur = cur or c == 2
        if ok and pos:
            res.append((nm, len(w), exps, cur))
    return res

def _gh_expande(exp, resto):
    """expandAlias of gh 2.98: while the expansion has `$`, `$1..$N` become the args (without appending); without
    `$`, the args are appended. A leftover `$N` = gh refuses (nothing runs) -> []. None = split failed."""
    extra = []
    for i, a in enumerate(resto):
        if "$" not in exp:
            extra.append(a)
        else:
            exp = exp.replace("$" + str(i + 1), a)
    if re.search(r"\$[0-9]", exp):
        return []
    tk = _gh_split(exp)
    return None if tk is None else tk + extra

def _gh_expande_shell(exp, resto):
    # shell alias (`!corpo`): gh swaps `$1..$N` in the raw TEXT before the `sh -c` (unquoted: it is what
    # runs); what is left goes as $1.. of sh, data and not command
    for i, a in enumerate(resto):
        if "$" in exp:
            exp = exp.replace("$" + str(i + 1), a)
    return exp

def _gh_pflag(args, curta_val, longa_val, fiel):
    """pflag-style parse: (positionals, {flag_longa: [valores]}). curta_val = {letra: flag_longa}.
    fiel=True: a value flag ALWAYS eats the next token and `--` ends the flags. fiel=False does not
    consume anything (every syntactic occurrence: a net for the case where the set of flags is wrong).
    Cluster of short flags (`-if title=x`, `-iXPOST`) like pflag: the 1st value letter takes the rest."""
    pos, vals, i, n, fim = [], {}, 0, len(args), False
    while i < n:
        a = args[i]; i += 1
        if fim or a == "-" or not a.startswith("-"):
            pos.append(a); continue
        if a == "--":
            fim = fiel
            continue
        if a.startswith("--"):
            nm, eq, v = a[2:].partition("=")
            if nm in longa_val:
                if not eq:
                    v = args[i] if i < n else ""
                    i += 1 if fiel else 0
                vals.setdefault(nm, []).append(v)
            continue
        for p in range(1, len(a)):
            if a[p] in curta_val:
                v = a[p + 1:]
                if not v:
                    v = args[i] if i < n else ""
                    i += 1 if fiel else 0
                elif v.startswith("="):
                    v = v[1:]
                vals.setdefault(curta_val[a[p]], []).append(v)
                break
    return pos, vals

def _exp_solta(s, vl, oculta=False):
    """True if `s` has an expansion OUTSIDE quotes ($VAR, ${...}, $(...), backtick): the shell does word splitting
    and the value may become several args (`-X POST -f ...`). $VAR of the line itself with a literal value without a
    space/glob does not count. A var without a literal value in the line counts, even in a GET:
    `gh api repos/o/r/pulls/$N/comments` with N from the environment or from `N=$(..)` and N=" -f title=x" splits into
    `repos/o/r/pulls/` + `-f` + `title=x/comments` = POST on the collection (creates a PR). IFS assigned in the line
    changes the split: every $VAR counts. `oculta` (line with trap or function definition, see _MUTA_OCULTA):
    code that runs at a point the gate does not fix may reassign any var -> every $VAR counts.
    Var of `for`/`select` with several words ALWAYS counts, even with the whole list literal: the gate
    gives the list back to the var after the header (_laco), and the body may reassign it by a route it does not
    follow before the use (`for n in 1 2; do n[0]=-ftitle=x; gh api repos/o/r/pulls $n; done`; function,
    `. arq`, trap DEBUG). ACCEPTED FP (skeptical verifier, round 2 of the port): `for n in 1 2; do gh api
    repos/o/r/pulls/$n/comments; done` denies, and the same goes for any endpoint (`.../issues/$n/comments`):
    unquoted, the piece of the endpoint that comes from the var may become `../pulls` + flags. Inside double quotes
    (`gh api "repos/o/r/pulls/$n/comments"`) or with a single word in the list it passes. Inside double quotes
    there is no splitting; inside single quotes, no expansion either."""
    i, n, q, w0 = 0, len(s), None, None     # w0: 1st character of the word (None = start of the word)
    while i < n:
        c = s[i]
        if q == _SQ:
            if c == _SQ:
                q = None
            else:
                w0 = w0 or c
            i += 1; continue
        if c == _BS and i + 1 < n:
            w0 = w0 or s[i + 1]
            i += 2; continue
        if c == _DQ:
            q = None if q == _DQ else _DQ
            i += 1; continue
        if c == _SQ and q is None:
            q = _SQ; i += 1; continue
        if q is None and c.isspace():
            w0 = None; i += 1; continue
        if q == _DQ:
            # inside double quotes there is no splitting, except `"$@"`/`"${a[@]}"`, but the expansion that IS the WORD
            # (or opens the word) becomes a flag/endpoint: `"$A"` with A=-fhead=feat, `"$(echo -XPOST)"`. Middle of a
            # word (`"repos/o/r/pulls/$n"`) starts literal and does not become a flag
            if re.match(r"\$(?:[@*]|\{[^}]*\[[@*]\])", s[i:]):
                return True
            if w0 is None and (c == _BT or s.startswith(SUBST, i)):
                return True
            if c == "$":
                m = re.match(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", s[i:])
                if m:
                    v = vl.get(m.group(1) or m.group(2))
                    if w0 is None and (oculta or v is None or v.startswith(_FOR) or v[:1] in ("-", "@")):
                        return True
                    w0 = w0 or "v"
                    i += m.end(); continue
                if w0 is None and re.match(r"[0-9#?!$({-]", s[i + 1:i + 2]):
                    return True
            w0 = w0 or c
            i += 1; continue
        if c in "*[" or (c == "?" and (w0 is None or w0 == "-")):
            return True        # glob becomes a file name that looks like a flag (`touch ./-XPOST; gh api .../pulls *`)
        if c == _BT or s.startswith(SUBST, i):
            return True
        if c == "$":
            m = re.match(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", s[i:])
            if m:
                v = vl.get(m.group(1) or m.group(2))
                # word that starts with `-` is an injected flag (`N=-ftitle=x; gh api repos/o/r/pulls $N`):
                # the gate pflag reads `$N`, gh reads `-f title=x`
                if oculta or "IFS" in vl or v is None or v.startswith(_FOR) or v.startswith("-") \
                        or re.search(r"[\s*?\[]", v):
                    return True
                w0 = w0 or "v"
                i += m.end(); continue
            if re.match(r"[0-9@*#?!$({-]", s[i + 1:i + 2]):
                return True
        w0 = w0 or c
        i += 1
    return False

# trap and function definition run code at a point the gate does not fix (trap DEBUG before EACH following
# command; function wherever it is called, including between the `for` header and the use of the var): any var
# may change between the assignment the gate saw and the use (`trap "n=-ftitle=x" DEBUG; n=1; gh api
# repos/o/r/pulls $n`). A line with one of them (in the text without quotes/backslash, or trap/`function` that the executor
# saw, including via a dynamic head): every $VAR of gh counts as risk (_exp_solta oculta).
_MUTA_OCULTA_RE = re.compile(r"(?:^|[\s;&|(){}])(?:trap|function)(?=[\s;&|(){}]|$)"
                             r"|[A-Za-z_][A-Za-z0-9_.:-]*[ \t]*\([ \t]*\)|(?:^|[\s;&|{(])\([ \t]*\)")
_MUTA_OCULTA = []
# assignment with an index (`NOME[..]=v`, `NOME[..]+=v`): counts as an assignment of an unknown value to NOME
_ATRIB_INDICE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\[.*\]\+?=", re.S)

def _muta_oculta_linha(texto):
    return bool(_MUTA_OCULTA_RE.search(re.sub("[" + _SQ + _DQ + r"\\]", "", texto or "")))

def _sh_vivas(s):
    """what the shell expands in `s` OUTSIDE single quotes (unquoted or inside double): (names of
    $VAR/${VAR}, special). special = $(...)/backtick/$1/$@/${x:-..}. `$owner` of a GraphQL query
    inside single quotes does not count; the same text inside double quotes belongs to the shell."""
    nomes, esp, i, n, q = set(), False, 0, len(s), None
    while i < n:
        c = s[i]
        if q == _SQ:
            if c == _SQ:
                q = None
            i += 1; continue
        if c == _BS and i + 1 < n:
            i += 2; continue
        if c == _DQ:
            q = None if q == _DQ else _DQ
            i += 1; continue
        if c == _SQ and q is None:
            q = _SQ; i += 1; continue
        if c == _BT or s.startswith(SUBST, i):
            esp = True
        elif c == "$":
            m = re.match(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", s[i:])
            if m:
                nomes.add(m.group(1) or m.group(2))
                i += m.end(); continue
            if re.match(r"[0-9@*#?!$({-]", s[i + 1:i + 2]):
                esp = True
        i += 1
    return nomes, esp

def _gh_q_resolve(v, vivas, vl):
    """`v` with the live $VARs swapped for the literal value of the line (vl). None = expansion that the gate does not
    resolve (var without a literal value, $(...), $1...). vivas=None: every $ counts as the shell one."""
    nomes, esp = vivas if vivas is not None else (None, True)
    def troca(m):
        nm = m.group(1) or m.group(2)
        if nomes is not None and nm not in nomes:
            return m.group(0)          # GraphQL variable itself, protected by single quotes
        val = (vl or {}).get(nm)
        if val is None or val.startswith(_FOR):
            raise ValueError(nm)
        return val
    try:
        v = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", troca, v)
    except ValueError:
        return None
    if esp and re.search(r"\$[^A-Za-z_]|" + _BT + "|" + re.escape(SUBST), v):
        return None
    return v

def _concorrente(cmd):
    # pipe or `&` (background) outside quotes: the commands of the line run TOGETHER, with no guaranteed order.
    # `&&`/`||`, `2>&1`, `&>f`, `>|f` do not count.
    i, n, q = 0, len(cmd), None
    while i < n:
        c = cmd[i]
        if q:
            if c == _BS and q == _DQ:
                i += 2; continue
            if c == q:
                q = None
            i += 1; continue
        if c == _BS:
            i += 2; continue
        if c in (_SQ, _DQ):
            q = c; i += 1; continue
        if c in "|&":
            if cmd[i + 1:i + 2] == c:
                i += 2; continue
            if c == "&" and (cmd[i - 1:i] in (">", "<") or cmd[i + 1:i + 2] == ">"):
                i += 1; continue
            if c == "|" and cmd[i - 1:i] == ">":
                i += 1; continue
            return True
        i += 1
    return False

_GH_API_CURTA = {"f": "raw-field", "F": "field", "H": "header", "X": "method", "p": "preview",
                 "q": "jq", "t": "template"}
_GH_API_LONGA = {"method", "header", "raw-field", "field", "input", "jq", "template", "hostname",
                 "cache", "preview"}
# expansion that only the shell resolves inside an endpoint/value; {owner}/{repo}/{branch} belong to gh
_GH_EXP_RE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#?!$-]|" + re.escape(SUBST)
                        + r"|\{(?!(?:owner|repo|branch)\})[^}]*\}|" + _BT + "[^" + _BT + "]*" + _BT)

def _gh_ep_norm(ep, query=True):
    """endpoint as the server sees it: without scheme/host, without `?query`/`#fragmento` (gh builds the URL and the
    fragment never goes), percent-decoding (`pu%6Clls` = pulls), `..`/`//` resolved, without api/v3/."""
    e = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]*", "", (ep or "").strip())
    if query:
        e = e.split("?", 1)[0].split("#", 1)[0]
    e = posixpath.normpath("/" + urllib.parse.unquote(e)).lstrip("/")
    return re.sub(r"^api/v3/", "", e)

def _gh_ep_graphql(ep):
    # gh treats exact `graphql` as GraphQL; `/graphql`, `graphql#x`, `api/graphql` fall on the same
    # endpoint through the REST prefix
    return bool(re.fullmatch(r"(api/)?graphql", _gh_ep_norm(ep), re.I))

def _gh_ep_pulls(ep):
    # .../pulls (creation), not .../pulls/<n>/...: last segment of the normalized path, or a glob that matches.
    # Does not use the _PULLS_FIM of the REST/HTTP block (1b): this one is stricter where it matters (`pu%6Clls`,
    # `x/../pulls`, glob), and _PULLS_FIM on the raw text would match `pulls/{}/comments` and `pulls/$N/comments`
    # (the `{`/`$` is outside the class): `xargs -I{} gh api repos/o/r/pulls/{}/comments` (GET) would deny.
    for e in (_gh_ep_norm(ep), _gh_ep_norm(ep, False)):
        u = e.rstrip("/").rsplit("/", 1)[-1]
        if u.lower() == "pulls" or (re.search(r"[*?\[]", u) and fnmatch.fnmatch("pulls", u.lower())):
            return True
    return False

def _gh_ler_arq(caminho, d, d_incerto):
    """file of -F k=@arq / --input arq / `< arq`, relative to the command dir. `~` counts expanded (the
    shell expands `--input ~/q`) and raw (gh opens `@~/q` literally). None = stdin (`-`, /dev/stdin,
    /dev/fd/0, which would read the stdin of the hook itself), fifo, large, unreadable, missing or uncertain dir."""
    if not caminho or caminho == "-" or _GH_EXP_RE.search(caminho):
        return None
    cands = []
    for c in (os.path.expanduser(caminho), caminho):
        if not os.path.isabs(c):
            if d_incerto:
                return None
            c = os.path.join(d or ".", c)
        if c.startswith(("/dev/", "/proc/")):
            return None
        if c not in cands:
            cands.append(c)
    txts = []
    for c in cands:
        if not os.path.lexists(c):
            continue
        t = _ler_regular(c)
        if t is None:
            return None
        txts.append(t)
    return _NL.join(txts) if txts else None

def _json_texto(txt):
    """the text and its reading as JSON: the server decodes `\\uXXXX` of the body, so
    `createPullReque\\u0073t` in an --input becomes createPullRequest. A loose escape (invalid JSON) too."""
    out = [txt]
    try:
        obj = json.loads(txt)
    except ValueError:
        obj = None
    if obj is not None:
        out.append(json.dumps(obj, ensure_ascii=False))
    out.append(re.sub(r"\\u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), txt))
    return _NL.join(out)

def _gh_graphql_texto(args, ler, stdin, vivas, vl):
    """what the gate sees of the GraphQL query outside the line: the `query` field with the line $VAR resolved and the
    file/stdin of -F query=@x and --input, decoded as JSON. None = a part that the gate does NOT see
    (pipe stdin, /dev/stdin, fifo, unreadable, live $VAR/$(...) without a literal value): the caller denies."""
    vis, fontes = [], []
    for fiel in (True, False):
        _p, vals = _gh_pflag(args, _GH_API_CURTA, _GH_API_LONGA, fiel)
        fontes += [f for f in vals.get("input", []) if f not in fontes]
        for tipo, kv in [("f", v) for v in vals.get("raw-field", [])] + [("F", v) for v in vals.get("field", [])]:
            k, _eq, v = kv.partition("=")
            k = _gh_q_resolve(k, vivas, vl)
            if k is None:
                return None
            if k.strip() != "query":       # the rest becomes `variables`: value, never an operation
                continue
            if tipo == "F" and v.startswith("@"):
                if v[1:] not in fontes:
                    fontes.append(v[1:])
                continue
            v = _gh_q_resolve(v, vivas, vl)
            if v is None:
                return None
            vis.append(v)
    for f in fontes:
        c = stdin if f == "-" else ler(f)
        if c is None:
            return None
        vis.append(_json_texto(c))
    return _NL.join(vis)

def _gh_stdin(args, cmd, vl, ler):
    """the gh stdin of this segment, if the gate sees it: regular `< arq`, here-string, heredoc body
    (unquoted delim: $VAR only with a literal value in the line; all the bodies of the line, union). None =
    pipe/inherited/fd dup/fifo/unreadable."""
    partes = []
    for ix, a in enumerate(args):
        if not isinstance(a, _Redir):
            continue
        op = a[:a.op]
        m = re.fullmatch(r"(0?)(<<<|<<-?|<>|<&|<)(.*)", op)
        if not m:
            continue
        alvo = a[a.op:] or (args[ix + 1] if a.puro and ix + 1 < len(args) else "")
        tipo = m.group(2)
        if tipo == "<<<":
            w = _gh_q_resolve(alvo, None, vl)
            if w is None:
                return None
            partes.append(w)
        elif tipo.startswith("<<"):
            corpos = [(cit, c) for t, c, cit in _heredoc_partes(cmd) if t == "c"]
            if not corpos:
                return None
            for cit, c in corpos:
                c = c if cit else _gh_q_resolve(c, None, vl)
                if c is None:
                    return None
                partes.append(c)
        elif tipo == "<&" or m.group(3):
            return None
        else:
            txt = ler(alvo)
            if txt is None:
                return None
            partes.append(txt)
    return _NL.join(partes) if partes else None

def _gh_api_xargs(args, rep):
    # xargs + gh api: stdin APPENDS args (endpoint, -X, -f) or, with -I/-J, swaps the replstr. Denies
    # missing endpoint, graphql and .../pulls always; with replstr, denies any visible write too.
    pos, vals = _gh_pflag(args, _GH_API_CURTA, _GH_API_LONGA, True)
    ep = pos[1] if len(pos) >= 2 else ""
    if not ep or _gh_ep_graphql(ep) or _gh_ep_pulls(ep):
        return True
    metodos = [m.upper() for m in vals.get("method", [])]
    corpo = vals.get("raw-field") or vals.get("field") or vals.get("input")
    return rep and (any(m != "GET" for m in metodos) or (not metodos and bool(corpo)))

_ATRIB = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")


def _sem_mensagem(t):
    """`git commit -m "<msg>"`: the message is text, not a path. `... | xargs sed -i ... && git commit -m
    "drop .env.local"` was denied as a secret read (lv7 T1 M2). Accepted: a bypass via
    `git log --format=%s | xargs cat` after the commit is left out — a string denylist does not close the class."""
    # `git` has to be the HEAD of the segment (after wrapper, wrapper flag and assignment):
    # `echo git commit -m .env.local | xargs cat` blinded the xargs guard (lv7 T1 re-review N3).
    k = 0
    while k < len(t) and (nome(t[k]) in WRAPPERS or t[k].startswith("-") or t[k].isdigit()
                          or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[k])):
        k += 1
    if k >= len(t) or nome(t[k]) != "git":
        return t
    # `commit` has to be the SUBCOMMAND, after the global options: `git ls-files -m .env.local commit
    # | xargs cat` used the `-m` of ls-files to hide the path (lv7 T1 re-review, LOW)
    k += 1
    while k < len(t) and t[k].startswith("-"):
        k += 2 if t[k] in GIT_OPT_VAL else 1
    if k >= len(t) or t[k] != "commit":
        return t
    res, pula = [], False
    for tk in t:
        if pula:
            pula = False
            continue
        if tk == "--message" or re.fullmatch(r"-[A-Za-z]*m", tk):
            pula = True          # -m / -am / --message <msg>
            continue
        if tk.startswith("--message=") or re.match(r"-[A-Za-z]*m.", tk) and not tk.startswith("--"):
            continue             # --message=<msg> / -m<msg>
        res.append(tk)
    return res


def _redir_entrada(seg):
    """targets of INPUT redirection (`<f`, `< f`, `0<f`, `3< f`, `<>f`) in the raw segment, only `<` OUTSIDE
    quotes: `gh pr create --body "<!-- x --> .env.local"` is text. Excluding heredoc/here-string (`<<`, `<<<`), fd
    dup (`<&3`) and `<(...)`. The target word is read up to the next space/operator, with quote removal."""
    res, quote, i, n = [], None, 0, len(seg)
    while i < n:
        ch = seg[i]
        if quote:
            if ch == "\\" and quote == "\"" and i + 1 < n:
                i += 2; continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2; continue
        if ch in "\"\x27":
            quote = ch; i += 1; continue
        if ch == "`":
            j = seg.find("`", i + 1)
            i = n if j == -1 else j + 1
            continue
        if ch != "<":
            i += 1; continue
        if i + 1 < n and seg[i + 1] in "<&(":
            while i < n and seg[i] == "<":
                i += 1
            continue
        k = i + 2 if i + 1 < n and seg[i + 1] == ">" else i + 1
        while k < n and seg[k] in " \t":
            k += 1
        w, q = [], None
        while k < n:
            c = seg[k]
            if q:
                if c == q:
                    q = None
                elif c == "\\" and q == "\"" and k + 1 < n:
                    w.append(seg[k + 1]); k += 1
                else:
                    w.append(c)
            elif c in "\"\x27":
                q = c
            elif c == "\\" and k + 1 < n:
                w.append(seg[k + 1]); k += 1
            elif c.isspace() or c in ";&|<>()":
                break
            else:
                w.append(c)
            k += 1
        alvo = "".join(w)
        if alvo and SUBST not in alvo:
            res.append(alvo)
        i += 1
    return res


def _pf_partes(fam, args):
    """-> (texts, files, others) of awk/sed/grep/rg/jq. When in doubt the token goes to file/other
    (checked), never to text: misclassifying can only become a false positive."""
    if fam == "jq":
        # `jq -f .env`/`--from-file`: the filter comes from a file and the syntax error prints the line of the secret
        livres = sem_flags(args)
        via = any(a == "--from-file" or re.fullmatch(r"-[A-Za-z]*f[A-Za-z]*", a) for a in args)
        return ([] if via else livres[:1]), (livres if via else livres[1:]), []
    c_txt, c_arq, c_val = _PF_CURTA[fam]
    l_txt, l_arq, l_val = _PF_LONGA[fam]
    textos, arqs, outros, livres = [], [], [], []
    via = False          # program/pattern came from a flag (-e/-f/--source): no operand is a program
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            livres += args[i:]
            break
        if not a.startswith("-") or a == "-":
            livres.append(a)
            continue
        tipo, val = None, ""
        if a.startswith("--"):
            nm, igual, val = a[2:].partition("=")
            # getopt_long accepts a unique prefix (`--exp`, `--fil`): a prefix of a file option wins
            def _casa(nomes):
                return len(nm) >= 2 and any(x.startswith(nm) for x in nomes)
            tipo = "arq" if _casa(l_arq) else "txt" if _casa(l_txt) else "val" if _casa(l_val) else None
            if tipo and not igual:
                val = args[i] if i < len(args) else ""
                i += 1
        elif fam == "sed" and a == "-i" and i < len(args) and args[i] == "":
            i += 1       # BSD `sed -i ""`: empty suffix, not a program
            continue
        else:
            for j, ch in enumerate(a[1:], 1):
                tipo = "txt" if ch in c_txt else "arq" if ch in c_arq else "val" if ch in c_val else None
                if tipo:
                    via = via or (fam == "awk" and ch == "W")     # `-W exec arq`/`-W source=`: when in doubt
                    val = a[j + 1:]
                    if not val:
                        val = args[i] if i < len(args) else ""
                        i += 1
                    break
        if tipo == "txt":
            textos.append(val); via = True
        elif tipo == "arq":
            arqs.append(val); via = True
        elif tipo == "val":
            outros.append(val)
        else:
            outros.append(a)
    if not via and livres:
        textos.append(livres[0])
        livres = livres[1:]
    return textos, arqs + livres, outros


def _cabecas_xargs(xcmd, prof=0):
    """heads that `xargs <cmd>` runs with the name coming from stdin. Skips wrapper (`env`, `nice`, `timeout 5`,
    `command`) and opens the program of `sh|bash|zsh -c`, `rtk run` and `lean-ctx -c` in ALL segments: only
    the 1st word of the 1st level let `xargs env cat` and `xargs rtk run \x27true;cat\x27` through (round 5)."""
    t = _desembrulha(list(xcmd))
    k = 0
    while k < len(t) and (nome(t[k]) in WRAPPERS or t[k] in KEYWORDS or t[k] == "(" or t[k].startswith("-")
                          or re.fullmatch(r"[0-9.]+[smhd]?|0[xX][0-9a-fA-F]+", t[k])
                          or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[k])):
        k += 1
    if k >= len(t):
        return []
    res = [nome(t[k])]
    if res[0] in SHELLS and prof < 4:
        _cb, _ch = _corpo_c(t[k + 1:])
        if _ch and _cb:
            for _s in segmentos(_cb):
                try:
                    _ts = shlex.split(_s, posix=True)
                except ValueError:
                    _ts = _s.split()
                if _ts:
                    res += _cabecas_xargs(_ts, prof + 1)
    return res


def _idx_padrao(t):
    """index of the PATTERN of grep/rg/sed/awk/jq/yq (value of -e/--regexp or 1st operand), -1 if there is none:
    `git ls-files | grep -v .env | xargs cat` cites no file at all (lv7 T2 item 6, false positive)."""
    k = 0
    while k < len(t) and (nome(t[k]) in WRAPPERS or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[k])):
        k += 1
    if k >= len(t) or nome(t[k]) not in PATTERN_FIRST:
        return -1
    for j in range(k + 1, len(t)):
        if t[j] in ("-e", "--regexp"):
            return j + 1 if j + 1 < len(t) else -1
        if not t[j].startswith("-"):
            return j
    return -1


def _git_gh_embrulhado(args, env_linha=None, d=None, d_incerto=False):
    """git push / gh pr create|merge as WORDS in the args of a command that the gate does not analyze. Also
    `gh pr <so o shell resolve>` (`gh pr $X`, `gh pr cr*`) and config.yml alias (`gh pc`): may be create.
    The config.yml is what the inner gh would read: GH_CONFIG_DIR/XDG_CONFIG_HOME/HOME of the line (env_linha) and
    current dir. Unreadable = any 1st literal word after gh may be an alias (as in the $G head)."""
    pal = [nome(p) for p in re.split(r"[\s;&|()`\x27\"{}=]+", " ".join(args)) if p]
    als = False
    for i, p in enumerate(pal):
        if p == "git" and any(x in ("push", "send-pack") for x in pal[i + 1:]):
            return True
        if p == "gh" and "pr" in pal[i + 1:] and any(x in ("create", "new", "merge") for x in pal[i + 1:]):
            return True
        if p == "gh":
            ws = [w for w in pal[i + 1:] if not w.startswith("-")]
            if ws[:1] == ["pr"] and len(ws) > 1 and _gh_ambiguo(ws[1]):
                return True
            if als is False:
                dirs = _gh_cfg_dirs(env_linha or {}, d, d_incerto)
                als = _gh_aliases(dirs) if dirs is not None else None
            if ws and (not _gh_ambiguo(ws[0]) if als is None else any(not c[3] for c in _gh_alias_casa(als, ws))):
                return True
    return False


def _segs_sens(cmd, profundidade=0):
    """segments + substitution body + `bash -c` body for the P1-09 pre-scan. The executor of
    principal() (_fluxo/_arvore) replaced the old expandir(), which did this; without the bodies, `echo
    $(echo .env) | xargs cat` lost the literal (merge with master, 2026-10-05). It only reads: what denies
    depth is the executor."""
    base = segmentos(cmd)
    if profundidade >= 12:
        return base
    fora = []
    for s in substituicoes(cmd):
        fora += _segs_sens(sem_heredoc_literal(s), profundidade + 1)
    for seg in base:
        t = tokens(seg)
        if not t or (nome(t[0]) not in SHELLS and not _eh_shell_head(t[0])):
            continue
        _cb, _ch = _corpo_c(t[1:])
        if _ch and _cb:
            fora += _segs_sens(_cb, profundidade + 1)
    return base + fora


def marca_sensivel(cmd, segs):
    """pre-scan of the line for the indirection guard (P1-09): fills SENS before the segments, so
    the order `cat "$f"` before `f=...` also counts (over-approximates, does not allow)."""
    for seg in segs:
        t = _sem_mensagem(tokens(mascara_subst(seg)))
        _ip = _idx_padrao(t)
        sens = [tk for i, tk in enumerate(t) if i != _ip and any(parece_sensivel(p) for p in pecas(tk))]
        if not sens:
            continue
        SENS["lit"] = True
        SENS["toks"].extend(sens)
        nomes = [nome(x) for x in t]
        if (any(_ATRIB.match(tk) for tk in sens)
                or (any(n in ("for", "select") for n in nomes) and "in" in t)
                or any(n in ("read", "mapfile", "readarray") for n in nomes)
                or ("printf" in nomes and "-v" in t)):
            SENS["lig"] = True
    # array `fs=(.env.local .env.test)`: segmentos() splits at the `(`, so it looks at the text
    for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*\+?=\(([^)]*)\)", cmd):
        if any(parece_sensivel(p) for p in pecas(m.group(1))):
            SENS["lit"] = SENS["lig"] = True
            SENS["toks"].append(m.group(1))


def _subst_sensivel(seg):
    """$(...)/backtick/${x:-default} of the segment cites a secret (`cat $(ls .env*)`, `cat ${F:-.env}`)
    or expands a var tied to one."""
    for corpo in substituicoes(seg):
        if any(parece_sensivel(p) for tk in tokens(corpo) for p in pecas(tk)):
            return True
        if SENS["lig"] and "$" in corpo:
            return True
    return False


def principal(tool, cmd, cwd, prof=0, herdado=None):
    """Analyzes `cmd` running in `cwd`. Returns the state it leaves in the shell that ran it (dir,
    env, vars, HEAD/config mutations): the caller adopts EVERYTHING when the string runs in the same shell
    (eval, brace expansion, head $var) and only the disk mutations when it runs in a child process
    (bash -c, $(...), find -exec, xargs, env -S, alias !) — the child `cd`/export die with it."""
    herdado = herdado or {}
    if tool == "mcp__github__create_pull_request":
        pr_gate(cwd)          # MCP carries no command: the dir is the session one itself
    dir_atual = cwd           # effective dir, updated by the `cd` calls inside the command itself
    # `cd`/`popd`/GIT_DIR that cannot be resolved without executing. Also comes from the parent: `cd $M && eval
    # \x27git push\x27` (and find -exec, env -S, bash -c) recursed with the parent dir taken as certain.
    dir_incerto = bool(herdado.get("dir_incerto"))
    # state that PREVIOUS segments of the same line leave for the following push
    env_linha = dict(herdado.get("env_linha") or {})   # HOME/XDG/GIT_* from export or prefix
    push_mut = bool(herdado.get("push_mut"))           # push-relevant config mutated before
    branch_mut = bool(herdado.get("branch_mut"))       # HEAD switched before on the same line
    vars_linha = dict(herdado.get("vars_linha") or {})  # var=val of the same line to resolve a head $var
    nsub = int(herdado.get("nsub") or 0)               # depth of nested $(...)
    # CDPATH changes the target of `cd nome` (bash looks in it BEFORE the cwd); the hook one or the line one applies
    cdpath = bool(herdado.get("cdpath")) or bool(os.environ.get("CDPATH")) \
        or bool(re.search(r"(?i)(?<![A-Za-z0-9_])cdpath(?![A-Za-z0-9_])", cmd or ""))

    estrutural, ctl = False, 0   # compound command around it (see _controle)
    _subs_vistos = set()         # bodies of $()/${:-} already analyzed by some segment
    _laco = {}                   # `for` var of the current segment: the body runs with it (does not degrade)
    _em_arr = [0]                # inside `a=( .. )`: segment is an element (word), not a command
    _ordem = []                  # segments in the order the executor runs them (gh isolation)

    def _estado():
        return {"dir": dir_atual, "dir_incerto": dir_incerto, "env_linha": env_linha,
                "vars_linha": vars_linha, "push_mut": push_mut, "branch_mut": branch_mut}

    if not cmd:
        return _estado()
    if not herdado.get("ja_junto"):     # the variant below already arrives pre-processed and joined
        cmd = _pre(cmd)             # comments stripped + ANSI-C decoded, outside a heredoc body
        # backslash + LF joins only with an odd run of backslashes (not escaped) — and NOT in the body of a
        # quoted heredoc, which the shell reads raw: `cat <<\x27EOF\x27<LF>foo\<LF>EOF` became `fooEOF` and the push
        # after the EOF vanished into the body
        _partes = _heredoc_partes(cmd)
        _cq = "".join(txt if (tipo == "c" and _cit) else _junta_continuacao(txt, aspas=(tipo == "t"))
                      for tipo, txt, _cit in _partes)
        cmd = "".join(txt if (tipo == "c" and _cit) else _junta_continuacao(txt)
                      for tipo, txt, _cit in _partes)
        if _cq != cmd:
            # joining INSIDE a single quote hid the push: bash -c with `x # c \` + LF + `git push
            # origin master` inside single quotes became a one-line comment, and bash runs the
            # push. Both readings are analyzed: any deny applies (lv7 T2 2026-10-05).
            _npr = len(PR_LIBERADO)
            principal(tool, _cq, cwd, prof, dict(herdado, ja_junto=True))
            del PR_LIBERADO[_npr:]      # the SAME PR read another way: does not count as a second one
            #                             (PR_VISTO stays: if only this reading saw the PR, that PR consumes the sentinel)
    cmd = _norm_eqsubst(cmd)        # zsh =(...) process-subst -> <(...) (same sink); spares arr=(...)
    _hd = _heredoc_interp_sensivel(cmd)
    if _hd:
        deny("Leitura de secret via heredoc de interpretador bloqueada: o codigo cita \x27" + _hd + "\x27 "
             "(espelha o deny nativo de Read(.env*)). Use o .env.example, ou peca o valor ao user.")
    sink_shell_pipe(sem_heredoc_todos(cmd))     # `prod | bash` reads a program from stdin (fail-closed);
    #                                              heredoc body (any) is data, not a pipeline
    _sc_cop = sem_heredoc_todos(cmd)
    if re.search(r"(?:^|[\s;&|(){}])coproc\b", _sc_cop):
        for _scop in segmentos(_sc_cop):
            _ctc = tokens(mascara_subst(_scop))
            if not _ctc or nome(_ctc[0]) != "coproc":
                continue    # `coproc` is only a reserved word as the HEAD of the command, not as an argument
            _wc = 1
            while (_wc < len(_ctc) and not _eh_shell_head(_ctc[_wc])
                   and (nome(_ctc[_wc]) in KEYWORDS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", _ctc[_wc]))):
                _wc += 1   # skips the optional coproc NAME and the `{` of the group
            if _wc < len(_ctc) and _eh_shell_head(_ctc[_wc]):
                _rc = sem_redir(_ctc[_wc + 1:])
                if (not any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) for a in _rc)
                        and not [a for a in _rc if not a.startswith("-")]):
                    deny("coproc liga o stdin de um shell a um pipe do coprocesso que o gate nao ve; "
                         "um git push alimentado por esse fd escaparia. Rode o comando literal.")

    def env_relevante(var):
        # GH_CONFIG_DIR: where gh reads the aliases from (see the gh block)
        return var in ("HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR") or var.startswith("GIT_") or var in CARRIER_ENV

    def _cita_git_fora_env(toks, prefixo=False):
        """word with `.git`/gitconfig that is not an assignment to a var the gate already models (GIT_DIR=F/.git,
        HOME=..: env_linha tracks it). `PAGER=\x27tee .git/HEAD\x27`, `P=\x27..\x27` and wrapper flag count.
        ENV_COMANDO is never skipped; with prefixo=True (X=v before a non-git head, or assignment/export
        without a command) a value of it that the gate does not read literally counts too: `.git` built by $G, $( ),
        `.g?t`, quotes or a backslash in the middle (_DIN_ENV; lv7 T1 2026-10-05, M4 and re-verify)."""
        for a in toks:
            _m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)", a, re.S)
            if _m and _m.group(1) in ENV_COMANDO:
                if prefixo and (any(c in _m.group(2) for c in _DIN_ENV) or SUBST in _m.group(2)):
                    return True
            elif _m and env_relevante(_m.group(1)):
                continue
            if _GITMETA.search(a) or _GITCFG.search(a):
                return True
        return False

    def merge_env(dst, var, val):
        if env_relevante(var):
            dst[var] = val

    def _talvez(var, val):
        """value that MAY or may not be in the environment of the next command (conditional cd/export, in a
        subshell, prefix of ANOTHER command, non-exported variable). Carrier and GIT_CONFIG_* count
        by presence (the guard denies if the value names a command) -> keeps; the rest (GIT_DIR, HOME..)
        changes the repo/config that git reads -> unknown. `GIT_DIR=F/.git; git push` without export
        resolved in F and the real git (without the var in the environment) pushed the master of the cwd."""
        if var in CARRIER_ENV or var.startswith("GIT_CONFIG"):
            return val
        return SUBST

    def _home():
        # `~` and bare `cd`: the HOME of the shell is the hook one, unless the line changed it
        return None if ("HOME" in env_linha or "HOME" in vars_linha) else ""

    # `*(D)` (zsh qualifier) also includes dotfiles, and the `(` cuts the segment before _glob_cru
    # GLOBIGNORE turns on dotglob in bash; `shopt -s dot\x27\x27glob`, `shopt -s ${d}glob`, `setopt glob_d\x27\x27ots`
    # hide the name -> any shopt/setopt counts (round 3 of lv7)
    _dg = re.sub("[" + _SQ + _DQ + r"\\_]", "", cmd or "").lower()
    if (re.search(r"dotglob|globdots", _dg) or re.search(r"[*?\]]\(", cmd or "")
            or re.search(r"(?:^|[\s;&|(){}])(?:shopt|setopt|unsetopt|emulate)(?![A-Za-z0-9_-])|GLOBIGNORE|options\[",
                         cmd or "")
            or re.search(r"(?:^|[\s;&|(){}])(?:set|bash|sh|zsh|ksh|dash)\s[^;&|\n]*[-+][A-Za-z]*[oO]\s*\S*[$"
                         + _BT + r"]", cmd or "")):
        _DOTGLOB.append(True)

    def _dinamico_arriscado(seg):
        """operand of a write verb that only the shell resolves AND may be the .git: $X that the LINE
        filled (unknown value or with .git), special parameter ($1, ${!x}), backtick or $( )
        that is not a git listing (`$(git ls-files)` never lists the .git). $X that the line did not touch
        only passes if it is an environment dir that is not the .git ($TMPDIR, $HOME, $PWD...): `rm -f $TMP/x &&
        git push` no longer denies (round 2 of lv7); `cp h "$G/HEAD"` keeps denying."""
        for _nx in _expansoes_cruas(seg):
            if not _nx:
                return True
            if _nx in vars_linha:
                _vx = vars_linha[_nx]
                if _vx is not None:
                    _vx = _vx.replace(_FOR, " ")
                if (_vx is None or "$" in _vx or SUBST in _vx or _GITMETA.search(_vx) or _GITCFG.search(_vx)
                        or _glob_cru(_vx)):
                    return True
            elif (_nx not in _ENV_SEGURO or _nx in env_linha or _nx in _ENV_TOCADO
                  or (_nx == "PWD" and dir_incerto)):
                return True    # `TMPDIR=F/.git sh -c \x27cp m $TMPDIR/HEAD\x27`, `(cd $(..); cp m $PWD/HEAD)`
        _lista = r"\s*git\s+(?:ls-files|diff\s+(?:--cached\s+|--staged\s+)?--name-only)(?:\s+[^|;&<>$()\n" + _BT + r"]*)?\s*"
        for _cp in substituicoes(seg, True):
            if not (re.fullmatch(_lista, _cp) or re.fullmatch(r"\([^$" + _BT + r"]*\)", _cp, re.S)):
                return True
        return False

    def _herda(**extra):
        h = {"env_linha": env_linha, "push_mut": push_mut, "branch_mut": branch_mut,
             "vars_linha": vars_linha, "dir_incerto": dir_incerto, "nsub": nsub, "cdpath": cdpath}
        h.update(extra)
        return h

    def _adota(st, mesmo_shell):
        nonlocal dir_atual, dir_incerto, env_linha, vars_linha, push_mut, branch_mut
        push_mut = push_mut or st["push_mut"]
        branch_mut = branch_mut or st["branch_mut"]
        if mesmo_shell:
            dir_atual, dir_incerto = st["dir"], st["dir_incerto"]
            env_linha, vars_linha = st["env_linha"], st["vars_linha"]

    def _gh_isolado(seg):
        """the gh of this segment reads config.yml (and the query file) BEFORE another command of the line
        runs: only cd/pushd/popd before, without substitution, pipe or background. Otherwise the line itself may
        write an alias/file that the gate did not read (`printf .. > config.yml && gh co`). Recursion only applies
        coming from a gh alias (the outer gh already proved this); bash -c/eval/xargs/find/$(...) do not."""
        if (prof or nsub) and not herdado.get("gh_iso"):
            return False
        if substituicoes(cmd) or _concorrente(sem_heredoc_todos(cmd)):
            return False
        if not _ordem or _ordem[-1] is not seg:
            return False
        for s in _ordem[:-1]:
            ts = tokens(mascara_subst(s))
            if not ts or nome(ts[0]) not in ("cd", "pushd", "popd") or any(isinstance(x, _Redir) for x in ts):
                return False
        return True

    def _risco_de(seg):
        # unquoted expansion in the segment (or inherited): word splitting may inject -X/-f/--input into gh
        return _exp_solta(seg, vars_linha, bool(_MUTA_OCULTA)) or bool(herdado.get("risco"))

    # ---- state x position in the shell: only what the shell CERTAINLY executed applies later ----
    def _foto():
        return (dir_atual, dir_incerto, dict(env_linha), dict(vars_linha))

    def _volta(f):
        nonlocal dir_atual, dir_incerto, env_linha, vars_linha
        dir_atual, dir_incerto, env_linha, vars_linha = f[0], f[1], dict(f[2]), dict(f[3])

    def _degrada(f, r=None):
        """what changed between the snapshot `f` and `r` (default: now) may not have happened in the real
        shell: dir becomes dir_incerto, env becomes _talvez, var becomes unknown. push_mut/branch_mut
        are not included: they are "maybe touched the disk", already fail-closed by nature."""
        nonlocal dir_incerto
        r = r or _foto()
        if r[0] != f[0] or r[1] != f[1]:
            dir_incerto = True
        for var, val in r[2].items():
            if f[2].get(var, _AUSENTE) != val:
                env_linha[var] = _talvez(var, val)
        for var, val in r[3].items():
            if f[3].get(var, _AUSENTE) != val:
                vars_linha[var] = None

    def _alt(texto):
        """another reading of the SAME command (`>! cmd` in bash, `$X cmd` with X empty): any deny applies; what
        only it changes (cd/env/var) becomes uncertain, and its PR does not count as a second one (see PR_VISTO)."""
        f, _npr = _foto(), len(PR_LIBERADO)
        _st = principal("Bash", texto, dir_atual, prof + 1, _herda())
        del PR_LIBERADO[_npr:]
        _adota(_st, False)
        _degrada(f, (_st["dir"], _st["dir_incerto"], _st["env_linha"], _st["vars_linha"]))

    def _exec_lista(itens):
        for ao, sep in itens:
            if sep == "&":            # background: async subshell, nothing comes back to the parent (bash and zsh)
                f = _foto(); _exec_andor(ao); _volta(f)
            else:
                _exec_andor(ao)

    def _exec_andor(ao):
        # P0 always runs. `&& Pi` only runs if everything before succeeded: the effect of Pi applies while the
        # && chain goes on (`a && cd F && git push` pushes from F), and becomes uncertain when it
        # breaks (`;`/end/`||`), because there the shell arrives WITH or WITHOUT Pi having run. `|| Pi` is
        # conditional from the start.
        prov = None
        for i, (op, pl) in enumerate(ao):
            if i == 0:
                _exec_pipe(pl)
            elif op == "&&":
                if prov is None:
                    prov = _foto()
                _exec_pipe(pl)
            else:
                if prov is not None:
                    _degrada(prov); prov = None
                f = _foto(); _exec_pipe(pl); _degrada(f)
        if prov is not None:
            _degrada(prov)

    def _exec_pipe(pl):
        # each pipe stage is a subshell that starts from the SAME state (in zsh the last one runs in the
        # current shell: that is why what any stage changed becomes uncertain, not discarded)
        if len(pl) == 1:
            _exec_cmd(pl[0]); return
        f, rs = _foto(), []
        for c in pl:
            _volta(f); _exec_cmd(c); rs.append(_foto())
        _volta(f)
        for r in rs:
            _degrada(f, r)

    def _controle(seg):
        """True = the segment runs inside (or is the head of) a compound command: if/while/for/case
        run conditionally, `function`/`f(){}` do not even run the body. The parser does not model this
        -> what the segment changes becomes uncertain. Counts the open/close nesting in the order of the text."""
        nonlocal estrutural, ctl
        p = (tokens(mascara_subst(seg)) or [""])[0]
        _cru = re.match(r"[^\s;&|()<>]*", seg).group(0)
        if p in ABRE_CTL:
            ctl += 1
            return True
        if _cru in FECHA_CTL:
            ctl = max(0, ctl - 1)
            return True
        if p in ("then", "do", "else", "elif", "function"):
            if p == "function":
                _MUTA_OCULTA.append(True)   # function (including dynamic head): see _MUTA_OCULTA_RE
            if ctl == 0:
                estrutural = True     # function body (or a compound that the parser lost): from there on
            return True
        return p == "coproc" or estrutural or ctl > 0   # `!` only inverts the status: the command runs

    def _exec_cmd(no):
        if no[0] == "s":
            _ordem.append(no[1])
            f = _foto() if _controle(no[1]) else None
            _seg(no[1])
            if f is not None:
                _degrada(f)
                vars_linha.update(_laco)
            _laco.clear()
        elif no[0] == "sub":           # ( ... ): inside applies in sequence; the parent stays where it was
            f = _foto(); _exec_lista(no[1]); _volta(f)   # (`(cd sub && make) && git push` is legitimate)
        elif no[0] == "grupo":         # { ...; } runs in the current shell
            _exec_lista(no[1])
        elif no[0] == "arr":           # `a=( .. )`: the assignment, then the elements as before (sub)
            _exec_cmd(("s", no[1]))
            # $a is the 1st element, which the gate does not read as a value (`n=; n=(-ftitle=x); gh api .. $n`):
            # unknown; `IFS=(..)` marks IFS
            _an = re.search(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\+?=$", no[1])
            if _an:
                vars_linha[_an.group(1)] = None
            f = _foto(); _em_arr[0] += 1
            try:
                _exec_lista(no[2])
            finally:
                _em_arr[0] -= 1
            _volta(f)

    def _vars_desconhecidas():
        # every var of the line becomes unknown and IFS is marked (presence of the key in vars_linha): what
        # ran may have assigned any name, IFS included (`. ./set-ifs.sh; N=_-ftitle=x; gh api
        # repos/o/r/pulls$N` splits into `-ftitle=x`)
        for var in list(vars_linha):
            vars_linha[var] = None
        vars_linha["IFS"] = None

    def _env_dinamico(atribui):
        """variable name that only the shell resolves (`export $V=..`, `read $V`, `unset $V`): any
        var may have changed -> repo/HOME unknown; if it assigns, it may have armed carrier/config
        (GIT_CONFIG_* present: every following git denies). The name may be IFS: marks IFS (vars_linha)."""
        for var in set(env_linha) | {"GIT_DIR", "GIT_WORK_TREE", "HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR"}:
            if env_relevante(var) and not (var in CARRIER_ENV or var.startswith("GIT_CONFIG")):
                env_linha[var] = SUBST
        _vars_desconhecidas()
        _ENV_TOCADO.update(_ENV_SEGURO)
        if atribui:
            env_linha["GIT_CONFIG_PARAMETERS"] = SUBST

    def _seg(seg):
        nonlocal dir_atual, dir_incerto
        # env/dir that apply ONLY to the segment command: prefix `X=v cmd`, `env -u/-i/-C`, sudo
        _pref = {"env": {}, "dir": None, "persiste": False}
        try:
            _seg_corpo(seg, _pref)
        finally:
            # bash and zsh (outside POSIX mode) give back the PREVIOUS value after the cmd. Special
            # builtin (`X=v :`, eval, export..) in POSIX sh keeps it -> there X becomes "maybe".
            for var, ant in _pref["env"].items():
                if _pref["persiste"]:
                    if var in env_linha:
                        env_linha[var] = _talvez(var, env_linha[var])
                elif ant is _AUSENTE:
                    env_linha.pop(var, None)
                else:
                    env_linha[var] = ant
            if _pref["dir"] is not None:
                dir_atual, dir_incerto = _pref["dir"]

    def _seg_corpo(seg, _pref):
        nonlocal dir_atual, dir_incerto, env_linha, push_mut, branch_mut, vars_linha
        # substitutions run BEFORE the command that contains them (and in a subshell): `echo $(git checkout
        # master) && git push` and `git push origin HEAD -o "$(git checkout master)"` switch the HEAD
        # before the push. Analyzed after the segment, the push saw the old branch.
        _subs = substituicoes(seg)
        if _subs and nsub >= 12 and (("$(" in seg) or (_BT in seg)):
            deny("substituicoes de comando aninhadas fundas demais para o gate seguir; um push pode "
                 "estar escondido la dentro. Rode os passos separadamente.")
        _subs_vistos.update(_subs)
        for _sb in _subs:
            _adota(principal("Bash", _sb, dir_atual, prof, _herda(nsub=nsub + 1)), False)
        # `${X:=v}`/`${X=v}` ASSIGNS X in the current shell without `X=`: value that the gate does not track
        for _pv in re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=", seg):
            vars_linha[_pv] = None
            merge_env(env_linha, _pv, SUBST)
        t = tokens(mascara_subst(seg))
        if not t:
            return
        if any(isinstance(a, _Redir) and a.puro and a.endswith("!") and "<<" not in a for a in t):
            # `>!`/`2>!`/`>>!`/`&>!`/`>&!` loose: in zsh the target is the next word, in bash it is the file `!`
            # and the word stays in the command (`>! git push origin master` pushes in bash; `<!` is like that in both).
            # The reading of _REDIR (zsh) follows below; the bash one is analyzed separately
            _tb = []
            for a in t:
                if isinstance(a, _Redir) and a.puro and a.endswith("!") and "<<" not in a:
                    a = _Redir(a)
                    a.op, a.puro = len(a) - 1, False
                _tb.append(a)
            _alt(" ".join(_rq(a) for a in _tb))
        # `<`/`N<`/`<>` reads the file whatever the head is: `<.env cat`, `tee x < .env`, `bash < .env` (the
        # syntax error prints the line). A redirect at the start of the segment was consumed as a
        # prefix and no guard saw the target (lv7 T2 round 5).
        _base_r = None if (dir_incerto or BASE_INCERTA) else dir_atual
        for _ra in _redir_entrada(mascara_subst(seg)):
            if _base_r is None and re.search(r"[*?\[]", _ra) and not _ra.startswith("/"):
                deny("Redirecionamento `<` com glob num diretorio que o gate nao resolve: \x27" + _ra + "\x27 "
                     "pode casar uma chave. Use caminho absoluto ou passe `cwd` explicito.")
            if _glob_no_disco(_ra, _base_r) or any(
                    _pd and not _eh_template(_pd) and (SENSIVEL.search(_pd) or _glob_sensivel(_pd))
                    for _pd in re.split(PEDACO_SEP, _ra)):
                deny("Leitura de secret via redirecionamento `<` bloqueada: \x27" + _ra + "\x27 (espelha o deny "
                     "nativo de Read(.env*)). Use o .env.example, ou peca o valor ao user.")
        _exp, _of_ch = expande_chaves(seg)
        if _of_ch:
            _tkc = tokens(mascara_subst(seg))
            if any(nome(x) in ("git", "gh") for x in _tkc) and \
               any(nome(x) in ("push", "send-pack", "http-push", "create", "new") for x in _tkc):
                deny("expansao de chaves grande demais para enumerar; um alvo main/master pode estar "
                     "escondido na sequencia. Use refspec explicito (git push origin <branch>).")
        if _exp != seg:
            _adota(principal("Bash", _exp, dir_atual, prof + 1, _herda()), True)
            return
        # ---- wrappers + inline assignments + export: consume the wrapper AND its flags ----
        k, ambiente, _wraps, _lookup = 0, {}, [], False
        _vprev = {}                                      # vars_linha before the `X=v cmd` prefix
        _envmod = {"i": False, "u": [], "C": None, "dyn": False}   # env -i / -u X / -C dir / $V=..
        while k < len(t):
            tok = t[k]
            if isinstance(tok, _Redir):
                k += 2 if tok.puro else 1   # `>/dev/null git push`: the redirect is not the head
                continue
            if tok == "-":
                k += 1; continue   # `- cmd`: zsh login-shell modifier -> transparent
            if (any(w in ("env", "sudo", "doas") for w in _wraps) and "=" in tok
                    and (re.search("[$" + _BT + "]", tok.split("=", 1)[0]) or SUBST in tok.split("=", 1)[0])):
                # `env $V=M/.git git push`: env reads the ALREADY expanded word as an assignment (the shell
                # does not) -> a name only the shell knows, for the command
                _envmod["dyn"] = True
                _ENV_TOCADO.update(_ENV_SEGURO)
                k += 1; continue
            _mx = _ATRIB_INDICE.match(tok)
            if _mx:
                # `n[0]=v`/`n[1]+=v`: in bash n[0] IS $n (in zsh, n[1]); `IFS[0]=_` changes the IFS. A value the
                # gate does not track: unknown var (before, it became a command head and $n stayed literal)
                ambiente[_mx.group(1)] = SUBST
                vars_linha[_mx.group(1)] = None
                k += 1
                continue
            _ma = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)$", tok, re.S)
            if _ma and not tok.startswith("-"):
                _vr, _ap, _vl = _ma.group(1), _ma.group(2), _ma.group(3)
                _vprev.setdefault(_vr, vars_linha.get(_vr, _AUSENTE))
                if _ap == "+":
                    _base = vars_linha.get(_vr, ambiente.get(_vr))
                    _vl = None if (_base is None or _base.startswith(_FOR)) else _base + _vl
                if _vl is None:
                    ambiente[_vr] = SUBST          # `X+=v` on an unknown X: opaque value, not "no X"
                    vars_linha[_vr] = None
                else:
                    ambiente[_vr] = _vl
                    vars_linha[_vr] = None if (SUBST in _vl or "$" in _vl) else _vl
                k += 1
                continue
            nm = nome(tok)
            if nm in DECLARADORES:
                # export/declare/typeset/local/readonly: `declare -x GIT_DIR=..`, `export X` of an already
                # assigned var, `declare -n r=GIT_DIR` (nameref). Only `export X=..` was read.
                _fl = "".join(a[1:] for a in t[k + 1:] if a.startswith("-") and a != "--")
                _flp = "".join(a[1:] for a in t[k + 1:] if a.startswith("+"))
                # `typeset +x X`/`declare +x X`/`export -n X` REMOVE X from the environment: git no longer sees
                # the GIT_DIR that the gate still counted as exported
                _desexp = "x" in _flp or (nm == "export" and "n" in _fl)
                _exp_x = (nm == "export" or "x" in _fl) and not _desexp
                _nref = nm != "export" and "n" in _fl
                for a in t[k + 1:]:
                    if a.startswith(("-", "+")):
                        continue
                    _nmp = a.split("=", 1)[0]
                    if re.search("[$" + _BT + "]", _nmp) or SUBST in _nmp:
                        _env_dinamico(True)    # `export $V=..`, `export "$A"` (A=GIT_DIR=..)
                        continue
                    _eai = _ATRIB_INDICE.match(a)
                    if _eai:                   # `declare n[0]=v`, `local IFS[0]=_`: as in the prefix
                        vars_linha[_eai.group(1)] = None
                        merge_env(env_linha, _eai.group(1), SUBST)
                        continue
                    _ea = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)$", a, re.S)
                    if _ea:
                        _ev, _eap, _evl = _ea.group(1), _ea.group(2), _ea.group(3)
                        if _nref:     # `r` becomes an alias of `alvo`: whatever is assigned to r lands in alvo
                            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", _evl):
                                vars_linha[_evl] = None
                                merge_env(env_linha, _evl, SUBST)
                            vars_linha[_ev] = None
                            continue
                        if _eap == "+":
                            _eb = vars_linha.get(_ev)
                            _evl = None if (_eb is None or _eb.startswith(_FOR)) else _eb + _evl
                        if _evl is None or _desexp:
                            vars_linha[_ev] = None if _evl is None or SUBST in _evl or "$" in _evl else _evl
                            merge_env(env_linha, _ev, SUBST)
                        else:
                            merge_env(env_linha, _ev, _evl if _exp_x else _talvez(_ev, _evl))
                            vars_linha[_ev] = None if (SUBST in _evl or "$" in _evl) else _evl
                    elif _desexp and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a):
                        merge_env(env_linha, a, SUBST)   # absence cannot be proved out of order: opaque
                    elif _exp_x and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a) and a in vars_linha:
                        # `X=v; export X` / `read X; export X`: exports the value the line gave to X
                        _xv = vars_linha[a]
                        merge_env(env_linha, a, SUBST if (_xv is None or _xv.startswith(_FOR)) else _xv)
                k = len(t)
                break
            if nm in ("for", "select", "foreach") and k + 2 < len(t) and t[k + 2] == "in" \
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t[k + 1]):
                # `for f in *.md`: f takes the WORDS of the list (their glob stays visible to _glob_cru);
                # without this `for f in *.md; do sed -i .. "$f"; done && git push` was denied for unknown $f
                _fw = [w for w in t[k + 3:] if w not in ("do", ";")]
                _fdin = any(SUBST in w or "$" in w or _BT in w for w in _fw)
                # several words: `for X in x git; do $X push ..` runs `git push` on the 2nd turn -> keeps
                # ALL of them (the join by space made the head worth only the 1st, lv7 round 3)
                _fv = None if _fdin else (_fw[0] if len(_fw) == 1 else _FOR + _FOR.join(_fw) if _fw else "")
                vars_linha[t[k + 1]] = _fv
                _laco[t[k + 1]] = _fv
                return
            if nm in ("for", "select", "foreach") and k + 1 < len(t) and (k + 2 >= len(t) or t[k + 2] != "in") \
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t[k + 1]):
                vars_linha[t[k + 1]] = None     # `for X; do`: the positionals, which the gate does not track
                _laco[t[k + 1]] = None
                return
            if nm in KEYWORDS:
                k += 2 if (nm == "case" and k + 2 < len(t) and t[k + 2] == "in") else 1   # `case "$1" in`: the subject is not a command
                continue
            if nm in WRAPPERS:
                _wraps.append(nm)
                k += 1
                while k < len(t) and t[k].startswith("-") and t[k] != "--":
                    flag = t[k]
                    k += 1
                    if nm == "command" and re.fullmatch(r"-[A-Za-z]*[vV][A-Za-z]*", flag):
                        _lookup = True    # `command -v cd`: only prints the path, does not execute
                    # env -i/-u X/-C dir, sudo -D dir/-i, exec -c: the command does NOT run with the
                    # environment/dir that the line built (`export GIT_DIR=F/.git; env -u GIT_DIR git push`)
                    _mval = (t[k] if k < len(t) else "")
                    _cl = _cluster(nm, flag) or []
                    _ml = re.fullmatch(r"--(unset|chdir)(?:=(.*))?", flag, re.S)
                    if _ml:
                        _cl = [("u" if _ml.group(1) == "unset" else ("C" if nm == "env" else "D"),
                                _ml.group(2) if _ml.group(2) is not None else "")]
                    _cl = [(_l, _mval if _v == "" else _v) for _l, _v in _cl]
                    if nm == "env":
                        if flag in ("-", "--ignore-environment"):
                            _envmod["i"] = True
                        for _l, _v in _cl:
                            if _l == "i":
                                _envmod["i"] = True
                            elif _l == "u":
                                _envmod["u"].append(_v)
                            elif _l == "C":
                                _envmod["C"] = _v
                    elif nm == "sudo":
                        if flag == "--login":
                            _envmod["C"] = SUBST    # login shell: goes to the HOME of the target
                        for _l, _v in _cl:
                            if _l == "D":
                                _envmod["C"] = _v
                            elif _l == "i":
                                _envmod["C"] = SUBST
                    elif nm == "exec" and re.fullmatch(r"-[al]*c[acl]*", flag):
                        _envmod["i"] = True
                    _cod = _wrap_codigo(nm, flag)
                    if _cod is not None:
                        # env splits only the string of -S; the rest are already words -> shlex.quote, otherwise
                        # `env -S bash -c "git push origin master"` became `bash -c git push ...`
                        if _cod:                     # env -S glued to the value (-Sstring, -iSstring)
                            _codigo = _cod; _resto_wrap = " ".join(_rq(a) for a in t[k:])
                        elif k < len(t):
                            _codigo = t[k]; _resto_wrap = " ".join(_rq(a) for a in t[k + 1:])
                        else:
                            _codigo, _resto_wrap = "", ""
                        if _BS in _codigo:
                            deny("env -S com barra invertida: o env decodifica escapes da string (barra+_ vira "
                                 "espaco, barra+c corta o resto) que o gate nao reproduz; um git push ali "
                                 "escaparia. Rode o comando literal.")
                        _adota(principal("Bash", _codigo + ((" " + _resto_wrap) if _resto_wrap else ""),
                                         dir_atual, prof + 1, _herda(risco=_risco_de(seg))), False)
                        k = len(t)
                        break
                    if _wrap_consome(nm, flag) and k < len(t) and not t[k].startswith("-"):
                        k += 1
                if nm in ("timeout", "gtimeout") and k < len(t) and not t[k].startswith("-") and t[k] != "--":
                    k += 1        # `timeout <DURACAO> git push` — the duration is positional, not a flag
                while k < len(t) and re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", t[k]):
                    k += 1        # POSITIONAL value of a wrapper (taskset 0x1, chrt -f 10): it is not the command
                if k < len(t) and t[k] == "--":
                    k += 1
                continue
            break
        if _redir_escreve_git(t, dir_atual):
            push_mut = branch_mut = True      # `> .git/HEAD`, `exec 3>.git/HEAD`: see block 0 below
        if k >= len(t):
            # `X=v` without a command is a SHELL variable: it only reaches git if X was already exported (or
            # `set -a`). Nobody knows -> "maybe"; a later `export X` makes it certain.
            if _cita_git_fora_env(t, prefixo=True):
                # value with `.git` saved for later (`P=\x27tee .git/HEAD\x27; PAGER=$P bat ..`):
                # the gate does not know who reads the var -> same rule as the mention in a non-git command (block 0).
                # export/declare get here too: PAGER with a dynamic exported value counts the same
                push_mut = branch_mut = True
            for var, val in ambiente.items():
                merge_env(env_linha, var, _talvez(var, val))
            return
        # COMMAND prefix does not stay as a shell var (the $X in the args already expanded with the old value);
        # special builtin in POSIX sh persists -> unknown. A dynamic head can be one of them.
        _esp = nome(t[k]) in ESPECIAIS or SUBST in t[k] or "$" in t[k] or _BT in t[k]
        _pref["persiste"] = _esp
        for _vv, _ant in _vprev.items():
            if _esp:
                vars_linha[_vv] = None
            elif _ant is _AUSENTE:
                vars_linha.pop(_vv, None)
            else:
                vars_linha[_vv] = _ant

        def _so_cmd(var, val):
            if env_relevante(var) or var.startswith("GIT_CONFIG"):
                _pref["env"].setdefault(var, env_linha.get(var, _AUSENTE))
                env_linha[var] = val
        if _envmod["i"] or _envmod["dyn"] or any(w in ("sudo", "doas") for w in _wraps):
            # zeroed/rewritten environment (env -i, exec -c, sudo env_reset, `env $V=..`): what the line
            # exported may not arrive, and HOME/config change -> opaque only for this command
            for var in set(env_linha) | {"GIT_DIR", "GIT_WORK_TREE", "HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR"}:
                _so_cmd(var, SUBST)
        if _envmod["dyn"]:
            _so_cmd("GIT_CONFIG_PARAMETERS", SUBST)   # the dynamic name can be a carrier/config
        for var in _envmod["u"]:
            if var in os.environ:
                _so_cmd(var, SUBST)    # the hook git_out would still see the one of the process: opaque
            elif var in env_linha:
                _so_cmd(var, None); env_linha.pop(var, None)   # absent ONLY for the command: exact

        if _envmod["C"] is not None:
            _pref["dir"] = (dir_atual, dir_incerto)
            _ndc = resolver_dir(dir_atual, _envmod["C"], dir_incerto, _home())
            if _ndc is None:
                dir_incerto = True
            else:
                dir_atual, dir_incerto = _ndc, dir_incerto and not _envmod["C"].startswith("/")
        for var, val in ambiente.items():
            # prefix applies to the command; _seg restores the previous value afterwards. In a special builtin
            # (`GIT_DIR=F eval \x27git push\x27`) the shell may not even pass the var along: "maybe" already here
            _so_cmd(var, _talvez(var, val) if _esp else val)
        if _lookup:
            # `command -v X`/`-V`: only prints the path of X, does not run X nor the args. Without this the rest of the
            # word became a command: `for t in cmake git-lfs; do command -v $t; done` (tool inventory)
            # was read as `git-lfs` -> `git lfs` and denied (EC003). Substitution in the args
            # (`command -v "$(git push ..)"`) runs and is judged in its body, as in any command.
            return
        _head = t[k]
        if t[k + 1:] and _glob_pode(nome(_head), _NOMES_CABECA):
            # after the wrapper consumption: `env /usr/bin/g[i]t`, `nohup gi?`. Alone (case pattern, pipe
            # sink) it pushes nothing; the glob that lands on a shell is caught as a sink by _eh_shell_head
            deny("nome do comando com glob (*, ?, [...]) que pode virar git/gh/shell/interpretador: o shell troca "
                 "pelo arquivo que casar no disco (/usr/bin/g[i]t vira git, gi? vira o arquivo git do cwd) e o "
                 "gate nao sabe qual. Escreva o nome literal.")
        if ("$" in _head or SUBST in _head) and _cita_git_fora_env(t[:k], prefixo=True):
            # prefix check of block 0 BEFORE the head re-analyses below ($X, ${X}t,
            # $(command -v X)): they `return` and would skip it (lv7 T1 re-verify 2026-10-05, HIGH)
            push_mut = branch_mut = True
        if (re.fullmatch(r"\$(?:[0-9@*#?!$_-]|\{(?:[0-9@*#?!$-][^}]*|_)\})", _head)
                or re.match(r"\$\{?argv(?![A-Za-z0-9_])", _head)):
            # `set -- git push ..; "$@"`, `f() { "$@"; }; f git push ..`, `$_`, `$argv` (zsh): positional/special
            # parameter as COMMAND — the gate does not track set --/function argument
            deny("o comando e um parametro posicional/especial ($@, $1, $*, $_...), que o gate nao "
                 "acompanha (set --, argumento de funcao): pode ser git push. Escreva o comando literal.")
        # `${=s}`/`$=s`/`${~s}`/`${(z)s}`: zsh flags that split/expand the value and RUN it (lv7 T2 round 12)
        _mv = re.fullmatch(r"\$\{(?:\([^)]*\))?[=~^]*!?([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\}"
                           r"|\$[=~^]*([A-Za-z_][A-Za-z0-9_]*)", _head)
        if _mv:
            _nv = _mv.group(1) or _mv.group(2)
            _val = vars_linha.get(_nv)
            if _head.startswith("${!") and _val is not None:
                if _val.startswith(_FOR):
                    deny("o comando e ${!" + _nv + "}, indireto por uma variavel de `for` com varias "
                         "palavras: cada volta roda outro comando. Escreva o comando literal.")
                _nv = _val.strip()
                _val = vars_linha.get(_nv)
            if _val is not None:
                if "IFS" in vars_linha:
                    deny("IFS atribuido na mesma linha muda como o bash divide $" + _nv + " em palavras, e o "
                         "gate so reproduz o IFS padrao. Rode o comando literal.")
                # bash splits the VALUE into words (IFS) without re-reading quotes/;/&&, and the args are already words:
                # everything via shlex.quote. Without this `s=bash; $s -c "git push origin master"` became
                # `bash -c git push origin master` (body `git`) and passed, with the literal denied.
                for _vw in (_val[1:].split(_FOR) if _val.startswith(_FOR) else [_val]):
                    _adota(principal("Bash", " ".join(_rq(a) for a in _vw.split() + t[k + 1:]),
                                     dir_atual, prof + 1, _herda(risco=_risco_de(seg))), True)
                return
            if _nv in vars_linha:
                # the LINE gave X a value the gate does not see (read, $(...), $Y, array) and X runs as a
                # command: `read X <<< \x27git push origin master\x27; $X`. A var the line did not touch
                # ($EDITOR) stays as before
                deny("o comando e o valor de $" + _nv + ", que esta linha preencheu com algo que o gate "
                     "nao ve (read, $(...), outra variavel): pode ser git push. Escreva o comando literal.")
        if "$" in _head and SUBST not in _head and _BT not in _head:
            # head built with a line var (`X=gi; ${X}t push origin master`): resolves and analyzes
            _pec = re.split(r"(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)", _head)
            _res, _todas = [], len(_pec) > 1
            for _ix, _pc in enumerate(_pec):
                if _ix % 2 == 0:
                    _todas = _todas and "$" not in _pc
                    _res.append(_pc); continue
                _vn = _pc.strip("${}")
                if _vn not in vars_linha:
                    _todas = False; _res.append(_pc); continue
                if vars_linha[_vn] is None or vars_linha[_vn].startswith(_FOR):
                    deny("o comando e montado com $" + _vn + ", que esta linha preencheu com algo que o "
                         "gate nao ve (read, $(...), `for` de varias palavras): pode ser git push. "
                         "Escreva o comando literal.")
                _res.append(vars_linha[_vn])
            if _todas:
                if "IFS" in vars_linha:
                    deny("IFS atribuido na mesma linha muda como o bash divide o comando em palavras, e o "
                         "gate so reproduz o IFS padrao. Rode o comando literal.")
                # same word splitting as the $X head (above): `s=ba; ${s}sh -c "git push .."`
                _adota(principal("Bash", " ".join(_rq(a) for a in "".join(_res).split() + t[k + 1:]),
                                 dir_atual, prof + 1, _herda(risco=_risco_de(seg))), True)
                return
        if "$" in _head and not _mv and any(_n in vars_linha for _n in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", _head)):
            deny("o comando e uma expansao com modificador de uma variavel que esta linha preencheu "
                 "(${=s:-x}, ${=s%% x}, ${=${s}}, ${(P)v}): o gate nao resolve e pode ser git push. "
                 "Escreva o comando literal.")
        _hsub = _subscrito_opaco(_head)
        if "$" in _hsub and SUBST not in _hsub and _BT not in _hsub:
            # environment var in the head: the value belongs to the operator, but empty it disappears (`$X git p origin master`,
            # `g${X}it p`) and the literal default becomes the name (`${X:-git} p`). Judges these readings too
            for _lt in _leituras_env(_hsub, vars_linha):
                if _lt.split() or t[k + 1:]:
                    _alt(" ".join(_rq(a) for a in _lt.split() + t[k + 1:]))
        if SUBST in _head or "$" in _head:
            _neut = re.sub(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|" + re.escape(SUBST), " ", _head)
            _tem_push = any(nome(a) in ("push", "send-pack", "http-push") for a in t[k + 1:])
            _tem_prcreate = _tem_apipulls = _tem_repopush = _tem_alias = False
            _als_h = False        # False = not read yet; None = unreadable
            # the two readings: redirect as a word and as a redirect (`$G >x pr create`); and the
            # two positional parses, the gate one and the cobra one (`$G --title pr pr create`)
            for _args_gh in (t[k + 1:], sem_redir(t[k + 1:])):
                for _pos_gh in (_gh_posicionais(_args_gh), _gh_cobra_pos(_args_gh)):
                    _tem_prcreate = _tem_prcreate or _pos_gh[:2] in (["pr", "create"], ["pr", "new"]) or \
                        (_pos_gh[:1] == ["pr"] and len(_pos_gh) >= 2 and _gh_ambiguo(_pos_gh[1]))
                    if _pos_gh[:1] == ["api"] and len(_pos_gh) >= 2 and (
                            _gh_ep_pulls(_pos_gh[1]) or re.search(r"/pulls/?(?:$|\?)", _pos_gh[1])):
                        _mtd, _bdy = _gh_metodo_body(_args_gh)
                        _tem_apipulls = _tem_apipulls or (_mtd not in (None, "GET")) or (_mtd is None and _bdy)
                    _tem_repopush = _tem_repopush or (_gh_eh_repo_create(_pos_gh) and _gh_repo_push(_args_gh))
                    # `$G pc`: config.yml alias (pr create, repo create --push, shell) with gh
                    # hidden in the head. Literal match only: `$EDITOR $f` is not an alias. Unreadable config
                    # (outside the subset, fifo, GH_CONFIG_DIR=$X): any literal 1st word can be an
                    # alias name -> counts as an alias (before `or {}` = no alias, fail-open)
                    if _pos_gh and not _tem_alias:
                        if _als_h is False:
                            _dh = _gh_cfg_dirs(env_linha, dir_atual, dir_incerto)
                            _als_h = _gh_aliases(_dh) if _dh is not None else None
                        _tem_alias = (not _gh_ambiguo(_pos_gh[0])) if _als_h is None else \
                            any(not _c[3] for _c in _gh_alias_casa(_als_h, _pos_gh))
            _so_exp = not _neut.strip()   # the whole name came from expansion/substitution (nothing literal)
            # the OUTPUT of $( )/backtick becomes the command: `$(echo git push origin master)` has no push in the
            # args, the push is in the body. A head with substitution only passes if EVERY body of the segment only
            # builds a path and no arg (besides redirect) is an expansion the gate does not read. An element
            # of `a=( .. )` is not a head (the output is data): there only the body that says push/pr/api/repo counts.
            if _em_arr[0]:
                _sub_cab = SUBST in _head and any(
                    re.search(r"(?<![\w./-])(?:push|send-pack|http-push|pr|api|repo)(?![\w./-])", _sb)
                    for _sb in _subs)
            else:
                _sub_cab = SUBST in _head and (
                    not all(_SUB_CAMINHO.fullmatch(_sb) for _sb in _subs)
                    or any(re.search("[$" + _BT + "]", a) or SUBST in a for a in sem_redir(t[k + 1:])))
            # push/PR in the args denies even with a literal piece: `$(echo gi)t push origin master`
            if any(nome(w) in ("git", "gh") for w in _neut.split()) or _sub_cab or \
               (_tem_push or _tem_prcreate or _tem_apipulls or _tem_repopush or _tem_alias):
                deny("o nome do comando vem de substituicao/expansao ($()/${...}/$var/crase) e o gate nao "
                     "resolve o comando; com push nos args pode virar git push. Escreva o git literal.")
            if not _em_arr[0] and _head == SUBST and t[k + 1:]:
                # head that DISAPPEARS: empty output (`$(command -v X)` of an absent X, readlink of nothing) removes the
                # word and the 1st arg becomes the command, in bash and zsh. Reads this form too (lv7 T1
                # re-verify 2026-10-05, M1 residual a)
                _adota(principal("Bash", " ".join(_rq(a) for a in t[k + 1:]), dir_atual, prof + 1,
                                 _herda(risco=_risco_de(seg))), False)
            if not _em_arr[0] and SUBST in _head and any(_SUB_BUSCA.match(_sb) for _sb in _subs):
                # `$(command -v X)`/`$(which X)` is the path of X ITSELF: the command is X with the same
                # args. X shell/env/git would become `bash -c ..` without reading -> analyzes as if X were
                # written. More than one name, extra flag or literal piece in the head -> deny (lv7 T1
                # re-verify 2026-10-05, M1 residual).
                try:
                    _bw = shlex.split(_subs[0]) if len(_subs) == 1 else []
                except ValueError:
                    _bw = []
                _bn = _bw[2:] if _bw[:1] in (["command"], ["type"]) else _bw[1:]
                if _head != SUBST or len(_bn) != 1 or _bn[0].startswith("-"):
                    deny("o comando e a saida de command -v/which/type -p e o gate so le a forma com um "
                         "nome so, a substituicao inteira como cabeca. Escreva o comando literal.")
                _adota(principal("Bash", " ".join(_rq(a) for a in _bn + t[k + 1:]),
                                 dir_atual, prof + 1, _herda(risco=_risco_de(seg))), True)
                return
        cabeca, args = nome(t[k]), t[k + 1:]
        _cab_cru = t[k]      # the path as written: `./pr.py` is read by block 1b
        if "--arm" in args and any(nome(a) == "pr-gate.sh" for a in t[k:]):
            REARME.append(dir_atual)   # `bash .../pr-gate.sh --arm` or the script directly; the end decides
        _mgx = re.fullmatch(r"git-([a-z0-9][a-z0-9-]*)", cabeca)
        if _mgx:
            # `$(git --exec-path)/git-push origin master` is git push itself (git runs git-<sub>)
            cabeca, args = "git", [_mgx.group(1)] + args
        # wrapper the gate does not know (`ssh h git push`, `watch git push`, `script -q /dev/null gh pr
        # create`, `parallel ::: "git push"`, `node -e "execSync(...git push...)"`): the WRAPPERS list
        # does not close the class (lv7 T2 item 4). Excluded: the heads the gate really analyzes and the readers
        # and echo/printf, where git/gh is text (`rg "git push" docs/`).
        if cabeca not in CATCHALL_FORA and cabeca not in READ_VERBS and cabeca not in SHELLS \
                and _git_gh_embrulhado(args, env_linha, dir_atual, dir_incerto):
            deny("`" + cabeca + "` roda um git push / gh pr que o gate nao analisa (wrapper desconhecido): "
                 "o alvo do push ou o lv7 do PR escapariam. Rode o git/gh direto.")

        # --- 0. HEAD/config touched WITHOUT git in the same line: `printf ... > .git/HEAD && git push`.
        # The gate only reads the disk before the line runs; a write it sees in the text poisons the implicit
        # push like a checkout. Visible = redirect that can land in .git (before the
        # early-return, applies to every segment), path with a `.git` component in a non-git command, verb
        # that writes a file with a dynamic operand or glob, or cwd inside `.git`. Global config
        # (~/.gitconfig, ~/.config/git/config) counts the same. Interpreter/file code
        # (python x.py, source f) stays out of scope. `X=v` prefix/wrapper counts even in a reader:
        # `PAGER=\x27tee .git/HEAD\x27 bat --paging=always m` runs the pager (harness, 2026-10-05).
        if cabeca not in ("git", "cd", "pushd", "popd", "chdir"):
            if ((cabeca not in _LEITORES and any(_GITMETA.search(a) or _GITCFG.search(a) for a in t[k:]))
                    or _cita_git_fora_env(t[:k], prefixo=True)
                    or _GITMETA_DIR.search(dir_atual or "") or _GITCFG_DIR.search(dir_atual or "")
                    or (cabeca in WRITE_VERBS and (_dinamico_arriscado(seg)
                                                   or (cabeca != "rm" and _glob_cru(seg))))):
                push_mut = branch_mut = True

        # --- 0a. assignment without `X=`: read/printf -v/mapfile/getopts put in X a value the gate does
        # not see. `read -r GIT_DIR <<< M/.git; export GIT_DIR; git push` slipped through. ---
        if cabeca in ("read", "mapfile", "readarray", "getopts", "vared"):
            _rv = {"-d", "-i", "-n", "-N", "-p", "-t", "-u"} if cabeca == "read" else set()
            # redirect operand is not a var name: `mapfile -t a < <(git ls-files)` and
            # `read x <<< "$OUT"` fell into the dynamic name (lv7 T1 2026-10-05, M3). `<<<` + separate
            # operand comes out here; the rest (`<`, `<<<x` glued) sem_redir removes.
            _sa, _ix = [], 0
            while _ix < len(args):
                if args[_ix] == "<<<":
                    _ix += 2; continue
                _sa.append(args[_ix]); _ix += 1
            _sa, _ix = sem_redir(_sa), 0
            while _ix < len(_sa):
                a = _sa[_ix]; _ix += 1
                if a in _rv:
                    _ix += 1; continue            # flag value (prompt, timeout..), not a name
                _nv = a.split("?", 1)[0]          # zsh: read \x27var?prompt\x27
                if (cabeca in ("read", "vared", "mapfile", "readarray") and not a.startswith("-")
                        and (re.search("[$" + _BT + "]", _nv) or SUBST in _nv)):
                    _env_dinamico(True)           # `read $V <<< M/.git`: the name only the shell knows
                elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", _nv):
                    vars_linha[_nv] = None
                    merge_env(env_linha, _nv, SUBST)
            return
        if cabeca in ("printf", "print"):
            for ix, a in enumerate(args):
                _nv = args[ix + 1] if (a == "-v" and ix + 1 < len(args)) else (a[2:] if a.startswith("-v") else "")
                if re.search("[$" + _BT + "]", _nv) or SUBST in _nv:
                    _env_dinamico(True)
                elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", _nv):
                    vars_linha[_nv] = None
                    merge_env(env_linha, _nv, SUBST)
        if cabeca == "unset":
            # `export GIT_DIR=F/.git; unset GIT_DIR; git push` pushes the cwd: the var disappears. Absence
            # cannot be proved out of order (`false && unset ..`) -> opaque, like an unknown value
            _ufl = "".join(a[1:] for a in args if a.startswith("-"))
            if "f" in _ufl and "v" not in _ufl:
                return                            # `unset -f`: functions only
            for a in args:
                if a.startswith("-"):
                    continue
                if "m" in _ufl or re.search("[$*?" + _BT + "\\[]", a) or SUBST in a:
                    _env_dinamico(False)          # `unset $V`, zsh `unset -m GIT_*`
                elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a):
                    vars_linha[a] = None
                    merge_env(env_linha, a, SUBST)
            return
        if cabeca == "trap":
            # the body runs AFTER, at a point the gate does not fix (EXIT: at the end; DEBUG/ERR/RETURN/signal:
            # before any following command). Push from there: uncertain dir. If the body touches dir/env
            # and can run in the middle of the line, the rest of it is uncertain. The body can reassign a var
            # before each command (DEBUG): every $VAR of gh from then on is a risk (_MUTA_OCULTA).
            _MUTA_OCULTA.append(True)
            _ta = [a for a in sem_redir(args) if a != "--"]
            if len(_ta) >= 2 and not _ta[0].startswith("-") and _ta[0] not in ("", "-"):
                _tw = _ta[0].split()
                if _tw and (SUBST in _tw[0] or _BT in _tw[0] or "$(" in _tw[0]):
                    deny("o corpo do trap comeca com uma substituicao: o comando que ele vai rodar so "
                         "existe quando o shell a expande. Escreva o corpo literal.")
                if prof >= 3:
                    deny("trap aninhado demais para o gate analisar; rode o comando literal.")
                _adota(principal("Bash", _ta[0], dir_atual, prof + 1, _herda(dir_incerto=True)), False)
                if any(re.sub(r"^SIG", "", s.upper()) not in ("EXIT", "0") for s in _ta[1:]):
                    _stt = principal("Bash", _ta[0], dir_atual, prof + 1, _herda())
                    if (_stt["dir"], _stt["dir_incerto"], _stt["env_linha"]) != (dir_atual, dir_incerto, env_linha):
                        dir_incerto = True
                        for var, val in list(_stt["env_linha"].items()) + list(env_linha.items()):
                            env_linha[var] = _talvez(var, val)
            return

        # --- 0b. effective dir (D1): without this the branch guard reads the repo of the SESSION ---
        if cabeca in ("cd", "pushd", "popd", "chdir"):
            if cabeca == "popd" or any(w not in ("builtin", "command") for w in _wraps):
                # popd: stack the gate does not track. `env cd F`/`nice cd F`/`sudo cd F` run
                # /usr/bin/cd in a CHILD process: the shell does not move
                dir_incerto = True
                return
            _cda = sem_redir(args)    # `cd x >/dev/null 2>&1`: redirect is not an operand
            _alvo_abs = any(a.startswith(("/", "~")) for a in _cda if not a.startswith("-"))
            novo = aplicar_cd(dir_atual, _cda, dir_incerto, _home(), cdpath, cabeca == "pushd")
            if novo is None:
                dir_incerto = True
            else:
                dir_atual = novo
                if _alvo_abs:
                    dir_incerto = False   # absolute is certain; if the POSITION is not, the driver degrades
            return

        # --- 0c. eval / source: re-execute a string; untreated, a push there escapes (round 9) ---
        if cabeca == "eval":
            corpo = " ".join(sem_redir(args))
            if SUBST in mascara_subst(corpo) or "$" in corpo:
                deny("eval com argumento que o gate nao resolve (substituicao/variavel): pode virar "
                     "git push. Rode o comando literal, sem eval.")
            if prof >= 3:
                deny("eval aninhado demais para o gate analisar; rode o comando literal.")
            _adota(principal("Bash", corpo, dir_atual, prof + 1, _herda()), True)
            return
        if cabeca in ("source", "."):
            if any(("<(" in a) or (">(" in a) or ("=(" in a) or (SUBST in a) or ("<<" in a) or
                   (a == "/dev/stdin") or a.startswith("/dev/fd/") for a in args):
                deny("source/. de substituicao / here-string / /dev/stdin roda conteudo que o gate nao "
                     "ve; um git push ali escaparia. Rode o comando literal.")
            # `source .env; echo "$DB_URL"` loads the secret into the shell and echo prints it: the `continue`
            # skipped the read guard (lv7 T2 E4). Same rule as the reader: literal, glob or variable
            # tied to a secret.
            _src = [a for a in sem_redir(args) if not a.startswith("-")]
            if any(parece_sensivel(p) for a in _src for p in [a] + re.split(PEDACO_SEP, a)) or (
                    SENS["lig"] and any("$" in a for a in _src)):
                deny("source/. de .env*/chave carrega o secret no shell, onde um echo/env o imprime "
                     "(espelha o deny nativo de Read(.env*)). Deixe o app/script carregar o .env, ou peca "
                     "o valor ao user.")
            # the file runs in the current shell and can assign any var, IFS included (`n=1; . ./x.sh;
            # gh api repos/o/r/pulls $n` with n=-ftitle=x in x.sh): the gate does not read the file
            _vars_desconhecidas()
            return

        # shell as command: only the body of -c is visible; here-string/heredoc (embedded code) denies;
        # file/stdin (code in a file) stays out of scope, like source of a literal file.
        if cabeca in SHELLS or _eh_shell_head(t[k]):
            # head in SHELLS catches literal bash/sh; _eh_shell_head(t[k]) catches the shell coming from
            # param-expansion ($SHELL/${SHELL##*/}/${(f)SHELL}) AFTER wrappers/assignments already consumed
            # in this loop -> env $SHELL -c, command $SHELL -c, X=1 $SHELL -c (round 17 item 9/item 10/item 11).
            # redirect BEFORE the head counts the same as the one after: `<<<"git push origin master" bash`,
            # `<<EOF bash`, `0<<<.. env bash`, `< <(..) bash` (the prefix loop skipped the redirect and the
            # args had nothing)
            _rargs, _ip = [], 0
            while _ip < k:
                if isinstance(t[_ip], _Redir):
                    _rargs.append(t[_ip])
                    if t[_ip].puro and _ip + 1 < k:
                        _rargs.append(t[_ip + 1]); _ip += 1
                _ip += 1
            _rargs += args
            _rin_cod = any(SUBST in _rin or _rin == "/dev/stdin" or _rin.startswith("/dev/fd/")
                           for _rin in _stdin_redir_alvos(_rargs))
            _body, _chas = _corpo_c(args)
            if _chas:
                if (_rin_cod or any(isinstance(a, _Redir) and "<<" in a for a in _rargs)) and _shell_le_stdin(t[k:]):
                    # `bash -c bash <<<"git push origin master"`: the body inherits the stdin and a bare shell in it
                    # runs the here-string/heredoc/<(...) as a program
                    deny("shell -c cujo corpo roda um shell lendo o programa do stdin, alimentado por "
                         "here-string/heredoc/<(...): o codigo embutido pode conter git push. Rode o comando literal.")
                if SUBST in mascara_subst(_body):
                    deny("shell -c com corpo que vem de substituicao de comando ($()/crase): o gate "
                         "nao resolve a saida, pode virar git push. Rode o comando literal.")
                if not _body:
                    deny("shell -c sem corpo literal: o programa vem de outra fonte (xargs/stdin) que "
                         "o gate nao ve; um git push ali escaparia. Rode o comando literal.")
                if prof >= 3:
                    deny("shell -c aninhado demais para o gate analisar; rode o comando literal.")
                if _body:
                    _adota(principal("Bash", _body, dir_atual, prof + 1, _herda()), False)
                return
            if any("<<" in a for a in _rargs):
                deny("shell alimentado por here-string/heredoc (<<<, <<EOF): o codigo embutido pode "
                     "conter git push. Rode o comando literal.")
            if any("=(" in a for a in _rargs):
                deny("shell recebendo zsh =(...) roda um arquivo temporario com a saida de um comando "
                     "que o gate nao ve; um git push ali escaparia. Rode o comando literal.")
            _rest = sem_redir(args)
            if any(re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", a) for a in _rest if not re.search(r"c", a)):
                deny("shell -s le o programa do stdin; um git push ali escaparia. Rode o comando literal.")
            if _rin_cod:
                deny("shell lendo o programa via redirecionamento de <(...) / /dev/stdin roda codigo "
                     "que o gate nao ve; um git push ali escaparia. Rode o comando literal.")
            _ops = [a for a in _rest if not a.startswith("-")]
            if _ops and (SUBST in _ops[0] or _ops[0] == "/dev/stdin" or _ops[0].startswith("/dev/fd/")):
                deny("shell cujo programa vem de process substitution / /dev/stdin roda codigo que o "
                     "gate nao ve; um git push ali escaparia. Rode o comando literal.")
            return

        # find -exec/-execdir/-ok/-okdir CMD ... ; | +  runs CMD through find (carrier)
        if cabeca == "find":
            _ii = 0
            while _ii < len(args):
                if args[_ii] in ("-exec", "-execdir", "-ok", "-okdir"):
                    _jj = _ii + 1
                    _ct = []
                    while _jj < len(args) and args[_jj] not in (";", "+"):
                        _ct.append(args[_jj]); _jj += 1
                    if _ct:
                        if prof < 3:
                            # -execdir/-okdir run in the dir of EACH file found: only find knows which
                            _dirx = args[_ii] in ("-execdir", "-okdir")
                            _adota(principal("Bash", " ".join(_rq(a) for a in _ct), dir_atual, prof + 1,
                                             _herda(dir_incerto=dir_incerto or _dirx, risco=_risco_de(seg))),
                                   False)
                        else:
                            deny("find -exec aninhado fundo demais para o gate analisar; "
                                 "rode o comando literal.")
                    _ii = _jj + 1
                else:
                    _ii += 1
            return

        # xargs runs a command APPENDING stdin args the gate does not see: xargs+git -> undetermined target
        if cabeca == "xargs":
            # -J/-R/-S: replstr/replsize of BSD xargs (macOS); cluster (`-0n 1`) like getopt
            _xi, _xrep = 0, False
            while _xi < len(args) and args[_xi].startswith("-") and args[_xi] != "--":
                _fl = args[_xi]; _xi += 1
                # replstr (-I/-J/-R BSD, -i/--replace GNU): stdin swaps text INSIDE the args
                _xrep = _xrep or bool(re.match(r"-[^-]*[IJRi]", _fl)) or _fl.startswith("--replace")
                if _wrap_consome("xargs", _fl) and _xi < len(args) and not args[_xi].startswith("-"):
                    _xi += 1
            if _xi < len(args) and args[_xi] == "--":
                _xi += 1
            _xcmd = args[_xi:]
            # the pattern of the reader itself (`xargs grep -l ".env"`) is not the name that stdin delivers
            _outros = list(SENS["toks"])
            if _xcmd and nome(_xcmd[0]) in PATTERN_FIRST:
                for _pd in sem_flags(_xcmd[1:])[:1]:
                    if _pd in _outros:
                        _outros.remove(_pd)
            # wrapped reader (`xargs lean-ctx -c cat`, `xargs rtk read`, `xargs env cat`, `xargs bash -c
            # \x27cat "$@"\x27`) counts as a reader (rounds 4 and 5)
            _xcabs = ([nome(_xcmd[0])] + _cabecas_xargs(_xcmd)) if _xcmd else []
            if _xcmd and SENS["lit"] and (_outros or not SENS["toks"]) and any(
                    x in READ_VERBS or x in EXFIL or x in INTERPRETERS for x in _xcabs):
                deny("xargs + " + nome(_xcmd[0]) + " numa linha que cita .env*/chave: o stdin entrega o nome do "
                     "secret ao leitor por fora do guard (P1-09). Use o .env.example, ou peca o valor ao user.")
            if _xcmd and nome(_xcmd[0]) in WRAPPERS and any(nome(x) in ("git", "gh") for x in _xcmd[1:]):
                deny("xargs + " + nome(_xcmd[0]) + " + git/gh: o stdin anexa argumentos que o gate nao ve "
                     "(refspec, --push, --source) depois do wrapper. Rode o comando explicito.")
            if _xcmd and nome(_xcmd[0]) in ("git", "gh"):
                _gval = GIT_OPT_VAL
                _k, _sub = 1, None
                while _k < len(_xcmd):
                    _t = _xcmd[_k]
                    if _t in _gval:
                        _k += 2; continue
                    if _t.startswith("-"):
                        _k += 1; continue
                    _sub = _t; break
                if nome(_xcmd[0]) == "gh":
                    _sub = (_gh_posicionais(sem_redir(_xcmd[1:])) or [None])[0]   # gh flags (-R o/r), not git ones
                if nome(_xcmd[0]) == "git":
                    if _sub is None or _sub in ("push", "send-pack", "http-push"):
                        deny("xargs anexa argumentos do stdin que o gate nao ve; sem subcomando o stdin "
                             "vira o verbo, e num push o stdin vira o refspec (master). Rode o git explicito.")
                    if _sub not in ("add", "rm", "mv", "status", "log", "diff", "show", "blame", "ls-files",
                                    "cat-file", "grep", "restore", "rev-parse", "hash-object", "check-ignore",
                                    "check-attr", "show-ref", "rev-list", "name-rev", "describe", "annotate"):
                        # `echo master | xargs git checkout`: stdin becomes the target branch/config
                        push_mut = branch_mut = True
                elif _sub is None or _sub == "pr":
                    deny("xargs + gh pr: o stdin pode completar um pr create fora do gate. Rode o gh explicito.")
                elif _sub == "repo" and (len(_gh_posicionais(_xcmd[1:])) < 2
                                         or _gh_eh_repo_create(_gh_posicionais(_xcmd[1:]))):
                    deny("xargs + gh repo create: o stdin pode anexar --push/--source e empurrar um branch "
                         "que o gate nao ve. Rode o gh explicito.")
                elif _sub == "api" and _gh_api_xargs(sem_redir(_xcmd[1:]), _xrep):
                    deny("xargs + gh api: o stdin completa endpoint/-X/-f que o gate nao ve (.../pulls, graphql "
                         "com createPullRequest, ou escrita com replstr). Rode o gh explicito.")
                elif _gh_canon(_sub) in ("alias", "extension") or _gh_canon(_sub) not in GH_TOP:
                    deny("xargs + gh " + _sub + ": alias/extensao com args do stdin que o gate nao ve (expansao "
                         "de alias, extensao = codigo arbitrario). Rode o gh explicito.")
            if _xcmd:
                if prof < 3:
                    _adota(principal("Bash", " ".join(_rq(a) for a in _xcmd), dir_atual, prof + 1,
                                     _herda(xargs=True, risco=_risco_de(seg))), False)
                else:
                    deny("xargs aninhado fundo demais para o gate analisar; rode o comando literal.")
            return

        # executors that run the REST of the args as a command: `npx git push`, `xcrun git push`,
        # `script -q /dev/null git push`, `pnpm exec git push`, `flock f git push`, `watch git push`
        # (this one joins everything into an `sh -c`). -c <string> (npx/npm exec/script/flock) is shell code.
        if cabeca in RUNNERS or (cabeca in ("npm", "pnpm", "yarn", "bun")
                                 and [a for a in args if not a.startswith("-")][:1] in (["exec"], ["dlx"], ["x"])):
            if prof >= 3:
                deny(cabeca + " aninhado demais para o gate analisar; rode o comando literal.")
            _hr = _herda()
            if cabeca in ENV_RUNNERS:
                _er = dict(env_linha)
                for var in ("GIT_DIR", "GIT_WORK_TREE", "HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR",
                            "GIT_CONFIG_PARAMETERS"):
                    _er[var] = SUBST
                _hr = _herda(env_linha=_er)
            for _ix, a in enumerate(args):
                if a in ("-c", "--call", "--command", "--run") and _ix + 1 < len(args):
                    _adota(principal("Bash", args[_ix + 1], dir_atual, prof + 1, _hr), False)
                _mc = _RUNNER_C_COLADO.match(a)
                if _mc:
                    _adota(principal("Bash", _mc.group(1) if _mc.group(1) is not None else _mc.group(2),
                                     dir_atual, prof + 1, _hr), False)
            if cabeca == "watch":
                _wi = 0
                while _wi < len(args) and args[_wi].startswith("-"):
                    _wi += 2 if args[_wi] in ("-n", "--interval", "-q", "--equexit") else 1
                _corpo_r = " ".join(sem_redir(args[_wi:]))
            else:
                _i0 = next((_ix for _ix, a in enumerate(args)
                            if nome(a) in ("git", "gh") or nome(a) in SHELLS
                            or (nome(a) in WRAPPERS and nome(a) != "exec")    # `direnv exec .`: subcommand
                            or _eh_shell_head(a) or re.fullmatch(r"git-[a-z0-9-]+", nome(a))), None)
                if "--" in args and args.index("--") + 1 != _i0:
                    # `mise exec -- cat .env`, `mise x node@20 -- ..`: the `--` marks the command, found or not a
                    # git/gh/shell head after it (`mise exec -- cat .env gh`; lv7 T2 rounds 8 and 9). mise left
                    # RUNNER_SUBS in the merge to keep the opaque environment of ENV_RUNNERS
                    _adota(principal("Bash", " ".join(_rq(a) for a in args[args.index("--") + 1:]),
                                     dir_atual, prof + 1, _hr), False)
                _corpo_r = " ".join(_rq(a) for a in args[_i0:]) if _i0 is not None else ""
            if _corpo_r:
                _adota(principal("Bash", _corpo_r, dir_atual, prof + 1, _hr), False)
            return

        # --- 1. PR gate via Bash ---
        if cabeca == "gh":
            _pos = _gh_posicionais(args)   # real positionals (value of -R/-X/-H/-f/... does not count)
            # `gh >x pr create`, `gh pr 2>x create`: the shell removes the redirect, shlex leaves it as a
            # word and `pr create` did not match. Without the quotes the gate does not know if `-R \x27>x\x27` is a value or a
            # redirect: both readings must give the same subcommand (lv7 T2 round 8)
            _pos_r = _gh_posicionais(sem_redir(args))
            if _pos_r[:2] != _pos[:2] and any(
                    q[:1] in (["pr"], ["api"], ["alias"], ["repo"]) or (q and _gh_ambiguo(q[0]))
                    for q in (_pos, _pos_r)):
                deny("Redirecionamento entre o `gh` e o subcomando (`gh >x pr create`, `gh pr 2>x create`): "
                     "o gate nao le o subcomando como o shell. Ponha o redirecionamento no fim do comando.")
            if _pos[:2] in (["alias", "set"], ["alias", "import"]):
                deny("gh alias set/import cria um atalho que o gate nao resolve depois (`gh alias set mk "
                     "\x27pr create\x27 && gh mk`). Crie o alias fora do fluxo do agente.")
            # PR from a dir that only the shell resolves, or with GIT_DIR/GIT_WORK_TREE in the line (gh reads the repo
            # from there, the sentinel is checked here): the gate does not prove it is the reviewed work
            _pr_inc = dir_incerto or any(v in ("GIT_DIR", "GIT_WORK_TREE") for v in env_linha)
            _args_r = sem_redir(args)
            _p0 = _gh_canon(_pos_r[0]) if _pos_r else ""
            _risco = _risco_de(seg)
            # cobra finds the command by skipping the token after ANY flag (`gh --title pr pr create` =
            # pr create; `gh -d repo repo create`). A different path from what the gate read = every guard below
            # would look at the wrong command
            _cp = _gh_cobra_pos(_args_r)
            _cg = _gh_canon(_cp[0]) if _cp else ""
            if _cp[:1] != _pos_r[:1] or (_cg in GH_SUB and _cp[1:2] != _pos_r[1:2]) or \
               (len(_cp) > 1 and (_cg + " " + _cp[1]) in GH_SUB and _cp[2:3] != _pos_r[2:3]):
                deny("gh com flag antes do subcomando: o gh pula o token depois de qualquer flag ali (`gh "
                     "--title pr pr create` roda pr create) e o gate leria outro comando (" + " ".join(_cp[:3]) +
                     " vs " + " ".join(_pos_r[:3]) + "). Ponha as flags depois do subcomando.")
            if _p0 == "extension" and _pos_r[1:2] == ["exec"]:
                deny("gh extension exec roda uma extensao (`gh-<nome>`: codigo arbitrario, pode dar git push "
                     "ou abrir PR) que o gate nao analisa.")
            _vivas = _sh_vivas(seg)
            _hv = herdado.get("vivas") or ((), False)
            _vivas = (_vivas[0] | set(_hv[0]), _vivas[1] or bool(_hv[1]))
            # gh alias (config.yml): `gh pc` -> pr create, nested `gh pr pc`, shell `gh pm` -> git
            # push origin HEAD:main. Resolves from disk, like git aliases, and analyzes the EXPANSION besides the
            # original command (fail-closed union). Top leaf (api, status...) has no alias below nor
            # above. 1st word that only the shell resolves stays with the repo create block.
            if _pos_r and _p0 not in GH_TOP_FOLHA and not _gh_ambiguo(_pos_r[0]):
                _dirs = _gh_cfg_dirs(env_linha, dir_atual, dir_incerto)
                _als = _gh_aliases(_dirs) if _dirs is not None else None
                if _als is None:
                    deny("gh: nao deu pra ler os aliases do gh (config.yml ilegivel, fifo, maior que 1 MiB ou fora "
                         "do subconjunto YAML que o gate le, ou GH_CONFIG_DIR/XDG_CONFIG_HOME/HOME que so o shell "
                         "resolve) e um alias pode reescrever `gh " + " ".join(_pos_r[:2]) + "`. Fail-closed: "
                         "corrija o config.yml.")
                # xargs: stdin completes the name of a longer alias (`echo mine | xargs gh issue`)
                _casou = _gh_alias_casa(_als, _pos_r, bool(herdado.get("xargs")))
                # the gate read config.yml NOW; gh reads it when it runs. A command before/along in the same line
                # can rewrite the alias in between (`printf ... > config.yml && gh co`), or create one that
                # the gate did not see (`gh pr mk`): alias and unknown subcommand only with gh alone in front.
                _iso = _gh_isolado(seg)
                if _casou and not _iso:
                    deny("gh " + " ".join(_pos_r[:_casou[0][1]]) + " e alias do config.yml numa linha com comando "
                         "antes/junto (ou substituicao, pipe, bash -c): a linha pode reescrever o alias antes de "
                         "o gh ler. Rode o alias sozinho ou use o comando nativo do gh.")
                if not _casou and not _iso:
                    for _lv in (1, 2):
                        _gk = " ".join([_p0] + _pos_r[1:_lv])
                        if _gk in GH_SUB and len(_pos_r) > _lv and _pos_r[_lv] not in GH_SUB[_gk]:
                            deny("gh " + " ".join(_pos_r[:_lv + 1]) + ": subcomando que o gh nao tem (ou que so o "
                                 "shell resolve) so roda se for alias, e a linha pode grava-lo no config.yml antes "
                                 "de o gh ler. Rode o gh sozinho, com o subcomando nativo literal.")
                for _nm, _nw, _exps, _cur in _casou:
                    if _cur or herdado.get("xargs"):
                        deny("gh " + " ".join(_pos_r[:_nw]) + ": pode ser o alias \x27" + _nm + "\x27 com args que so "
                             "o shell/stdin resolve (expansao, xargs), e o gate nao reconstroi a expansao. Use o "
                             "comando literal.")
                    _vistos = tuple(herdado.get("gh_alias") or ())
                    if _nm in _vistos or prof >= 6:
                        deny("cadeia de alias do gh circular/longa demais para o gate analisar (" + _nm + ").")
                    _tira = set(_gh_pos_idx(_args_r)[:_nw])
                    _resto = [a for _ix, a in enumerate(_args_r) if _ix not in _tira]
                    for _e in _exps:
                        # the recursion inherits: alias already seen (cycle), word splitting risk, that the outer gh
                        # is isolated, and the live $VARs from outside (the re-quoted expansion would hide them). Only the
                        # mutations come back: `gh co 1 && git push` (the checkout changes the push target)
                        _her = _herda(gh_alias=_vistos + (_nm,), risco=_risco, gh_iso=True,
                                      vivas=(tuple(_vivas[0]), _vivas[1]))
                        if _e.startswith("!"):     # shell alias: gh runs `sh -c <corpo> -- args`
                            _adota(principal("Bash", _gh_expande_shell(_e[1:], _resto), dir_atual, prof + 1,
                                             _her), False)
                            continue
                        _tk = _gh_expande(_e, _resto)
                        if _tk is None:
                            deny("expansao do alias do gh \x27" + _nm + "\x27 nao tokeniza; o gate nao sabe o que roda.")
                        if _tk:
                            _adota(principal("Bash", " ".join(_rq(x) for x in ["gh"] + _tk), dir_atual, prof + 1,
                                             _her), False)
                if _p0 not in GH_TOP and not any(_c[1] == 1 for _c in _casou):
                    deny("gh " + _pos_r[0] + ": nao e comando do gh nem alias do config.yml -> extensao (`gh-" +
                         _pos_r[0] + "`, codigo arbitrario que pode dar git push ou abrir PR) ou alias que o gate "
                         "nao achou. Fail-closed.")
            if _pos[:2] in (["pr", "create"], ["pr", "new"]) or \
               (_pos[:1] == ["pr"] and len(_pos) >= 2 and _gh_ambiguo(_pos[1])):
                # `gh pr create`, `gh pr new`, flags before (`-R o/r`), and a subcommand that only the shell resolves
                # (`gh pr $X`, `gh pr [c]reate`, `gh pr cr*`, `gh pr "$(echo create)"`): can be create
                pr_gate(dir_atual, _pr_inc)
            if _pos[:1] == ["api"]:
                # method/fields by the pflag parse (cluster `-if title=x`, `-iXPOST`), faithful and loose (union),
                # plus the old reading. Without a method, field/--input = POST. Unquoted arg that only the shell
                # resolves (word splitting) = unknown method.
                _pa = [_gh_pflag(_args_r, _GH_API_CURTA, _GH_API_LONGA, _f) for _f in (True, False)]
                _mts = [m.upper() for _pp, _vv in _pa for m in _vv.get("method", [])]
                _cps = any(_vv.get("raw-field") or _vv.get("field") or _vv.get("input") for _pp, _vv in _pa)
                _metodo, _body = _gh_metodo_body(args)
                _escrita = (_risco or any(m != "GET" for m in _mts) or (not _mts and _cps)
                            or _metodo not in (None, "GET") or (_metodo is None and _body))
                _vl = {_k: _v for _k, _v in vars_linha.items() if _v is not None and not _v.startswith(_FOR)}
                # in the endpoint only a value that the shell neither splits nor expands counts: with space/glob (`for n in *`
                # is the file NAME, not `*`) or IFS from the line, `pulls$N` would become another path + flags; empty
                # disappears (`gh api $N repos/o/r/pulls`) and `-..` is a flag (`gh api $N ..` with N=-XPOST)
                _vl_ep = {} if "IFS" in vars_linha else {
                    _k: _v for _k, _v in _vl.items()
                    if _v and not _v.startswith("-") and not re.search(r"[\s*?\[]", _v)}
                _gq = _pr = False
                _eps = [_pos[1] if len(_pos) >= 2 else "", _pa[0][0][1] if len(_pa[0][0]) >= 2 else ""]
                for _ep in sorted(set(_eps)):
                    if not _ep:
                        continue
                    _epr = _gh_q_resolve(_ep, None, _vl_ep)
                    if _epr is None or _GH_EXP_RE.search(_epr):
                        if _escrita:
                            deny("gh api de escrita com endpoint que so o shell resolve (\x27" + _ep + "\x27): "
                                 "pode virar .../pulls ou graphql (createPullRequest). Use endpoint literal, ou "
                                 "entre aspas duplas com o $VAR no meio (\"repos/o/r/pulls/$N\"): $VAR/glob sem "
                                 "aspas conta como escrita (word splitting), mesmo num GET.")
                        continue
                    # .../pulls normalized (`pulls#x`, `pu%6Clls`, `x/../pulls`) and graphql by any name
                    _gq = _gq or _gh_ep_graphql(_epr)
                    _pr = _pr or (_escrita and _gh_ep_pulls(_epr))
                if any("createPullRequest" in a for a in args) or \
                   ("graphql" in _pos and ("createPullRequest" in cmd or "createPullRequest" in LINHA_TOPO)):
                    _pr = True        # gh api graphql ...createPullRequest... (including via heredoc/@-)
                if _gq:
                    if _risco:
                        deny("gh api graphql com argumento sem aspas que so o shell resolve: o word splitting pode "
                             "injetar -f query=/--input com createPullRequest. Use argumentos literais ou entre aspas.")
                    # the query outside the line: -F query=@arq, --input arq, `@-`/`--input -` (heredoc, <<<, < arq).
                    # File is only read with gh alone in the line (the line may have written it before)
                    if _gh_isolado(seg):
                        def _ler(f):
                            return _gh_ler_arq(f, dir_atual, dir_incerto)
                    else:
                        def _ler(f):
                            return None
                    _txt = _gh_graphql_texto(_args_r, _ler, _gh_stdin(args, cmd, _vl, _ler), _vivas, _vl)
                    if _txt is None:
                        deny("gh api graphql com query que o gate nao ve (stdin de pipe, /dev/stdin, fifo, arquivo "
                             "ilegivel/grande, arquivo lido numa linha com outro comando antes/junto, ou $VAR/$() "
                             "que so o shell resolve): pode ser createPullRequest. Use -F query=@arquivo sozinho "
                             "na linha, heredoc com delimitador entre aspas, ou query literal.")
                    _pr = _pr or "createPullRequest" in _txt
                if _pr:
                    pr_gate(dir_atual, _pr_inc)   # POST on .../pulls, or createPullRequest; GET lists
            if _pos[:2] == ["pr", "checkout"]:
                branch_mut = True     # switches the local branch: changes the implicit target of the next push
            # `gh repo create --push` creates the remote AND pushes the HEAD of --source (`git push
            # --set-upstream <r> HEAD`; `--mirror` if the source is bare) through a git that never goes through the
            # `cabeca == "git"` below. ALWAYS denies, on any branch: the target depends on state
            # (HEAD, cd, env, pflag) that the gate only approximates — each review round found another way
            # for the real branch to be master. `git push -u origin <tipo>/<x>` has the target in the text.
            if _gh_eh_repo_create(_pos):
                _amb = next((a for a in args if _gh_ambiguo(a)), None)
                if _amb is not None:
                    deny("gh repo create com argumento que so o shell resolve (" + _amb + "): pode virar "
                         "--push e o gate so ve o texto. Use argumentos literais.")
                if _gh_repo_push(args):
                    deny("gh repo create --push bloqueado: o gh empurra o HEAD do --source (ou faz mirror, "
                         "se bare) e o gate nao prova que nao e main/master. Crie sem --push e empurre o "
                         "branch pelo nome: git push -u origin <tipo>/<x>. Push inicial de main/master e do "
                         "operador, fora do agente (git-workflow.md: toda mudanca via PR).")

        # --- 1b. PR by REST/GraphQL outside gh (see _PULLS_COLECAO) ---
        # HTTP client: the URL must be in the args and the method cannot be a proved GET/HEAD; the GraphQL
        # mutation can come by heredoc/pipe (`-d @-`), so it counts on the line and the endpoint on the segment.
        # Interpreter: the method is not provable (urlopen(url, data) does not write POST), a
        # creation endpoint is enough, with any method. Scope = the segment; the whole line only when the program
        # comes from stdin (heredoc/pipe/`-`). Whole line always made `curl <GET> | python3 -m
        # json.tool` and `python3 x.py && curl <GET>` pass through the gate and spend the one-shot
        # sentinel (lv7 T1 M1, T2 item 2).
        _cria, _arq = False, None
        if cabeca in HTTP_CLIENTES:
            _cria = ((any(_PULLS_HTTP.search(a) for a in args) and _http_escreve(cabeca, args))
                     or ("graphql" in seg and _PR_GRAPHQL.search(cmd) is not None))
        elif cabeca in INTERPRETERS:
            _ops = [a for a in sem_redir(args) if a == "-" or not a.startswith("-")]
            # `python3 --version`/`node -v` without an operand does not read a program from stdin
            _info = not _ops and "<<" not in seg and any(
                a in ("--version", "--help", "-h", "-V" if _familia(cabeca) == "python3" else "-v") for a in args)
            _esc = cmd if (not _ops or _ops[0] == "-" or "<<" in seg) and not _info else seg
            _cria = (_PULLS_COLECAO.search(_esc) is not None or _PR_SDK.search(_esc) is not None
                     or ("graphql" in _esc and _PR_GRAPHQL.search(_esc) is not None))
            # gh run by the program in the line: same scope as REST (_esc). The whole line always made
            # `python3 --version && python3 - <<PY ..create.. PY` count 2 PRs and the `gh pr create` quoted in a
            # `git commit -m` of another segment burn the sentinel (lv7 T1 item 1)
            _cria = _cria or _pr_no_programa(_esc)
            _arq = _script_interp(cabeca, args)
            if _arq is None and not _info and (not _ops or _ops[0] == "-"):
                _arq = next(iter(_redir_entrada(seg)), None)     # `python3 < pr.py`, `python3 - < pr.py`
        elif (cabeca not in SHELLS and cabeca not in ("git", "gh") and not _EXT_SHELL.search(cabeca)
              and ("/" in _cab_cru or _EXT_SCRIPT.search(cabeca))):
            _arq = _cab_cru                                      # `./pr.py`, `uv run pr.py`
        if _arq is not None and not _cria:
            # the program on disk, by the file; the one written in this line (`cat > pr.py <<PY`) does not exist yet
            # for the hook and goes by its text. A head without an interpreter extension only with a shebang that is not a
            # shell one: binary and shell script are left out
            _txt = _le_script(dir_atual, _arq, dir_incerto or BASE_INCERTA, _home())
            if (_txt is not None and cabeca not in INTERPRETERS and not _EXT_SCRIPT.search(cabeca)
                    and (not _txt.startswith("#!") or _shebang_shell(_txt))):
                _txt = None
            _cria = _pr_no_programa(_txt) or (_escrito_na_linha(_arq, cmd) and _pr_no_programa(cmd))
        if _cria:
            pr_gate(dir_atual, dir_incerto or any(v in ("GIT_DIR", "GIT_WORK_TREE") for v in env_linha))

        # --- 2. Branch guard: git (subcommand allowlist) ---
        if cabeca == "git":
            ctx = {"c": list(herdado.get("c") or []), "env": {}}
            for var, val in env_linha.items():
                ctx["env"][var] = val
            git_config_env = any(v.startswith("GIT_CONFIG") for v in env_linha) \
                or any(v.startswith("GIT_CONFIG") for v in ambiente)
            cfg_env_flag = False
            # git_base_inc: dir_git is still the UNCERTAIN dir_atual -> `-C .`/relative GIT_DIR inherit the
            # uncertainty (`cd $X; git -C . push` resolved `.` in the old dir and let it through)
            dir_git, j, git_incerto, git_base_inc = dir_atual, 0, False, dir_incerto
            arvore = (ambiente.get("GIT_WORK_TREE") or ambiente.get("GIT_DIR")
                      or env_linha.get("GIT_WORK_TREE") or env_linha.get("GIT_DIR") or "")
            arvore_til = True
            while j < len(args):
                a = args[j]
                if a == "-C":
                    if j + 1 < len(args):
                        _nd = resolver_dir(dir_git, args[j + 1], git_base_inc, _home())
                        if _nd is None:
                            git_incerto = True   # -C to a nonexistent dir: HEAD would resolve in the wrong repo
                        else:
                            dir_git, git_base_inc = _nd, False
                    j += 2
                    continue
                if a == "-c":
                    if j + 1 < len(args):
                        ctx["c"] += ["-c", args[j + 1]]
                    j += 2
                    continue
                if a in ("--git-dir", "--work-tree") or a.startswith(("--git-dir=", "--work-tree=")):
                    val = a.split("=", 1)[1] if "=" in a else (args[j + 1] if j + 1 < len(args) else "")
                    if a.startswith("--work-tree") or not arvore:
                        arvore, arvore_til = val, "=" not in a
                    j += 1 if "=" in a else 2
                    continue
                if a.startswith("--exec-path="):
                    deny("git --exec-path=<dir> troca os executaveis do git (git-push incluso) por outros "
                         "que o gate nao analisa. Rode sem ele.")
                if a == "--config-env" or a.startswith("--config-env="):
                    cfg_env_flag = True   # reads config from an env var that the gate does not reproduce faithfully
                    j += 2 if (a == "--config-env" and j + 1 < len(args)) else 1
                    continue
                if a in VALUED_GLOBAL:
                    if j + 1 < len(args) and not args[j + 1].startswith("-"):
                        j += 2
                    else:
                        j += 1
                    continue
                if a.startswith("-"):
                    j += 1
                    continue
                break
            if arvore:
                novo = resolver_dir(dir_git, arvore, git_base_inc, _home(), arvore_til)
                if novo is None:
                    git_incerto = True
                else:
                    dir_git, git_base_inc = novo, False
            git_config_env = git_config_env or cfg_env_flag
            # command carrier injected by -c/env IN THIS git: applies to ANY verb (not only push),
            # because the external command runs during the otherwise-safe verb itself and carries a push with it.
            carrier_env = ""
            for _v in (set(env_linha) | set(ambiente)):
                if _v in CARRIER_ENV and not val_booleano(ambiente.get(_v, env_linha.get(_v, ""))):
                    carrier_env = _v
                    break
            carrier_cfg = ""
            for _e in ctx["c"]:
                if _e == "-c":
                    continue
                _k, _sep, _val = _e.partition("=")
                _k = _k.strip().lower()
                if is_carrier_key(_k) and not val_booleano(_val):
                    carrier_cfg = _k
                    break
            if git_config_env or carrier_env or carrier_cfg:
                _q = carrier_cfg or carrier_env or "GIT_CONFIG_*/--config-env"
                deny("git com carrier de comando (" + _q + "): o git roda um comando externo "
                     "(editor/pager/diff/ssh/hook, ou config vinda de env) que o gate nao analisa; um "
                     "`git push` disparado ali escaparia. Rode sem esse -c/variavel, ou separe os passos.")
            sub = args[j] if j < len(args) else ""
            resto = sem_redir(args[j + 1:])

            # resolves the alias chain (from disk) down to a real git verb
            visto = set()
            while sub and sub not in ("push", "send-pack", "http-push"):
                corpo = alias_de(dir_git, sub, ctx)
                if not corpo:
                    break
                if corpo.startswith("!"):
                    if prof >= 3:
                        deny("alias de shell aninhado demais para o gate analisar (git " + sub + "). "
                             "Use git push explicito.")
                    _adota(principal("Bash", corpo[1:] + " " + " ".join(_rq(a) for a in resto),
                                     dir_git, prof + 1,
                                     _herda(c=ctx["c"], dir_incerto=git_incerto or git_base_inc)), False)
                    sub = ""
                    break
                if sub in visto or len(visto) >= 10:
                    deny("cadeia de alias do git longa/circular demais para o gate analisar. "
                         "Use git push explicito.")
                visto.add(sub)
                ct = tokens(corpo)
                if not ct:
                    break
                sub = nome(ct[0])
                resto = ct[1:] + resto
            if not sub:
                return          # shell alias already analyzed in the recursion

            # classifies the resolved verb
            if sub in ("send-pack", "http-push"):
                deny("`git " + sub + "` empurra objetos sem passar pelo `git push`, e o gate nao analisa "
                     "essa gramatica. Use git push (git-workflow.md: toda mudanca via PR).")
            if sub == "subtree" and (["push"] == operandos_push(resto)[:1]):
                deny("`git subtree push` empurra via um `git push` interno que este hook nao ve. "
                     "Empurre o branch pelo nome com git push explicito (git-workflow.md).")
            # verbs that RUN an arbitrary command: a `git push` inside it is fired by git,
            # does not become a Bash tool call, and escapes the gate (2026-09-22). Running the steps separately
            # makes the push pass through the gate as its own call.
            if sub == "rebase" and any(a in ("-x", "--exec") or a.startswith("--exec=") for a in resto):
                deny("`git rebase --exec/-x` roda um comando por commit; um `git push` ali e disparado "
                     "pelo git e nao passa por este gate. Rode os passos separadamente.")
            if sub == "bisect" and sem_flags(resto)[:1] == ["run"]:
                deny("`git bisect run` roda um comando a cada passo; um `git push` ali nao passa por "
                     "este gate. Faca o bisect e rode o push manualmente.")
            if sub == "bisect" and sem_flags(resto)[:1] not in (["log"], ["visualize"], ["view"], ["terms"], ["help"]):
                branch_mut = True         # start/good/bad/skip/reset <ref>/replay do a checkout
            if sub == "submodule" and sem_flags(resto)[:1] == ["foreach"]:
                deny("`git submodule foreach` roda um comando por submodulo; um `git push` ali nao "
                     "passa por este gate. Empurre cada submodulo explicitamente.")
            if sub == "config":
                # operands without the flag VALUE: `--file .git/config push.default matching` made the
                # path become the key, and push.default/carrier written passed without marking anything
                _cops, _ci = [], 0
                while _ci < len(resto):
                    if resto[_ci] in ("-f", "--file", "--blob", "--type", "--default", "--comment", "--value"):
                        _ci += 2; continue
                    if not resto[_ci].startswith("-"):
                        _cops.append(resto[_ci])
                    _ci += 1
                chave = next((a for a in _cops if "." in a), "").lower()
                escreve = any(a in ("--unset", "--unset-all", "--add", "--replace-all") for a in resto) \
                    or len(_cops) >= 2
                _cfgval = next((a for a in _cops if a.lower() != chave and a not in ("set", "add")), "")
                if escreve and is_carrier_key(chave) and not val_booleano(_cfgval):
                    deny("`git config` gravando um carrier de comando (" + chave + "): arma um comando "
                         "que o git roda depois (editor/pager/diff/ssh/hook) e o gate nao ve o push "
                         "seguinte. Configure fora do fluxo do agente ou use git push explicito.")
                if escreve and (chave in ("push.default", "remote.pushdefault")
                                or re.fullmatch(r"remote\..*\.push", chave)
                                or re.fullmatch(r"branch\..*\.(merge|remote|pushremote)", chave)
                                or chave.startswith("alias.")):
                    push_mut = True
                return
            if sub in ("checkout", "switch"):
                antes = resto[:resto.index("--")] if "--" in resto else resto
                # `-` alone = previous branch (sem_flags discarded it as a flag)
                if sem_flags(antes) or "-" in antes or any(a in ("-b", "-B", "--detach", "--orphan") for a in resto):
                    branch_mut = True
                return
            if sub == "symbolic-ref" and "HEAD" in sem_flags(resto) and len(sem_flags(resto)) >= 2:
                branch_mut = True         # write `symbolic-ref [-m why] HEAD <ref>`; read (1 operand) does not
                return
            if sub == "branch":
                if any(a in ("-u", "--set-upstream-to") or a.startswith("--set-upstream-to=") for a in resto):
                    push_mut = True
                # renaming/copying the current branch to master changes the implicit target. Cluster (`-fM`) and
                # abbreviated long option (`--mov`, git accepts a unique prefix) count.
                if any(re.fullmatch(r"-[A-Za-z]*[mMcC][A-Za-z]*|--(mov?e?|cop?y?)", a) for a in resto):
                    branch_mut = True
                return
            if sub == "rebase" and len(sem_flags(resto)) >= 2:
                branch_mut = True         # `rebase <upstream> <branch>` does a checkout of <branch> first
            if sub != "push":
                if sub in SAFE_GIT or sub == "":
                    return
                deny("`git " + sub + "` pode empurrar para um remoto e o gate nao consegue provar o alvo. "
                     "Use git push origin <branch> explicito (git-workflow.md: toda mudanca via PR).")

            # --- push guard (sub == push) ---
            if git_config_env:
                deny("config do git injetada por variavel de ambiente (GIT_CONFIG_*, inline ou export): "
                     "o gate nao consegue ler o que ela muda. Rode sem ela.")
            forca = any(re.fullmatch(r"--force(-with-lease)?(=.*)?", a) or re.fullmatch(r"-[vqnfdu46]*f[vqnfdu46]*", a)
                        for a in resto)
            # `--dry-run` is NOT an exception: `git push --dry-run origin master` -> deny is the operator
            # probe showing that the guard loaded (10-roteiro-operador.md, step 5).
            livres = operandos_push(resto)
            com_repo = any(a.startswith("--repo=") for a in resto)
            repo_flag = ""
            for i, a in enumerate(resto):
                if a == "--repo" and i + 1 < len(resto):
                    repo_flag = resto[i + 1]
                elif a.startswith("--repo="):
                    repo_flag = a.split("=", 1)[1]
            remoto = livres[0] if livres else repo_flag
            refs = livres[1:]
            if (SUBST in remoto or "$" in remoto) or any((SUBST in r or "$" in r) for r in refs):
                deny("push com substituicao/expansao ($()/${...}/$var/crase) no remoto/refspec: o gate "
                     "nao resolve o destino. Use branch literal (git push origin <branch>).")
            if any(re.search(r"[?\[{]", r) for r in refs):
                deny("refspec com glob/brace (? [ ] { }): o shell expande contra os arquivos do diretorio "
                     "(`touch master; git push origin ?aster`) e o gate nao prova que nao vira main/master. "
                     "Use o nome literal do branch (lv7 T2 item 3).")
            so_tags = "--tags" in resto and not refs
            # HOME/XDG/GIT_* that only the shell resolves (conditional export, read, $(...)): the config that
            # git will read (push.default, remote.*.push) is not the one the gate reads
            env_opaco = any((v in ("HOME", "XDG_CONFIG_HOME") or v.startswith("GIT_"))
                            and (SUBST in val or "$" in val) for v, val in ctx["env"].items())
            indeterminado = git_incerto or git_base_inc or env_opaco or BASE_INCERTA
            precisa_branch = (not refs) or any(
                re.sub(r"^(refs/)?heads/", "", r.split(":")[-1].lstrip("+")) in ("HEAD", "@") for r in refs)
            if (push_mut or branch_mut) and precisa_branch and not so_tags:
                deny("Push depois de um comando que muda config/branch/HEAD na mesma linha "
                     "(git config push.default|remote.*.push|alias.*, checkout/switch, symbolic-ref, "
                     "branch -u): o gate nao consegue provar o alvo. Separe os comandos ou use refspec "
                     "explicito (git push origin <branch>).")
            if indeterminado and not so_tags and precisa_branch:
                deny("Push com destino indeterminado: o comando troca de diretorio/repo/ambiente de um jeito "
                     "que so o shell resolve (`cd` com variavel/glob/CDPATH, `cd -`, `popd`, `cd` condicional/"
                     "em subshell/pipe/background, `..` por symlink, `--git-dir`/`GIT_DIR`/`HOME` nao "
                     "resolvivel ou nao exportado, ou shell do lean-ctx sem `cwd`), entao o gate nao sabe se "
                     "o branch e main/master. Use caminho literal (`cd /caminho/do/repo && git push`) ou "
                     "refspec explicito (`git push origin <branch>`).")
            if not refs and not so_tags:
                refs = destino_implicito(dir_git, remoto, ctx)
            if any(a in ("--all", "--mirror", "--branches") for a in resto) or any("*" in r for r in refs):
                deny("`git push --all/--mirror`, refspec com `*` ou `push.default=matching` empurra todos os "
                     "branches, main/master inclusive (git-workflow.md: toda mudanca via PR). Empurre o "
                     "branch pelo nome: git push -u origin <tipo>/<x>")
            apaga = any(a == "--delete" or re.fullmatch(r"-[vqnfdu46]*d[vqnfdu46]*", a) for a in resto) \
                or any(r.startswith(":") for r in refs)
            forca = forca or any(r.startswith("+") for r in refs)
            # refspec: `+ref` is force, for `src:dst` the destination counts, `refs/heads/x`/`heads/x` == `x`,
            # `HEAD`/`@` is the current branch. `heads/master` (one short level) DWIMs to refs/heads/master.
            alvos = [re.sub(r"^(refs/)?heads/", "", r.split(":")[-1].lstrip("+")) for r in refs]
            alvos = [branch_atual(dir_git) if b in ("HEAD", "@") else b for b in alvos]
            for b in alvos:
                if b in ("main", "master"):
                    if apaga:
                        deny("`git push --delete` (ou refspec `:" + b + "`) apagaria o branch remoto \x27" + b + "\x27 "
                             "(git-workflow.md: main/master so mudam via PR).")
                    if forca:
                        deny("push --force em \x27" + b + "\x27 bloqueado: reescreve historico compartilhado. "
                             "Abra PR a partir de uma branch (git-workflow.md).")
                    deny("Push direto em \x27" + b + "\x27 bloqueado (git-workflow.md: toda mudanca via PR). "
                         "Crie branch: git checkout -b <tipo>/<x> && git push -u origin <tipo>/<x>")

        # --- 3. Secret-read guard ---
        alvos = []
        if cabeca in READ_VERBS:
            _fam = _PF_FAM.get(cabeca)
            if not _fam:
                alvos = sem_flags(args)
            else:
                _txts, alvos, _outs = _pf_partes(_fam, args)
                if _fam in ("awk", "sed"):
                    # flag value (`-v f=.env`, `--assign`, `-W`) is the name the program opens; sed program
                    # outside the safe subset and awk program with getline/ARGV/system/@include too.
                    # Glob only where there is a shell (`system()`, pipe, sed `e`); regex `.*` is common in a program.
                    _abre = _fam == "awk" and any(_AWK_ABRE.search(x) for x in args)
                    _sh = _fam == "awk" and any(_AWK_SHELL.search(x) for x in args)
                    _ver = [(x, False) for x in _outs]
                    for _tx in _txts:
                        if _fam == "sed" and not _SED_SEGURO.fullmatch(_tx):
                            _ver.append((_tx, True))
                        elif _abre:
                            _ver.append((_tx, _sh))
                    for _x, _gl in _ver:
                        _pds = re.split(PEDACO_SEP, _x)
                        _solto = _gl and _fam == "sed"
                        if _solto:
                            _pds += [q for p in _pds for q in p.split("/")]   # `s/x/cat .env/e`: `/` is a delimiter
                        for _pd in _pds:
                            if _pd and not _eh_template(_pd) and (
                                    SENSIVEL.search(_pd) or (_solto and _SENS_SOLTO.search(_pd)
                                                             and not _eh_template(re.sub(r"^[0-9~]*[A-Za-z]{1,3}(?=\.)", "", _pd)))
                                    or (_gl and _glob_sensivel(_pd))):
                                deny("Leitura de secret via " + cabeca + " bloqueada: \x27" + _pd + "\x27 esta num "
                                     "argumento que o programa pode abrir (getline, ARGV, `-v`, `-f`, sed r/e/w). "
                                     "Use o .env.example, ou peca o valor ao user.")
                if _fam == "jq":
                    # every arg: `yq e/eval` shifts the program to the 2nd position
                    for _x in args:
                        if _YQ_LOAD.search(_x):
                            for _pd in re.split(PEDACO_SEP, _x):
                                if _pd and not _eh_template(_pd) and SENSIVEL.search(_pd):
                                    deny("Leitura de secret via " + cabeca + " bloqueada: o programa carrega \x27" + _pd
                                         + "\x27 (load/load_str). Use o .env.example, ou peca o valor ao user.")
        elif cabeca in INTERPRETERS:
            # every arg: the path appears inside the inline code AND the operand is read as a program
            # (`python3 .env` prints the secret line in the SyntaxError; lv7 T2 E5)
            alvos = args
            if any(flag_codigo(cabeca, a) for a in args) and SUBST in " ".join(args):
                # mascara_subst replaces backtick/$() even inside single quotes, where the shell runs nothing but
                # perl/ruby do (`perl -e \x27print `cat .e*`\x27`): the raw segment goes in too (T2 item 2)
                alvos = alvos + [seg]
        elif cabeca in EXFIL:
            # only LOCAL paths: URL and `user@host:` are network destination/origin, not a read of a
            # local secret (`curl -O https://curl.se/ca/cacert.pem` was denied — false positive).
            # The value of --exclude/--reject is a PATTERN of what does NOT go out: `rsync --exclude .env*` is
            # exactly the safe deploy (lv7 T1 M1). --include/--filter/--accept SELECT what
            # goes out (`--include .env --exclude *` exfiltrates only the secret): still checked (N2).
            alvos, _pula = [], False
            for a in args:
                if _pula:
                    _pula = False
                    continue
                _opt = a.split("=", 1)[0]
                if _opt in ("--exclude", "--reject"):
                    _pula = "=" not in a
                    continue
                if "://" not in a and not re.match(r"^[^/@]+@[^/]+:", a):
                    alvos.append(a)
        # inline code (`node -e`, `python3 -c`) does not go through shell glob: `/.*/` is a regex, not
        # `.env*` (lv7 T1 H2). A sensitive literal in the code is still denied by SENSIVEL. Only the token
        # right after the flag and BEFORE the 1st operand counts: in `python3 r.py -c .e*` the `-c` is the script one
        # and the shell expands the glob. And code that calls a shell (`os.system(\x27cat .e*\x27)`) inherits its glob (T2 item 2).
        _codigo = set()
        if cabeca in INTERPRETERS:
            _i = 0
            while _i < len(args) and args[_i].startswith("-"):
                a = args[_i]
                if flag_codigo(cabeca, a):
                    if re.fullmatch(r"--(eval|print)=.*", a, re.S):
                        _codigo = {a}
                    elif _i + 1 < len(args) and not args[_i + 1].startswith("-"):
                        _codigo = {args[_i + 1]}
                    break
                _i += 2 if a in FLAG_VALOR else 1
            if any(CHAMA_SHELL.search(c) for c in _codigo):
                _codigo = set()
        _base_fs = None if (dir_incerto or BASE_INCERTA) else dir_atual
        for a in alvos:
            # the cut at the last `@` is for `curl -d@.env`/`user@host:`. Applied to EVERY argument, a `#@`
            # at the end of inline code (`python3 -c "print(open(\x27.env\x27).read())#@"`) threw away the
            # code and the literal (lv7 T2 N1). Template and pieces look at the WHOLE argument (the split already cuts
            # at `@`); the cut only serves the whole-glob test.
            # `.env.example` is only skipped PER PIECE (below): skipping the whole argument let through code
            # that ends in `#/.env.example` (`python3 -c "print(open(...))#/.env.example"`; round 4).
            inteiro = a.lstrip("@<").strip()
            limpo = (a.rsplit("@", 1)[-1] if "@" in a else a).lstrip("@<").strip()
            _glob_ok = a not in _codigo
            # without a certain dir (`cd "$X"`, `cd -`, lean-ctx shell without `cwd`, which keeps the dir of the
            # previous call) the disk does not prove the glob and the fixed list requires a prefix: `cd ~/.ssh` in one
            # call and `cat ?d_rsa` in the next passed (lv7 T2 E7). Relative glob in a reader denies.
            if _glob_ok and _base_fs is None and re.search(r"[*?\[]", inteiro) and not limpo.startswith("/"):
                deny("Leitura com glob num diretorio que o gate nao resolve (`cd` com variavel, `cd -`, "
                     "ou shell do lean-ctx sem `cwd`): \x27" + inteiro + "\x27 pode casar uma chave. Use "
                     "caminho absoluto ou passe `cwd` explicito.")
            # the split below breaks at [ ], so `.[e]nv.local` became `.`/`e`/`nv.local`: glob
            # tested WHOLE before (lv7 T1 2026-10-05). With the dir known, the glob is expanded on
            # disk and the name without a dot keeps the real result (lv7 T2 item 6).
            for _cand in {limpo, inteiro} if _glob_ok else ():
                _nd = _glob_no_disco(_cand, _base_fs)
                if _nd or _glob_sensivel(_cand, _nd is not None):
                    deny("Leitura de secret via Bash bloqueada: \x27" + _cand + "\x27 e glob que pode casar "
                         ".env*/chave (espelha o deny nativo de Read(.env*)). Use o .env.example, ou peca o valor ao user.")
            for pedaco in re.split(PEDACO_SEP, inteiro):
                if not pedaco or _eh_template(pedaco):
                    continue
                _ndp = _glob_no_disco(pedaco, _base_fs) if _glob_ok else None
                if (SENSIVEL.search(pedaco) or (_glob_ok and (
                        _ndp or _glob_sensivel(pedaco, _ndp is not None)))):
                    deny("Leitura de secret via Bash bloqueada: \x27" + pedaco + "\x27 (espelha o deny nativo de "
                         "Read(.env*)). Use o .env.example, ou peca o valor ao user.")
        # indirection (P1-09): the reader arg is expansion/substitution/placeholder and the line ties a sensitive
        # literal to it. git/ls/echo/test are not readers: `echo .env.local >> .gitignore` stays free.
        _ind = [a for a in alvos if "$" in a or SUBST in a or a == "{}"]
        if _ind and ((SENS["lig"] and any(a != "{}" for a in _ind))
                     or (any(a != "{}" for a in _ind) and _subst_sensivel(seg))
                     or (SENS["lit"] and "{}" in _ind)):
            deny("Leitura de secret via indirecao bloqueada: a linha liga um .env*/chave a variavel, loop, "
                 "substituicao ou find/xargs e o leitor (" + cabeca + ") le essa expansao. O gate nao resolve "
                 "variavel. Use o .env.example, ou peca o valor ao user.")

    # crooked (`f() {..}`, `a=(..)`, `case`, unbalanced parentheses): the parser does not know what runs
    _limpo = sem_heredoc_literal(cmd)
    marca_sensivel(cmd, _segs_sens(_limpo))   # P1-09: pre-scan before any segment
    arv, estrutural = _arvore(_fluxo(_limpo))
    _exec_lista(arv)
    # net: substitution body of the WHOLE line that no segment received (a construct that
    # _fluxo cut differently) is analyzed anyway, with uncertain dir — HEAD did this scan
    # on the whole line and `${x:-git push origin master<LF>}` went back to passing when it became per segment
    for _sb in substituicoes(_limpo):
        if _sb not in _subs_vistos:
            if nsub >= 12:
                deny("substituicoes de comando aninhadas fundas demais para o gate seguir; um push pode "
                     "estar escondido la dentro. Rode os passos separadamente.")
            _adota(principal("Bash", _sb, dir_atual, prof, _herda(nsub=nsub + 1, dir_incerto=True)), False)
    return _estado()


# Same reason as the payload try: any unexpected exception in the middle of the analysis
# would exit RC=1, which the harness treats as a NON-blocking error — that is, it lets through.
def _passada(lexica):
    del PR_LIBERADO[:], _AMBIGUO[:], _DOTGLOB[:], _LEXICO[:]   # PR_VISTO and REARME apply to the whole line
    del _MUTA_OCULTA[:]
    if _muta_oculta_linha(cmd) or _muta_oculta_linha(_pre(cmd)):
        _MUTA_OCULTA.append(True)     # trap/function in the line text, in any position
    _ENV_TOCADO.clear()
    # union: the raw text catches what _pre swallows (known blind spot of the comment model), the
    # pre-processed one catches continuation and ANSI-C in the name (lv7 T1 2026-10-05, M2)
    _ENV_TOCADO.update(_env_tocado(_junta_continuacao(cmd)) | _env_tocado(_junta_continuacao(_pre(cmd))))
    if lexica:
        _LEXICO.append(True)
    principal(tool, cmd, cwd, 0, HERDADO_TOOL)
    if _AMBIGUO:
        deny("heredoc que bash e zsh leem diferente (`$(cat <<EOF)` com o `)` na linha da abertura, "
             "linha `EOF x)` no corpo, `<<` dentro de `x(..)` de glob): o gate nao sabe que linhas sao "
             "corpo e quais rodam. Feche a substituicao numa linha propria depois do delimitador.")

try:
    _passada(False)
    if _DIVERGE:
        _passada(True)      # $( ) with a heredoc that bash 3.2 closes earlier: analyzes its reading too
except SystemExit:
    raise
except Exception as e:
    deny("gate falhou ao analisar o comando (" + type(e).__name__ + "). "
         "Fail-closed de proposito: gate que nao consegue decidir nao libera.")
_desarma()          # analysis finished: the sentinel consumption below is not cut in the middle

# Whole line analyzed without deny (every deny exits before here): only now is the sentinel consumed —
# a later deny does not burn the review. And the gate does NOT emit allow: a PreToolUse allow approves the
# WHOLE tool call, and what the hook does not deny (`gh pr merge --admin`, `gh release create`, ...)
# left auto-approved along with the PR. Passing the gate only removes the veto; the normal permission
# flow decides the line (lv7 T2 2026-10-05, option A). If the user refuses the prompt, the sentinel was already
# consumed: re-arm with --arm (same diff -> same token), or re-issue the SAME call within
# GRACA_S (D9).
if PR_VISTO:
    if REARME:
        deny("lv7: rearmar o sentinel (pr-gate.sh --arm) na MESMA linha que abre o PR anula o one-shot: "
             "o sentinel e consumido na analise e o --arm, que roda depois, arma o proximo PR sem "
             "review. Abra o PR e arme em chamadas separadas.")
    if len(set(PR_VISTO)) != 1:
        # the readings of the line (lexical pass) found a PR in different works: there is no way to
        # tell which sentinel to consume. With the global sentinel this never happened (a single token).
        deny("lv7: as leituras desta linha abrem PR em trabalhos diferentes; o gate nao sabe qual "
             "sentinel consumir. Separe o comando.")
    if not consumir(*PR_VISTO[0]):
        deny("Sentinel do lv7 ja foi consumido por outra chamada (one-shot: uma revisao, um PR). "
             "Rode o lv7 de novo para o proximo PR.")

sys.exit(0)
#PR_GATE_EOF
'

# The program goes through fd 3, not argv: with `python3 -c "$PR_GATE_PY"` the whole source was ONE
# argument and the Linux MAX_ARG_STRLEN (128 KiB) would break CI when the gate grew (lv7 T2). The
# stdin stays with the harness payload. Read by os.fdopen, NOT by `python3 /dev/fd/3`: the system python 3.9
# opens the path twice, the macOS /dev/fd shares the offset and the second open saw an
# EMPTY program -> rc 0 without a decision (fail-open). That is why the bootstrap only runs a source that ends in the
# marker of the last line, which appears ONCE (the program has several `sys.exit(0)`, and a read
# cut right after one of them exited 0 without a veto): partial/empty read exits 3 and the wrapper denies.
# Here-string without a temporary file makes bash exit != 0: it also denies.
PR_GATE_BOOT='import os, sys
src = os.fdopen(3, "r", encoding="utf-8").read()
if src.count("#PR_GATE_EOF") != 1 or not src.rstrip().endswith("#PR_GATE_EOF"):
    sys.exit(3)
exec(compile(src, "pr-gate", "exec"))'

if [ "${1:-}" = "--arm" ]; then
  exec python3 -I -c "$PR_GATE_BOOT" "$@" 3<<<"$PR_GATE_PY"
fi

# Hook mode: Python decides (deny in JSON or silence, always rc 0). Any other rc — syntax error
# in the working tree, traceback outside the try, hard kill by CPU (SIGVTALRM, rc 154), missing python3 —
# becomes deny here. Without it the harness treated it as a NON-blocking error and the tool call went on (HS-04).
# Cost of fail-closed: with Python broken, EVERY Bash of EVERY session is denied (the ~/.claude/hooks/
# pr-gate.sh is a symlink to this repo checkout, so WIP with a syntax error on any branch
# locks the machine). So the message carries the real path and the unlock: the Edit tool does not go through this
# hook. The structural fix is for the symlink to point to a fixed checkout on master (HS-04 item 4).
rc=0
# -I (isolated): without it python puts the script dir/cwd on sys.path and a fnmatch.py/shlex.py written by the
# agent in the project shadowed the stdlib and exited 0 without a decision on every command (lv7 T2 item 1)
python3 -I -c "$PR_GATE_BOOT" "$@" 3<<<"$PR_GATE_PY" || rc=$?
if [ "$rc" -ne 0 ]; then
  if [ "$rc" -eq 142 ] || [ "$rc" -eq 154 ]; then
    motivo="pr-gate estourou o watchdog de 3.5s analisando o comando (parse patologico ou git lento). Simplifique/separe o comando"
  else
    # without " nor \ nor control in the path: invalid JSON on stdout would make the harness ignore the deny
    # (fail-open). Only builtins here: with `tr` out of the PATH the `set -e` exited 127 without JSON (lv7 T1 M3).
    real="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null)" || real="${BASH_SOURCE[0]}"
    real="${real//[^[:print:]]/}"; real="${real//[\"\\]/}"
    motivo="pr-gate quebrou (rc=$rc: erro de sintaxe no hook, python3 ausente ou falha interna) e nega todo Bash ate ser consertado. Destrave: corrija $real com a tool Edit (ela nao passa por este hook) ou, no terminal, volte o arquivo pro master com git checkout"
  fi
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s. Fail-closed de proposito: gate que nao consegue decidir nao libera."}}\n' "$motivo"
fi
exit 0
