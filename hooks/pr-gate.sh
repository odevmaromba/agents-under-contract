#!/usr/bin/env bash
# PreToolUse guard (L5, DETERMINISTIC). Quatro jobs, silent (exit 0) otherwise:
#  1. PR gate: block PR creation (gh pr create / gh api .../pulls POST / MCP
#     create_pull_request / REST e GraphQL sem o gh: curl, wget, httpie, codigo inline de
#     interpretador / gh chamado de dentro do programa ou do script do interpretador) ate o sentinel lv7 do
#     repo+branch (/tmp/auc-review-ok.d/<sha256(raiz|ramo)[:24]>, D9) existir E bater com
#     o trabalho revisado (repo + branch + hash do diff). ONE-SHOT: consumido quando
#     o gate passa — uma revisao por PR (reemissao da mesma chamada: ver D9). O gate so NEGA: passando, fica calado e o
#     fluxo normal de permissao decide a linha. Nunca emite allow (ver fim do script).
#  2. Branch guard: deny `git push` targeting main/master (git-workflow.md:
#     tudo via PR), force inclusive — o fs-guard.mjs tambem nega: defesa em profundidade.
#     `gh repo create --push` e negado sempre: o gh empurra o HEAD do --source (ou faz
#     `--mirror`, se bare), alvo que o gate nao prova; `git push -u origin <branch>` prova.
#  3. Secret-read guard: deny Bash reads of .env*/keys/credentials — closes the
#     bypass around the native Read(.env*) deny (cat/rtk read are Bash, not Read).
#     Defesa em profundidade, CONGELADA: a fronteira e o sandbox do Bash (ver "Fronteira
#     com o sandbox" abaixo). Rota nova de leitura vai pro denyRead da config do sandbox, nao pra ca.
#  4. `--arm`: chamado na mao (`bash pr-gate.sh --arm`), grava no sentinel do repo+branch
#     do cwd o token dele. E o UNICO jeito de armar o gate — `touch` nao serve mais.
#
# A deteccao roda TOKENIZADA em python3 (shlex), nao por substring: `git 'push'`,
# `git  push`, `/usr/local/bin/gh pr create`, `\gh pr create` e `bash -c "gh pr
# create"` passavam batido pelo `case *"git push"*`, e o casamento solto de
# verbo+arquivo negava comando que so CITAVA um secret (revisao lv7 2026-08-18,
# todos reproduzidos rodando o hook).
#
# --- D1 (falso positivo real): dir efetivo vem do COMANDO, nao da sessao -------
# O branch guard resolvia o branch no cwd da SESSAO. `cd /outro/repo && git push`
# num repo em branch de feature era negado com "Push direto em master bloqueado"
# so porque a sessao estava parada num repo em master. Agora o hook acompanha
# `cd` (relativo, encadeado, com `;`, com aspas) e `git -C <path>` — usando o
# mesmo tokenizer shlex que ja existia — e resolve o branch LA.
# Indeterminado (variavel nao expandida, glob, `cd -`, dir inexistente) MANTEM o
# ultimo dir resolvido — nao volta pra sessao. No bash real um `cd` que falha nao
# desfaz o anterior quando os segmentos sao separados por `;`, entao resetar aqui
# liberava push em master. Sem nenhum `cd` resolvido, o dir e o da sessao.
#
# --- D8: sentinel do lv7 deixa de ser booleano global -------------------------
# /tmp/auc-review-ok era so presenca de arquivo: revisar no repo A liberava abrir PR
# no repo B (e qualquer diff no proprio A) ate o primeiro consumo. Agora o allow
# exige que o sentinel case com `repo|branch|hash(diff)` do dir onde o PR esta
# sendo aberto. Uma unica forma de armar: o token dentro do proprio sentinel,
# escrito por `bash pr-gate.sh --arm` rodado de dentro do repo revisado.
# O sentinel NAO aceita mais arquivo vazio (o velho `touch /tmp/auc-review-ok`). A
# versao com carimbo em arquivo separado tentava preservar esse habito e o review
# de seguranca a derrubou: o carimbo era gravado quando o hook meramente ANALISAVA
# o `touch` em PreToolUse, ou seja ANTES (e independente) da aprovacao do usuario —
# com um sentinel vazio esquecido de um ciclo anterior, um `touch` NEGADO ja
# liberava PR de diff nunca revisado. Agora o token completo tem que estar dentro
# do proprio sentinel, e quem o escreve e `pr-gate.sh --arm`, que so existe se o
# shell executou de verdade.
#
# --- D9 (2026-11-20): um sentinel por repo+branch, e a reemissao do rtk ------
# Com 9 sessoes em worktrees paralelas, o sentinel global era um arquivo so: o --arm de uma sessao
# sobrescrevia o da outra e o PR dela era negado como "OUTRO trabalho". Agora cada raiz|ramo tem o
# seu arquivo em /tmp/auc-review-ok.d/ (nome = sha256(raiz|ramo)[:24]; worktree tem raiz propria). O
# dir tem que ser NOSSO, nao-symlink e 0700 (so o --arm o cria); os arquivos sao abertos pelo fd do
# dir com as mesmas protecoes de antes (O_NOFOLLOW, dono, regular). O que libera continua sendo o
# casamento EXATO do token inteiro `raiz|ramo|hash(diff)` — o nome do arquivo so escolhe qual ler.
# Uma linha com dois PRs segue negada mesmo com os dois trabalhos armados (um sentinel, um PR).
#
# Reemissao: o rtk-rewrite.sh roda em PARALELO a este hook e devolve `updatedInput` com
# `rtk gh pr create ...`. No modo auto o app recusa a chamada reescrita sem veredito e manda
# reemitir — mas este hook ja consumiu o sentinel na analise (o consumo e no PreToolUse, antes de
# saber se a chamada roda). A reemissao era negada como "lv7 review nao rodou". Regra minima: ao
# consumir pelo Bash, grava `<chave>.usado` com o token, a hora, o hash da chamada (cwd + comando sem
# os `rtk ` que o rewrite insere, branco horizontal colapsado) e quantos `rtk ` ela tinha. Sem sentinel, passa
# UMA vez (apaga o registro) a chamada com o MESMO token exato, o MESMO hash, MAIS `rtk ` que a
# consumida (a forma reescrita, que o app aceita) e ate GRACA_S segundos depois.
# Por que nao reabre o furo: o one-shot existe pra que trabalho NAO revisado nao vire PR, e aqui o
# token (diff) e o mesmo; a MESMA chamada repetida nega como antes; comando diferente (outro --base,
# outro titulo, outra linha) nega; MCP e shell do lean-ctx (sem rtk) nao tem graca; e se a 1a chamada rodou de fato (rtk desligado), a reemissao
# pede ao gh o mesmo head+base, que ele recusa como PR duplicado. O registro e nosso, 0600, num dir
# 0700: so quem ja consome sentinel o escreve.
#
# Duplica ~40 linhas de tokenizer do fs-guard.mjs de proposito: este hook ja
# depende de python3 pro JSON e e chamado como `bash pr-gate.sh` no
# settings.json — compartilhar codigo exigiria simlink e wiring novos pra
# economizar menos do que custa o risco de o gate parar de carregar.
#
# NAO honra AUC_HOOKS_OFF, ao contrario dos outros hooks: o jeito de passar
# pelo gate e rodar o lv7 e armar o sentinel, nao desligar o gate.
#
# --- Fail-closed de verdade (audit 2026-10-05 HS-04) ---------------------------
# Hook que estoura o timeout (5s no settings.json) ou sai com rc != 0/2 e erro
# NAO-bloqueante: a tool call seguia como se o gate nao existisse. Dois buracos:
# parse patologico/git lento (timeout) e erro de sintaxe no working tree (o hook e
# symlink pro checkout). Agora: git com timeout de 2s (estouro = deny), watchdog de
# 3.5s no Python (SIGALRM com acao default mata ate dentro de regex em C) e o
# wrapper bash no fim converte QUALQUER saida != 0 do Python em deny.
#
# --- Fronteira com o sandbox (2026-10-06) ---------------------
# Denylist de string nao fecha leitura de segredo nem comando ofuscado: cada rodada do T2 achou rota
# nova. Com o sandbox do Bash ligado (Seatbelt), duas garantias saem do OS, nao deste hook:
#  - denyRead: os paths da lista de denyRead (.env*, ~/.ssh, ~/.aws, ~/.config/gh, keychain etc.) dao
#    EPERM pra qualquer leitor, copia, link, nome montado em runtime ou script gravado antes. So o
#    que a lista nega: padrao relativo ao cwd (`*.pem`, `*.key`, `id_rsa*` sem `//**/`) nao vale
#    fora do cwd, e nome fora dela (`.npmrc` de projeto, `auth.json` fora do .codex) segue so com a
#    denylist daqui. Furo desses se fecha na lista, nao aqui;
#  - sem credencial do GitHub la dentro (gh nem inicia, git/ssh sem auth, GH_TOKEN fora): push e
#    PR feitos por qualquer caminho morrem no sandbox.
# As duas pressupoem que o sandbox nao grava nos hooks: eles rodam FORA dele, sem prompt, na proxima
# chamada. denyWrite em hooks/ deste repo e em ~/.claude/hooks e parte da fronteira.
# O que sobra e a retry FORA do sandbox, que a regra ask `Bash(dangerouslyDisableSandbox:true)`
# mostra pra um humano em todo modo (inclusive auto/bypass). Este hook roda nela tambem e cobre a
# forma direta. Achados antigos do T2 fechados pelo sandbox, sem padrao novo aqui: glob qualifier
# do zsh que executa (`*(e:..:)`, `*(+cmd)`); `.env` lido por recursao/copia/arquivo/execucao
# (`grep -r`, `rg -g`, `find -exec`, `cp .env /dev/stdout`, `tar`, `sh .env`, `./.env`); leitores
# fora do READ_VERBS, xargs com builtin, nome dinamico ou por env; nomes fora do SENSIVEL
# (`.envrc`, `~/.aws/*`, `~/.config/gh/*`, ...); programa que roda comando (`awk system()`,
# `vim -c !`); script por dup de fd (`exec 3<<<..; sh <&3`); `gh codespace ssh -- git push`;
# GitLab (`glab`, `push -o merge_request.create`: sem host nem credencial no allowlist);
# `ctx_call`/`ctx_compose` do lean-ctx (mcp-read-guard da mesma config); `--arm` auto-armado (o sandbox nao
# grava em /tmp/auc-review-ok.d). Residual conhecido: blob do git (`git show HEAD:.env`) nao e path.
# Sem essa config no ar (sandbox desligado), estes achados voltam a valer.
#
# Rotas cobertas: Bash, mcp__github__create_pull_request e o shell do MCP lean-ctx
# (mcp__lean-ctx__ctx_shell / mcp__lean-ctx__shell — le tool_input.command; MC-01).
# Audit refs: HS-01/02/03/04, GAP-LV7-RESET, GAP-PUSH-MAIN, GAP-MCP-PR-BYPASS, D1, D8, D9,
# 2026-10-05: HS-04, P1-09, MC-01
set -euo pipefail

PR_GATE_PY='
import fnmatch, glob, hashlib, itertools, json, os, posixpath, re, shlex, signal, stat, subprocess, sys, time
import urllib.parse

MODO_ARM = len(sys.argv) > 1 and sys.argv[1] == "--arm"
# `--arm` roda na mao: sem orcamento de tempo e com git mais paciente.
GIT_TIMEOUT_S = 30 if MODO_ARM else 2

SENTINEL_DIR = "/tmp/auc-review-ok.d"
# janela da reemissao da MESMA chamada depois do consumo (ver "D9" no cabecalho)
GRACA_S = 60
READ_VERBS = {"cat","head","tail","less","more","bat","strings","grep","rg","sed","awk",
              "cut","sort","base64","xxd","od","source","nl","tac","rev","column","jq","yq",
              "gawk","mawk","nawk","gsed","ggrep"}
# 1o operando e padrao/filtro, nao arquivo
PATTERN_FIRST = {"grep","rg","sed","awk","jq","yq","gawk","mawk","nawk","gsed","ggrep"}
# awk/sed/grep/rg/jq: qual token e PROGRAMA/padrao depende das flags (`-e`, `--expression=`, `--source`,
# `-f arq`, `-v f=.env`, `-A 3`). Denylist de construcoes que abrem arquivo nao converge: `sed \x271!r .env\x27`,
# `\x27/a/Ir .env\x27`, a flag `e` do `s///e`, `awk -v f=.env`, ARGV e `@include` passavam (lv7 T2 rodada 5).
# `_pf_partes` separa por POSICAO (textos de programa, arquivos lidos, valores de outras flags).
_PF_FAM = {"awk": "awk", "gawk": "awk", "mawk": "awk", "nawk": "awk", "sed": "sed", "gsed": "sed",
           "grep": "grep", "ggrep": "grep", "rg": "rg", "jq": "jq", "yq": "jq"}
# letras curtas que consomem valor: (texto de programa, arquivo, outro valor). So letra com valor CERTO:
# marcar demais joga o arquivo no lugar do padrao (`grep -r KEY .env` com o `-r` comendo `KEY`).
_PF_CURTA = {"awk": ("e", "fEil", "vFW"), "sed": ("e", "f", "l"), "grep": ("e", "f", "ABCmdD"),
             "rg": ("e", "f", "ABCmgtTjMrE")}
_PF_LONGA = {"awk": ({"source"}, {"file", "exec", "include", "load"}, {"assign", "field-separator"}),
             "sed": ({"expression"}, {"file"}, {"line-length"}),
             "grep": ({"regexp"}, {"file"}, {"after-context", "before-context", "context", "max-count"}),
             "rg": ({"regexp"}, {"file"}, {"after-context", "before-context", "context", "max-count", "glob",
                                           "type", "type-not", "threads", "replace", "encoding"})}
# programa de sed que nao abre arquivo nem roda comando: so `s///` (sem flag e/w), `y///` e comandos de
# uma letra, com endereco simples. Fora disso (r R e w W F a i c, `{}`, delimitador `\c`) com literal
# sensivel = nega. Na duvida o regex nao casa e nega: so custa falso positivo.
_SED_END1 = r"(?:\d+(?:~\d+)?|\$|/(?:[^/\\\n]|\\.)*/[IM]*)"
_SED_END = _SED_END1 + r"(?:\s*,\s*(?:" + _SED_END1 + r"|[+~]\d+))?\s*!?\s*"
_SED_SEGURO = re.compile(
    r"\s*(?:(?:" + _SED_END + r")?(?:"
    r"s(?P<d>[^\s\w\\])(?:(?!(?P=d))[^\\\n]|\\.)*(?P=d)(?:(?!(?P=d))[^\\\n]|\\.)*(?P=d)[gpiImM0-9]*"
    r"|y(?P<y>[^\s\w\\])(?:(?!(?P=y))[^\\\n]|\\.)*(?P=y)(?:(?!(?P=y))[^\\\n]|\\.)*(?P=y)"
    r"|[dpPDNngGhHxz=]|[lqQ]\s*\d*|\{|\})\s*(?:[;\n]\s*|$|(?=\})|(?<=\{)))+", re.S)
# yq abre arquivo pelo proprio programa (`load_str(".env")`, `load`, `load_base64`, `load_props`, `load_xml`).
# So texto com load*( e checado: `jq \x27.env\x27 package.json` e `yq \x27.env\x27 x.yml` sao caminho de objeto.
_YQ_LOAD = re.compile(r"load\w*\s*\(")
# awk so le arquivo nomeado no programa por getline, ARGV/ARGC (operando novo), system/pipe (shell) ou
# @include/@load (gawk). Sem nenhum deles, `.env` no programa e texto/regex (`awk \x27/.env/\x27 README.md`).
_AWK_ABRE = re.compile(r"getline|system|\||ARGV|ARGC|@include|@load")
_AWK_SHELL = re.compile(r"system|\|")
# nome por familia: `python3.14`/`pypy3`/`/opt/homebrew/bin/python3.14` (o python3 do Homebrew e 3.14),
# `nodejs`/`tsx`/`ts-node`, `lua`/`rscript`/`julia`. O conjunto de 10 nomes exatos deixava qualquer
# versao com sufixo fora do guard de interpretador (lv7 T2 N2). `nome()` ja devolve minusculo.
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
# flag de codigo inline POR interpretador, solta ou no fim de um cluster (`-pe`, `-ne`, `-Ic`). A regex
# unica de antes tratava `node -r`/`ruby -r` (require de ARQUIVO) e `node -c` (checa ARQUIVO) como codigo:
# `node -r ./.e* x.js` escapava do glob e o node imprimia a linha do .env no SyntaxError (lv7 T2 E2).
_FLAG_NODE = r"-[pe]{1,2}|--(eval|print)(=.*)?"
FLAG_CODIGO = {"python": r"-[A-Za-z]*c", "python2": r"-[A-Za-z]*c", "python3": r"-[A-Za-z]*c",
               "node": _FLAG_NODE, "bun": _FLAG_NODE, "deno": _FLAG_NODE, "perl": r"-[A-Za-z]*[eE]",
               "ruby": r"-[A-Za-z]*e", "php": r"-[rBRE]", "osascript": r"-e", "lua": r"-e",
               "rscript": r"-e", "julia": r"-e|--eval"}
# flags de interpretador que levam VALOR separado (`node -r mod -e ...`): o valor nao e o 1o operando
FLAG_VALOR = {"-r", "--require", "--import", "--loader", "--experimental-loader", "-W", "-X", "-I", "-M"}

def flag_codigo(cabeca, a):
    rx = FLAG_CODIGO.get(_familia(cabeca))
    return bool(rx) and re.fullmatch(rx, a, re.S) is not None

# `<.e*>` e o operador glob do perl (T2 E2)
CHAMA_SHELL = re.compile(r"system|popen|exec|spawn|subprocess|child_process|shell|`|%x|qx|passthru|"
                         r"proc_open|Open3|do shell script|glob\b|globSync|Dir\[|<[^<>]*[*?][^<>]*>", re.I)
EXFIL = {"curl","wget","scp","rsync","nc","ncat"}
SHELLS = {"bash","sh","zsh","dash","ksh","fish","csh","tcsh"}
CATCHALL_FORA = {"git", "gh", "echo", "printf", "xargs", "find", "eval", "source", ".", "[", "[[", "test"}
# exige NOME antes da extensao: `.key` solo e filtro de jq, `server.key` e segredo
# IGNORECASE: APFS e case-insensitive, `cat .ENV` abre o .env (lv7 T2 item 5). `.ssh/<qualquer>` menos
# config/known_hosts/authorized_keys/*.pub: chave com nome proprio (`~/.ssh/github`) nao tem extensao.
SENSIVEL = re.compile(r"(^|/)\.env(\.[A-Za-z0-9_-]+)?$|[^/]+\.(pem|key|credentials|p12|pfx)$"
                      r"|(^|/)(id_rsa|id_ed25519|id_ecdsa|auth\.json|\.netrc|\.npmrc)$"
                      r"|(^|/)\.aws/credentials$"
                      r"|(^|/)\.ssh/(?!(config|known_hosts(\.old)?|authorized_keys)$)(?![^/]*\.pub$)[^/]+$",
                      re.IGNORECASE)
# sed aceita o nome COLADO ao comando (`r.env`, `1r.env`, `Rid_rsa`, `w.npmrc`): o SENSIVEL ancora o nome em
# `^` ou `/` e o pedaco `1r.env` nao casava (rodada 6). Pra programa de sed NAO seguro, o nome vale solto.
_SENS_SOLTO = re.compile(SENSIVEL.pattern.replace("(^|/)", ""), re.IGNORECASE)

# Indirecao (P1-09): o guard de leitura so via argumento LITERAL. `f=.env.test; grep X "$f"`,
# `for f in .env.local; do cat "$f"; done` e `cat $(ls .env*)` liam o secret sem decisao nenhuma.
# Estado da LINHA inteira (inclusive corpos de bash -c/eval): "lit" = algum literal sensivel aparece;
# "lig" = um literal sensivel foi LIGADO a variavel (atribuicao, export/local, for/select-in, array,
# read/mapfile, printf -v, `env` da tool). Best-effort: denylist de string nao fecha a classe
# (interpretador, base64, arquivo-lista); a defesa real e nao ter credencial de prod em disco.
# "toks": os literais sensiveis em si, pro xargs descontar o padrao do proprio grep (lv7 T1 M2).
SENS = {"lit": False, "lig": False, "toks": []}

# Nomes concretos de secret pra casar glob por fnmatch. Trocar o curinga por "", "x", ".x", "env"
# nao cobre glob que corta o nome ao meio: `.e*`, `.en?.local`, `.[e]nv.local` (lv7 T1 2026-10-05).
SECRET_NOMES = (".env", ".env.local", ".env.development", ".env.development.local", ".env.production",
                ".env.production.local", ".env.test", ".env.test.local", ".env.staging", ".env.prod",
                ".env.dev", ".netrc", ".npmrc", "id_rsa", "id_ed25519", "id_ecdsa", "auth.json")

def _glob_sensivel(p, so_ponto=False):
    """glob que PODE casar secret, pela lista fixa. so_ponto=True (o chamador expandiu no disco): so os
    nomes com ponto (.env*, .netrc, .npmrc) — o resto fica com a expansao real, senao `cat src/auth.*`
    virava falso positivo de auth.json (lv7 T2 item 6)."""
    if not re.search(r"[*?\[]", p):
        return False
    if any(SENSIVEL.search(re.sub(r"\[[^\]]*\]|[*?]+", rep, p)) for rep in ("", "x", ".x", "env")):
        return True
    base = p.rstrip("/").rsplit("/", 1)[-1]
    lit = re.split(r"[*?\[]", base, maxsplit=1)[0]
    # fnmatch nao conhece `[^x]` (negacao no bash) nem classe POSIX `[[:alpha:]]`: `.[^x]nv.local`
    # passava. Toda expressao de colchete vira `?` (sobre-aproxima 1 char: seguro).
    base_fn = re.sub(r"\[(?:\[:[a-z]+:\]|[^\]])+\]", "?", base)
    for alvo in SECRET_NOMES:
        # bash sem dotglob: curinga nunca casa o `.` inicial, entao nome com ponto so casa glob que
        # COMECA com `.` literal. Nome sem ponto exige prefixo literal >= 2, senao `*` e `*.json`
        # (comuns e legitimos) casariam id_rsa/auth.json e virariam falso positivo.
        if alvo.startswith(".") and not base.startswith("."):
            continue
        if not alvo.startswith(".") and (so_ponto or len(lit) < 2):
            continue
        if fnmatch.fnmatchcase(alvo, base_fn.lower()):     # SECRET_NOMES e minusculo; APFS ignora caixa
            return True
    return False


def _glob_no_disco(p, base):
    """expande o glob contra o disco, como o shell faria, e devolve os nomes sensiveis que ele pega:
    cobre `cat i*`, `cat *_rsa`, `cat ~/.ssh/??_*` e `~/.aws/cred*`, que a lista fixa nao pega sem
    falso positivo (lv7 T2 item 6). None = sem como expandir (dir incerto, erro): o chamador usa a lista."""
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
        return None       # dir ainda nao existe (pode nascer na mesma linha): o disco nao prova nada
    try:
        achados = list(itertools.islice(glob.iglob(alvo), 500))
    except Exception:
        return None
    return [a for a in achados if SENSIVEL.search(a)]

def _eh_template(p):
    """`.env.example` e template versionado: isenta so o PROPRIO arquivo. A isencao por substring lia o
    secret por `cat x.env.example/../.env`, com `mkdir x.env.example` antes (lv7 T2 E3)."""
    p = (p or "").rstrip("/")
    return p.rsplit("/", 1)[-1].lower() == ".env.example" and ".." not in p.split("/")

# separa os nomes dentro de um arg/codigo: tudo que nao entra num caminho. A lista antiga (aspas,
# parenteses, colchete, virgula, espaco, `;` e crase) deixava `cat<.env` (os.system) e `"<.env"` (open
# do perl) inteiros, e o SENSIVEL ancora no inicio do nome (lv7 T2 E5). `[`/`]` ficam no pedaco: o
# glob inteiro e testado antes.
PEDACO_SEP = r"[^A-Za-z0-9_./~*?\[\]-]+"

def parece_sensivel(p):
    """literal que aponta (ou, como glob, PODE apontar) pra secret. `.env.example` e template."""
    if not p or _eh_template(p):
        return False
    if re.fullmatch(r"(\.[A-Za-z_][A-Za-z0-9_]*){2,}", p) and not re.match(r"\.env(\.|$)", p, re.I):
        return False      # `.data.key` e caminho de jq/objeto, nao arquivo
    return bool(SENSIVEL.search(p)) or _glob_sensivel(p)

def pecas(tok):
    # sem cortar no ultimo `@` antes: um `#@` no fim de codigo inline jogava fora o codigo e o literal
    # (lv7 T2 N1). O split ja corta no `@` e no `<` (`-d@.env`, `cat<.env`).
    return [x for x in re.split(r"[\x27\"(),;=\s@<]+", (tok or "").strip()) if x]

_PRAZO = {"on": False}       # orcamento de tempo armado (ver ORCAMENTO_S)

def _desarma():
    """Decisao tomada / analise acabou. A flag sozinha nao basta: com o timer ainda correndo, um
    SIGALRM na finalizacao do interpretador (handler ja de volta a SIG_DFL) mata o processo depois
    do deny impresso -> rc -14, que o harness trata como erro nao-bloqueante (lv7 T1 2026-10-05).
    Sem SIG_IGN: um sinal ja disparado cai no handler, que com a flag baixa nao faz nada."""
    _PRAZO["on"] = False
    if hasattr(signal, "setitimer"):
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)

def out(decision, reason=None):
    _desarma()                 # antes do print: um SIGALRM atrasado nao imprime um 2o JSON
    payload = {"hookEventName": "PreToolUse", "permissionDecision": decision}
    if reason:
        payload["permissionDecisionReason"] = reason
    print(json.dumps({"hookSpecificOutput": payload}), flush=True)
    sys.exit(0)

def deny(reason):
    out("deny", reason)

_GIT_MEMO = {}

def git_out(d, args, timeout=None, ctx=None):
    """`ctx` = {"c": ["-c", "k=v", ...], "env": {...}} do comando analisado: o subprocesso le a
    MESMA config que o git de verdade vai ler (`-c`, `include.path`, HOME, XDG_CONFIG_HOME,
    GIT_CONFIG_*). Reimplementar a resolucao de config na mao deixava `git -c include.path=f push`
    e `HOME=/x git push` passarem (2026-09-22).
    Timeout NEGA (HS-04): devolver \x22\x22 fazia uma config lida pela metade (ex.: remote.<r>.push)
    cair no default e liberar o push; e o timeout antigo (5s) era o proprio budget do hook.
    Memoizado por (dir, args, ctx): a analise e estatica (nada roda entre as consultas), e linha
    longa repetia o mesmo subprocesso por segmento ate passar do timeout do hook."""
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
        return ""             # timeout/erro nao entra no memo

# ---------- dir efetivo do comando (D1) ----------

def resolver_dir(base, alvo, incerto=False, home="", til=True):
    """Resolve <alvo> contra <base>. Devolve None quando NAO da pra determinar sem
    executar nada — e quem chama trata None como destino indeterminado (fail-closed):
    - `$VAR`/`${..}`/substituicao/glob: o hook NAO tem o ambiente do shell. Expandir com o env
      do processo do hook resolvia `git -C "$PWD"` no cwd da SESSAO, nao no do `cd` anterior;
    - `~` com HOME mexido na linha (`home=None`), `~user`/`~+`/`~-`, ou `til=False` (o shell so
      expande `~` no inicio da palavra: em `--source=~/x` ele chega literal);
    - relativo sobre base incerta (`incerto`): a base pode ser outro repo;
    - dir inexistente;
    - `..` atravessando symlink: o `cd` do shell e LOGICO (`M/l/..` = M), o chdir do git/gh e
      FISICO (`M/l/..` = pai do alvo de `l`). Quando os dois divergem, ninguem sabe qual vale.
    Devolve o caminho LOGICO (normpath): e o $PWD que o shell guarda pro proximo `cd ..`."""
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

_CD_FLAG = re.compile(r"-[LPe@qs]+")   # -L/-P/-e/-@ (bash), -q/-s (zsh): nao mudam o alvo

def aplicar_cd(base, args, incerto=False, home="", cdpath=False, pushd=False):
    """`cd`/`pushd`/`chdir` muda o dir dos segmentos SEGUINTES (`cd x && git push`). None =
    so o shell resolve: `cd -` (OLDPWD), `-N`/`+N` (pilha do zsh), `pushd -n`/flag desconhecida,
    `pushd` pelado (troca o topo da pilha), 2 operandos (zsh `cd velho novo` substitui no $PWD),
    e nome relativo NU com CDPATH ativo (o bash procura no CDPATH ANTES do cwd)."""
    ops, i = [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--" and not ops:
            ops += args[i:]   # depois de `--` tudo e operando, inclusive dir que comeca com `-`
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

# ---------- sentinel do lv7 (D8) ----------

def abrir_dir_sentinel(criar=False):
    """fd do dir dos sentinels (D9), so se for dir de verdade (O_NOFOLLOW), NOSSO e sem nenhum bit de
    grupo/outros. /tmp e world-writable com sticky bit: outro usuario pode criar o dir antes de nos
    (dono errado -> recusa, fail-closed) mas nao renomeia nem apaga o nosso. Todo acesso aos arquivos
    passa pelo fd (dir_fd), entao trocar o path depois desta checagem nao muda o dir lido.
    `criar` so no --arm: o PreToolUse nunca escreve. Devolve None = ausente/nao confiavel."""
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
    """Nome do sentinel de um trabalho: sha256(raiz|ramo)[:24]. Uma worktree ou branch = um arquivo, e
    o --arm de uma sessao nao sobrescreve mais o de outra (D9). O hash do diff fica de fora de proposito:
    rearmar o mesmo branch com diff novo SUBSTITUI o token velho. Colisao so troca um sentinel pelo
    outro: quem libera e o casamento exato do token inteiro, nao o nome do arquivo."""
    return hashlib.sha256(token.rsplit("|", 1)[0].encode("utf-8", "replace")).hexdigest()[:24]

def ler_seguro(nome, dfd):
    """Le arquivo do dir dos sentinels so se for regular, NAO symlink (O_NOFOLLOW) e NOSSO.
    Cobre o ataque classico de /tmp world-writable: outro usuario planta o
    sentinel (ou um symlink pra arquivo que ele controla) e abre o gate.
    O_NONBLOCK: open(O_RDONLY) num fifo plantado no path esperava um escritor, e o deny so saia pelo
    orcamento de tempo (3.5 s, motivo errado, ~1.5 s de margem ate o kill de 5 s do harness). Com a
    flag o open volta na hora e o fstat recusa; em arquivo regular nao muda nada (2026-10-06).
    Devolve None = ausente/nao confiavel; \x22\x22 = existe e esta vazio."""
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
    """Grava so em arquivo regular, nao-symlink e NOSSO, checando o dono ANTES de
    truncar. Cobre o sentinel virar primitiva de escrita/truncamento em arquivo de
    outro usuario. Devolve True so quando gravou de verdade.
    O_NONBLOCK: fifo sem leitor falha com ENXIO em vez de travar o --arm, que roda fora do orcamento
    de tempo (com leitor, o fstat recusa)."""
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
    """Identidade do trabalho revisado: repo + branch + hash do conteudo (commit de
    topo + diff nao commitado + untracked). Cobre o D8 nas duas direcoes: sentinel
    do repo A nao abre PR no repo B, e commit/edicao depois do review invalida a
    revisao. Sem repo nao ha contexto (\x22\x22) — e sentinel sem contexto e
    exatamente o booleano global que estamos matando."""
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
    """(hash, n) da tool call que consome o sentinel, pra graca (D9) aceitar so a REEMISSAO dela na
    forma do rtk-rewrite. O rewrite poe `rtk ` na frente dos comandos (`cd x && rtk gh pr create ...`)
    e tira espaco da ponta: o hash e do comando sem esses `rtk `, com BRANCO HORIZONTAL colapsado (quebra
    de linha NAO: no shell ela separa comandos, e `gh pr create\n--base x` viraria outra chamada), e `n`
    conta os `rtk `. So o Bash: o rtk-rewrite so tem matcher Bash, entao shell do lean-ctx e MCP nunca
    sao reescritos e nao tem graca (None).
    Nao decide nada sozinho: a linha reemitida passa pela analise inteira de novo e o token tem que
    casar exato."""
    if tool != "Bash":
        return None
    corpo = re.sub(r"[ \t]+", " ", _RTK_TOK.sub("", cmd)).strip()
    h = hashlib.sha256((cwd + "\x00" + corpo).encode("utf-8", "replace")).hexdigest()
    return h, len(_RTK_TOK.findall(cmd))

def graca(token, dfd):
    """Reemissao da chamada que acabou de consumir o sentinel: mesmo token exato, mesmo comando a menos
    dos `rtk ` do rewrite, MAIS `rtk ` do que a consumida tinha (e a forma reescrita, que o app aceita;
    a MESMA chamada repetida segue one-shot) e no maximo GRACA_S segundos depois.
    Devolve (vale, motivo do nao)."""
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
    """Claim atomico de `nome`: rename pra um nome UNICO e so depois unlink. Tool calls paralelas que
    leram o MESMO sentinel valido disputam aqui e so uma ganha (lv7 T2 2026-10-05). O claim era o
    proprio unlink, e no APFS dois unlinks paralelos do mesmo nome ja sairam os dois com sucesso
    (lv7 T2 2026-11-20: ~6-15/40 rodadas com 2 PRs por review, no HEAD tambem); rename: 0 em 80.
    Sobra `*.c<pid>.<rand>` se o hook morrer no meio: inofensiva, o sentinel ja foi gasto."""
    alvo = nome + ".c" + str(os.getpid()) + "." + os.urandom(4).hex()
    os.rename(nome, alvo, src_dir_fd=dfd, dst_dir_fd=dfd)
    try:
        os.unlink(alvo, dir_fd=dfd)
    except OSError:
        pass

def consumir(token, via):
    """one-shot: proximo PR exige lv7 novo (claim em _reivindicar). Consumir o sentinel grava o registro
    `.usado` (token, hora, chamada) da graca; passar pela graca reivindica o registro, entao a
    reemissao tambem e one-shot."""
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

# dirs cujo gate de PR passou nesta linha. O consumo do sentinel so sai no FIM do script, depois
# de TODOS os segmentos: sair no 1o `gh pr create` (out() faz sys.exit) liberava o resto da linha
# sem analise — `gh pr create; git push origin main` -> allow (lv7 T2 2026-10-04).
PR_LIBERADO = []
# PR que passou o gate em QUALQUER leitura da linha (continuacao em aspas, passada lexica). Decide o
# consumo no fim; PR_LIBERADO segue por leitura e so conta "mais de um PR". Descartar o PR de uma
# leitura deixava o sentinel sobrar quando so ela o via (lv7 rodada 4, N4).
PR_VISTO = []
# `pr-gate.sh --arm` na MESMA linha de um PR: o sentinel e consumido aqui, na analise, e o --arm
# roda DEPOIS e rearma — o proximo PR sai sem review (`gh pr create; bash pr-gate.sh --arm`,
# lv7 T2 2026-10-05). Acumula entre as passadas, como PR_VISTO.
REARME = []

def pr_gate(d, incerto=False):
    if PR_LIBERADO:
        deny("lv7: um sentinel libera UM PR e esta linha abre mais de um. Abra um por vez, com lv7 "
             "(e  bash ~/.claude/hooks/pr-gate.sh --arm) para cada.")
    if BASE_INCERTA:
        deny("lv7: o shell do lean-ctx roda num cwd proprio (persistido entre chamadas) que o gate nao "
             "ve, entao nao da pra provar em que repo o PR sera aberto. Passe `cwd` explicito ou use o Bash.")
    if incerto:
        # o sentinel casaria com o dir que o gate ACHA, e o gh abriria o PR de outro repo/branch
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
    PR_LIBERADO.append(atual)     # NAO decide aqui: segmento posterior ainda pode negar (ver o fim)
    PR_VISTO.append((atual, via))

# ---------- tokenizer ----------

def _abre_heredoc(s, i):
    """s[i:] comeca com `<<` (nao `<<<`). Le operador + PALAVRA como o bash: ate metacaractere sem
    aspas, com remocao de aspas/barra (`<<END-1`, `<<"E"OF`, `<<\\EOF`). Devolve
    (fim, delim, citado, tira_tab) ou None (sem palavra)."""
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
                j += 2; continue      # `<<EO\<LF>F`: continuacao, a palavra e EOF (sem citar)
            w.append(s[j + 1:j + 2]); citado = True; j += 2; continue
        if c in (_SQ, _DQ):
            k = s.find(c, j + 1)
            k = n if k == -1 else k
            w.append(s[j + 1:k]); citado = True; j = k + 1; continue
        if c in "$" + _BT:
            _AMBIGUO.append(s[i:j + 2])   # `<<${<LF>}`: o bash le `${..}` (multi-linha) como PALAVRA
        w.append(c); j += 1
    if not w and not citado:
        return None
    if s[j:j + 1] == "(":
        _AMBIGUO.append(s[i:j + 1])   # `<<EOF(..`: o zsh segue a PALAVRA num grupo de glob (multi-linha)
    return j, "".join(w), citado, tab

def _meio_palavra(s, j):
    """s[j] esta colado numa palavra: o char antes nao e metacaractere, ou e um escapado (`\\(`).
    `=(` no inicio de palavra e process-subst do zsh, nao conta."""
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
    """s[j] == "(" colado numa palavra: o zsh le `x(..)` como grupo de padrao, onde `<<` nao abre
    heredoc e o grupo atravessa linhas; o bash da erro de sintaxe e RODA a linha seguinte. True se um
    `<<` aparece antes do grupo fechar: ninguem sabe que linhas sao corpo (`<(]=(<<EOF); git push`)."""
    prof, k, n = 0, j, len(s)
    while k < n:
        ch = s[k]
        if ch == _BS:
            k += 2; continue
        if ch in (_SQ, _DQ, _BT) or (ch == "$" and s[k + 1:k + 2] in ("(", "{")):
            k = _fim(s, k); continue     # `arr=($(cat <<EOF..))`: o heredoc e da $( ), nao do grupo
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

# Heredoc dentro de $( )/<( )/>( ) que cada shell fecha num lugar (rodada 2 do lv7): abertura com o
# `)` na MESMA linha (`$(cat <<EOF)`: o bash le o corpo das linhas SEGUINTES, o zsh deixa vazio e as
# RODA) e linha `EOF x)`/`EOFX)`/`EOF )` (o bash 5 fecha no delimitador e le o resto como shell, o
# zsh segue no corpo). O gate nao escolhe: anota aqui e o fim da analise nega.
_AMBIGUO = []

def _pula_corpos(s, j, pend):
    """dentro de $( ): pula os corpos dos heredocs pendentes a partir da linha em j. Fim = linha
    igual ao delimitador; `EOF)` tambem fecha (o bash fecha a substituicao no `)`, o zsh recusa a
    linha). Linha que comeca com o delimitador e tem `)` adiante: leitura do bash (fecha) + _AMBIGUO."""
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

# Leitura do bash 3.2 (/bin/sh e /bin/bash do macOS) de $( ) com heredoc: conta aspas e parenteses
# ATE dentro do corpo — `$(cat <<EOF<LF>x)<LF>git push ..<LF>EOF<LF>)` fecha no `x)` e roda o push.
# Pegar o MENOR fechamento numa passada so expunha um rabo que comeca no meio do corpo, onde uma
# aspa do texto engolia o push de verdade (rodada 3 do lv7). Agora: _DIVERGE anota que as leituras
# discordam e o fim da analise roda tudo de novo com _LEXICO ligado; nega se QUALQUER passada negar.
_LEXICO = []
_DIVERGE = []
_EM_LEXICO = []   # dentro de uma varredura lexica: aninhados tambem (o 3.2 nao ve heredoc em nenhum)

def _fim_ansi(s, i):
    """s[i:] comeca com $<SQ>: indice logo APOS a <SQ> que fecha (barra escapa: $<SQ>\\<SQ>)<SQ>
    e UMA aspa e um parentese, nao o fim da $( ))."""
    j, n = i + 2, len(s)
    while j < n and s[j] != _SQ:
        j += 2 if s[j] == _BS else 1
    return min(n, j + 1)

def _varre_paren(s, p, zsh, arit, lexico):
    """(fim, heredoc_visto, aritmetica_valida) — ver _fecha_paren."""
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
                    break                      # `$((cd x); git push ..)`: nao fecha com `))`
                if pend:
                    _AMBIGUO.append(s[p:j + 1])    # `$(cat <<EOF)`: corpo nas linhas de fora? (ver _AMBIGUO)
                return j + 1, hd, True
        j += 1
    if dupla:
        # sem `))` o bash e o zsh leem `$( (..) ..)`: substituicao com subshell, NAO aritmetica
        _f2, _hd2, _ok2 = _varre_paren(s, p, zsh, False, lexico)
        return _f2, hd or _hd2, False
    return n, hd, True

def _fecha_paren(s, p, zsh=False, arit=False, lexico=False):
    """s[p] == "(" (apos $ < > =, ou o 1o de `((`). Indice logo APOS o ) que fecha, lendo o corpo
    como o bash: aspas/crase/$( )/${ }/$<SQ>..<SQ> aninham (rodada 15 A), `# ..` comenta ate o fim da
    linha e corpo de heredoc e pulado — `"$(cat <<\x27EOF\x27 .. don\x27t .. EOF)"`: a aspa do TEXTO abria
    um span que engolia o resto da linha, push incluso. arit ($(( )), (( ))): `<<` e shift, nao
    heredoc — e so vale se fechar com `))`. lexico=True e a leitura do bash 3.2 (ver _LEXICO)."""
    if lexico or _EM_LEXICO:
        _EM_LEXICO.append(1)
        try:
            return _varre_paren(s, p, zsh, arit, True)[0]
        finally:
            _EM_LEXICO.pop()
    fim, hd, _ok = _varre_paren(s, p, zsh, arit, False)
    if hd:
        lex = _fecha_paren(s, p, zsh, arit, True)
        if lex != fim and lex < len(s):        # lex sem fecho: o 3.2 da erro de sintaxe e nada roda
            _DIVERGE.append(s[p:lex])
            if _LEXICO:
                return lex
    return fim

def _aritmetica(s, p):
    """s[p:p+2] == "((": indice apos o `))` se for aritmetica de verdade; None = `( (..) ..)`."""
    fim, _hd, ok = _varre_paren(s, p, False, True, bool(_EM_LEXICO))
    return fim if ok else None

def _fim(s, i, zsh=False, dq=False):
    """indice logo APOS o construto que abre em s[i] (aspas, crase, $( )/<( )/>( )/=( ), ${ }),
    aninhando como o shell: dentro de "..." e de ${ } um $( )/${ }/crase abre contexto novo (o
    `"$(echo \x27"\x27)"` desalinhava as aspas e escondia o `; git push` seguinte). zsh=True: o zsh conta
    `{` nu dentro de ${ } e, entre aspas duplas, a aspa simples ali e literal — o bash nao. Quem
    divide compara as duas leituras (ver _fluxo). Sem fechamento -> len(s)."""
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
    """(fim, diverge): fim = o MENOR dos fechamentos bash/zsh (expoe mais texto a analise)."""
    jb, jz = _fim(s, i), _fim(s, i, True)
    return min(jb, jz), jb != jz

def _manter_so_subst(texto):
    """num corpo de heredoc NAO-citado o shell so expande substituicoes: mantem $(...) / <(...) /
    >(...) / crase / ${...} (que podem rodar git push) e apaga o resto — assim um `git push` LITERAL
    escrito num script gerado vira dado (allow) mas $(git push) continua analisavel (deny). Cada pedaco
    mantido vai como ARGUMENTO de `:` numa linha propria: a substituicao roda (o corpo segue analisado),
    mas a SAIDA e dado do heredoc, nunca comando. Solto, `$(hostname)` virava cabeca de comando e
    `${USER} $(hostname)` um comando de nome dinamico (deny falso em `cat > f <<EOF`)."""
    out, i, n = [], 0, len(texto)

    def guarda(pedaco):
        out.append(_NL + ": " + pedaco + _NL)
    while i < n:
        c = texto[i]
        if c == _BS:
            # `\$(`/`\${`/`\``: literal no corpo. Sem isto o `$(` sem fecho ia pro texto da analise e
            # engolia as linhas DEPOIS do heredoc (push incluso)
            out.append(_NL if texto[i + 1:i + 2] == _NL else " "); i += 2; continue
        if c in "$<>" and texto[i + 1:i + 2] == "(":
            j = _fecha_paren(texto, i + 1, False, texto.startswith("$((", i))
            if texto[j - 1:j] != ")":
                _AMBIGUO.append(texto[i:i + 40])   # `$(` sem `)` no corpo: o shell erra e segue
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
    """s[k] e LF precedido por um run IMPAR de barras: continuacao de linha."""
    b = k
    while b > 0 and s[b - 1] == _BS:
        b -= 1
    return (k - b) % 2 == 1

def _corpo_topo(cmd, i, delim, citado, tab):
    """corpo de heredoc de topo a partir de i: (inicio da linha do delimitador, fim dela) ou
    (len, None) sem delimitador. Fecha so linha EXATAMENTE igual (ver _heredoc_partes)."""
    n = len(cmd)
    while i < n:
        k = cmd.find(_NL, i)
        while not citado and k != -1 and _barra_impar(cmd, k):
            k = cmd.find(_NL, k + 1)        # linha LOGICA (continuacao no corpo nao-citado)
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
    """corta cmd em [("t", texto de shell, _) | ("c", corpo cru, citado)] lendo heredoc como o
    shell: abertura so FORA de aspas (rodada 14), de ${ } e de aritmetica — `echo $((1<<n))` e
    `${x:-<<EOF}` nao abrem heredoc, e trata-los como um engolia as linhas seguintes (push
    incluso); `<<<` e here-string; delimitador e a PALAVRA inteira (`<<END-1`); varios heredocs
    na mesma linha (`cat <<A <<B`) tem corpos em sequencia; fecha a linha EXATAMENTE igual ao
    delimitador (`<<-`: sem tabs a esquerda) — `  EOF` nao fecha, nem `EOF)` (no topo os dois shells
    seguem no corpo: `EOF)\x27` abria aspa e escondia o push depois do EOF de verdade). Corpo NAO-citado
    tem barra+LF como continuacao: `EO\\<LF>F` fecha. $( )/<( )/>( ) entram inteiros: heredoc la
    dentro e da substituicao (_fecha_paren), nao do topo."""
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
                # `${y:-{} <<EOF`: o bash fecha no 1o `}` e abre o heredoc, o zsh aninha o `{` e roda o "corpo"
                # como comando. Nenhuma das leituras e segura pra descartar o corpo (lv7 T2 rodada 12)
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
                _AMBIGUO.append(cmd[i:i + 40])      # $( )/<( ): bash e zsh fecham em lugares diferentes e ha heredoc depois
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
    """remove corpo de heredoc (ver _heredoc_partes). modo=todos: descarta todo corpo (analise
    de pipe-sink). modo=literal: delim citado -> descarta; delim nao-citado -> mantem so substituicoes."""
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
    """corpo de heredoc lido por interpretador e CODIGO (`python3 - <<PY` com open(".env"), `cat <<JS |
    node`): o sem_heredoc_literal descarta o corpo antes da analise, entao o guard de leitura nunca o
    via (lv7 T2 E5). Linha do opener sem interpretador = dado (script gerado, body de PR). Devolve o
    nome sensivel achado, ou None."""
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

# `function f {`, `function f g {`, `function {` (zsh, anonima: roda ja): o `{` abre o corpo
_FUNC_KW = re.compile(r"function(?:\s+[^\s;&|(){}<>]+)*")
# palavras que podem preceder `[[` como comando composto (fora disso `[[` e argumento, ver _fluxo)
_ANTES_COND = {"if", "elif", "while", "until", "then", "do", "else", "!", "time"}
# ...e `(`/`((` de comando: `case x in (a)`, `for ((..))`, `coproc (..)`. Depois de outra palavra o `(` e
# glob do zsh/extglob do bash (ou erro de sintaxe)
_ANTES_PAREN = _ANTES_COND | {"in", "for", "coproc", "function"}

def segmentos(cmd):
    """split ciente de aspas em ; & | newline E nos operadores de grupo ( ) { }.
    Sem os grupos, `(git push origin master)` e `{ git push ...; }` viravam UM token
    cuja cabeca nunca era `git`, e o branch guard nem rodava (2026-09-22)."""
    res, cur = [], ""
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if ch == "\\":
            cur += ch                                     # escape: `\;` `\&` `\|` viram literais, nao separam
            if i + 1 < len(cmd):
                cur += cmd[i + 1]; i += 2; continue
            i += 1; continue
        elif (ch in "\"\x27`" or ((ch == "$" or ch in "<>") and cmd[i + 1:i + 2] == "(")
              or (ch == "$" and cmd[i + 1:i + 2] == "{")):
            k = _span(cmd, i)[0]
            cur += cmd[i:k]; i = k; continue             # aspas, crase, $(...)/<(...)/>(...), ${...} opacos; subshell ( ) divide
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
            # abre grupo `{ ... ; }` (o `{` do bash exige espaco a seguir)
            res.append(cur); cur = ""
        elif ch == "}" and (cur.strip() == "" or cur.rstrip().endswith(";")):
            res.append(cur); cur = ""
        else:
            cur += ch
        i += 1
    res.append(cur)
    return [s.strip() for s in res if s.strip()]

# `<`/`>` entre aspas ou escapados viram estes marcadores antes do shlex, que perde a aspa: `git push origin
# \x27>x:master\x27` e `cd \x27>x\x27` sao OPERANDOS, e o sem_redir os jogava fora como redirect (lv7 T2 rodada 11)
# todos os caracteres que formam operador (`>\x27&\x27` colado vira `>&` cru e comia a palavra seguinte como alvo)
_LIT = {ch: chr(0xE000 + k) for k, ch in enumerate("<>&|!-")}
_LIT_INV = {v: k for k, v in _LIT.items()}
_LIT_RE = re.compile("[" + "".join(_LIT.values()) + "]")


class _Redir(str):
    """palavra que o shell le como redirecionamento: o operador (`>`, `2>&`, `<<<`, `{fd}>`...) veio FORA de aspas.
    Marcada por token, lida do token cru (antes de desfazer os marcadores): um set por texto colidia (`echo
    \x27>x\x27; gh >x pr create`) e `gh >"a>b" pr create` virava literal inteiro (lv7 T2 rodada 12). `op` = tamanho
    do operador; `puro` = o alvo e a proxima palavra."""
    op = 0
    puro = False


def _rq(a):
    """shlex.quote pra redespachar palavras. Redirecionamento de verdade volta com o operador cru e o alvo citado
    (`xargs gh >"x y" pr create` -> `gh >\x27x y\x27 pr create`); citado inteiro viraria OPERANDO. Palavra que
    nao veio do tokens() (valor de variavel, `$(command -v ..)`) e sempre citada: o shell nao rele redirect
    em resultado de expansao (`s=\x27git push origin >x:master\x27; $s` empurra para master)."""
    if isinstance(a, _Redir):
        return a[:a.op] + (shlex.quote(a[a.op:]) if a[a.op:] else "")
    return shlex.quote(a)

_FD_NOMEADO = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")   # `{fd}>x`: prefixo do redirect, como o `2` de `2>x`

def _solta_redir(seg):
    """`cat<.env`, `grep KEY<.env`, `git push origin master>/dev/null`: o shell separa o redirecionamento
    colado na palavra, o shlex nao. A palavra inteira virava a cabeca (`cat<.env` nao e leitor) ou o
    refspec (`master>/dev/null` nao e master) e nenhum guard via o alvo (lv7 T2 rodada 5). Poe espaco
    antes do `<`/`>` fora de aspas; numero de fd (`2>`), operador composto (`>>`, `<<`, `>&`) e `<(` ficam."""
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
            # `master&>/dev/null` e `&>` (stdout+stderr), nao background: o `segmentos` antigo cortava no
            # `&` e negava por acaso, o `_fluxo` do master nao corta (lv7 T2 rodada 8)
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
        # os marcadores sao do gate: escritos pelo usuario, seriam restaurados como `<`/`>` e o gate leria um
        # caminho diferente do que o shell abre (`cd "\ue001x"` lido como `cd ">x"`; lv7 T2 rodada 12)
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
            m = _REDIR.match(tk)          # cru: `<`/`>` de aspa ou escape viraram marcador e nao casam
            if _LIT_RE.search(tk):
                tk = _LIT_RE.sub(lambda x: _LIT_INV[x.group(0)], tk)
            if m:
                tk = _Redir(tk)
                tk.op, tk.puro = m.end(), m.end() == len(tk)
            _t.append(tk)
        t = _t
    return _desembrulha(t)

# Wrappers que rodam o resto como comando sem a forma `wrapper cmd...` (lv7 T2 item 4, T1 N1):
# `rtk proxy|err|test|summary <cmd>`, `rtk run <args>` / `-c <str>` (sh -c dos args juntados),
# `lean-ctx|lcx -c <str>` / `raw <str>` e os runners de pacote (`pnpm exec`, `npx`, `uv run`...). Sem
# desembrulhar, a cabeca virava `proxy`/`run`/`exec` e nenhum guard via o git/gh/cat real. E denylist:
# o catch-all de git/gh embrulhado (principal) cobre o resto da classe.
RTK_EXEC = {"proxy", "err", "test", "summary"}
# subcomandos do rtk que IMPRIMEM o arquivo: `rtk read .env` mostra o secret, e o rtk-rewrite troca `cat`
# por `rtk read`. Viram `cat` pro guard de leitura (lv7 T2 E6). grep/rg/find/curl/wget ja caem no
# leitor/exfil nativo: o `rtk` e WRAPPER e sai da frente.
RTK_LEITOR = {"read", "smart", "log", "diff", "json"}
# runner -> subcomandos que rodam o resto (None: o resto direto). Nome proprio: o RUNNERS do master (set,
# re-despacho de git/gh no _seg_corpo) sombreava este dict no merge. Os ENV_RUNNERS (mise, direnv...)
# ficam de fora: carregam ambiente de arquivo e o bloco do _seg_corpo os trata como env desconhecido.
RUNNER_SUBS = {"pnpm": {"exec", "dlx"}, "npm": {"exec", "x"}, "yarn": {"exec", "dlx"}, "bun": {"x", "exec"},
               "uv": {"run"}, "bundle": {"exec"}, "poetry": {"run"}, "pipx": {"run"},
               "npx": None, "pnpx": None, "bunx": None, "uvx": None, "xcrun": None}
# flags do uv/uvx com valor SEPARADO: sem pular o valor, `uv run --with requests pr.py` virava a cabeca
# `requests` e o pr.py sumia do bloco 1b (lv7 T1 re-verify EC003). A forma colada (`--with=x`) ja passava.
_UV_VALOR = {"--with", "--with-editable", "--with-requirements", "--python", "-p", "--project", "--directory",
             "--env-file", "--extra", "--no-extra", "--group", "--no-group", "--only-group", "--package", "--from",
             "--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f",
             "--refresh-package", "--reinstall-package", "--upgrade-package", "-P", "--config-file", "--cache-dir",
             "--color", "--python-preference", "--resolution", "--prerelease", "--exclude-newer",
             "--index-strategy", "--keyring-provider", "--link-mode", "--config-setting", "-C"}

def _como_sh_c(resto):
    """args de `rtk run` / `lean-ctx raw|-c` -> o programa que o shell roda: o valor de -c/--command
    e os posicionais, TUDO juntado por espaco. O lean-ctx faz isso (`lean-ctx -c echo A B C` imprime
    `A B C`): juntar com quebra de linha separava `git` de `push origin master` e o push escapava
    (lv7 T2 E1)."""
    partes, n = [], 0
    while n < len(resto) and resto[n].startswith("-"):
        a = resto[n]
        if a == "--":
            n += 1
            break
        # depois do -c TUDO e comando, flag inclusive: `lean-ctx -c rm -rf ~/x` roda `rm -rf ~/x`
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
    # flag no COMECO do comando montado e do wrapper, nao o comando: `lean-ctx -c --raw cat .env` roda
    # `cat .env` (o --raw so desliga a compressao). Sem tirar, a cabeca virava `--raw` e nada era
    # analisado (lv7 T2 R1, regressao do E1).
    # So FLAG PURA sai: com `-\S*` o token ` -x;cat .env` contava como flag e o `cat` sumia da analise,
    # e o `rtk run` joga a string num `sh -c` (re-review T2 rodada 4). Sobrou vazio = nao tira nada.
    def _sem_flag_ini(prog):
        p = re.sub(r"^\s*(?:-[\w-]*(?:=[\w./-]*)?(?:\s+|$))+", "", prog)
        return p if p.strip() else prog
    plano = _sem_flag_ini(" ".join(partes))
    # o gate nao sabe se o wrapper re-quota os args ao juntar: `-c --raw bash -c "cat .env"` vira
    # `bash -c cat .env` na juncao crua e `bash -c "cat .env"` re-quotado. As duas leituras, uma por linha.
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
            # flag do wrapper ANTES do -c/raw (`lean-ctx --raw -c ...`) nao esconde o comando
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
                # `npx -c "git push"`/`npm exec --call=..`: o valor e codigo de shell. Procura ate o `--`, nao
                # so no prefixo de flags: flag com valor antes (`npx -p x --call=..`, `--registry r`) parava a
                # varredura no valor (lv7 T2 rodada 9). Depois do -c TUDO e comando (`pnpm exec -c git push
                # origin master`: no pnpm o -c e booleano e o comando sao os posicionais), e o que vem antes
                # tambem: com cabeca antes do -c (`npx eslint -c x.js`), o -c pode ser do comando e nao do runner,
                # entao as duas leituras rodam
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
                    # o comando INTEIRO, -c incluso: `uv run python -c "open(..)"` e o -c do python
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

# `--call=<corpo>`/`--command=`/`--run=`/`-c=<corpo>`/`-c<corpo>` (lv7 T2 rodada 8: so a forma separada casava)
_RUNNER_C_COLADO = re.compile(r"(?:--call|--command|--run)=(.*)|-c=?(.+)", re.S)
_RUNNER_C = ("-c", "--call", "--command", "--run")

def nome(tok):
    _t = (tok or "").lstrip("\\=")
    if re.fullmatch(r"\$\{[^{}]*\}", _t) or re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", _t):
        # SO um ${...} puro ou $VAR puro escapa do basename: o / interno de ${SHELL##*/} fazia
        # basename devolver } (keyword) e o skip-loop de _shell_le_stdin comia a cabeca. Mas
        # $HOME/bin/bash, ${HOME}/bin/bat etc SAO paths -> basename normal (senao o guard de
        # secret/interpreter/shell perdia a cabeca real). rodada 16 F19 vs rodada 17 item 3/item 12.
        return _t.lower()
    return os.path.basename(_t).lower()

def substituicoes(cmd, so_exec=False):
    # corpos que EXECUTAM: $(...), <(...), >(...), crase e (salvo so_exec) ${x:-cmd}/:=/:+/:?.
    # Ciente de aspas: dentro de aspas SIMPLES nada expande. so_exec=True (usado pelo sink de
    # pipe) NAO devolve o default de param-expansion: ${x:-/bin/sh} sozinho nunca e alimentado
    # por um pipe, entao trata-lo como estagio 0 era falso-positivo (rodada 15 B: exec ${SHELL:-...}).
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
        if c in "$<>" and cmd[i + 1:i + 2] == "(" and (c == "$" or q is None):   # `"<("` e literal
            _ja = _aritmetica(cmd, i + 1) if cmd.startswith("$((", i) else None
            if _ja is not None:
                # $(( )) e aritmetica: so a substituicao aninhada roda. Devolver o corpo fazia `$(date +%s)`
                # virar cabeca de comando (`echo $(( $(date +%s) % 60 ))`, `echo $(( $n + 1 ))` negados)
                achados += substituicoes(cmd[i + 3:_ja - 2], so_exec)
                i = _ja; continue
            j = _fecha_paren(cmd, i + 1, False, cmd.startswith("$((", i))   # $(( )): `<<` e shift
            # sem fecho: o corpo vai ate o fim (o [:j-1] comia o `r` de `master`)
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
                    # default sem aspas na CABECA sofre word-split: `${x:-git<LF>push origin master}`
                    # vira `git push origin master` no bash -> newline/tab do default viram espaco
                    _df = m.group(1)
                    achados.append(_df if ("$(" in _df or _BT in _df) else re.sub(r"[\n\t]", " ", _df))
                i += m.end(); continue
        i += 1
    return [a for a in achados if a.strip()]

def _fluxo(cmd):
    """Como `segmentos`, mas devolve tambem os OPERADORES entre eles: [("s", texto) | ("op", x)],
    x em ; & && || | ( ) { }. O `cd`/export/GIT_DIR de um segmento so vale pros seguintes se o shell
    o executou com certeza: `false && cd F; git push`, `(cd F); git push`, `cd F | cat`, `cd F &`
    rodam o push no dir ANTIGO. `segmentos` jogava o operador fora e o gate aplicava o cd assim mesmo.
    `>&`/`<&`/`&>` sao redirecionamento, nao background (`cd x >/dev/null 2>&1 && git push`).
    Aspas/crase/$( )/${ } sao opacos (`echo ${x:-;cd F;:}` e UMA palavra, nao tres comandos); se
    bash e zsh os fecham em lugares diferentes, corta no menor e marca ("x", None): estado incerto.
    `[[ .. ]]` e uma expressao: && || | ( ) e LF la dentro nao cortam (ver _ANTES_COND)."""
    res, cur, i, n, diverge = [], "", 0, len(cmd), False
    cond, pc = False, 0   # dentro de [[ ]] / ( abertos nele

    def red_fim(sufs):
        # `cur` termina num operador de redirect NAO escapado? (`\>|`/`\>&`: o `>` e literal e o `|`/`&`
        # que vem depois e pipe/background de verdade). Conta as `\` antes do operador: par = nao escapa.
        for sf in sufs:
            if cur.endswith(sf):
                base = cur[:len(cur) - len(sf)]
                if (len(base) - len(base.rstrip(_BS))) % 2 == 0:
                    return True
        return False

    def palavra_depois(k):
        # `if [[ x ]] then git push ..`, `while (( x )) do ..` (bash 5 e zsh): a palavra depois do fecho ja e
        # comando. Redirecionamento (`]]>f`, `2>/dev/null`) e do proprio [[/((
        while k < n and cmd[k] in " \t":
            k += 1
        return k < n and cmd[k] not in ";&|)}" + _NL and \
            not re.match(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?[<>]", cmd[k:])

    def corta(op):
        nonlocal cur, cond
        if cur.strip():
            res.append(("s", cur.strip()))
        cur, cond = "", False     # qualquer corte encerra o [[ (`[[ a; git push ..`: erro no shell, corta cedo)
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
            # fecha em QUALQUER `]]` (`(a)]]`, `]]>f`): fechar cedo so volta a cortar, nunca esconde comando
            cur += "]]"; cond = False; i += 2
            # so `]]` seguido de espaco e fecho com comando depois; colado (`[[:upper:]]*`, `]]x`) e a mesma
            # palavra nos dois shells: cortar ali fazia o `*` virar cabeca com glob (`[[ $x == [[:upper:]]* ]]`)
            if cmd[i:i + 1] in (" ", "\t") and palavra_depois(i):
                corta(";")
            continue
        elif cond and ch == ")" and pc == 0:
            corta(")")         # `)` sem `(` aberto no [[ fecha outra coisa (padrao de case `[[ )`)
        elif cond and (ch in "|()" or ch == _NL or cmd.startswith("&&", i)):
            # `[[ -n "$x" && "$x" == y ]]`, `[[ $v =~ ^v([0-9]+) ]]`: cortar fazia `"$x" == y ]]` virar comando.
            # Comando la dentro e erro de sintaxe nos dois shells; $( ) no [[ segue analisado
            pc += (ch == "(") - (ch == ")")
            _op = cmd[i:i + 2] if cmd[i:i + 2] in ("&&", "||") else ch
            cur += _op; i += len(_op); continue
        elif (cmd.startswith("[[", i) and cmd[i + 2:i + 3] in ("", " ", "\t", _NL)
              and all(w in _ANTES_COND for w in cur.split())):
            cur += "[["; cond, pc = True, 0; i += 2; continue
        elif (cmd.startswith("((", i) and all(w in _ANTES_PAREN for w in cur.split())
              and _aritmetica(cmd, i) is not None):
            # `(( x = (1+2)*3 ))`, `for ((i=0;..))`: aritmetica de comando e opaca, como `$(( ))` (cortar no `(`
            # de dentro fazia `* 3` virar cabeca com glob). O zsh acha o `))` ignorando aspas, o bash nao: se
            # divergem, o resto da linha roda num shell e no outro e aritmetica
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
            while i + 1 < n and cmd[i + 1] in ";&":    # ;; ;& ;;& do case
                i += 1
        elif ch == _NL:
            corta(";")
        elif ch == "&":
            if cmd[i + 1:i + 2] == "&":
                corta("&&"); i += 1
            else:
                corta("&")
                if cmd[i + 1:i + 2] == "!":            # `&!` (zsh: background + disown) e UM operador:
                    i += 1                             # `echo a &!git push` roda o git push
        elif ch == "|" and red_fim((">", ">&")):
            cur += ch                                  # >| (sobrescreve com noclobber): redirecionamento
        elif ch == "|":
            if cmd[i + 1:i + 2] == "|":
                corta("||"); i += 1
            else:
                corta("|")
                if cmd[i + 1:i + 2] == "&":            # |& = pipe de stdout+stderr
                    i += 1
        elif ch in "()":
            if (ch == "(" and cur.strip() and cur[-1] != "=" and not re.match(r"\(\s*\)", cmd[i:])
                    and (not cur[-1].isspace() or cur.split()[-1] not in _ANTES_PAREN)):
                # ( colado ou depois de uma palavra: no zsh e glob (`/usr/bin/(git|x)`, `git(.)`, `origin
                # (master|x)`), no bash extglob `@(..)`; senao erro de sintaxe. Fora: `a=(`, `f()`, `function f ()`,
                # $( <( (( e subshell depois de palavra-chave (`if (`, `in (`, `time (`)
                deny("( depois de uma palavra (/usr/bin/(git|x), git(.), origin (master|x), @(...)): no zsh e "
                     "no extglob do bash e glob que o shell expande contra o disco, e o gate nao sabe o "
                     "resultado. Escreva o nome literal.")
            corta(ch)
        elif (ch == "{" and (cur.strip() == "" or _FUNC_KW.fullmatch(cur.strip()))
              and cmd[i + 1:i + 2] in (" ", "\t", _NL)):
            corta("{")             # `function f { git push ..; }`: o `{` era arg de f e o corpo sumia
        elif ch == "}" and cur.strip() == "":
            corta("}")
        else:
            cur += ch
        i += 1
    corta(None)
    return ([("x", None)] if diverge else []) + res

def _arvore(fl):
    """Parser descendente do `_fluxo`: lista = [(andor, sep)], andor = [(op, pipeline)],
    pipeline = [comando], comando = ("s", texto) | ("sub", lista) | ("grupo", lista)
    | ("arr", texto_da_atribuicao, lista_de_elementos).
    Devolve (lista, torto): torto = sintaxe que o parser nao modela (`f() {..}`, `a=(..)`, `case x
    in a)`, parenteses desbalanceados) -> quem chama trata todo estado como incerto."""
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
                # `a=( .. )`/`a+=( .. )`: os elementos sao PALAVRAS (as substituicoes rodam, a saida e
                # dado). Antes virava subshell e `$( )` de elemento passava por cabeca de comando.
                pos[0] += 1
                corpo = lista(")")
                if olha() == ("op", ")"):
                    pos[0] += 1
                torto[0] = True   # segue fora do modelo, como antes: estado incerto no resto da linha
                no = ("arr", v, corpo)
        else:
            torto[0] = True       # operador sem comando antes (`&& x`, `| x`) ou fim de entrada
            if k is not None:
                pos[0] += 1
            return ("vazio",)
        if olha()[0] == "s" or olha() in (("op", "("), ("op", "{")):
            torto[0] = True       # justaposicao sem operador: `f() {..}`, `a=(x y)`, `() { .. }` do zsh
        return no

    return lista(None), torto[0]

# primeira palavra de segmento que abre/fecha comando composto: o que vem dentro e condicional
# (`if x; then cd F; fi`). O parser nao modela -> estado incerto la dentro (ver _controle).
# Fecha so pela palavra CRUA: `\x27fi\x27`/`\fi`/`"done"` sao comandos comuns pro shell, e conta-los
# como fechamento tirava o `cd` de dentro do if da incerteza. `end` (fecha foreach do zsh) fica de
# fora: no bash e comando comum, e sem ele o resto da linha so fica mais incerto (fail-closed).
ABRE_CTL = {"if", "while", "until", "for", "select", "case", "foreach"}
FECHA_CTL = {"fi", "done", "esac"}

def sem_flags(args):
    return [a for a in args if not a.startswith("-")]

def branch_atual(d):
    # sem --short: com uma tag `master` ao lado do branch, --short devolve `heads/master` e o
    # `git push origin HEAD` em master passava (mesma correcao do guard do gh repo create)
    return re.sub(r"^refs/heads/", "", git_out(d, ["symbolic-ref", "HEAD"], timeout=2))

def cfg(d, chave, ctx=None, todos=False):
    return git_out(d, ["config", "--get-all" if todos else "--get", chave], 2, ctx)

COM_VALOR = {"-o", "--push-option", "--receive-pack", "--exec", "--repo"}
# opcoes GLOBAIS do git (antes do subcomando) que consomem o token seguinte
GIT_OPT_VAL = {"-C", "-c", "--git-dir", "--work-tree", "--namespace",
               "--super-prefix", "--config-env", "--attr-source"}

# Wrappers e as flags de cada um que consomem o token seguinte (`nice -n 10`, `env -u X`).
# Sem consumir a flag, `env -i git push` deixava `cabeca` virar `-i` e NENHUM guard rodava.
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
# letras de flag CURTA que levam valor, p/ ler cluster como o getopt (GNU e BSD/macOS)
WRAP_LETRAS = {"env": "uCPSaLU", "sudo": "CDghpRrtTUu", "doas": "uC", "nice": "n", "time": "of",
               "timeout": "sk", "stdbuf": "ioe", "xargs": "IJRSnPsLEda", "ionice": "cnp",
               "caffeinate": "tw", "exec": "a"}

def _cluster(nm, flag):
    """flag curta de wrapper lida como o getopt: [(letra, valor)], valor None = sem valor, "" = o
    PROXIMO token. `env -iu X` = -i e -u X; `env -ui X` = -u com valor `i` (X ja e o comando);
    `sudo -nu root` = -n e -u root. Sem isso o X/root virava a cabeca e o push passava (rodada 2)."""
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
    """o token SEGUINTE e o valor desta flag do wrapper `nm`?"""
    if WRAP_FLAG_VAL.get(nm, _NUNCA).match(flag):
        return True
    cl = _cluster(nm, flag)
    return bool(cl) and cl[-1][1] == ""

def _wrap_codigo(nm, flag):
    """flag de wrapper cujo VALOR e um comando a analisar (nao opaco): env -S/--split-string roda a
    string. Devolve o valor colado, "" = proximo token, None = nao e."""
    if nm != "env":
        return None
    m = re.fullmatch(r"--split-string(?:=(.*))?", flag, re.S)
    if m:
        return m.group(1) or ""
    cl = _cluster(nm, flag)
    if cl and cl[-1][0] == "S":
        return cl[-1][1]
    return None

# Opcoes globais do git (antes do subcomando) cujo valor e o PROXIMO token (forma com espaco).
# `git --namespace foo push` fazia `foo` virar o subcomando e o guard era pulado (2026-09-22).
# `--exec-path`/`--html-path` NAO entram: sem `=` elas imprimem e saem, nao consomem token.
VALUED_GLOBAL = {"--namespace", "--config-env", "--attr-source", "--super-prefix"}

# Allowlist: subcomandos do git locais/read-only que NAO empurram pra um remoto. Verbo
# resolvido (pos-alias) fora desta lista e que nao seja push explicito -> deny. Blocklist
# perdia toda rodada (send-pack, subtree, town, machete...); allowlist fecha o desconhecido.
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
    # read/plumbing comuns — negar isto desligava o gate (falso-positivo, 2026-09-22):
    "rev-list", "diff-index", "diff-files", "show-ref", "show-branch", "cherry",
    "merge-tree", "commit-tree", "write-tree", "read-tree", "mktree", "patch-id",
    "var", "interpret-trailers", "mailinfo", "mailsplit", "stripspace", "check-mailmap",
    "verify-pack", "index-pack", "pack-objects", "unpack-objects", "pack-refs",
    "prune-packed", "check-ref-format", "get-tar-commit-id", "diff", "column",
    "repack", "prune", "commit-graph", "multi-pack-index", "replace", "fast-export",
    "merge-file", "checkout-index", "update-server-info", "diff-tree",
}

# carriers de comando: o git executa um comando externo nomeado por estas envs/chaves durante um
# verbo senao-seguro (editor, pager, diff/ssh/hook/textconv/filter externos). Um `git push` ali e
# disparado pelo GIT, nao vira Bash tool call, e escapa do gate — mesma classe de `rebase --exec`,
# so que via -c/env em vez de flag. So contam quando vem NO comando (prefixo inline, export na
# mesma linha, ou -c): o hook nunca le o ambiente do SO, so a string do comando.
CARRIER_ENV = {"GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_EXTERNAL_DIFF", "GIT_PAGER",
               "GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND", "GIT_ASKPASS", "GIT_EXEC_PATH",
               "EDITOR", "VISUAL"}
# var que vira COMANDO tambem fora do git (pager/editor de bat, less, man, crontab..): o env_linha so a
# modela quando a cabeca e git, entao em cabeca nao-git ela conta como escrita (ver _cita_git_fora_env)
ENV_COMANDO = CARRIER_ENV | {"PAGER", "MANPAGER", "BAT_PAGER", "GH_PAGER", "LESSOPEN", "LESSCLOSE"}
CARRIER_CFG = {"sequence.editor", "core.editor", "core.pager", "core.fsmonitor",
               "core.hookspath", "core.sshcommand", "core.askpass", "diff.external",
               "gpg.program", "credential.helper"}
CARRIER_CFG_RE = re.compile(r"^(pager\..+|credential\..+\.helper|.+\.textconv|.+\.command"
                            r"|difftool\..+\.cmd|mergetool\..+\.cmd"
                            r"|gpg\..+\.(program|defaultkeycommand)"
                            r"|filter\..+\.(clean|smudge|process))$")
# valor de config/env booleano ou vazio NAO nomeia um comando: core.fsmonitor=true, GIT_EDITOR= etc.
BOOL_VALS = {"true", "false", "on", "off", "1", "0", "yes", "no", ""}
SUBST = "_GATE_SUBST_"   # sentinela sem espaco pra $() e `` — mantem cabeca/alvo sincronizados


def val_booleano(v):
    return (v or "").strip().lower() in BOOL_VALS


def is_carrier_key(chave):
    return chave in CARRIER_CFG or bool(CARRIER_CFG_RE.match(chave))


def mascara_subst(seg):
    """troca $(...) balanceado e `...` por SUBST antes de tokenizar: sem isto o espaco DENTRO de
    uma substituicao (`X=\x60echo a b\x60 git push`) quebra o token de atribuicao e a cabeca `git`
    some, pulando o guard inteiro (rodada 7). O corpo da substituicao e analisado a parte.
    Ciente de aspas como o substituicoes: em `X=\x27$(\x27 git push origin master` o `$(` e LITERAL, e
    lido como substituicao sem fecho ele engolia cabeca e args ate o fim do segmento (lv7 T2 rodada 10).
    Dentro de aspas duplas so `$(` e crase expandem, `<(`/`>(` nao. Abridor sem fecho mascara so a si
    mesmo: o resto segue visivel (o substituicoes ainda analisa o corpo ate o fim)."""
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
        if q is None and c == "$" and seg[i + 1:i + 2] == _SQ:   # $\x27..\x27 (ANSI-C): `\x27` escapado nao fecha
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


# `<<<`, `<<`/`<<-`, `<>`, `>|`/`>!` (zsh), `&>`/`&>>`, dup `<&`/`>&`, com prefixo `N` ou `{var}` (fd nomeado do
# bash/zsh). Faltando um, o alvo solto (`gh <<< x pr create`) sobrava como palavra (lv7 T2 rodada 9)
_REDIR = re.compile(r"^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:&>>?|<<<|<<-?|<>|<&|>>|>&|>|<)(?:[|!]|&[|!]?)?")


def sem_redir(toks):
    """remove operadores de redirecionamento (e o alvo) pra nao contarem como argumento:
    `git config core.editor 2>/dev/null` e LEITURA, nao escrita de carrier (rodada 7)."""
    out, i = [], 0
    while i < len(toks):
        tk = toks[i]
        if isinstance(tk, _Redir):      # so redirect de verdade (fora de aspas; ver _Redir)
            # operador puro (`>`, `2>`, `>>`, `<`, `2>&`) come o alvo; colado (`2>/dev/null`, `>f`, `2>&1`) so ele
            i += 2 if tk.puro else 1
            continue
        out.append(tk); i += 1
    return out

_AUSENTE = object()

# builtins que declaram/atribuem variavel (o `export` era o unico lido)
DECLARADORES = {"export", "declare", "typeset", "local", "readonly", "integer", "float"}
# builtins especiais POSIX: no `sh` (modo POSIX) o prefixo `X=v :` PERSISTE depois deles
ESPECIAIS = {":", ".", "source", "eval", "exec", "export", "readonly", "set", "shift", "times",
             "trap", "unset", "break", "continue", "exit", "return", "declare", "typeset", "local"}
# rodam os args seguintes como comando (ver o bloco no _seg_corpo). Os ENV_RUNNERS ainda carregam
# um ambiente de arquivo (.envrc, mise.toml, flake): GIT_DIR/HOME/carrier podem vir dali.
ENV_RUNNERS = {"direnv", "mise", "rtx", "devbox", "nix", "nix-shell", "conda", "pixi"}
RUNNERS = {"npx", "bunx", "pnpx", "xcrun", "watch", "script", "flock", "unbuffer", "chronic",
           "asdf", "poetry", "uv", "pipenv", "bundle", "hatch", "rye", "pdm"} | ENV_RUNNERS
# config global/de sistema do git: `printf "[push]\\n default = matching" >> ~/.gitconfig` muda o
# push implicito igual a um `git config --global`
# re.I: o APFS do macOS nao diferencia caixa — `cp m .GIT/HEAD` e `~/.GITCONFIG` sao os de verdade
_GITCFG = re.compile(r"gitconfig|(^|/)git/config(?![A-Za-z0-9_-])", re.I)
_GITCFG_DIR = re.compile(r"(^|/)\.config/git(/|$)", re.I)

# componente `.git` de path (`.git`, `.git/HEAD`, `x/.git/config`, `\x27.git/HEAD\x27` dentro de codigo),
# nao `.github`/`.gitignore`/`repo.git`
_GITMETA = re.compile(r"(?<![A-Za-z0-9_.-])\.git(?![A-Za-z0-9_-])", re.I)
_GITMETA_DIR = re.compile(r"(^|/)\.git(/|$)", re.I)
# verbos que escrevem arquivo pelo operando: com operando dinamico ($G/HEAD), o alvo pode ser o .git
WRITE_VERBS = {"cp", "mv", "ln", "install", "tee", "dd", "rsync", "ditto", "sed", "gsed", "perl",
               "ruby", "python", "python3", "node", "awk", "gawk", "truncate", "rm", "ed", "ex",
               "sponge", "patch", "tar", "unzip"}


_REDIR_SAIDA = re.compile(r"^([0-9]+|&)?(>>|>\||<>|>)(&?)")


def _redir_escreve_git(toks, cwd):
    """algum redirecionamento de ESCRITA (`>`, `>>`, `>|`, `&>`, `N<>`) do segmento pode cair no
    .git: alvo com componente `.git`, alvo que so o shell resolve (`> \x22$(git rev-parse --git-dir)/HEAD\x22`,
    `>$G`, glob), ou cwd dentro do .git. Vale pra QUALQUER segmento, inclusive so-redirecionamento
    (`exec 3>.git/HEAD`, depois `echo .. >&3`). fd-dup (`2>&1`, `>&-`) nao e arquivo."""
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


# leitores puros: mencionar `.git`/gitconfig neles nao escreve nada (`cat ~/.gitconfig; git push`,
# `ls .git && git push`). Fora daqui (cp, sed -i, script desconhecido...) a mencao conta como escrita.
# Sem xxd/base64/file/sort/tree: tem flag que grava arquivo (`xxd -r x .git/HEAD`, `sort -o`)
# Sem bat/less/more: rodam comando (`bat --pager \x27cp m .git/HEAD\x27`, `!cmd`, LESSOPEN)
_LEITORES = {"cat", "head", "tail", "strings", "grep", "egrep", "fgrep", "cut",
             "od", "nl", "tac", "rev", "column", "ls", "stat", "wc", "du", "echo", "test", "[",
             "realpath", "readlink", "basename", "dirname", "diff", "cmp", "shasum", "sha256sum",
             "md5", "md5sum"}
_DOTGLOB = []   # dotglob/globdots ligado em algum ponto da linha: `*` passa a casar `.git`
# vars de ambiente que apontam pra fora do .git (operando `$TMPDIR/x` de verbo de escrita nao o atinge)
_ENV_SEGURO = {"TMPDIR", "TMP", "TEMP", "HOME", "PWD", "CLAUDE_PROJECT_DIR"}
# nomes de _ENV_SEGURO que a linha pode ter mudado (ver _env_tocado): esses nao valem como seguros
_ENV_TOCADO = set()
_FOR = chr(0)     # separador das palavras de `for X in a b`: cada volta vale UMA (ver a cabeca $X)

def _env_tocado(cmd):
    """nomes de _ENV_SEGURO que aparecem fora de `$X`/`${X}` (atribuicao, prefixo `X=v sh -c`, export,
    read, env X=, declare -n r=X, `${X:=..}`), com aspas e barras tiradas antes (`export T""MPDIR=..`).
    Arquivo de ambiente (source, ., direnv/mise.., dotenv/op/doppler) ou eval: todos. Sem isto
    `TMPDIR=F/.git sh -c \x27cp m $TMPDIR/HEAD\x27; git push` passava (rodada 3 do lv7)."""
    nt = re.sub("[" + _SQ + _DQ + r"\\]", "", cmd or "")
    # em posicao de COMANDO (apos ;&|(){} LF, prefixos X=v e wrappers): `git add .` nao conta
    if re.search(r"(?:^|[;&|(){}\n])\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|(?:sudo|env|command|builtin|exec|nice|"
                 r"time|nohup)\s+)*(?:source|\.|eval|" + "|".join(sorted(ENV_RUNNERS))
                 + r"|dotenv|dotenvx|op|doppler)(?=\s|$)", nt):
        return set(_ENV_SEGURO)
    return {v for v in _ENV_SEGURO
            if re.search(r"(?<![A-Za-z0-9_$])(?<!\$\{)" + v + r"(?![A-Za-z0-9_])", nt)
            or re.search(r"\$\{" + v + r":?=", nt)}

def _glob_cru(seg):
    """glob FORA de aspas no texto cru que pode casar `.git` (`tee .g?t/HEAD`, `cp x .*/HEAD`): so
    componente de path que COMECA com `.` e tem glob, qualificador do zsh (`*(D)`) ou dotglob/globdots
    ligado na linha — sem isso `*`/`?`/`[` nao casam nome com ponto inicial e `src/*.ts` nunca chega
    no .git (o gate negava `sed -i .. src/*.ts && git push`, rodada 2 do lv7). Cru porque o shlex
    tira as aspas e `sed \x27s/a*//\x27` pareceria glob."""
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
            return True                  # `*(D)`: qualificador do zsh (D = inclui dotfiles)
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
    """nomes de $VAR/${VAR..} fora de aspa simples no texto cru; "" = parametro especial ou
    indireto ($1, $@, ${!x}, ${#x}). $( )/crase ficam de fora (ver substituicoes)."""
    res, i, n, dq = [], 0, len(seg), False
    while i < n:
        c = seg[i]
        if c == _BS:
            i += 2; continue
        if c == _DQ:
            dq = not dq; i += 1; continue
        if c == _SQ and not dq:              # dentro de "..." a aspa simples e literal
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
    """positionals do push, pulando flag que consome o token seguinte (`-o ci.skip`,
    `--push-option x`, `--receive-pack p`, `--repo r`). `sem_flags` so via `-x`: o valor caia
    na vaga do remote e o remote real virava refspec — `git push -o ci.skip origin` parado em
    master passava (2026-09-22)."""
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
    """`git push` sem refspec NAO e so o branch atual: `remote.<r>.push` e `push.default`
    (matching/upstream) mudam o alvo sem nada na linha de comando (2026-09-22). Devolve os
    refspecs que o git vai usar; ["*"] quando e todo branch (matching)."""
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
        # o push em modo upstream usa `branch.<b>.merge` direto, nao o remote-tracking ref
        merge = cfg(d, "branch." + atual + ".merge", ctx)
        if merge:
            return [merge]        # `refs/heads/master` e normalizado adiante
    return [atual] if atual else []

# `--arm` grava o token do lv7 pro repo do cwd. Nao e PreToolUse: o usuario roda
# na mao, DEPOIS do review, e o comando so existe se o shell executou de verdade —
# e isso que fecha o buraco do carimbo gravado antes da aprovacao.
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

# Shell do MCP lean-ctx (MC-01): mesma superficie do Bash, por fora das deny rules `Bash(...)`. Le
# `command` igual; `cwd` e `env` sao parametros DA TOOL. Sem `cwd` o lean-ctx usa um dir persistido entre
# chamadas que o hook nao ve -> BASE_INCERTA: push sem refspec explicito e PR negam. `env` entra no
# estado da linha como um `export` (GIT_DIR, HOME, carriers, var ligada a secret).
LEAN_SHELL = {"mcp__lean-ctx__ctx_shell", "mcp__lean-ctx__shell"}
# `ctx_call` e o invocador generico do lean-ctx: `{name: "ctx_shell", arguments: {command}}` e o mesmo
# shell por outra porta, e `ctx_execute` (script em `code`) nem tem tool propria (lv7 T1 H1).
LEAN_CALL = "mcp__lean-ctx__ctx_call"
LEAN_EXEC = "mcp__lean-ctx__ctx_execute"   # fora do perfil padrao, mas o servidor aceita a chamada direta
BASE_INCERTA = False
HERDADO_TOOL = {}

# Orcamento de tempo: o settings.json roda este hook com "timeout": 5, e hook morto por timeout NAO
# bloqueia — a tool call segue. Linha longa (muitos segmentos, cada um com subprocesso git) passava
# disso. Estourou -> deny fail-closed ANTES do harness matar o hook. O --arm (manual) fica de fora.
# PR_GATE_BUDGET_S existe so pros testes e so ABAIXA o teto: invalido/maior/<=0 e ignorado.
ORCAMENTO_S = 3.5
LIMITE_CPU_S = 3.8          # hard kill por CPU, abaixo dos 5s do harness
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
            os._exit(0)   # JSON ja saiu (flush): sem desenrolar, um git filho preso nao segura a saida

if hasattr(signal, "setitimer"):
    try:
        signal.signal(signal.SIGALRM, _estouro)
        _PRAZO["on"] = True
        signal.setitimer(signal.ITIMER_REAL, ORCAMENTO_S)
        # Hard kill (HS-04): o handler acima e Python e nao roda enquanto o processo esta preso em codigo
        # C (regex catastrofica). O timer de CPU com acao DEFAULT mata o processo ali dentro, e o wrapper
        # bash (fim do arquivo) transforma a morte (SIGVTALRM, rc 154) em deny.
        signal.signal(signal.SIGVTALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_VIRTUAL, LIMITE_CPU_S)
    except Exception:
        _PRAZO["on"] = False   # sem timer: o wrapper ainda nega o que morrer ou sair != 0

# Fail-closed de verdade: no contrato de hooks, RC=1 e "erro nao-bloqueante" e a
# tool call segue como se o hook nao existisse. Um traceback por stdin vazio ou
# tool_input com shape inesperado, portanto, LIBERAVA. Todo o corpo abaixo roda
# dentro deste try.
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
        # o servidor aceita os argumentos ANINHADOS (`arguments: {command}`) e ACHATADOS
        # (`{name, command}`): sem olhar os dois, `{name: "ctx_execute", code}` passava (re-review N1)
        _plano = {k: v for k, v in ti.items() if k not in ("name", "arguments")}
        _targs = ti.get("arguments")
        if _targs is None:
            _targs = _plano
        elif any(k in _plano for k in ("command", "code", "cwd", "env")):
            # o 3.10.5 ignora o achatado quando ha `arguments` (verificado no re-review T1), mas o gate nao
            # aposta na versao: cwd/env achatados mudam o alvo do push (lv7 T2 item 7)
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
    # command nao-string (lista, objeto) passava como "" (lv7 T1 L1)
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
            BASE_INCERTA = BASE_INCERTA or ("HOME" in _ev)     # `~` do comando vira outro dir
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
# linha inteira da tool call: na recursao (`s=gh; $s api graphql --input - <<EOF`, env -S, bash -c) o corpo
# do heredoc que vira o stdin nao esta no `cmd` do segmento
LINHA_TOPO = cmd

def estagios_pipe(cmd):
    """divide em estagios de pipe (so `|`, nao `||`), ciente de aspas/subst/crase/escape."""
    res, cur, quote, i = [], "", None, 0
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            if ch == "\\" and quote == "\"" and i + 1 < len(cmd):
                cur += ch + cmd[i + 1]; i += 2; continue     # \" escapado dentro de "..."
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


# palavras-chave do shell que abrem/compoem comando composto; o comando real vem depois.
# `if true; then git push...; fi` deixava a cabeca virar `then` e o guard nem rodava (rodada 13).
KEYWORDS = {"if", "then", "else", "elif", "fi", "while", "until", "do", "done",
            "for", "select", "in", "case", "esac", "function", "coproc",
            "!", "{", "}"}

_SQ = chr(39)     # aspa simples
_DQ = chr(34)     # aspa dupla
_BS = chr(92)     # barra invertida
_NL = chr(10)     # newline
_BT = chr(96)     # crase

# corpo de $( )/crase que so monta CAMINHO: unico caso em que a saida de uma substituicao vira o nome
# do comando sem negar (`"$(git rev-parse --show-toplevel)/x.sh"`, `$(command -v node) app.js`). A
# checagem antiga procurava push/pr no corpo e era so lexica (lv7 T1 2026-10-05, M1).
_SUB_CAMINHO = re.compile(r"\s*(?:command\s+-v|which|type\s+-[pP]|dirname|basename|realpath|readlink"
                          r"|pwd|git\s+rev-parse\s+--(?:show-toplevel|git-dir|git-common-dir)"
                          r"|npm\s+(?:bin|root)|brew\s+--prefix)(?:\s+[^\s|;&<>$()" + _BT + r"]+)*\s*")
# dos de cima, os que imprimem o caminho de um COMANDO: a cabeca vira esse comando, nao um script
_SUB_BUSCA = re.compile(r"\s*(?:command\s+-v|which|type\s+-[pP])(?:\s|$)")
# valor de var que vira comando (ENV_COMANDO) que o gate nao le literal: expansao, glob, crase, ou aspas
# e barra invertida que o `sh -c` do pager/editor re-le (`.g` + aspas vazias + `it` vira `.git`)
_DIN_ENV = "$*?[" + _BT + _SQ + chr(34) + chr(92)


def _nul_ansi_c():
    # bash corta so o pedaco $<SQ>..<SQ> no NUL; zsh guarda o NUL e o execve corta a palavra inteira,
    # texto colado depois da aspa inclusive. Sem leitura unica -> nega (lv7 T1 2026-10-05, H2).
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
                # bash: barra+c+X e control-X; zsh: barra+c e a letra c, e barra+C- e control (lv7 T1
                # 2026-10-05, H1). Nenhum comando legitimo precisa disso -> nega em vez de escolher.
                deny("ANSI-C com barra+c ou barra+C-: bash e zsh decodificam diferente e o gate nao sabe "
                     "qual comando roda. Escreva a palavra literal.")
            out.append(nx); i += 2; continue
        out.append(c); i += 1
    return "".join(out)


def _pre(cmd):
    """tira comentario e decodifica ANSI-C ($<SQ>\\x67it<SQ> -> <SQ>git<SQ>: o bash decodifica ANTES de
    achar o comando, rodada 13) SO no texto de shell: corpo de heredoc passa cru — o decode/a aspa do
    corpo `cat <<\x27EOF\x27<LF>$\x27<LF>EOF<LF>git push ..` engolia as linhas de depois (rodada 3 do lv7).
    Dentro de $( )/<( )/>( ) vale o mesmo, recursivo. `#` comenta no INICIO de palavra: apos espaco,
    ;&|, LF, `(` de subshell, `)` que fecha subshell/case, `((..))` de comando e continuacao; colado
    (`$(x)#y`, `${V}#x`, `a=(1)#x`, `x\\<LF>#y`) e palavra (bash 5 e 3.2, zsh)."""
    out, pend, pilha, i, n, ws = [], [], [], 0, len(cmd), True
    while i < n:
        c = cmd[i]
        if c == _BS:
            out.append(cmd[i:i + 2])
            if cmd[i + 1:i + 2] != _NL:
                ws = False                      # barra+LF e continuacao: o ws de antes segue valendo
            i += 2; continue
        if c == "$" and cmd[i + 1:i + 2] == _SQ:
            j = _fim_ansi(cmd, i)
            _fechou = j - 1 > i + 1 and cmd[j - 1] == _SQ and not _barra_impar(cmd + _NL, j - 1)
            dec = _decode_ansi_c_corpo(cmd[i + 2:j - 1] if _fechou else cmd[i + 2:j])
            out.append(_SQ + dec.replace(_SQ, _SQ + _BS + _SQ + _SQ) + _SQ)
            i = j; ws = False; continue
        if c == "$" and cmd[i + 1:i + 2] == _DQ:
            # $"..." (traducao de locale do bash) e a propria string: `$"g"it p` roda `git p`. O zsh le
            # `$` literal (comando `$git`, inofensivo): fica a leitura do bash
            i += 1; ws = False; continue
        if c in (_SQ, _DQ, _BT) or (c == "$" and cmd[i + 1:i + 2] == "{"):
            # o MENOR fechamento bash/zsh, como no _fluxo: `"${y:-\x27}"` no bash abre aspa ate o fim do texto,
            # o `$\x27\\\x27\x27` de depois nao era decodificado e o `; git push` sumia; o zsh roda (lv7 T2 rodada 11)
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
                ws = ws and c != "$"            # `((1))#x` comenta; `$((1))#x` e palavra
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
            ws = (pilha.pop() if pilha else "") != "w"     # subshell/case comentam; `a=(1)#x` nao
            out.append(c); i += 1; continue
        elif c == "{" and ws and cmd[i + 1:i + 2] in (" ", "\t", _NL):
            out.append(c); i += 1; continue
        else:
            ws = c in " \t\n;&|"
        out.append(c); i += 1
    return "".join(out)

def _junta_continuacao(s, aspas=False):
    """junta barra-invertida + LF (continuacao) so quando o run de barras antes do LF e impar
    (a ultima barra escapa o LF). Run par = barras literais + LF separador de verdade.
    aspas=True: NAO junta dentro de aspas simples, onde o bash tambem nao junta. Dentro de "...",
    $(...) e crase abrem contexto novo (aspa simples volta a valer). Quem chama analisa as DUAS
    leituras: este rastreio de aspas nao ve heredoc (um apostrofo no corpo dessincroniza)."""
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
                res.append(s[j]); i = j + 1      # char escapado: aspa escapada nao abre/fecha aspas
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
    # zsh =(...) e process-substitution p/ ARQUIVO temp: `sh =(echo x)` roda o arquivo, igual a
    # `sh <(echo x)`. Para o gate estatico e equivalente a <(...) -> normaliza p/ reusar todo o
    # tratamento de <(). NAO tocar arr=(...) / arr+=(...) / arr[i]=(...) (atribuicao de array):
    # identificador/]/+ colado antes do = delata a atribuicao. Ciente de aspas. Corpo de heredoc e
    # DADO: o shell nao roda =(...)/<(...) ali -> copia verbatim (rodada 17 item 13); o recorte e o
    # mesmo do _heredocs (`<<<`, `$((1<<n))`, `<<END-1` nao desalinham mais).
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
        if c == _SQ and q is None:   # aspa simples SO abre estado fora de aspa dupla; dentro de "..."
            q = _SQ; out.append(c); i += 1; continue   # ela e literal (rodada 17 item 0/item 2/item 5: sem o
        if c == _DQ:                                    # guard q is None o estado dessincronizava)
            q = None if q == _DQ else _DQ; out.append(c); i += 1; continue
        if q is None and cmd[i:i + 3] == "${(":
            # flags de expansao do zsh ${(f)VAR}: o ( interno quebrava segmentos/tokens e a cabeca
            # shell sumia. As flags transformam o VALOR, nao a shell-idade -> descarta p/ o gate
            # (rodada 17 item 6/item 7). ${(f)SHELL} -> ${SHELL}, ${(f)SHELL##*/} -> ${SHELL##*/}.
            j = cmd.find(")", i + 3)
            if j != -1:
                if re.search(r"[Ps]", cmd[i + 3:j]):
                    # (P) indirecao por nome e (s:x:) split por separador custom MUDAM o que roda: nao
                    # sao so transformacao do valor. `${!` cai no deny de parametro especial como cabeca
                    out.append("${!")
                else:
                    out.append("${")
                i = j + 1; continue
        if q is None and c == "=" and cmd[i + 1:i + 2] == "(":
            # so no INICIO de palavra: no meio (`\:-=(`, `a=(`, `--x=(`) o zsh le `(..)` como padrao de
            # glob, e virar `<(` abria um span que engolia o `; git push` seguinte (rodada 2 do lv7)
            _prev = out[-1] if out else ""
            if _prev == "" or _prev in " \t\n;&|()<>":
                out.append("<"); i += 1; continue   # =(  ->  <(
        out.append(c); i += 1
    return "".join(out)


def _stdin_redir_alvos(args):
    """alvos dos redirecionamentos de stdin `< alvo` / `<alvo` / `0< alvo` (tokens ja passaram por
    mascara_subst, entao <(...) vira SUBST). Todos: no shell o ultimo vence, e o prefixo (`< x bash`)
    entra na lista antes dos args."""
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
    """padrao fnmatch de um glob de shell, lido como o bash (zsh=False) ou o zsh 5.9. Colchete: `[` +
    `!`/`^` opcional + `]` literal opcional + membros ate o `]`. Membro: classe `[:alpha:]` (`[=a=]`/`[.a.]`
    so no bash; o zsh le esse `[` como char), faixa `x-y` cujo fim e literal mesmo sendo `[`
    (`[^[:upper:]a-[=g=]args` fecha no `]` depois do `=g=` e roda o xargs), ou char. No zsh `[!]`/`[^]`
    vazios ja fecham e casam qualquer char (`/usr/bin/[!]it` roda o git). Sem `]` o `[` e literal; sem
    fecho nesta leitura mas com `]` depois na mesma palavra (leitura que nao modelamos), vira curinga de
    1 char ate o ultimo `]` (fail-closed). Saida por colchete: conjunto simples (letra, digito, `.`, `_`,
    faixa de digitos) fica exato (`[Yy]*` nao casa shell, `[b]*` casa bash); negado curto (`[!a]`, `[^x]`,
    os vazios do zsh) vira `?`, curinga amplo como o `?` cru; o resto vira `[!/]`, 1 char qualquer (nome
    nao tem `/`) que nao conta como "so curinga" (ver _glob_pode). O fnmatch le `[^x]` como literal (no
    shell e negacao), nao conhece `[[:alpha:]]`, e o nome ja vem minusculo (`[!G]` virava `[!g]`)."""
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
    """o nome de comando `nm` tem glob (*, ?, [..]) que pode casar um dos `nomes` (o shell troca o glob
    pelo arquivo que casar no disco: /usr/bin/g[i]t vira git, gi? vira o arquivo git do cwd). Colchete
    passa pelo _sem_colchete (leitura do bash E do zsh) antes do fnmatch e a comparacao e sem caixa (APFS
    ignora caixa: /usr/bin/GIT roda o git). sem_curinga_puro: leitura so de `*`/`?` (`*`, `?*`, `[!a]*`)
    nao conta (ver _eh_shell_head)."""
    for _fn in {_sem_colchete(nm).lower(), _sem_colchete(nm, True).lower()}:
        if sem_curinga_puro and re.fullmatch(r"[*?]+", _fn):
            continue
        if re.search(r"[*?[]", _fn) and any(fnmatch.fnmatchcase(s, _fn) for s in nomes):
            return True
    return False

# nomes que o gate analisa pelo nome do comando: glob na cabeca que pode virar um deles nega. Glob que
# nao casa nenhum (`./scripts/*.sh --check`) passa
_NOMES_CABECA = ({"git", "gh", "cd", "pushd", "popd", "chdir", "xargs", "find", "read", "mapfile", "readarray",
                  "getopts", "vared", "printf", "print", "lean-ctx", "lcx", "git-push", "git-send-pack",
                  "git-http-push", "git-receive-pack", "git-subtree", "git-config", "python", "python2", "python3",
                  "pypy", "pypy3", "node", "nodejs", "deno", "bun", "tsx", "ts-node", "perl", "ruby", "php",
                  "osascript", "lua", "luajit", "rscript", "julia"}
                 | SHELLS | WRAPPERS | RUNNERS | set(RUNNER_SUBS) | READ_VERBS | EXFIL | DECLARADORES | ESPECIAIS)

def _leituras_env(head, vl):
    """cabeca com $X/${X}/${X:-w} de variavel que a linha nao tocou (ambiente, valor do operador): vazia ela
    some e o 1o argumento vira o comando (`$X git p origin master` roda `git p`), e o default literal vira o
    nome (`${X:-git} p`, `gi${X:-t} p`, `${:-git}` do zsh). Devolve as leituras da cabeca (default literal;
    tudo vazio) que diferem dela; [] se alguma expansao nao for dessas (var da linha, aninhada, especial).
    Subscrito e modificador contam igual: var/array que a linha nao tocou expande vazio (`${arr[*]} git p`,
    `${arr[@]:-git} p`, `${!arr[@]}`, `${X%x}`, `${X/a/b}`, `${(z)X}`); `$arr[1]` sem chaves e subscrito no
    zsh (some inteiro) e `[1]` literal no bash."""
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
            return []                           # `${1}`, `${@}`, `${#}`; var que a linha deu valor
        lit.append((_df.group(1) if _df else "") + (m.group(4) or "")); vazia.append(m.group(4) or ""); zsh.append("")
    return [x for x in dict.fromkeys(("".join(lit), "".join(vazia), "".join(zsh))) if x != head]

_ABRE_SUBSCRITO = re.compile(r"\$\{(?:\([^)]*\))?[=~^#]*!?(?:[A-Za-z_][A-Za-z0-9_]*|[@*])\[")

def _subscrito_opaco(head):
    """`${arr[${i}]}`, `${arr[$((i+1))]}` (na cabeca mascarada o `$(( ))` ja e SUBST): subscrito com expansao
    aninhada vira `[@]`. Array que a linha nao tocou expande vazio com qualquer subscrito, como `${arr[*]}`;
    o _leituras_env so le subscrito sem `{ }` e `${arr[${i}]} git p` passava. O que roda dentro do
    subscrito ($( ), aritmetica) segue analisado como substituicao do segmento."""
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
    # cabeca de estagio que RESOLVE pra um shell: bash/sh nu, $SHELL/$BASH (vars de shell) com ou sem
    # modificador (${SHELL##*/} -> zsh), ou default ${x:-bash} cujo valor e um shell (rodada 15/16).
    if nome(tok) in SHELLS:
        return True
    if "$" not in tok and _glob_pode(nome(tok), SHELLS, True):
        # /bin/ba?h, /bin/[z]sh, b*sh: o glob pode cair num shell (sink de pipe como o literal). So curinga
        # (`*`, padrao `*)`/`[!a]*)` de case depois de `a|`) nao conta: varios arquivos casam e o shell
        # recebe args. O teste e no nome JA sem colchete: no cru, `n|[Yy]*)` virava sink de shell; o
        # conjunto simples fica exato (`[Yy]*` nao casa shell, `/bin/[b]*` segue sink)
        return True
    if re.fullmatch(r"\$\{?(SHELL|BASH|ZSH_NAME|ZSH_ARGZERO)\}?", tok):
        return True
    if re.fullmatch(r"\$\{(SHELL|BASH)[^A-Za-z0-9_}][^}]*\}", tok):
        return True   # ${SHELL##*/}, ${SHELL:h}, ${BASH:t} etc -> basename ainda e um shell
    if re.fullmatch(r"\$\{\([^)]*\)(SHELL|BASH|ZSH_NAME|ZSH_ARGZERO)(?:[^A-Za-z0-9_}][^}]*)?\}", tok):
        return True   # ${(f)SHELL}, ${(f)SHELL##*/}: flags de expansao zsh antes do nome (rodada 17 item 6/item 7)
    m = re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=+]([^{}]*)\}", tok)
    if m and nome(m.group(1).strip()) in SHELLS:
        return True
    return False

def _corpo_c(args):
    # corpo de -c de um shell: separado (-c CMD, ou cluster -lc CMD) OU colado ao corpo num token
    # unico (-cCMD, como -c seguido de string entre aspas que o shell cola). Devolve (corpo, achou).
    # A forma colada so e testada quando a separada nao casa, entao -cx (cluster) continua consumindo
    # o proximo token (rodada 17 item 4).
    for ii, a in enumerate(args):
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a):
            return (args[ii + 1] if ii + 1 < len(args) else ""), True
        if not a.startswith("--"):
            m = re.match(r"-[A-Za-z]*c(.+)$", a, re.S)
            if m:
                return m.group(1), True
    return "", False

def _shell_le_stdin(t, _prof=0):
    # t = tokens de UM comando. True se e um shell que le o programa do stdin (nu, ou -s), depois de
    # consumir wrappers/atribuicoes -> sink de codigo invisivel. `command -v/-V bash` NAO conta (so
    # imprime o path). SO --version/--help (formas longas que imprimem e saem) contam como nao-sink:
    # -h/-V NAO sao help/version (em bash -h e hashall; em zsh -V ainda LE o stdin) (rodada 16 B).
    # Shell -c: o corpo herda o stdin, entao conta se um comando do corpo for um desses (`bash -c bash`).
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
    # cabeca que so o shell resolve (`$(command -v bash)`, crase, `$X`) pode ser um shell lendo o pipe
    # (lv7 T1 re-verify 2026-10-05, M1 residual b). So aqui: os outros usos de _eh_shell_head ficam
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
    """se s[i] abre uma substituicao ($(...) / `...` / <(...) / >(...) / ${...}), devolve o indice
    logo apos o fim; senao None. Mantem essas regioes OPACAS na expansao de chaves (nao expandir
    chave dentro de $(...) nem quebrar palavra no espaco interno de uma substituicao)."""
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
    # expansao de sequencia {a..b} / {1..9} / {a..b..s} do bash/zsh. Devolve (lista, overflow).
    # (None, False) quando nao e sequencia. Limite 256 -> overflow True (fail-closed no chamador).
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
    # expansao de chaves de UMA palavra: X{a,b}Y -> [XaY, XbY]; sequencia X{a..c}Y -> [XaY,XbY,XcY]
    # (rodada 15 F). Ciente de aspas e substituicao. Cartesiano; limite 1024 (fail-closed no chamador).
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
    """divide em palavras + separadores (espaco/tab), ciente de aspas, escape e substituicao."""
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
    # expande TODAS as chaves nao-citadas de um segmento (grupo E sequencia), in-place. Devolve
    # (texto, overflow): overflow True = alguma palavra estourou o limite (blowup combinatorio),
    # e o chamador nega se houver push no segmento (fail-closed, rodada 15 F).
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
    """Estagio de pipe apos o 1o herda o stdin do pipe; um shell nu ali le o programa do stdin
    (invisivel ao gate). O corpo de uma substituicao / process-substitution (>(bash), <(...), $(...))
    e alimentado por pipe INTEIRO -> inclui o estagio 0. Fail-closed: varre tudo."""
    for _corpo in substituicoes(cmd, True):
        _corpo = sem_heredoc_todos(_corpo)    # `$(cat <<\x27EOF\x27 .. `bash` .. EOF)`: texto, nao pipe
        _sink_estagios(_corpo, 0)
        sink_shell_pipe(_corpo)
    _sink_estagios(cmd, 1)

_GH_VAL_FLAGS = {"-R", "--repo", "-X", "--method", "-H", "--header", "-f", "--raw-field",
                 "-F", "--field", "--input", "-q", "--jq", "-t", "--template", "--hostname",
                 "--cache", "-p", "--preview"}

def _gh_metodo_body(args):
    # metodo HTTP explicito (-X/--method, forma junta ou separada) e se ha body-param
    # (-f/-F/--field/--raw-field/--input) — gh manda POST por default quando ha body-param.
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

# PR aberto por REST/GraphQL SEM o gh: cliente HTTP ou codigo inline de interpretador batendo no
# endpoint de criacao (`.../repos/<o>/<r>/pulls`, sem numero depois). Dentro do sandbox do Bash
# nao ha token do GitHub e o POST cru morre em 401; o que sobra e a retry FORA do
# sandbox, que pede aprovacao humana. A regra cobre o fallback visivel dessa retry (o gate nega o
# `gh pr create` e o agente tenta `curl -X POST .../pulls`). Owner/repo em qualquer forma casa
# (`$REPO`, `${GITHUB_REPOSITORY}`, `$(gh repo view ..)`, `{r}` de f-string); no arg de cliente HTTP
# a base inteira em variavel tambem (`curl -X POST "$API/pulls"`: o metodo ja filtra). Ficam com o
# sandbox: URL inteira em variavel (`curl -X POST "$U"`), `curl -K`, REST/SDK/GraphQL num script gravado
# antes (`python3 pr.py`; o gh dele o _pr_no_programa le), `xargs curl`, corpo GraphQL em arquivo e SDK
# fora de octokit/PyGithub.
_PULLS_FIM = r"/pulls/?(?![\w.%/-])"      # colecao: `/pulls/12` e `/pulls.json` nao casam
_PULLS_BASE = r"/repos/[^\"\x27\n]{1,200}?|/repositories/[0-9]+"
_PULLS_COLECAO = re.compile(r"(?:" + _PULLS_BASE + r")" + _PULLS_FIM)
_PULLS_HTTP = re.compile(r"(?:" + _PULLS_BASE + r"|\$\{?\w+\}?)" + _PULLS_FIM)
_PR_SDK = re.compile(r"\bpulls\.create\s*\(|\bcreate_pull\s*\(")    # octokit, PyGithub
_PR_GRAPHQL = re.compile(r"createPullRequest\s*\(")    # a mutation; nome de arquivo/teste nao casa

# PR aberto pelo gh de DENTRO de um programa de interpretador: uma leva real de PRs saiu de
# scripts Python (`subprocess.run(["gh", "pr", "create", ..])`; `def gh(*a): subprocess.run(["gh", *a])` +
# `gh("pr", "create", ..)`) e o gate nao viu (EC003). Casa pela FORMA de quem roda o gh, nao pela mencao:
# argv com "pr", "create" literais num programa que tem o "gh" literal (`spawnSync("gh", ["pr", "create"])`
# tambem), ou a string do comando entregue a quem roda shell (`os.system("gh pr create")`,
# `execSync(`gh pr create`)`, `shlex.split(..)`, helper `sh(..)`/`run_cmd(..)`, `["bash", "-c", ".."]`).
# Mencao solta nao casa: print/echo, `.split("gh pr create")` de parser de log, o dado do sonda-log.mjs e
# o `command: "gh pr create"` do pr-gate.test.mjs. Comentario ou docstring com a forma INTEIRA casa (pede
# o lv7 sem abrir PR; nenhum arquivo do ecossistema tem isso hoje). Fica com o sandbox: argv montado em
# pedacos (`a = ["gh", "pr"]; a += [sub]`), comando numa variavel antes do system(), helper com outro nome
# (`go("gh pr create")`), template do zx/bun (`$` + crase) e crase/qx do perl/ruby, path do script com expansao
# (`python3 $TMPDIR/pr.py`: o TMPDIR do sandbox nao e o do hook), programa por pipe de arquivo (`cat pr.py
# | python3`), modulo importado (`python3 -m`, `import prs`), script de SHELL (`bash pr.sh`, `./pr.sh`:
# `gh pr create` solto la e o caso comum de texto), REST/SDK/GraphQL no ARQUIVO (lista de PR por GET e
# comum, e o dado de teste cita os tres; no codigo da linha eles seguem valendo, ver o bloco 1b) e quantos
# PRs um script abre (um sentinel libera o script inteiro).
_PR_GH_ARGV = re.compile(r"([\x22\x27])pr\1\s*,\s*([\x22\x27])(?:create|new)\2")
_GH_LITERAL = re.compile(r"([\x22\x27])(?:[^\x22\x27\s]*/)?gh\1")    # "gh", "/opt/homebrew/bin/gh"
# `{0,200}`: sem limite, uma linha de 1 MiB (`run("` + `gh ` x 340 mil) custava 3.6 s de regex e caia no watchdog
_GH_PR_STR = r"(?:[rRfFbBuU]{1,2})?[\x22\x27`]{1,3}[^\x22\x27`\n]{0,200}\bgh\b[^\x22\x27`\n]{0,200}\bpr\s+(?:create|new)\b"
_PR_GH_CHAMADA = re.compile(
    r"\b(?:shlex\.split|system|popen|Popen|exec(?:Sync|File\w*|a|vp?e?|lp?e?)?|spawn\w*|call|check_output"
    r"|check_call|getoutput|getstatusoutput|sh|shell|cmd|command|run\w*|\w+_(?:run|cmd|sh|shell|exec))"
    r"\s*\(\s*\[?\s*" + _GH_PR_STR + r"|([\x22\x27])-c\1\s*,\s*" + _GH_PR_STR)
# o detector so precisa achar a chamada; o watchdog de 3.5 s vale pro hook inteiro
_SCRIPT_MAX = 1 << 20
# programa como a propria cabeca (`./pr.py`, `uv run pr.py` desembrulhado pro arquivo): extensao de
# interpretador ou shebang que nao e de shell (o `--arm` e o pr-gate.sh, que nunca e lido aqui)
_EXT_SCRIPT = re.compile(r"\.(?:pyw?|[mc]?js|[mc]?ts|tsx|rb|pl|php|lua)$")
_EXT_SHELL = re.compile(r"\.(?:sh|bash|zsh|ksh|fish)$")
_SHEBANG = re.compile(r"#![ \t]*(\S+)(?:[ \t]+(?:-\S*[ \t]+)*(\S+))?")

def _pr_no_programa(txt):
    """programa de interpretador (codigo da linha: heredoc/stdin, ou o arquivo do script) que roda
    `gh pr create`/`gh pr new`."""
    return bool(txt) and ((_PR_GH_ARGV.search(txt) is not None and _GH_LITERAL.search(txt) is not None)
                          or _PR_GH_CHAMADA.search(txt) is not None)

# flag com valor separado por familia, so pro _script_interp achar o arquivo. No perl/ruby -W/-X nao levam
# valor (`perl -W pr.pl`); no node/tsx entram -C/--conditions/--tsconfig/--env-file; no deno as de permissao
# (-W/-R/-N/-E/-S) e o -r sao booleanas, o valor so vem com `=`
_FLAG_VALOR_FAM = {"node": FLAG_VALOR | {"-C", "--conditions", "--tsconfig", "--env-file"},
                   "perl": FLAG_VALOR - {"-W", "-X"}, "ruby": FLAG_VALOR - {"-W", "-X"},
                   "deno": {"-c", "--config", "--import-map", "--lock", "--cert", "--location", "--seed"}}

def _script_interp(cabeca, args):
    """o ARQUIVO que `python3 [flags] x.py ..`/`node [flags] x.js ..` roda: o 1o operando depois das flags.
    None quando o programa vem de flag (`-c`/`-e`, `python3 -m mod`) ou do stdin (`-`, sem operando)."""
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
            # cluster do python: o 1o de c/m/W/X leva o resto da palavra ou o proximo arg (`-uW ignore`,
            # `-Wignore`, `-mpytest`); -I e o modo isolado, booleano (`python3 -I x.py`)
            j = next((j for j, x in enumerate(a[1:], 1) if x in "cmWX"), None)
            if j is not None and a[j] in "cm":
                return None
            i += 2 if j == len(a) - 1 else 1
            continue
        i += 2 if a in valor or a == "--check-hash-based-pycs" else 1
    return ops[i] if i < len(ops) and ops[i] != "-" else None

def _escrito_na_linha(caminho, cmd):
    """o script `caminho` e alvo de `>`/`>>`/`tee` na propria linha (`cat > pr.py <<PY .. PY; python3 pr.py`):
    o hook roda antes da linha, entao o conteudo novo so existe no texto dela."""
    return re.search(r"(?:>>?|\btee\s+(?:-a\s+)?)\s*[\x22\x27]?(?:[^\s\x22\x27;&|<>]*/)?"
                     + re.escape(os.path.basename(caminho)) + r"(?![\w.-])", cmd) is not None

def _shebang_shell(txt):
    """a 1a linha e `#!` de shell (`#!/bin/bash`, `#!/usr/bin/env -S bash -e`)."""
    m = _SHEBANG.match(txt)
    if not m:
        return False
    n = nome(m.group(1))
    return (nome(m.group(2) or "") if n == "env" else n) in SHELLS

def _le_script(base, caminho, incerto, home):
    """texto (ate _SCRIPT_MAX) do script `caminho`, resolvido como o resolver_dir resolve um dir. None sem
    prova do path (expansao, glob, `~` com HOME mexido, relativo sobre dir incerto) ou sem arquivo regular."""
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
        fd = os.open(caminho, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))   # fifo plantado nao trava o open
    except (OSError, ValueError):     # ValueError: NUL no path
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
# letras curtas do curl que levam valor (fora d/F/T/X, tratadas a parte): o resto do cluster e o valor
_CURL_CURTA_VAL = set("AbcCDeEHKmoPQrtuUwxyYz")

def _http_escreve(cabeca, args):
    """True se o cliente HTTP pode mandar algo que nao e GET/HEAD. Na duvida, True: so custa falso
    positivo num endpoint de criacao de PR."""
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
                i += 0 if igual else 1   # o valor (`-d -`, `-T -`) nao e flag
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
                        i += 1          # letra com valor no fim do cluster: o valor e o proximo arg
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
    # httpie/xh/curlie: POST por default quando ha item de dado ou stdin nao-tty (o caso do Bash
    # tool). So libera com metodo GET/HEAD posicional antes da URL.
    for a in args:
        if _PULLS_HTTP.search(a):
            break
        if not a.startswith("-") and a.upper() in ("GET", "HEAD"):
            return False
    return True

def _gh_posicionais(args):
    # posicionais do gh, pulando o VALOR de TODA flag conhecida que toma valor (nao so -R). Sem isto,
    # `gh api -X POST .../pulls` fazia o VALOR `POST` virar o "path" e o gate de PR era pulado
    # (rodada 16 H: regressao grave do patch25). Position-independent.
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
    # palavra que so o shell resolve: substituicao, variavel ou glob (`$F` pode virar `--push`). Glob
    # so conta em token sem espaco: espaco no token = estava entre aspas, e ali o shell nao expande.
    return SUBST in w or "$" in w or bool(re.search(r"[*?\[]", w) and not re.search(r"\s", w))

def _gh_eh_repo_create(pos):
    """`gh repo create`/`gh repo new` — ou subcomando que so o shell resolve (`gh repo $V`,
    `gh $X`, `gh repo [c]reate`): fail-closed, conta como create e a checagem de --push decide."""
    return (pos[:2] in (["repo", "create"], ["repo", "new"])
            or (pos[:1] == ["repo"] and len(pos) >= 2 and _gh_ambiguo(pos[1]))
            or (len(pos) >= 1 and _gh_ambiguo(pos[0])))

def _gh_repo_push(args):
    """`gh repo create --push` pode empurrar? Super-aproxima, fail-closed: QUALQUER `--push` (mesmo
    valor de `-d`, mesmo depois de `--`), `--push=<nao-falso>` ou token ambiguo. Nao precisa do parse
    pflag nem de resolver o --source: com --push o gate nega sempre (ver o bloco do gh)."""
    push = False
    for a in args:
        if a == "--push" or _gh_ambiguo(a):
            push = True
        elif a.startswith("--push="):
            push = push or a.split("=", 1)[1].strip().lower() not in ("false", "f", "0")
    return push

# ---------- gh: aliases do config.yml, extensoes, cobra, gh api fora do texto (porte de fix/pr-gate-gh-bypasses) ----------

# gh 2.98: comandos de topo builtin, com os aliases do cobra e os topicos de ajuda. Primeira palavra
# fora disto e alias do usuario (lido do config.yml) ou EXTENSAO (`gh-<nome>`: codigo arbitrario).
GH_TOP_CANON = {"cs": "codespace", "at": "attestation", "ext": "extension", "extensions": "extension",
                "rs": "ruleset", "agent": "agent-task", "agents": "agent-task", "agent-tasks": "agent-task",
                "skills": "skill", "a11y": "accessibility"}
# folhas (runnable): o gh nao registra alias debaixo delas nem por cima delas, dispensam o config.yml
GH_TOP_FOLHA = {"api", "browse", "status", "completion", "copilot", "licenses", "version", "credits",
                "help", "accessibility", "actions", "environment", "exit-codes", "formatting", "mintty",
                "reference", "telemetry"}
GH_TOP = GH_TOP_FOLHA | set(GH_TOP_CANON) | {
    "agent-task", "alias", "attestation", "auth", "cache", "codespace", "config", "discussion",
    "extension", "gist", "gpg-key", "issue", "label", "org", "pr", "preview", "project", "release",
    "repo", "ruleset", "run", "search", "secret", "skill", "ssh-key", "variable", "workflow"}
# subcomandos builtin de cada grupo (gh 2.98: `gh reference` + aliases do cobra). Palavra fora disto
# debaixo de um grupo so roda se for alias do config.yml, que a propria linha pode ter acabado de gravar.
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
GH_ALIAS_PADRAO = {"co": ["pr checkout"]}   # o que o gh usa quando o config.yml falta ou esta vazio

_YAML_ESC = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": _NL, "v": "\v", "f": "\f",
             "r": "\r", "e": "\x1b", " ": " ", "/": "/", _DQ: _DQ, _BS: _BS, "N": "\x85",
             "_": "\xa0", "L": " ", "P": " "}

def _yaml_sem_coment(s):
    # comentario YAML: `#` no inicio ou depois de espaco/tab (so chamado fora de aspas)
    m = re.search(r"(^|[ \t])#", s)
    return s[:m.start()] if m else s

def _yaml_dobra(linhas):
    # line folding de escalar multilinha: quebra simples vira espaco, linha vazia vira LF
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
    """escalar entre aspas `q` comecando em texto[0]; pode atravessar linhas (texto junta as
    continuacoes com LF). Devolve (valor, resto_apos_a_aspa) ou None se nao fechar/escape invalido.
    Dobra so a quebra de linha LITERAL (vira espaco; linha vazia vira LF) e so apara espaco/tab nao
    escapado: `\\n` e `\\t` escapados ficam (dobrar `"pr # x\\ncreate"` virava `pr # x create`, e o `#`
    comia o `create` que o gh roda; yaml.v3)."""
    linhas, cur, i, n = [], [], 1, len(texto)    # cur: [(char, escapado)]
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
            if nx == _NL:                      # barra no fim da linha: junta sem espaco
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
    """valor de `chave: v0`, com as linhas de continuacao `cont` (mais indentadas que a chave)."""
    v = v0.lstrip(" \t")     # so a esquerda: barra+espaco no fim da linha e espaco ESCAPADO, que o gh mantem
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
        return None                            # ancora/tag/fluxo/sequencia: fora do subconjunto
    v = _yaml_sem_coment(v).strip(" \t")
    cont = [c for c in cont if not c.lstrip(" \t").startswith("#")]
    if not v:
        return None if any(c.strip() for c in cont) else ""   # mapa/lista aninhado: fora
    if any(re.search(r":([ \t]|$)", _yaml_sem_coment(c)) for c in cont):
        return None                            # `k: v` na continuacao: mapa mal indentado
    return _yaml_dobra([v] + [_yaml_sem_coment(c) for c in cont])

_YAML_TOPO = re.compile(r"(?:([A-Za-z0-9_][A-Za-z0-9_.-]*)|\x22([A-Za-z0-9_.-]*)\x22|\x27([A-Za-z0-9_.-]*)\x27)"
                        r"[ \t]*:(?:[ \t](.*))?")

def _yaml_aliases(texto):
    """aliases do config.yml do gh: bloco `aliases:` de topo com pares `nome: escalar` (plano, aspas
    simples/duplas, |/>, multilinha), o que o gh grava (yaml.v3, indent 4) e o que se escreve a mao.
    Devolve {nome: [expansao, ...]} ou None quando a forma foge disto (chamador decide fail-closed).
    Topo so com chave SIMPLES (_YAML_TOPO: plana [A-Za-z0-9_.-] ou entre aspas sem barra): o yaml.v3
    decodifica escape na chave e o gh 2.98 registra o alias de `"<barra>x61liases":`/`"aliase<barra>u0073":`,
    e le o documento inteiro indentado (`  aliases:` com os pares mais pra dentro) — a leitura por linha
    via {} nos tres. Tambem None: quebra de linha que o yaml.v3 aceita e o split por LF nao (CR solto,
    NEL, LS, PS), diretiva, tag, ancora, merge `<<`, chave complexa `?`, fluxo, 2o documento."""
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
                return None                    # documento indentado: o mapa de topo comeca com recuo
            i += 1; continue                   # continuacao/aninhado da chave de topo anterior
        if inicio and re.fullmatch(r"---(?:[ \t]+#.*)?[ \t]*", ln):
            inicio = False; i += 1; continue
        inicio = primeira = False
        mt = _YAML_TOPO.fullmatch(ln)
        if not mt:
            return None                        # chave com escape/tag/ancora/`?`/fluxo/`...`/`---`/`%`
        if next(g for g in mt.group(1, 2, 3) if g is not None) != "aliases":
            i += 1; continue
        resto = _yaml_sem_coment(mt.group(4) or "").strip(" \t")
        i += 1
        if resto == "{}":
            continue
        if resto:
            return None                        # mapa em fluxo / ancora / tag
        ind = None
        while i < n:
            ln = linhas[i]
            if not ln.strip() or ln.lstrip(" \t").startswith("#"):
                i += 1; continue
            recuo = len(ln) - len(ln.lstrip(" "))
            if ln[recuo:recuo + 1] == "\t":
                return None                    # tab na indentacao: YAML invalido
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
    """conteudo de arquivo REGULAR (symlink seguido), ou None: fifo/device (/dev/stdin, /dev/fd/N leem o
    stdin do PROPRIO hook; fifo trava o open), ilegivel, ou maior que `limite` (truncar escondia o fim
    do arquivo, que o gh le inteiro). O_NONBLOCK: abrir fifo sem escritor nao bloqueia."""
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
    """dirs de config que o gh pode ler (go-gh ConfigDir: GH_CONFIG_DIR > XDG_CONFIG_HOME/gh >
    HOME/.config/gh): o do ambiente do hook E o com as vars da propria linha por cima (o gate nao
    sabe qual dos dois o shell herdou, entao le os dois). None = valor que so o shell resolve."""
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
    """{nome: [expansao, ...]} unindo o config.yml de cada dir; None = algum ilegivel/fora do subconjunto."""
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
    # indices dos posicionais, mesma regra de _gh_posicionais
    idx, i = [], 0
    while i < len(args):
        if args[i] in _GH_VAL_FLAGS and i + 1 < len(args):
            i += 2; continue
        if not args[i].startswith("-"):
            idx.append(i)
        i += 1
    return idx

def _gh_cobra_pos(args):
    """caminho de comando que o cobra do gh acha (Command.Find/stripFlags): flag sem `=`, fora de
    -h/--help/--version, come o token seguinte TENHA ou nao valor: `gh --title pr pr create` roda
    `pr create`, e _gh_posicionais via `pr pr create`. Flag com <=1 token depois encerra (stripFlags)."""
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
    """google/shlex.Split, o que o gh usa no nome e na expansao de alias. Difere do shlex do python:
    dentro de aspas duplas a barra escapa QUALQUER char e some (`"ma\\in"` = main) e `#` no inicio de
    palavra comenta ate o fim da linha. None = aspa/escape sem fechar (o gh recusa o alias)."""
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
    # so pula o que o gh nunca registra: 1 palavra que e comando de topo, ou aninhado sob folha/inexistente
    return bool(w) and not ((len(w) == 1 and w[0] in GH_TOP)
                            or (len(w) > 1 and (w[0] not in GH_TOP or w[0] in GH_TOP_FOLHA)))

def _gh_casa_palavra(k, pw, aw):
    # 0 = nao casa, 1 = casa literal, 2 = casa porque o posicional so o shell resolve
    if (_gh_canon(pw) if k == 0 else pw) == (_gh_canon(aw) if k == 0 else aw):
        return 1
    return 2 if _gh_ambiguo(pw) else 0

def _gh_alias_casa(aliases, pos, aberto=False):
    """aliases cujo nome (palavras; a 1a canonizada pelos aliases do cobra) e prefixo dos posicionais:
    [(nome, n_palavras, expansoes, via_curinga)]. Posicional que so o shell resolve casa qualquer
    palavra (via_curinga). aberto=True (xargs): nome MAIS LONGO que os posicionais visiveis casa se o
    comeco bate, porque o stdin completa o resto. Uniao fail-closed, nao reproduz toda a validade do gh."""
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
    """expandAlias do gh 2.98: enquanto a expansao tem `$`, `$1..$N` viram os args (sem anexar); sem
    `$`, os args sao anexados. `$N` que sobra = gh recusa (nada roda) -> []. None = split falhou."""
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
    # alias de shell (`!corpo`): o gh troca `$1..$N` no TEXTO cru antes do `sh -c` (sem aspas: e o que
    # roda); o que sobra vai como $1.. do sh, dado e nao comando
    for i, a in enumerate(resto):
        if "$" in exp:
            exp = exp.replace("$" + str(i + 1), a)
    return exp

def _gh_pflag(args, curta_val, longa_val, fiel):
    """parse estilo pflag: (posicionais, {flag_longa: [valores]}). curta_val = {letra: flag_longa}.
    fiel=True: flag de valor come o token seguinte SEMPRE e `--` encerra as flags. fiel=False nao
    consome nada (toda ocorrencia sintatica: rede pro caso de o conjunto de flags estar errado).
    Cluster de curtas (`-if title=x`, `-iXPOST`) como o pflag: a 1a letra de valor leva o resto."""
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
    """True se `s` tem expansao FORA de aspas ($VAR, ${...}, $(...), crase): o shell faz word splitting
    e o valor pode virar varios args (`-X POST -f ...`). $VAR da propria linha com valor literal sem
    espaco/glob nao conta. Var sem valor literal na linha conta, mesmo num GET:
    `gh api repos/o/r/pulls/$N/comments` com N do ambiente ou de `N=$(..)` e N=" -f title=x" divide em
    `repos/o/r/pulls/` + `-f` + `title=x/comments` = POST na colecao (cria PR). IFS atribuido na linha
    muda a divisao: toda $VAR conta. `oculta` (linha com trap ou definicao de funcao, ver _MUTA_OCULTA):
    codigo que roda num ponto que o gate nao fixa pode reatribuir qualquer var -> toda $VAR conta.
    Var de `for`/`select` com varias palavras conta SEMPRE, mesmo com a lista toda literal: o gate
    devolve a lista a var depois do cabecalho (_laco), e o corpo pode reatribui-la por rota que ele nao
    acompanha antes do uso (`for n in 1 2; do n[0]=-ftitle=x; gh api repos/o/r/pulls $n; done`; funcao,
    `. arq`, trap DEBUG). FP ACEITO (verificador cetico, rodada 2 do porte): `for n in 1 2; do gh api
    repos/o/r/pulls/$n/comments; done` nega, e o mesmo vale pra qualquer endpoint (`.../issues/$n/comments`):
    sem aspas, o pedaco do endpoint que vem da var pode virar `../pulls` + flags. Entre aspas duplas
    (`gh api "repos/o/r/pulls/$n/comments"`) ou com uma palavra so na lista passa. Dentro de aspas duplas
    nao ha splitting; dentro de simples, nem expansao."""
    i, n, q, w0 = 0, len(s), None, None     # w0: 1o caractere da palavra (None = inicio de palavra)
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
            # entre aspas duplas nao ha splitting, salvo `"$@"`/`"${a[@]}"`, mas a expansao que e a PALAVRA
            # (ou abre a palavra) vira flag/endpoint: `"$A"` com A=-fhead=feat, `"$(echo -XPOST)"`. Meio de
            # palavra (`"repos/o/r/pulls/$n"`) comeca literal e nao vira flag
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
            return True        # glob vira nome de arquivo com cara de flag (`touch ./-XPOST; gh api .../pulls *`)
        if c == _BT or s.startswith(SUBST, i):
            return True
        if c == "$":
            m = re.match(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", s[i:])
            if m:
                v = vl.get(m.group(1) or m.group(2))
                # palavra que comeca com `-` e flag injetada (`N=-ftitle=x; gh api repos/o/r/pulls $N`):
                # o pflag do gate le `$N`, o gh le `-f title=x`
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

# trap e definicao de funcao rodam codigo num ponto que o gate nao fixa (trap DEBUG antes de CADA comando
# seguinte; funcao onde for chamada, inclusive entre o cabecalho do `for` e o uso da var): qualquer var
# pode mudar entre a atribuicao que o gate viu e o uso (`trap "n=-ftitle=x" DEBUG; n=1; gh api
# repos/o/r/pulls $n`). Linha com um deles (no texto sem aspas/barra, ou trap/`function` que o executor
# viu, inclusive por cabeca dinamica): toda $VAR do gh conta como risco (_exp_solta oculta).
_MUTA_OCULTA_RE = re.compile(r"(?:^|[\s;&|(){}])(?:trap|function)(?=[\s;&|(){}]|$)"
                             r"|[A-Za-z_][A-Za-z0-9_.:-]*[ \t]*\([ \t]*\)|(?:^|[\s;&|{(])\([ \t]*\)")
_MUTA_OCULTA = []
# atribuicao com indice (`NOME[..]=v`, `NOME[..]+=v`): conta como atribuicao de valor desconhecido a NOME
_ATRIB_INDICE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\[.*\]\+?=", re.S)

def _muta_oculta_linha(texto):
    return bool(_MUTA_OCULTA_RE.search(re.sub("[" + _SQ + _DQ + r"\\]", "", texto or "")))

def _sh_vivas(s):
    """o que o shell expande em `s` FORA de aspas simples (sem aspas ou entre duplas): (nomes de
    $VAR/${VAR}, especial). especial = $(...)/crase/$1/$@/${x:-..}. `$owner` de uma query GraphQL
    entre aspas simples nao conta; o mesmo texto entre aspas duplas e do shell."""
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
    """`v` com os $VAR vivos trocados pelo valor literal da linha (vl). None = expansao que o gate nao
    resolve (var sem valor literal, $(...), $1...). vivas=None: todo $ conta como do shell."""
    nomes, esp = vivas if vivas is not None else (None, True)
    def troca(m):
        nm = m.group(1) or m.group(2)
        if nomes is not None and nm not in nomes:
            return m.group(0)          # variavel da propria GraphQL, protegida por aspas simples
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
    # pipe ou `&` (background) fora de aspas: os comandos da linha rodam JUNTOS, sem ordem garantida.
    # `&&`/`||`, `2>&1`, `&>f`, `>|f` nao contam.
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
# expansao que so o shell resolve dentro de um endpoint/valor; {owner}/{repo}/{branch} sao do gh
_GH_EXP_RE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#?!$-]|" + re.escape(SUBST)
                        + r"|\{(?!(?:owner|repo|branch)\})[^}]*\}|" + _BT + "[^" + _BT + "]*" + _BT)

def _gh_ep_norm(ep, query=True):
    """endpoint como o servidor ve: sem esquema/host, sem `?query`/`#fragmento` (o gh monta a URL e o
    fragmento nunca vai), percent-decoding (`pu%6Clls` = pulls), `..`/`//` resolvidos, sem api/v3/."""
    e = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]*", "", (ep or "").strip())
    if query:
        e = e.split("?", 1)[0].split("#", 1)[0]
    e = posixpath.normpath("/" + urllib.parse.unquote(e)).lstrip("/")
    return re.sub(r"^api/v3/", "", e)

def _gh_ep_graphql(ep):
    # o gh trata `graphql` exato como GraphQL; `/graphql`, `graphql#x`, `api/graphql` caem no mesmo
    # endpoint pelo prefixo REST
    return bool(re.fullmatch(r"(api/)?graphql", _gh_ep_norm(ep), re.I))

def _gh_ep_pulls(ep):
    # .../pulls (criacao), nao .../pulls/<n>/...: ultimo segmento do path normalizado, ou glob que casa.
    # Nao usa o _PULLS_FIM do bloco REST/HTTP (1b): este e mais estrito onde importa (`pu%6Clls`,
    # `x/../pulls`, glob), e o _PULLS_FIM no texto cru casaria `pulls/{}/comments` e `pulls/$N/comments`
    # (o `{`/`$` fica fora da classe): `xargs -I{} gh api repos/o/r/pulls/{}/comments` (GET) negaria.
    for e in (_gh_ep_norm(ep), _gh_ep_norm(ep, False)):
        u = e.rstrip("/").rsplit("/", 1)[-1]
        if u.lower() == "pulls" or (re.search(r"[*?\[]", u) and fnmatch.fnmatch("pulls", u.lower())):
            return True
    return False

def _gh_ler_arq(caminho, d, d_incerto):
    """arquivo de -F k=@arq / --input arq / `< arq`, relativo ao dir do comando. `~` vale expandido (o
    shell expande `--input ~/q`) e cru (o gh abre `@~/q` literal). None = stdin (`-`, /dev/stdin,
    /dev/fd/0, que leriam o stdin do proprio hook), fifo, grande, ilegivel, ausente ou dir incerto."""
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
    """o texto e a leitura dele como JSON: o servidor decodifica `\\uXXXX` do corpo, entao
    `createPullReque\\u0073t` num --input vira createPullRequest. Escape solto (JSON invalido) tambem."""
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
    """o que o gate ve da query GraphQL fora da linha: o campo `query` com $VAR da linha resolvido e o
    arquivo/stdin de -F query=@x e --input, decodificados como JSON. None = parte que o gate NAO ve
    (stdin de pipe, /dev/stdin, fifo, ilegivel, $VAR/$(...) vivo sem valor literal): o chamador nega."""
    vis, fontes = [], []
    for fiel in (True, False):
        _p, vals = _gh_pflag(args, _GH_API_CURTA, _GH_API_LONGA, fiel)
        fontes += [f for f in vals.get("input", []) if f not in fontes]
        for tipo, kv in [("f", v) for v in vals.get("raw-field", [])] + [("F", v) for v in vals.get("field", [])]:
            k, _eq, v = kv.partition("=")
            k = _gh_q_resolve(k, vivas, vl)
            if k is None:
                return None
            if k.strip() != "query":       # o resto vira `variables`: valor, nunca operacao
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
    """o stdin do gh deste segmento, se o gate o ve: `< arq` regular, here-string, corpo de heredoc
    (delim sem aspas: $VAR so com valor literal na linha; todos os corpos da linha, uniao). None =
    pipe/herdado/dup de fd/fifo/ilegivel."""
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
    # xargs + gh api: o stdin ANEXA args (endpoint, -X, -f) ou, com -I/-J, troca o replstr. Nega
    # endpoint ausente, graphql e .../pulls sempre; com replstr, nega tambem qualquer escrita visivel.
    pos, vals = _gh_pflag(args, _GH_API_CURTA, _GH_API_LONGA, True)
    ep = pos[1] if len(pos) >= 2 else ""
    if not ep or _gh_ep_graphql(ep) or _gh_ep_pulls(ep):
        return True
    metodos = [m.upper() for m in vals.get("method", [])]
    corpo = vals.get("raw-field") or vals.get("field") or vals.get("input")
    return rep and (any(m != "GET" for m in metodos) or (not metodos and bool(corpo)))

_ATRIB = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")


def _sem_mensagem(t):
    """`git commit -m "<msg>"`: a mensagem e texto, nao caminho. `... | xargs sed -i ... && git commit -m
    "drop .env.local"` era negado como leitura de secret (lv7 T1 M2). Aceito: um bypass via
    `git log --format=%s | xargs cat` depois do commit fica de fora — denylist de string nao fecha a classe."""
    # `git` tem que ser a CABECA do segmento (depois de wrapper, flag de wrapper e atribuicao):
    # `echo git commit -m .env.local | xargs cat` cegava o guard do xargs (lv7 T1 re-review N3).
    k = 0
    while k < len(t) and (nome(t[k]) in WRAPPERS or t[k].startswith("-") or t[k].isdigit()
                          or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t[k])):
        k += 1
    if k >= len(t) or nome(t[k]) != "git":
        return t
    # `commit` tem que ser o SUBCOMANDO, depois das opcoes globais: `git ls-files -m .env.local commit
    # | xargs cat` usava o `-m` do ls-files pra esconder o path (lv7 T1 re-review, LOW)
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
    """alvos de redirecionamento de ENTRADA (`<f`, `< f`, `0<f`, `3< f`, `<>f`) no segmento cru, so `<` FORA de
    aspas: `gh pr create --body "<!-- x --> .env.local"` e texto. Fora heredoc/here-string (`<<`, `<<<`), dup
    de fd (`<&3`) e `<(...)`. A palavra-alvo e lida ate o proximo espaco/operador, com remocao de aspas."""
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
    """-> (textos, arquivos, outros) de awk/sed/grep/rg/jq. Na duvida o token vai pra arquivo/outro
    (checado), nunca pra texto: classificar errado so pode virar falso positivo."""
    if fam == "jq":
        # `jq -f .env`/`--from-file`: o filtro vem de arquivo e o erro de sintaxe imprime a linha do secret
        livres = sem_flags(args)
        via = any(a == "--from-file" or re.fullmatch(r"-[A-Za-z]*f[A-Za-z]*", a) for a in args)
        return ([] if via else livres[:1]), (livres if via else livres[1:]), []
    c_txt, c_arq, c_val = _PF_CURTA[fam]
    l_txt, l_arq, l_val = _PF_LONGA[fam]
    textos, arqs, outros, livres = [], [], [], []
    via = False          # programa/padrao veio de flag (-e/-f/--source): nenhum operando e programa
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
            # getopt_long aceita prefixo unico (`--exp`, `--fil`): prefixo de opcao de arquivo vence
            def _casa(nomes):
                return len(nm) >= 2 and any(x.startswith(nm) for x in nomes)
            tipo = "arq" if _casa(l_arq) else "txt" if _casa(l_txt) else "val" if _casa(l_val) else None
            if tipo and not igual:
                val = args[i] if i < len(args) else ""
                i += 1
        elif fam == "sed" and a == "-i" and i < len(args) and args[i] == "":
            i += 1       # BSD `sed -i ""`: sufixo vazio, nao programa
            continue
        else:
            for j, ch in enumerate(a[1:], 1):
                tipo = "txt" if ch in c_txt else "arq" if ch in c_arq else "val" if ch in c_val else None
                if tipo:
                    via = via or (fam == "awk" and ch == "W")     # `-W exec arq`/`-W source=`: na duvida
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
    """cabecas que `xargs <cmd>` roda com o nome vindo do stdin. Pula wrapper (`env`, `nice`, `timeout 5`,
    `command`) e abre o programa de `sh|bash|zsh -c`, `rtk run` e `lean-ctx -c` em TODOS os segmentos: so
    a 1a palavra do 1o nivel deixava `xargs env cat` e `xargs rtk run \x27true;cat\x27` passarem (rodada 5)."""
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
    """indice do PADRAO de grep/rg/sed/awk/jq/yq (valor de -e/--regexp ou 1o operando), -1 se nao ha:
    `git ls-files | grep -v .env | xargs cat` nao cita arquivo nenhum (lv7 T2 item 6, falso positivo)."""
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
    """git push / gh pr create|merge como PALAVRAS nos args de um comando que o gate nao analisa. Tambem
    `gh pr <so o shell resolve>` (`gh pr $X`, `gh pr cr*`) e alias do config.yml (`gh pc`): podem ser create.
    O config.yml e o que o gh de dentro leria: GH_CONFIG_DIR/XDG_CONFIG_HOME/HOME da linha (env_linha) e
    dir atual. Ilegivel = qualquer 1a palavra literal depois do gh pode ser alias (como na cabeca $G)."""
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
    """segmentos + corpo de substituicao + corpo de `bash -c` pra pre-varredura do P1-09. O executor do
    principal (_fluxo/_arvore) substituiu o antigo expandir(), que fazia isso; sem os corpos, `echo
    $(echo .env) | xargs cat` perdia o literal (merge com o master, 2026-10-05). So le: quem nega
    profundidade e o executor."""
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
    """pre-varredura da linha pro guard de indirecao (P1-09): preenche SENS antes dos segmentos, entao
    a ordem `cat "$f"` antes de `f=...` tambem conta (sobre-aproxima, nao libera)."""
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
    # array `fs=(.env.local .env.test)`: segmentos() parte no `(`, entao olha o texto
    for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*\+?=\(([^)]*)\)", cmd):
        if any(parece_sensivel(p) for p in pecas(m.group(1))):
            SENS["lit"] = SENS["lig"] = True
            SENS["toks"].append(m.group(1))


def _subst_sensivel(seg):
    """$(...)/crase/${x:-default} do segmento cita secret (`cat $(ls .env*)`, `cat ${F:-.env}`)
    ou expande var ligada a um."""
    for corpo in substituicoes(seg):
        if any(parece_sensivel(p) for tk in tokens(corpo) for p in pecas(tk)):
            return True
        if SENS["lig"] and "$" in corpo:
            return True
    return False


def principal(tool, cmd, cwd, prof=0, herdado=None):
    """Analisa `cmd` rodando em `cwd`. Devolve o estado que ele deixa no shell que o rodou (dir,
    env, vars, mutacoes de HEAD/config): quem chama adota TUDO quando a string roda no mesmo shell
    (eval, expansao de chave, $var-cabeca) e so as mutacoes de disco quando roda num processo filho
    (bash -c, $(...), find -exec, xargs, env -S, alias !) — `cd`/export do filho morrem com ele."""
    herdado = herdado or {}
    if tool == "mcp__github__create_pull_request":
        pr_gate(cwd)          # MCP nao carrega comando: o dir e o da sessao mesmo
    dir_atual = cwd           # dir efetivo, atualizado pelos `cd` do proprio comando
    # `cd`/`popd`/GIT_DIR que nao da pra resolver sem executar. Vem do pai tambem: `cd $M && eval
    # \x27git push\x27` (e find -exec, env -S, bash -c) recursava com o dir do pai dado como certo.
    dir_incerto = bool(herdado.get("dir_incerto"))
    # estado que segmentos ANTERIORES da mesma linha deixam pro push seguinte
    env_linha = dict(herdado.get("env_linha") or {})   # HOME/XDG/GIT_* de export ou prefixo
    push_mut = bool(herdado.get("push_mut"))           # config push-relevante mutada antes
    branch_mut = bool(herdado.get("branch_mut"))       # HEAD trocado antes na mesma linha
    vars_linha = dict(herdado.get("vars_linha") or {})  # var=val da mesma linha p/ resolver $var cabeca
    nsub = int(herdado.get("nsub") or 0)               # profundidade de $(...) aninhada
    # CDPATH muda o alvo de `cd nome` (o bash procura nele ANTES do cwd); vale o do hook ou o da linha
    cdpath = bool(herdado.get("cdpath")) or bool(os.environ.get("CDPATH")) \
        or bool(re.search(r"(?i)(?<![A-Za-z0-9_])cdpath(?![A-Za-z0-9_])", cmd or ""))

    estrutural, ctl = False, 0   # comando composto em volta (ver _controle)
    _subs_vistos = set()         # corpos de $()/${:-} ja analisados por algum segmento
    _laco = {}                   # var do `for` do segmento atual: o corpo roda com ela (nao degrada)
    _em_arr = [0]                # dentro de `a=( .. )`: segmento e elemento (palavra), nao comando
    _ordem = []                  # segmentos na ordem em que o executor os roda (isolamento do gh)

    def _estado():
        return {"dir": dir_atual, "dir_incerto": dir_incerto, "env_linha": env_linha,
                "vars_linha": vars_linha, "push_mut": push_mut, "branch_mut": branch_mut}

    if not cmd:
        return _estado()
    if not herdado.get("ja_junto"):     # a variante abaixo ja chega pre-processada e junta
        cmd = _pre(cmd)             # comentario fora + ANSI-C decodificado, fora de corpo de heredoc
        # barra-invertida + LF junta so com run impar de barras (nao escapada) — e NAO no corpo de
        # heredoc citado, que o shell le cru: `cat <<\x27EOF\x27<LF>foo\<LF>EOF` virava `fooEOF` e o push
        # depois do EOF sumia no corpo
        _partes = _heredoc_partes(cmd)
        _cq = "".join(txt if (tipo == "c" and _cit) else _junta_continuacao(txt, aspas=(tipo == "t"))
                      for tipo, txt, _cit in _partes)
        cmd = "".join(txt if (tipo == "c" and _cit) else _junta_continuacao(txt)
                      for tipo, txt, _cit in _partes)
        if _cq != cmd:
            # juntar DENTRO de aspa simples escondia o push: bash -c com `x # c \` + LF + `git push
            # origin master` entre aspas simples virava comentario de uma linha so, e o bash roda o
            # push. As duas leituras sao analisadas: qualquer deny vale (lv7 T2 2026-10-05).
            _npr = len(PR_LIBERADO)
            principal(tool, _cq, cwd, prof, dict(herdado, ja_junto=True))
            del PR_LIBERADO[_npr:]      # o MESMO PR lido de outro jeito: nao conta como um segundo
            #                             (PR_VISTO fica: se so esta leitura viu o PR, ele consome)
    cmd = _norm_eqsubst(cmd)        # zsh =(...) process-subst -> <(...) (mesmo sink); poupa arr=(...)
    _hd = _heredoc_interp_sensivel(cmd)
    if _hd:
        deny("Leitura de secret via heredoc de interpretador bloqueada: o codigo cita \x27" + _hd + "\x27 "
             "(espelha o deny nativo de Read(.env*)). Use o .env.example, ou peca o valor ao user.")
    sink_shell_pipe(sem_heredoc_todos(cmd))     # `prod | bash` le programa do stdin (fail-closed);
    #                                              corpo de heredoc (qualquer) e dado, nao pipeline
    _sc_cop = sem_heredoc_todos(cmd)
    if re.search(r"(?:^|[\s;&|(){}])coproc\b", _sc_cop):
        for _scop in segmentos(_sc_cop):
            _ctc = tokens(mascara_subst(_scop))
            if not _ctc or nome(_ctc[0]) != "coproc":
                continue    # `coproc` so e palavra reservada como CABECA do comando, nao como argumento
            _wc = 1
            while (_wc < len(_ctc) and not _eh_shell_head(_ctc[_wc])
                   and (nome(_ctc[_wc]) in KEYWORDS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", _ctc[_wc]))):
                _wc += 1   # pula o NOME opcional do coproc e o `{` do grupo
            if _wc < len(_ctc) and _eh_shell_head(_ctc[_wc]):
                _rc = sem_redir(_ctc[_wc + 1:])
                if (not any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) for a in _rc)
                        and not [a for a in _rc if not a.startswith("-")]):
                    deny("coproc liga o stdin de um shell a um pipe do coprocesso que o gate nao ve; "
                         "um git push alimentado por esse fd escaparia. Rode o comando literal.")

    def env_relevante(var):
        # GH_CONFIG_DIR: de onde o gh le os aliases (ver o bloco do gh)
        return var in ("HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR") or var.startswith("GIT_") or var in CARRIER_ENV

    def _cita_git_fora_env(toks, prefixo=False):
        """palavra com `.git`/gitconfig que nao e atribuicao a var que o gate ja modela (GIT_DIR=F/.git,
        HOME=..: o env_linha acompanha). `PAGER=\x27tee .git/HEAD\x27`, `P=\x27..\x27` e flag de wrapper contam.
        ENV_COMANDO nunca e pulada; com prefixo=True (X=v antes de cabeca nao-git, ou atribuicao/export
        sem comando) valor dela que o gate nao le literal tambem conta: `.git` montado por $G, $( ),
        `.g?t`, aspas ou barra invertida no meio (_DIN_ENV; lv7 T1 2026-10-05, M4 e re-verify)."""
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
        """valor que PODE ou nao estar no ambiente do proximo comando (cd/export condicional, em
        subshell, prefixo de OUTRO comando, variavel nao exportada). Carrier e GIT_CONFIG_* contam
        pela presenca (o guard nega se o valor nomeia comando) -> mantem; o resto (GIT_DIR, HOME..)
        muda o repo/config que o git le -> desconhecido. `GIT_DIR=F/.git; git push` sem export
        resolvia em F e o git real (sem a var no ambiente) empurrava o master do cwd."""
        if var in CARRIER_ENV or var.startswith("GIT_CONFIG"):
            return val
        return SUBST

    def _home():
        # `~` e `cd` pelado: o HOME do shell e o do hook, salvo se a linha mexeu nele
        return None if ("HOME" in env_linha or "HOME" in vars_linha) else ""

    # `*(D)` (qualificador do zsh) tambem inclui dotfiles, e o `(` corta o segmento antes do _glob_cru
    # GLOBIGNORE liga dotglob no bash; `shopt -s dot\x27\x27glob`, `shopt -s ${d}glob`, `setopt glob_d\x27\x27ots`
    # escondem o nome -> qualquer shopt/setopt conta (rodada 3 do lv7)
    _dg = re.sub("[" + _SQ + _DQ + r"\\_]", "", cmd or "").lower()
    if (re.search(r"dotglob|globdots", _dg) or re.search(r"[*?\]]\(", cmd or "")
            or re.search(r"(?:^|[\s;&|(){}])(?:shopt|setopt|unsetopt|emulate)(?![A-Za-z0-9_-])|GLOBIGNORE|options\[",
                         cmd or "")
            or re.search(r"(?:^|[\s;&|(){}])(?:set|bash|sh|zsh|ksh|dash)\s[^;&|\n]*[-+][A-Za-z]*[oO]\s*\S*[$"
                         + _BT + r"]", cmd or "")):
        _DOTGLOB.append(True)

    def _dinamico_arriscado(seg):
        """operando de verbo de escrita que so o shell resolve E pode ser o .git: $X que a LINHA
        preencheu (valor desconhecido ou com .git), parametro especial ($1, ${!x}), crase ou $( )
        que nao seja listagem do git (`$(git ls-files)` nunca lista o .git). $X que a linha nao tocou
        so passa se for dir de ambiente que nao e o .git ($TMPDIR, $HOME, $PWD...): `rm -f $TMP/x &&
        git push` nao nega mais (rodada 2 do lv7); `cp h "$G/HEAD"` segue negando."""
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
        """o gh deste segmento le o config.yml (e o arquivo da query) ANTES de outro comando da linha
        rodar: so cd/pushd/popd antes, sem substituicao, pipe ou background. Senao a propria linha pode
        gravar um alias/arquivo que o gate nao leu (`printf .. > config.yml && gh co`). Recursao so vale
        vinda de alias do gh (o gh de fora ja provou isto); bash -c/eval/xargs/find/$(...) nao."""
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
        # expansao sem aspas no segmento (ou herdada): o word splitting pode injetar -X/-f/--input no gh
        return _exp_solta(seg, vars_linha, bool(_MUTA_OCULTA)) or bool(herdado.get("risco"))

    # ---- estado x posicao no shell: so o que o shell CERTAMENTE executou vale adiante ----
    def _foto():
        return (dir_atual, dir_incerto, dict(env_linha), dict(vars_linha))

    def _volta(f):
        nonlocal dir_atual, dir_incerto, env_linha, vars_linha
        dir_atual, dir_incerto, env_linha, vars_linha = f[0], f[1], dict(f[2]), dict(f[3])

    def _degrada(f, r=None):
        """o que mudou entre a foto `f` e `r` (default: agora) pode nao ter acontecido no shell
        real: dir vira dir_incerto, env vira _talvez, var vira desconhecida. push_mut/branch_mut
        nao entram: sao "talvez mexeu no disco", ja fail-closed por natureza."""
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
        """outra leitura do MESMO comando (`>! cmd` no bash, `$X cmd` com X vazia): qualquer deny vale; o
        que so ela muda (cd/env/var) fica incerto, e o PR dela nao conta como um segundo (ver PR_VISTO)."""
        f, _npr = _foto(), len(PR_LIBERADO)
        _st = principal("Bash", texto, dir_atual, prof + 1, _herda())
        del PR_LIBERADO[_npr:]
        _adota(_st, False)
        _degrada(f, (_st["dir"], _st["dir_incerto"], _st["env_linha"], _st["vars_linha"]))

    def _exec_lista(itens):
        for ao, sep in itens:
            if sep == "&":            # background: subshell assincrono, nada volta pro pai (bash e zsh)
                f = _foto(); _exec_andor(ao); _volta(f)
            else:
                _exec_andor(ao)

    def _exec_andor(ao):
        # P0 roda sempre. `&& Pi` so roda se tudo antes deu certo: o efeito de Pi vale enquanto a
        # cadeia de && segue (`a && cd F && git push` empurra de F), e vira incerto quando ela
        # quebra (`;`/fim/`||`), porque ali o shell chega com OU sem Pi ter rodado. `|| Pi` e
        # condicional desde o inicio.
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
        # cada estagio de pipe e um subshell que parte do MESMO estado (no zsh o ultimo roda no
        # shell atual: por isso o que qualquer estagio mudou vira incerto, nao descartado)
        if len(pl) == 1:
            _exec_cmd(pl[0]); return
        f, rs = _foto(), []
        for c in pl:
            _volta(f); _exec_cmd(c); rs.append(_foto())
        _volta(f)
        for r in rs:
            _degrada(f, r)

    def _controle(seg):
        """True = o segmento roda dentro (ou e a cabeca) de um comando composto: if/while/for/case
        executam condicionalmente, `function`/`f(){}` nem executam o corpo. O parser nao modela isso
        -> o que o segmento mudar vira incerto. Conta o aninhamento abre/fecha pela ordem do texto."""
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
                _MUTA_OCULTA.append(True)   # funcao (inclusive de cabeca dinamica): ver _MUTA_OCULTA_RE
            if ctl == 0:
                estrutural = True     # corpo de funcao (ou composto que o parser perdeu): dai pra frente
            return True
        return p == "coproc" or estrutural or ctl > 0   # `!` so inverte o status: o comando roda

    def _exec_cmd(no):
        if no[0] == "s":
            _ordem.append(no[1])
            f = _foto() if _controle(no[1]) else None
            _seg(no[1])
            if f is not None:
                _degrada(f)
                vars_linha.update(_laco)
            _laco.clear()
        elif no[0] == "sub":           # ( ... ): dentro vale em sequencia; o pai fica onde estava
            f = _foto(); _exec_lista(no[1]); _volta(f)   # (`(cd sub && make) && git push` e legitimo)
        elif no[0] == "grupo":         # { ...; } roda no shell atual
            _exec_lista(no[1])
        elif no[0] == "arr":           # `a=( .. )`: a atribuicao, depois os elementos como antes (sub)
            _exec_cmd(("s", no[1]))
            # $a vale o 1o elemento, que o gate nao le como valor (`n=; n=(-ftitle=x); gh api .. $n`):
            # desconhecida; `IFS=(..)` marca IFS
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
        # toda var da linha vira desconhecida e IFS fica marcado (presenca da chave em vars_linha): o que
        # rodou pode ter atribuido qualquer nome, IFS inclusive (`. ./set-ifs.sh; N=_-ftitle=x; gh api
        # repos/o/r/pulls$N` divide em `-ftitle=x`)
        for var in list(vars_linha):
            vars_linha[var] = None
        vars_linha["IFS"] = None

    def _env_dinamico(atribui):
        """nome de variavel que so o shell resolve (`export $V=..`, `read $V`, `unset $V`): qualquer
        var pode ter mudado -> repo/HOME desconhecidos; se atribui, pode ter armado carrier/config
        (GIT_CONFIG_* presente: todo git seguinte nega). O nome pode ser IFS: marca IFS (vars_linha)."""
        for var in set(env_linha) | {"GIT_DIR", "GIT_WORK_TREE", "HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR"}:
            if env_relevante(var) and not (var in CARRIER_ENV or var.startswith("GIT_CONFIG")):
                env_linha[var] = SUBST
        _vars_desconhecidas()
        _ENV_TOCADO.update(_ENV_SEGURO)
        if atribui:
            env_linha["GIT_CONFIG_PARAMETERS"] = SUBST

    def _seg(seg):
        nonlocal dir_atual, dir_incerto
        # env/dir que valem SO pro comando do segmento: prefixo `X=v cmd`, `env -u/-i/-C`, sudo
        _pref = {"env": {}, "dir": None, "persiste": False}
        try:
            _seg_corpo(seg, _pref)
        finally:
            # bash e zsh (fora de modo POSIX) devolvem o valor ANTERIOR depois do cmd. Builtin
            # especial (`X=v :`, eval, export..) no sh POSIX mantem -> ai X vira "talvez".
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
        # substituicoes rodam ANTES do comando que as contem (e num subshell): `echo $(git checkout
        # master) && git push` e `git push origin HEAD -o "$(git checkout master)"` trocam o HEAD
        # antes do push. Analisadas depois do segmento, o push via o branch velho.
        _subs = substituicoes(seg)
        if _subs and nsub >= 12 and (("$(" in seg) or (_BT in seg)):
            deny("substituicoes de comando aninhadas fundas demais para o gate seguir; um push pode "
                 "estar escondido la dentro. Rode os passos separadamente.")
        _subs_vistos.update(_subs)
        for _sb in _subs:
            _adota(principal("Bash", _sb, dir_atual, prof, _herda(nsub=nsub + 1)), False)
        # `${X:=v}`/`${X=v}` ATRIBUI X no shell atual sem `X=`: valor que o gate nao acompanha
        for _pv in re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=", seg):
            vars_linha[_pv] = None
            merge_env(env_linha, _pv, SUBST)
        t = tokens(mascara_subst(seg))
        if not t:
            return
        if any(isinstance(a, _Redir) and a.puro and a.endswith("!") and "<<" not in a for a in t):
            # `>!`/`2>!`/`>>!`/`&>!`/`>&!` soltos: no zsh o alvo e a palavra seguinte, no bash e o arquivo `!`
            # e a palavra segue no comando (`>! git push origin master` empurra no bash; `<!` e assim nos dois).
            # A leitura do _REDIR (zsh) segue abaixo; a do bash e analisada a parte
            _tb = []
            for a in t:
                if isinstance(a, _Redir) and a.puro and a.endswith("!") and "<<" not in a:
                    a = _Redir(a)
                    a.op, a.puro = len(a) - 1, False
                _tb.append(a)
            _alt(" ".join(_rq(a) for a in _tb))
        # `<`/`N<`/`<>` le o arquivo seja qual for a cabeca: `<.env cat`, `tee x < .env`, `bash < .env` (o
        # erro de sintaxe imprime a linha). Redirecionamento no comeco do segmento era consumido como
        # prefixo e nenhum guard via o alvo (lv7 T2 rodada 5).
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
        # ---- wrappers + atribuicoes inline + export: consumir wrapper E suas flags ----
        k, ambiente, _wraps, _lookup = 0, {}, [], False
        _vprev = {}                                      # vars_linha antes do prefixo `X=v cmd`
        _envmod = {"i": False, "u": [], "C": None, "dyn": False}   # env -i / -u X / -C dir / $V=..
        while k < len(t):
            tok = t[k]
            if isinstance(tok, _Redir):
                k += 2 if tok.puro else 1   # `>/dev/null git push`: redir nao e a cabeca
                continue
            if tok == "-":
                k += 1; continue   # `- cmd`: modificador de login-shell do zsh -> transparente
            if (any(w in ("env", "sudo", "doas") for w in _wraps) and "=" in tok
                    and (re.search("[$" + _BT + "]", tok.split("=", 1)[0]) or SUBST in tok.split("=", 1)[0])):
                # `env $V=M/.git git push`: o env le a palavra JA expandida como atribuicao (o shell
                # nao) -> nome que so o shell sabe, pro comando
                _envmod["dyn"] = True
                _ENV_TOCADO.update(_ENV_SEGURO)
                k += 1; continue
            _mx = _ATRIB_INDICE.match(tok)
            if _mx:
                # `n[0]=v`/`n[1]+=v`: no bash n[0] E o $n (no zsh, n[1]); `IFS[0]=_` troca o IFS. Valor que o
                # gate nao acompanha: var desconhecida (antes virava cabeca de comando e $n seguia literal)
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
                    ambiente[_vr] = SUBST          # `X+=v` sobre X desconhecido: valor opaco, nao "sem X"
                    vars_linha[_vr] = None
                else:
                    ambiente[_vr] = _vl
                    vars_linha[_vr] = None if (SUBST in _vl or "$" in _vl) else _vl
                k += 1
                continue
            nm = nome(tok)
            if nm in DECLARADORES:
                # export/declare/typeset/local/readonly: `declare -x GIT_DIR=..`, `export X` de uma
                # var ja atribuida, `declare -n r=GIT_DIR` (nameref). So `export X=..` era lido.
                _fl = "".join(a[1:] for a in t[k + 1:] if a.startswith("-") and a != "--")
                _flp = "".join(a[1:] for a in t[k + 1:] if a.startswith("+"))
                # `typeset +x X`/`declare +x X`/`export -n X` TIRAM X do ambiente: o git deixa de ver
                # o GIT_DIR que o gate ainda dava como exportado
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
                    if _eai:                   # `declare n[0]=v`, `local IFS[0]=_`: como no prefixo
                        vars_linha[_eai.group(1)] = None
                        merge_env(env_linha, _eai.group(1), SUBST)
                        continue
                    _ea = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)$", a, re.S)
                    if _ea:
                        _ev, _eap, _evl = _ea.group(1), _ea.group(2), _ea.group(3)
                        if _nref:     # `r` vira apelido de `alvo`: o que se atribuir a r cai em alvo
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
                        merge_env(env_linha, a, SUBST)   # ausencia nao se prova fora de ordem: opaco
                    elif _exp_x and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a) and a in vars_linha:
                        # `X=v; export X` / `read X; export X`: exporta o valor que a linha deu a X
                        _xv = vars_linha[a]
                        merge_env(env_linha, a, SUBST if (_xv is None or _xv.startswith(_FOR)) else _xv)
                k = len(t)
                break
            if nm in ("for", "select", "foreach") and k + 2 < len(t) and t[k + 2] == "in" \
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t[k + 1]):
                # `for f in *.md`: f vale as PALAVRAS da lista (o glob delas segue visivel ao _glob_cru);
                # sem isso `for f in *.md; do sed -i .. "$f"; done && git push` negava por $f desconhecida
                _fw = [w for w in t[k + 3:] if w not in ("do", ";")]
                _fdin = any(SUBST in w or "$" in w or _BT in w for w in _fw)
                # varias palavras: `for X in x git; do $X push ..` roda `git push` na 2a volta -> guarda
                # TODAS (o join por espaco fazia a cabeca valer so a 1a, rodada 3 do lv7)
                _fv = None if _fdin else (_fw[0] if len(_fw) == 1 else _FOR + _FOR.join(_fw) if _fw else "")
                vars_linha[t[k + 1]] = _fv
                _laco[t[k + 1]] = _fv
                return
            if nm in ("for", "select", "foreach") and k + 1 < len(t) and (k + 2 >= len(t) or t[k + 2] != "in") \
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t[k + 1]):
                vars_linha[t[k + 1]] = None     # `for X; do`: os posicionais, que o gate nao acompanha
                _laco[t[k + 1]] = None
                return
            if nm in KEYWORDS:
                k += 2 if (nm == "case" and k + 2 < len(t) and t[k + 2] == "in") else 1   # `case "$1" in`: o sujeito nao e comando
                continue
            if nm in WRAPPERS:
                _wraps.append(nm)
                k += 1
                while k < len(t) and t[k].startswith("-") and t[k] != "--":
                    flag = t[k]
                    k += 1
                    if nm == "command" and re.fullmatch(r"-[A-Za-z]*[vV][A-Za-z]*", flag):
                        _lookup = True    # `command -v cd`: so imprime o path, nao executa
                    # env -i/-u X/-C dir, sudo -D dir/-i, exec -c: o comando NAO roda com o
                    # ambiente/dir que a linha montou (`export GIT_DIR=F/.git; env -u GIT_DIR git push`)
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
                            _envmod["C"] = SUBST    # login shell: vai pro HOME do alvo
                        for _l, _v in _cl:
                            if _l == "D":
                                _envmod["C"] = _v
                            elif _l == "i":
                                _envmod["C"] = SUBST
                    elif nm == "exec" and re.fullmatch(r"-[al]*c[acl]*", flag):
                        _envmod["i"] = True
                    _cod = _wrap_codigo(nm, flag)
                    if _cod is not None:
                        # o env divide so a string do -S; o resto ja sao palavras -> shlex.quote, senao
                        # `env -S bash -c "git push origin master"` virava `bash -c git push ...`
                        if _cod:                     # env -S junto ao valor (-Sstring, -iSstring)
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
                    k += 1        # `timeout <DURACAO> git push` — a duracao e posicional, nao flag
                while k < len(t) and re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", t[k]):
                    k += 1        # valor POSICIONAL de wrapper (taskset 0x1, chrt -f 10): nao e o comando
                if k < len(t) and t[k] == "--":
                    k += 1
                continue
            break
        if _redir_escreve_git(t, dir_atual):
            push_mut = branch_mut = True      # `> .git/HEAD`, `exec 3>.git/HEAD`: ver bloco 0 abaixo
        if k >= len(t):
            # `X=v` sem comando e variavel de SHELL: so chega no git se X ja era exportada (ou
            # `set -a`). Ninguem sabe -> "talvez"; um `export X` depois a torna certa.
            if _cita_git_fora_env(t, prefixo=True):
                # valor com `.git` guardado pra depois (`P=\x27tee .git/HEAD\x27; PAGER=$P bat ..`):
                # quem le a var o gate nao sabe -> mesma regra da mencao em comando nao-git (bloco 0).
                # export/declare chegam aqui tambem: PAGER com valor dinamico exportado conta igual
                push_mut = branch_mut = True
            for var, val in ambiente.items():
                merge_env(env_linha, var, _talvez(var, val))
            return
        # prefixo de COMANDO nao fica como var de shell (o $X dos args ja expandiu com o valor velho);
        # builtin especial no sh POSIX persiste -> desconhecida. Cabeca dinamica pode ser um deles.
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
            # ambiente zerado/reescrito (env -i, exec -c, sudo env_reset, `env $V=..`): o que a linha
            # exportou pode nao chegar, e HOME/config mudam -> opacos so pra este comando
            for var in set(env_linha) | {"GIT_DIR", "GIT_WORK_TREE", "HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR"}:
                _so_cmd(var, SUBST)
        if _envmod["dyn"]:
            _so_cmd("GIT_CONFIG_PARAMETERS", SUBST)   # o nome dinamico pode ser carrier/config
        for var in _envmod["u"]:
            if var in os.environ:
                _so_cmd(var, SUBST)    # o git_out do hook ainda veria a do processo: opaco
            elif var in env_linha:
                _so_cmd(var, None); env_linha.pop(var, None)   # ausente SO pro comando: exato

        if _envmod["C"] is not None:
            _pref["dir"] = (dir_atual, dir_incerto)
            _ndc = resolver_dir(dir_atual, _envmod["C"], dir_incerto, _home())
            if _ndc is None:
                dir_incerto = True
            else:
                dir_atual, dir_incerto = _ndc, dir_incerto and not _envmod["C"].startswith("/")
        for var, val in ambiente.items():
            # prefixo vale pro comando; _seg devolve o valor anterior depois. Em builtin especial
            # (`GIT_DIR=F eval \x27git push\x27`) o shell pode nem passar a var adiante: "talvez" ja aqui
            _so_cmd(var, _talvez(var, val) if _esp else val)
        if _lookup:
            # `command -v X`/`-V`: so imprime o path de X, nao roda X nem os args. Sem isto o resto da
            # palavra virava comando: `for t in cmake git-lfs; do command -v $t; done` (inventario de
            # ferramentas) era lido como `git-lfs` -> `git lfs` e negado (EC003). Substituicao nos args
            # (`command -v "$(git push ..)"`) roda e e julgada no corpo dela, como em qualquer comando.
            return
        _head = t[k]
        if t[k + 1:] and _glob_pode(nome(_head), _NOMES_CABECA):
            # depois do consumo de wrapper: `env /usr/bin/g[i]t`, `nohup gi?`. Sozinho (padrao de case, sink de
            # pipe) nao empurra nada; o glob que cai num shell e pego como sink pelo _eh_shell_head
            deny("nome do comando com glob (*, ?, [...]) que pode virar git/gh/shell/interpretador: o shell troca "
                 "pelo arquivo que casar no disco (/usr/bin/g[i]t vira git, gi? vira o arquivo git do cwd) e o "
                 "gate nao sabe qual. Escreva o nome literal.")
        if ("$" in _head or SUBST in _head) and _cita_git_fora_env(t[:k], prefixo=True):
            # check de prefixo do bloco 0 ANTES das re-analises de cabeca abaixo ($X, ${X}t,
            # $(command -v X)): elas dao `return` e o pulariam (lv7 T1 re-verify 2026-10-05, HIGH)
            push_mut = branch_mut = True
        if (re.fullmatch(r"\$(?:[0-9@*#?!$_-]|\{(?:[0-9@*#?!$-][^}]*|_)\})", _head)
                or re.match(r"\$\{?argv(?![A-Za-z0-9_])", _head)):
            # `set -- git push ..; "$@"`, `f() { "$@"; }; f git push ..`, `$_`, `$argv` (zsh): parametro
            # posicional/especial como COMANDO — o gate nao acompanha set --/argumento de funcao
            deny("o comando e um parametro posicional/especial ($@, $1, $*, $_...), que o gate nao "
                 "acompanha (set --, argumento de funcao): pode ser git push. Escreva o comando literal.")
        # `${=s}`/`$=s`/`${~s}`/`${(z)s}`: flags do zsh que dividem/expandem o valor e o RODAM (lv7 T2 rodada 12)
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
                # o bash divide o VALOR em palavras (IFS) sem reler aspas/;/&&, e os args ja sao palavras:
                # tudo via shlex.quote. Sem isso `s=bash; $s -c "git push origin master"` virava
                # `bash -c git push origin master` (corpo `git`) e passava, com o literal negado.
                for _vw in (_val[1:].split(_FOR) if _val.startswith(_FOR) else [_val]):
                    _adota(principal("Bash", " ".join(_rq(a) for a in _vw.split() + t[k + 1:]),
                                     dir_atual, prof + 1, _herda(risco=_risco_de(seg))), True)
                return
            if _nv in vars_linha:
                # a LINHA deu a X um valor que o gate nao ve (read, $(...), $Y, array) e X roda como
                # comando: `read X <<< \x27git push origin master\x27; $X`. Var que a linha nao tocou
                # ($EDITOR) segue como antes
                deny("o comando e o valor de $" + _nv + ", que esta linha preencheu com algo que o gate "
                     "nao ve (read, $(...), outra variavel): pode ser git push. Escreva o comando literal.")
        if "$" in _head and SUBST not in _head and _BT not in _head:
            # cabeca montada com var da linha (`X=gi; ${X}t push origin master`): resolve e analisa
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
                # mesma divisao em palavras da cabeca $X (acima): `s=ba; ${s}sh -c "git push .."`
                _adota(principal("Bash", " ".join(_rq(a) for a in "".join(_res).split() + t[k + 1:]),
                                 dir_atual, prof + 1, _herda(risco=_risco_de(seg))), True)
                return
        if "$" in _head and not _mv and any(_n in vars_linha for _n in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", _head)):
            deny("o comando e uma expansao com modificador de uma variavel que esta linha preencheu "
                 "(${=s:-x}, ${=s%% x}, ${=${s}}, ${(P)v}): o gate nao resolve e pode ser git push. "
                 "Escreva o comando literal.")
        _hsub = _subscrito_opaco(_head)
        if "$" in _hsub and SUBST not in _hsub and _BT not in _hsub:
            # var de ambiente na cabeca: o valor e do operador, mas vazia ela some (`$X git p origin master`,
            # `g${X}it p`) e o default literal vira o nome (`${X:-git} p`). Julga essas leituras tambem
            for _lt in _leituras_env(_hsub, vars_linha):
                if _lt.split() or t[k + 1:]:
                    _alt(" ".join(_rq(a) for a in _lt.split() + t[k + 1:]))
        if SUBST in _head or "$" in _head:
            _neut = re.sub(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|" + re.escape(SUBST), " ", _head)
            _tem_push = any(nome(a) in ("push", "send-pack", "http-push") for a in t[k + 1:])
            _tem_prcreate = _tem_apipulls = _tem_repopush = _tem_alias = False
            _als_h = False        # False = ainda nao lido; None = ilegivel
            # as duas leituras: redirecionamento como palavra e como redirect (`$G >x pr create`); e os
            # dois parses de posicionais, o do gate e o do cobra (`$G --title pr pr create`)
            for _args_gh in (t[k + 1:], sem_redir(t[k + 1:])):
                for _pos_gh in (_gh_posicionais(_args_gh), _gh_cobra_pos(_args_gh)):
                    _tem_prcreate = _tem_prcreate or _pos_gh[:2] in (["pr", "create"], ["pr", "new"]) or \
                        (_pos_gh[:1] == ["pr"] and len(_pos_gh) >= 2 and _gh_ambiguo(_pos_gh[1]))
                    if _pos_gh[:1] == ["api"] and len(_pos_gh) >= 2 and (
                            _gh_ep_pulls(_pos_gh[1]) or re.search(r"/pulls/?(?:$|\?)", _pos_gh[1])):
                        _mtd, _bdy = _gh_metodo_body(_args_gh)
                        _tem_apipulls = _tem_apipulls or (_mtd not in (None, "GET")) or (_mtd is None and _bdy)
                    _tem_repopush = _tem_repopush or (_gh_eh_repo_create(_pos_gh) and _gh_repo_push(_args_gh))
                    # `$G pc`: alias do config.yml (pr create, repo create --push, de shell) com o gh
                    # escondido na cabeca. So casamento literal: `$EDITOR $f` nao e alias. Config ilegivel
                    # (fora do subconjunto, fifo, GH_CONFIG_DIR=$X): qualquer 1a palavra literal pode ser
                    # nome de alias -> conta como alias (antes `or {}` = sem alias, fail-open)
                    if _pos_gh and not _tem_alias:
                        if _als_h is False:
                            _dh = _gh_cfg_dirs(env_linha, dir_atual, dir_incerto)
                            _als_h = _gh_aliases(_dh) if _dh is not None else None
                        _tem_alias = (not _gh_ambiguo(_pos_gh[0])) if _als_h is None else \
                            any(not _c[3] for _c in _gh_alias_casa(_als_h, _pos_gh))
            _so_exp = not _neut.strip()   # nome inteiro veio de expansao/substituicao (nada literal)
            # a SAIDA de $( )/crase vira o comando: `$(echo git push origin master)` nao tem push nos
            # args, o push esta no corpo. Cabeca com substituicao so passa se TODO corpo do segmento so
            # monta caminho e nenhum arg (fora redirecionamento) e expansao que o gate nao le. Elemento
            # de `a=( .. )` nao e cabeca (a saida e dado): la vale so o corpo que fala push/pr/api/repo.
            if _em_arr[0]:
                _sub_cab = SUBST in _head and any(
                    re.search(r"(?<![\w./-])(?:push|send-pack|http-push|pr|api|repo)(?![\w./-])", _sb)
                    for _sb in _subs)
            else:
                _sub_cab = SUBST in _head and (
                    not all(_SUB_CAMINHO.fullmatch(_sb) for _sb in _subs)
                    or any(re.search("[$" + _BT + "]", a) or SUBST in a for a in sem_redir(t[k + 1:])))
            # push/PR nos args nega mesmo com pedaco literal: `$(echo gi)t push origin master`
            if any(nome(w) in ("git", "gh") for w in _neut.split()) or _sub_cab or \
               (_tem_push or _tem_prcreate or _tem_apipulls or _tem_repopush or _tem_alias):
                deny("o nome do comando vem de substituicao/expansao ($()/${...}/$var/crase) e o gate nao "
                     "resolve o comando; com push nos args pode virar git push. Escreva o git literal.")
            if not _em_arr[0] and _head == SUBST and t[k + 1:]:
                # cabeca que SOME: saida vazia (`$(command -v X)` de X ausente, readlink de nada) tira a
                # palavra e o 1o arg vira o comando, em bash e zsh. Le essa forma tambem (lv7 T1
                # re-verify 2026-10-05, M1 residual a)
                _adota(principal("Bash", " ".join(_rq(a) for a in t[k + 1:]), dir_atual, prof + 1,
                                 _herda(risco=_risco_de(seg))), False)
            if not _em_arr[0] and SUBST in _head and any(_SUB_BUSCA.match(_sb) for _sb in _subs):
                # `$(command -v X)`/`$(which X)` e o caminho do PROPRIO X: o comando e X com os mesmos
                # args. X shell/env/git viraria `bash -c ..` sem leitura -> analisa como se X estivesse
                # escrito. Mais de um nome, flag extra ou pedaco literal na cabeca -> nega (lv7 T1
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
        _cab_cru = t[k]      # o path como escrito: `./pr.py` e lido pelo bloco 1b
        if "--arm" in args and any(nome(a) == "pr-gate.sh" for a in t[k:]):
            REARME.append(dir_atual)   # `bash .../pr-gate.sh --arm` ou o script direto; decide o fim
        _mgx = re.fullmatch(r"git-([a-z0-9][a-z0-9-]*)", cabeca)
        if _mgx:
            # `$(git --exec-path)/git-push origin master` e o proprio git push (o git roda git-<sub>)
            cabeca, args = "git", [_mgx.group(1)] + args
        # wrapper que o gate nao conhece (`ssh h git push`, `watch git push`, `script -q /dev/null gh pr
        # create`, `parallel ::: "git push"`, `node -e "execSync(...git push...)"`): a lista de WRAPPERS
        # nao fecha a classe (lv7 T2 item 4). Fora: as cabecas que o gate analisa de verdade e os leitores
        # e echo/printf, onde git/gh e texto (`rg "git push" docs/`).
        if cabeca not in CATCHALL_FORA and cabeca not in READ_VERBS and cabeca not in SHELLS \
                and _git_gh_embrulhado(args, env_linha, dir_atual, dir_incerto):
            deny("`" + cabeca + "` roda um git push / gh pr que o gate nao analisa (wrapper desconhecido): "
                 "o alvo do push ou o lv7 do PR escapariam. Rode o git/gh direto.")

        # --- 0. HEAD/config mexidos SEM git na mesma linha: `printf ... > .git/HEAD && git push`.
        # O gate so le o disco antes da linha rodar; escrita que ele ve no texto envenena o push
        # implicito como um checkout. Visivel = redirecionamento que pode cair no .git (antes do
        # early-return, vale pra todo segmento), path com componente `.git` em comando nao-git, verbo
        # que escreve arquivo com operando dinamico ou glob, ou cwd dentro do `.git`. Config global
        # (~/.gitconfig, ~/.config/git/config) conta igual. Codigo de interpretador/arquivo
        # (python x.py, source f) segue fora do escopo. Prefixo `X=v`/wrapper conta mesmo em leitor:
        # `PAGER=\x27tee .git/HEAD\x27 bat --paging=always m` roda o pager (harness, 2026-10-05).
        if cabeca not in ("git", "cd", "pushd", "popd", "chdir"):
            if ((cabeca not in _LEITORES and any(_GITMETA.search(a) or _GITCFG.search(a) for a in t[k:]))
                    or _cita_git_fora_env(t[:k], prefixo=True)
                    or _GITMETA_DIR.search(dir_atual or "") or _GITCFG_DIR.search(dir_atual or "")
                    or (cabeca in WRITE_VERBS and (_dinamico_arriscado(seg)
                                                   or (cabeca != "rm" and _glob_cru(seg))))):
                push_mut = branch_mut = True

        # --- 0a. atribuicao sem `X=`: read/printf -v/mapfile/getopts poem em X um valor que o gate
        # nao ve. `read -r GIT_DIR <<< M/.git; export GIT_DIR; git push` passava. ---
        if cabeca in ("read", "mapfile", "readarray", "getopts", "vared"):
            _rv = {"-d", "-i", "-n", "-N", "-p", "-t", "-u"} if cabeca == "read" else set()
            # operando de redirecionamento nao e nome de var: `mapfile -t a < <(git ls-files)` e
            # `read x <<< "$OUT"` caiam no nome dinamico (lv7 T1 2026-10-05, M3). `<<<` + operando
            # separado sai aqui; o resto (`<`, `<<<x` colado) o sem_redir tira.
            _sa, _ix = [], 0
            while _ix < len(args):
                if args[_ix] == "<<<":
                    _ix += 2; continue
                _sa.append(args[_ix]); _ix += 1
            _sa, _ix = sem_redir(_sa), 0
            while _ix < len(_sa):
                a = _sa[_ix]; _ix += 1
                if a in _rv:
                    _ix += 1; continue            # valor da flag (prompt, timeout..), nao nome
                _nv = a.split("?", 1)[0]          # zsh: read \x27var?prompt\x27
                if (cabeca in ("read", "vared", "mapfile", "readarray") and not a.startswith("-")
                        and (re.search("[$" + _BT + "]", _nv) or SUBST in _nv)):
                    _env_dinamico(True)           # `read $V <<< M/.git`: o nome so o shell sabe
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
            # `export GIT_DIR=F/.git; unset GIT_DIR; git push` empurra o cwd: a var some. Ausencia nao
            # se prova fora de ordem (`false && unset ..`) -> opaco, como um valor desconhecido
            _ufl = "".join(a[1:] for a in args if a.startswith("-"))
            if "f" in _ufl and "v" not in _ufl:
                return                            # `unset -f`: so funcoes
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
            # o corpo roda DEPOIS, num ponto que o gate nao fixa (EXIT: no fim; DEBUG/ERR/RETURN/sinal:
            # antes de qualquer comando seguinte). Push dali: dir incerto. Se o corpo mexe em dir/env
            # e pode rodar no meio da linha, o resto dela fica incerto. O corpo pode reatribuir var
            # antes de cada comando (DEBUG): toda $VAR do gh dai pra frente e risco (_MUTA_OCULTA).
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

        # --- 0b. dir efetivo (D1): sem isto o branch guard le o repo da SESSAO ---
        if cabeca in ("cd", "pushd", "popd", "chdir"):
            if cabeca == "popd" or any(w not in ("builtin", "command") for w in _wraps):
                # popd: pilha que o gate nao acompanha. `env cd F`/`nice cd F`/`sudo cd F` rodam o
                # /usr/bin/cd num processo FILHO: o shell nao sai do lugar
                dir_incerto = True
                return
            _cda = sem_redir(args)    # `cd x >/dev/null 2>&1`: redirecionamento nao e operando
            _alvo_abs = any(a.startswith(("/", "~")) for a in _cda if not a.startswith("-"))
            novo = aplicar_cd(dir_atual, _cda, dir_incerto, _home(), cdpath, cabeca == "pushd")
            if novo is None:
                dir_incerto = True
            else:
                dir_atual = novo
                if _alvo_abs:
                    dir_incerto = False   # absoluto e certo; se a POSICAO nao for, o driver degrada
            return

        # --- 0c. eval / source: re-executam uma string; sem tratar, um push ali escapa (rodada 9) ---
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
            # `source .env; echo "$DB_URL"` carrega o secret no shell e o echo o imprime: o `continue`
            # pulava o guard de leitura (lv7 T2 E4). Mesma regra do leitor: literal, glob ou variavel
            # ligada a secret.
            _src = [a for a in sem_redir(args) if not a.startswith("-")]
            if any(parece_sensivel(p) for a in _src for p in [a] + re.split(PEDACO_SEP, a)) or (
                    SENS["lig"] and any("$" in a for a in _src)):
                deny("source/. de .env*/chave carrega o secret no shell, onde um echo/env o imprime "
                     "(espelha o deny nativo de Read(.env*)). Deixe o app/script carregar o .env, ou peca "
                     "o valor ao user.")
            # o arquivo roda no shell atual e pode atribuir qualquer var, IFS inclusive (`n=1; . ./x.sh;
            # gh api repos/o/r/pulls $n` com n=-ftitle=x no x.sh): o gate nao le o arquivo
            _vars_desconhecidas()
            return

        # shell como comando: so o corpo de -c e visivel; here-string/heredoc (codigo embutido) nega;
        # arquivo/stdin (codigo em arquivo) fica fora do escopo, como source de arquivo literal.
        if cabeca in SHELLS or _eh_shell_head(t[k]):
            # cabeca in SHELLS pega bash/sh literais; _eh_shell_head(t[k]) pega o shell vindo de
            # param-expansion ($SHELL/${SHELL##*/}/${(f)SHELL}) APOS wrappers/atribuicoes ja consumidos
            # neste loop -> env $SHELL -c, command $SHELL -c, X=1 $SHELL -c (rodada 17 item 9/item 10/item 11).
            # redirecionamento ANTES da cabeca vale igual ao de depois: `<<<"git push origin master" bash`,
            # `<<EOF bash`, `0<<<.. env bash`, `< <(..) bash` (o loop de prefixo pulava o redirect e o
            # args nao tinha nada)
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
                    # `bash -c bash <<<"git push origin master"`: o corpo herda o stdin e um shell nu nele
                    # roda o here-string/heredoc/<(...) como programa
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

        # find -exec/-execdir/-ok/-okdir CMD ... ; | +  roda CMD pelo find (carrier)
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
                            # -execdir/-okdir rodam no dir de CADA arquivo achado: so o find sabe qual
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

        # xargs roda um comando ANEXANDO args do stdin que o gate nao ve: xargs+git -> alvo indeterminado
        if cabeca == "xargs":
            # -J/-R/-S: replstr/replsize do xargs BSD (macOS); cluster (`-0n 1`) como o getopt
            _xi, _xrep = 0, False
            while _xi < len(args) and args[_xi].startswith("-") and args[_xi] != "--":
                _fl = args[_xi]; _xi += 1
                # replstr (-I/-J/-R BSD, -i/--replace GNU): o stdin troca texto DENTRO dos args
                _xrep = _xrep or bool(re.match(r"-[^-]*[IJRi]", _fl)) or _fl.startswith("--replace")
                if _wrap_consome("xargs", _fl) and _xi < len(args) and not args[_xi].startswith("-"):
                    _xi += 1
            if _xi < len(args) and args[_xi] == "--":
                _xi += 1
            _xcmd = args[_xi:]
            # o padrao do proprio leitor (`xargs grep -l ".env"`) nao e o nome que o stdin entrega
            _outros = list(SENS["toks"])
            if _xcmd and nome(_xcmd[0]) in PATTERN_FIRST:
                for _pd in sem_flags(_xcmd[1:])[:1]:
                    if _pd in _outros:
                        _outros.remove(_pd)
            # leitor embrulhado (`xargs lean-ctx -c cat`, `xargs rtk read`, `xargs env cat`, `xargs bash -c
            # \x27cat "$@"\x27`) conta como leitor (rodadas 4 e 5)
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
                    _sub = (_gh_posicionais(sem_redir(_xcmd[1:])) or [None])[0]   # flags do gh (-R o/r), nao do git
                if nome(_xcmd[0]) == "git":
                    if _sub is None or _sub in ("push", "send-pack", "http-push"):
                        deny("xargs anexa argumentos do stdin que o gate nao ve; sem subcomando o stdin "
                             "vira o verbo, e num push o stdin vira o refspec (master). Rode o git explicito.")
                    if _sub not in ("add", "rm", "mv", "status", "log", "diff", "show", "blame", "ls-files",
                                    "cat-file", "grep", "restore", "rev-parse", "hash-object", "check-ignore",
                                    "check-attr", "show-ref", "rev-list", "name-rev", "describe", "annotate"):
                        # `echo master | xargs git checkout`: o stdin vira o branch/config de destino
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

        # executores que rodam o RESTO dos args como comando: `npx git push`, `xcrun git push`,
        # `script -q /dev/null git push`, `pnpm exec git push`, `flock f git push`, `watch git push`
        # (este junta tudo num `sh -c`). -c <string> (npx/npm exec/script/flock) e codigo de shell.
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
                            or (nome(a) in WRAPPERS and nome(a) != "exec")    # `direnv exec .`: subcomando
                            or _eh_shell_head(a) or re.fullmatch(r"git-[a-z0-9-]+", nome(a))), None)
                if "--" in args and args.index("--") + 1 != _i0:
                    # `mise exec -- cat .env`, `mise x node@20 -- ..`: o `--` marca o comando, achado ou nao uma
                    # cabeca git/gh/shell depois (`mise exec -- cat .env gh`; lv7 T2 rodadas 8 e 9). O mise saiu
                    # do RUNNER_SUBS no merge pra manter o ambiente opaco do ENV_RUNNERS
                    _adota(principal("Bash", " ".join(_rq(a) for a in args[args.index("--") + 1:]),
                                     dir_atual, prof + 1, _hr), False)
                _corpo_r = " ".join(_rq(a) for a in args[_i0:]) if _i0 is not None else ""
            if _corpo_r:
                _adota(principal("Bash", _corpo_r, dir_atual, prof + 1, _hr), False)
            return

        # --- 1. PR gate via Bash ---
        if cabeca == "gh":
            _pos = _gh_posicionais(args)   # posicionais reais (valor de -R/-X/-H/-f/... nao conta)
            # `gh >x pr create`, `gh pr 2>x create`: o shell tira o redirecionamento, o shlex deixa como
            # palavra e `pr create` nao casava. Sem as aspas o gate nao sabe se `-R \x27>x\x27` e valor ou
            # redirect: as duas leituras tem de dar o mesmo subcomando (lv7 T2 rodada 8)
            _pos_r = _gh_posicionais(sem_redir(args))
            if _pos_r[:2] != _pos[:2] and any(
                    q[:1] in (["pr"], ["api"], ["alias"], ["repo"]) or (q and _gh_ambiguo(q[0]))
                    for q in (_pos, _pos_r)):
                deny("Redirecionamento entre o `gh` e o subcomando (`gh >x pr create`, `gh pr 2>x create`): "
                     "o gate nao le o subcomando como o shell. Ponha o redirecionamento no fim do comando.")
            if _pos[:2] in (["alias", "set"], ["alias", "import"]):
                deny("gh alias set/import cria um atalho que o gate nao resolve depois (`gh alias set mk "
                     "\x27pr create\x27 && gh mk`). Crie o alias fora do fluxo do agente.")
            # PR de dir que so o shell resolve, ou com GIT_DIR/GIT_WORK_TREE na linha (o gh le o repo
            # dali, o sentinel e checado aqui): o gate nao prova que e o trabalho revisado
            _pr_inc = dir_incerto or any(v in ("GIT_DIR", "GIT_WORK_TREE") for v in env_linha)
            _args_r = sem_redir(args)
            _p0 = _gh_canon(_pos_r[0]) if _pos_r else ""
            _risco = _risco_de(seg)
            # o cobra acha o comando pulando o token depois de QUALQUER flag (`gh --title pr pr create` =
            # pr create; `gh -d repo repo create`). Caminho diferente do que o gate leu = todo guard abaixo
            # olharia o comando errado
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
            # alias do gh (config.yml): `gh pc` -> pr create, aninhado `gh pr pc`, de shell `gh pm` -> git
            # push origin HEAD:main. Resolve do disco, como os aliases do git, e analisa a EXPANSAO alem do
            # comando original (uniao fail-closed). Folha de topo (api, status...) nao tem alias embaixo nem
            # por cima. 1a palavra que so o shell resolve fica com o bloco de repo create.
            if _pos_r and _p0 not in GH_TOP_FOLHA and not _gh_ambiguo(_pos_r[0]):
                _dirs = _gh_cfg_dirs(env_linha, dir_atual, dir_incerto)
                _als = _gh_aliases(_dirs) if _dirs is not None else None
                if _als is None:
                    deny("gh: nao deu pra ler os aliases do gh (config.yml ilegivel, fifo, maior que 1 MiB ou fora "
                         "do subconjunto YAML que o gate le, ou GH_CONFIG_DIR/XDG_CONFIG_HOME/HOME que so o shell "
                         "resolve) e um alias pode reescrever `gh " + " ".join(_pos_r[:2]) + "`. Fail-closed: "
                         "corrija o config.yml.")
                # xargs: o stdin completa o nome de um alias mais longo (`echo mine | xargs gh issue`)
                _casou = _gh_alias_casa(_als, _pos_r, bool(herdado.get("xargs")))
                # o gate leu o config.yml AGORA; o gh le quando roda. Comando antes/junto na mesma linha
                # pode reescrever o alias nesse meio (`printf ... > config.yml && gh co`), ou criar um que
                # o gate nao viu (`gh pr mk`): alias e subcomando desconhecido so com o gh sozinho na frente.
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
                        # a recursao herda: alias ja visto (ciclo), risco de word splitting, que o gh de fora
                        # e isolado, e as $VAR vivas de fora (a expansao re-citada as esconderia). So as
                        # mutacoes voltam: `gh co 1 && git push` (o checkout troca o alvo do push)
                        _her = _herda(gh_alias=_vistos + (_nm,), risco=_risco, gh_iso=True,
                                      vivas=(tuple(_vivas[0]), _vivas[1]))
                        if _e.startswith("!"):     # alias de shell: o gh roda `sh -c <corpo> -- args`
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
                # `gh pr create`, `gh pr new`, flags antes (`-R o/r`), e subcomando que so o shell resolve
                # (`gh pr $X`, `gh pr [c]reate`, `gh pr cr*`, `gh pr "$(echo create)"`): pode ser create
                pr_gate(dir_atual, _pr_inc)
            if _pos[:1] == ["api"]:
                # metodo/campos pelo parse do pflag (cluster `-if title=x`, `-iXPOST`), fiel e solto (uniao),
                # mais a leitura antiga. Sem metodo, campo/--input = POST. Arg sem aspas que so o shell
                # resolve (word splitting) = metodo desconhecido.
                _pa = [_gh_pflag(_args_r, _GH_API_CURTA, _GH_API_LONGA, _f) for _f in (True, False)]
                _mts = [m.upper() for _pp, _vv in _pa for m in _vv.get("method", [])]
                _cps = any(_vv.get("raw-field") or _vv.get("field") or _vv.get("input") for _pp, _vv in _pa)
                _metodo, _body = _gh_metodo_body(args)
                _escrita = (_risco or any(m != "GET" for m in _mts) or (not _mts and _cps)
                            or _metodo not in (None, "GET") or (_metodo is None and _body))
                _vl = {_k: _v for _k, _v in vars_linha.items() if _v is not None and not _v.startswith(_FOR)}
                # no endpoint so vale valor que o shell nao divide nem expande: com espaco/glob (`for n in *`
                # e o NOME de arquivo, nao `*`) ou IFS da linha, `pulls$N` viraria outro path + flags; vazio
                # some (`gh api $N repos/o/r/pulls`) e `-..` e flag (`gh api $N ..` com N=-XPOST)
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
                    # .../pulls normalizado (`pulls#x`, `pu%6Clls`, `x/../pulls`) e graphql por qualquer nome
                    _gq = _gq or _gh_ep_graphql(_epr)
                    _pr = _pr or (_escrita and _gh_ep_pulls(_epr))
                if any("createPullRequest" in a for a in args) or \
                   ("graphql" in _pos and ("createPullRequest" in cmd or "createPullRequest" in LINHA_TOPO)):
                    _pr = True        # gh api graphql ...createPullRequest... (inclusive via heredoc/@-)
                if _gq:
                    if _risco:
                        deny("gh api graphql com argumento sem aspas que so o shell resolve: o word splitting pode "
                             "injetar -f query=/--input com createPullRequest. Use argumentos literais ou entre aspas.")
                    # a query fora da linha: -F query=@arq, --input arq, `@-`/`--input -` (heredoc, <<<, < arq).
                    # Arquivo so e lido com o gh sozinho na linha (a linha pode te-lo escrito antes)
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
                    pr_gate(dir_atual, _pr_inc)   # POST em .../pulls, ou createPullRequest; GET lista
            if _pos[:2] == ["pr", "checkout"]:
                branch_mut = True     # troca o branch local: muda o alvo implicito do push seguinte
            # `gh repo create --push` cria o remoto E empurra o HEAD do --source (`git push
            # --set-upstream <r> HEAD`; `--mirror` se o source e bare) por um git que nunca passa pelo
            # `cabeca == "git"` abaixo. Nega SEMPRE, em qualquer branch: o alvo depende de estado
            # (HEAD, cd, env, pflag) que o gate so aproxima — cada rodada de review achou outro jeito
            # de o branch real ser master. `git push -u origin <tipo>/<x>` tem o alvo no texto.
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

        # --- 1b. PR por REST/GraphQL fora do gh (ver _PULLS_COLECAO) ---
        # Cliente HTTP: a URL tem de estar nos args e o metodo nao pode ser GET/HEAD provado; a mutation
        # GraphQL pode vir por heredoc/pipe (`-d @-`), entao ela vale na linha e o endpoint no segmento.
        # Interpretador: o metodo nao e provavel (urlopen(url, data) nao escreve POST), endpoint de
        # criacao basta, em qualquer metodo. Escopo = o segmento; a linha inteira so quando o programa
        # vem do stdin (heredoc/pipe/`-`). Linha inteira sempre fazia `curl <GET> | python3 -m
        # json.tool` e `python3 x.py && curl <GET>` passarem pelo gate e gastarem o sentinel
        # one-shot (lv7 T1 M1, T2 item 2).
        _cria, _arq = False, None
        if cabeca in HTTP_CLIENTES:
            _cria = ((any(_PULLS_HTTP.search(a) for a in args) and _http_escreve(cabeca, args))
                     or ("graphql" in seg and _PR_GRAPHQL.search(cmd) is not None))
        elif cabeca in INTERPRETERS:
            _ops = [a for a in sem_redir(args) if a == "-" or not a.startswith("-")]
            # `python3 --version`/`node -v` sem operando nao le programa do stdin
            _info = not _ops and "<<" not in seg and any(
                a in ("--version", "--help", "-h", "-V" if _familia(cabeca) == "python3" else "-v") for a in args)
            _esc = cmd if (not _ops or _ops[0] == "-" or "<<" in seg) and not _info else seg
            _cria = (_PULLS_COLECAO.search(_esc) is not None or _PR_SDK.search(_esc) is not None
                     or ("graphql" in _esc and _PR_GRAPHQL.search(_esc) is not None))
            # gh rodado pelo programa da linha: mesmo escopo do REST (_esc). A linha inteira sempre fazia
            # `python3 --version && python3 - <<PY ..create.. PY` contar 2 PRs e o `gh pr create` citado num
            # `git commit -m` de outro segmento queimar o sentinel (lv7 T1 item 1)
            _cria = _cria or _pr_no_programa(_esc)
            _arq = _script_interp(cabeca, args)
            if _arq is None and not _info and (not _ops or _ops[0] == "-"):
                _arq = next(iter(_redir_entrada(seg)), None)     # `python3 < pr.py`, `python3 - < pr.py`
        elif (cabeca not in SHELLS and cabeca not in ("git", "gh") and not _EXT_SHELL.search(cabeca)
              and ("/" in _cab_cru or _EXT_SCRIPT.search(cabeca))):
            _arq = _cab_cru                                      # `./pr.py`, `uv run pr.py`
        if _arq is not None and not _cria:
            # o programa no disco, pelo arquivo; o gravado nesta linha (`cat > pr.py <<PY`) ainda nao existe
            # pro hook e vai pelo texto dela. Cabeca sem extensao de interpretador so com shebang que nao e de
            # shell: binario e script de shell ficam de fora
            _txt = _le_script(dir_atual, _arq, dir_incerto or BASE_INCERTA, _home())
            if (_txt is not None and cabeca not in INTERPRETERS and not _EXT_SCRIPT.search(cabeca)
                    and (not _txt.startswith("#!") or _shebang_shell(_txt))):
                _txt = None
            _cria = _pr_no_programa(_txt) or (_escrito_na_linha(_arq, cmd) and _pr_no_programa(cmd))
        if _cria:
            pr_gate(dir_atual, dir_incerto or any(v in ("GIT_DIR", "GIT_WORK_TREE") for v in env_linha))

        # --- 2. Branch guard: git (allowlist de subcomando) ---
        if cabeca == "git":
            ctx = {"c": list(herdado.get("c") or []), "env": {}}
            for var, val in env_linha.items():
                ctx["env"][var] = val
            git_config_env = any(v.startswith("GIT_CONFIG") for v in env_linha) \
                or any(v.startswith("GIT_CONFIG") for v in ambiente)
            cfg_env_flag = False
            # git_base_inc: dir_git ainda e o dir_atual INCERTO -> `-C .`/GIT_DIR relativo herdam a
            # incerteza (`cd $X; git -C . push` resolvia `.` no dir antigo e liberava)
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
                            git_incerto = True   # -C pra dir inexistente: HEAD resolveria no repo errado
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
                    cfg_env_flag = True   # le config de uma env var que o gate nao reproduz fielmente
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
            # carrier de comando injetado por -c/env NESTE git: vale pra QUALQUER verbo (nao so push),
            # porque o comando externo roda durante o proprio verbo senao-seguro e leva um push consigo.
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

            # resolve a cadeia de alias (de disco) ate um verbo real do git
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
                return          # alias de shell ja analisado na recursao

            # classifica o verbo resolvido
            if sub in ("send-pack", "http-push"):
                deny("`git " + sub + "` empurra objetos sem passar pelo `git push`, e o gate nao analisa "
                     "essa gramatica. Use git push (git-workflow.md: toda mudanca via PR).")
            if sub == "subtree" and (["push"] == operandos_push(resto)[:1]):
                deny("`git subtree push` empurra via um `git push` interno que este hook nao ve. "
                     "Empurre o branch pelo nome com git push explicito (git-workflow.md).")
            # verbos que RODAM um comando arbitrario: um `git push` la dentro e disparado pelo git,
            # nao vira Bash tool call, e escapa do gate (2026-09-22). Rodar os passos separadamente
            # faz o push passar pelo gate como chamada propria.
            if sub == "rebase" and any(a in ("-x", "--exec") or a.startswith("--exec=") for a in resto):
                deny("`git rebase --exec/-x` roda um comando por commit; um `git push` ali e disparado "
                     "pelo git e nao passa por este gate. Rode os passos separadamente.")
            if sub == "bisect" and sem_flags(resto)[:1] == ["run"]:
                deny("`git bisect run` roda um comando a cada passo; um `git push` ali nao passa por "
                     "este gate. Faca o bisect e rode o push manualmente.")
            if sub == "bisect" and sem_flags(resto)[:1] not in (["log"], ["visualize"], ["view"], ["terms"], ["help"]):
                branch_mut = True         # start/good/bad/skip/reset <ref>/replay fazem checkout
            if sub == "submodule" and sem_flags(resto)[:1] == ["foreach"]:
                deny("`git submodule foreach` roda um comando por submodulo; um `git push` ali nao "
                     "passa por este gate. Empurre cada submodulo explicitamente.")
            if sub == "config":
                # operandos sem o VALOR de flag: `--file .git/config push.default matching` fazia o
                # path virar a chave, e push.default/carrier gravados passavam sem marcar nada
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
                # `-` sozinho = branch anterior (sem_flags o descartava como flag)
                if sem_flags(antes) or "-" in antes or any(a in ("-b", "-B", "--detach", "--orphan") for a in resto):
                    branch_mut = True
                return
            if sub == "symbolic-ref" and "HEAD" in sem_flags(resto) and len(sem_flags(resto)) >= 2:
                branch_mut = True         # escrita `symbolic-ref [-m why] HEAD <ref>`; leitura (1 operando) nao
                return
            if sub == "branch":
                if any(a in ("-u", "--set-upstream-to") or a.startswith("--set-upstream-to=") for a in resto):
                    push_mut = True
                # renomear/copiar o branch atual pra master muda o alvo implicito. Cluster (`-fM`) e long
                # option abreviada (`--mov`, o git aceita prefixo unico) contam.
                if any(re.fullmatch(r"-[A-Za-z]*[mMcC][A-Za-z]*|--(mov?e?|cop?y?)", a) for a in resto):
                    branch_mut = True
                return
            if sub == "rebase" and len(sem_flags(resto)) >= 2:
                branch_mut = True         # `rebase <upstream> <branch>` faz checkout de <branch> antes
            if sub != "push":
                if sub in SAFE_GIT or sub == "":
                    return
                deny("`git " + sub + "` pode empurrar para um remoto e o gate nao consegue provar o alvo. "
                     "Use git push origin <branch> explicito (git-workflow.md: toda mudanca via PR).")

            # --- guarda de push (sub == push) ---
            if git_config_env:
                deny("config do git injetada por variavel de ambiente (GIT_CONFIG_*, inline ou export): "
                     "o gate nao consegue ler o que ela muda. Rode sem ela.")
            forca = any(re.fullmatch(r"--force(-with-lease)?(=.*)?", a) or re.fullmatch(r"-[vqnfdu46]*f[vqnfdu46]*", a)
                        for a in resto)
            # `--dry-run` NAO e excecao: `git push --dry-run origin master` -> deny e a sonda do
            # operador de que o guard carregou (10-roteiro-operador.md, passo 5).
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
            # HOME/XDG/GIT_* que so o shell resolve (export condicional, read, $(...)): a config que o
            # git vai ler (push.default, remote.*.push) nao e a que o gate le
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
            # refspec: `+ref` e force, `src:dst` vale o destino, `refs/heads/x`/`heads/x` == `x`,
            # `HEAD`/`@` e o branch atual. `heads/master` (um nivel curto) DWIM-a pra refs/heads/master.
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
                    # valor de flag (`-v f=.env`, `--assign`, `-W`) e o nome que o programa abre; programa de
                    # sed fora do subconjunto seguro e programa de awk com getline/ARGV/system/@include tambem.
                    # Glob so onde ha shell (`system()`, pipe, sed `e`); regex `.*` e comum em programa.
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
                            _pds += [q for p in _pds for q in p.split("/")]   # `s/x/cat .env/e`: `/` e delimitador
                        for _pd in _pds:
                            if _pd and not _eh_template(_pd) and (
                                    SENSIVEL.search(_pd) or (_solto and _SENS_SOLTO.search(_pd)
                                                             and not _eh_template(re.sub(r"^[0-9~]*[A-Za-z]{1,3}(?=\.)", "", _pd)))
                                    or (_gl and _glob_sensivel(_pd))):
                                deny("Leitura de secret via " + cabeca + " bloqueada: \x27" + _pd + "\x27 esta num "
                                     "argumento que o programa pode abrir (getline, ARGV, `-v`, `-f`, sed r/e/w). "
                                     "Use o .env.example, ou peca o valor ao user.")
                if _fam == "jq":
                    # todo arg: `yq e/eval` desloca o programa pra 2a posicao
                    for _x in args:
                        if _YQ_LOAD.search(_x):
                            for _pd in re.split(PEDACO_SEP, _x):
                                if _pd and not _eh_template(_pd) and SENSIVEL.search(_pd):
                                    deny("Leitura de secret via " + cabeca + " bloqueada: o programa carrega \x27" + _pd
                                         + "\x27 (load/load_str). Use o .env.example, ou peca o valor ao user.")
        elif cabeca in INTERPRETERS:
            # todo arg: o path aparece dentro do codigo inline E o operando e lido como programa
            # (`python3 .env` imprime a linha do secret no SyntaxError; lv7 T2 E5)
            alvos = args
            if any(flag_codigo(cabeca, a) for a in args) and SUBST in " ".join(args):
                # mascara_subst troca crase/$() ate dentro de aspa simples, onde o shell nao roda nada mas
                # o perl/ruby rodam (`perl -e \x27print `cat .e*`\x27`): o segmento cru entra junto (T2 item 2)
                alvos = alvos + [seg]
        elif cabeca in EXFIL:
            # so caminhos LOCAIS: URL e `user@host:` sao destino/origem na rede, nao leitura de
            # secret local (`curl -O https://curl.se/ca/cacert.pem` era negado — falso positivo).
            # Valor de --exclude/--reject e PADRAO do que NAO sai: `rsync --exclude .env*` e
            # justamente o deploy seguro (lv7 T1 M1). --include/--filter/--accept SELECIONAM o que
            # sai (`--include .env --exclude *` exfiltra so o secret): continuam checados (N2).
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
        # codigo inline (`node -e`, `python3 -c`) nao passa por glob do shell: `/.*/` e regex, nao
        # `.env*` (lv7 T1 H2). Literal sensivel no codigo continua negado pelo SENSIVEL. So conta o token
        # logo apos a flag e ANTES do 1o operando: em `python3 r.py -c .e*` o `-c` e do script e o shell
        # expande o glob. E codigo que chama shell (`os.system(\x27cat .e*\x27)`) herda o glob dele (T2 item 2).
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
            # o corte no ultimo `@` e pra `curl -d@.env`/`user@host:`. Aplicado a TODO argumento, um `#@`
            # no fim do codigo inline (`python3 -c "print(open(\x27.env\x27).read())#@"`) jogava fora o
            # codigo e o literal (lv7 T2 N1). Template e pedacos olham o argumento INTEIRO (o split ja corta
            # no `@`); o corte so serve ao teste do glob inteiro.
            # `.env.example` so e pulado POR PEDACO (abaixo): pular o argumento inteiro deixava passar codigo
            # que termina em `#/.env.example` (`python3 -c "print(open(...))#/.env.example"`; rodada 4).
            inteiro = a.lstrip("@<").strip()
            limpo = (a.rsplit("@", 1)[-1] if "@" in a else a).lstrip("@<").strip()
            _glob_ok = a not in _codigo
            # sem dir certo (`cd "$X"`, `cd -`, shell do lean-ctx sem `cwd`, que guarda o dir da chamada
            # anterior) o disco nao prova o glob e a lista fixa exige prefixo: `cd ~/.ssh` numa chamada e
            # `cat ?d_rsa` na seguinte passava (lv7 T2 E7). Glob relativo em leitor nega.
            if _glob_ok and _base_fs is None and re.search(r"[*?\[]", inteiro) and not limpo.startswith("/"):
                deny("Leitura com glob num diretorio que o gate nao resolve (`cd` com variavel, `cd -`, "
                     "ou shell do lean-ctx sem `cwd`): \x27" + inteiro + "\x27 pode casar uma chave. Use "
                     "caminho absoluto ou passe `cwd` explicito.")
            # o split abaixo quebra em [ ], entao `.[e]nv.local` virava `.`/`e`/`nv.local`: glob
            # testado INTEIRO antes (lv7 T1 2026-10-05). Com o dir conhecido, o glob e expandido no
            # disco e o nome sem ponto fica com o resultado real (lv7 T2 item 6).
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
        # indirecao (P1-09): o arg do leitor e expansao/substituicao/placeholder e a linha liga um literal
        # sensivel a ela. git/ls/echo/test nao sao leitores: `echo .env.local >> .gitignore` segue livre.
        _ind = [a for a in alvos if "$" in a or SUBST in a or a == "{}"]
        if _ind and ((SENS["lig"] and any(a != "{}" for a in _ind))
                     or (any(a != "{}" for a in _ind) and _subst_sensivel(seg))
                     or (SENS["lit"] and "{}" in _ind)):
            deny("Leitura de secret via indirecao bloqueada: a linha liga um .env*/chave a variavel, loop, "
                 "substituicao ou find/xargs e o leitor (" + cabeca + ") le essa expansao. O gate nao resolve "
                 "variavel. Use o .env.example, ou peca o valor ao user.")

    # torto (`f() {..}`, `a=(..)`, `case`, parenteses desbalanceados): o parser nao sabe o que roda
    _limpo = sem_heredoc_literal(cmd)
    marca_sensivel(cmd, _segs_sens(_limpo))   # P1-09: pre-varredura antes de qualquer segmento
    arv, estrutural = _arvore(_fluxo(_limpo))
    _exec_lista(arv)
    # rede: corpo de substituicao da linha INTEIRA que nenhum segmento recebeu (construto que o
    # _fluxo cortou diferente) e analisado assim mesmo, com dir incerto — o HEAD fazia esta varredura
    # na linha toda e `${x:-git push origin master<LF>}` voltou a passar quando ela virou por segmento
    for _sb in substituicoes(_limpo):
        if _sb not in _subs_vistos:
            if nsub >= 12:
                deny("substituicoes de comando aninhadas fundas demais para o gate seguir; um push pode "
                     "estar escondido la dentro. Rode os passos separadamente.")
            _adota(principal("Bash", _sb, dir_atual, prof, _herda(nsub=nsub + 1, dir_incerto=True)), False)
    return _estado()


# Mesma razao do try do payload: qualquer excecao inesperada no meio da analise
# sairia RC=1, que o harness trata como erro NAO-bloqueante — ou seja, libera.
def _passada(lexica):
    del PR_LIBERADO[:], _AMBIGUO[:], _DOTGLOB[:], _LEXICO[:]   # PR_VISTO e REARME valem a linha toda
    del _MUTA_OCULTA[:]
    if _muta_oculta_linha(cmd) or _muta_oculta_linha(_pre(cmd)):
        _MUTA_OCULTA.append(True)     # trap/funcao no texto da linha, em qualquer posicao
    _ENV_TOCADO.clear()
    # uniao: o texto cru pega o que o _pre engole (ponto cego conhecido do modelo de comentario), o
    # pre-processado pega continuacao e ANSI-C no nome (lv7 T1 2026-10-05, M2)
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
        _passada(True)      # $( ) com heredoc que o bash 3.2 fecha antes: analisa a leitura dele tambem
except SystemExit:
    raise
except Exception as e:
    deny("gate falhou ao analisar o comando (" + type(e).__name__ + "). "
         "Fail-closed de proposito: gate que nao consegue decidir nao libera.")
_desarma()          # analise acabou: o consumo do sentinel abaixo nao e cortado no meio

# Linha inteira analisada sem deny (todo deny sai antes daqui): so agora o sentinel e consumido —
# um deny posterior nao queima a revisao. E o gate NAO emite allow: allow de PreToolUse aprova a
# tool call INTEIRA, e o que o hook nao nega (`gh pr merge --admin`, `gh release create`, ...)
# saia auto-aprovado junto com o PR. Passar o gate so tira o veto; o fluxo normal de permissao
# decide a linha (lv7 T2 2026-10-05, opcao A). Se o usuario recusar o prompt, o sentinel ja foi
# consumido: rearme com --arm (mesmo diff -> mesmo token), ou reemita a MESMA chamada em ate
# GRACA_S (D9).
if PR_VISTO:
    if REARME:
        deny("lv7: rearmar o sentinel (pr-gate.sh --arm) na MESMA linha que abre o PR anula o one-shot: "
             "o sentinel e consumido na analise e o --arm, que roda depois, arma o proximo PR sem "
             "review. Abra o PR e arme em chamadas separadas.")
    if len(set(PR_VISTO)) != 1:
        # as leituras da linha (passada lexica) acharam PR em trabalhos diferentes: nao da pra
        # dizer qual sentinel consumir. Com o sentinel global isso nunca passava (um token so).
        deny("lv7: as leituras desta linha abrem PR em trabalhos diferentes; o gate nao sabe qual "
             "sentinel consumir. Separe o comando.")
    if not consumir(*PR_VISTO[0]):
        deny("Sentinel do lv7 ja foi consumido por outra chamada (one-shot: uma revisao, um PR). "
             "Rode o lv7 de novo para o proximo PR.")

sys.exit(0)
#PR_GATE_EOF
'

# O programa vai pelo fd 3, nao por argv: com `python3 -c "$PR_GATE_PY"` a fonte inteira era UM
# argumento e o MAX_ARG_STRLEN do Linux (128 KiB) quebrava o CI quando o gate crescesse (lv7 T2). O
# stdin continua com o payload do harness. Lido por os.fdopen, NAO por `python3 /dev/fd/3`: o python 3.9
# do sistema abre o path duas vezes, o /dev/fd do macOS compartilha o offset e o segundo open via um
# programa VAZIO -> rc 0 sem decisao (fail-open). Por isso o bootstrap so roda fonte que termina no
# marcador da ultima linha, que aparece UMA vez (o programa tem varios `sys.exit(0)`, e uma leitura
# cortada logo depois de um deles saia 0 sem veto): leitura parcial/vazia sai 3 e o wrapper nega.
# Here-string sem arquivo temporario faz o bash sair != 0: tambem nega.
PR_GATE_BOOT='import os, sys
src = os.fdopen(3, "r", encoding="utf-8").read()
if src.count("#PR_GATE_EOF") != 1 or not src.rstrip().endswith("#PR_GATE_EOF"):
    sys.exit(3)
exec(compile(src, "pr-gate", "exec"))'

if [ "${1:-}" = "--arm" ]; then
  exec python3 -I -c "$PR_GATE_BOOT" "$@" 3<<<"$PR_GATE_PY"
fi

# Modo hook: o Python decide (deny em JSON ou silencio, sempre rc 0). Qualquer outro rc — erro de
# sintaxe no working tree, traceback fora do try, hard kill por CPU (SIGVTALRM, rc 154), python3 ausente — vira
# deny aqui. Sem isto o harness tratava como erro NAO-bloqueante e a tool call seguia (HS-04).
# Custo do fail-closed: com o Python quebrado, TODO Bash de TODA sessao e negado (o ~/.claude/hooks/
# pr-gate.sh e symlink pro checkout deste repo, entao WIP com erro de sintaxe em qualquer branch
# trava a maquina). Por isso a mensagem leva o path real e o destrave: a tool Edit nao passa por este
# hook. A correcao estrutural e o symlink apontar pra um checkout fixo em master (HS-04 item 4).
rc=0
# -I (isolado): sem ele o python poe o dir do script/cwd no sys.path e um fnmatch.py/shlex.py escrito pelo
# agente no projeto sombreava a stdlib e saia 0 sem decisao em todo comando (lv7 T2 item 1)
python3 -I -c "$PR_GATE_BOOT" "$@" 3<<<"$PR_GATE_PY" || rc=$?
if [ "$rc" -ne 0 ]; then
  if [ "$rc" -eq 142 ] || [ "$rc" -eq 154 ]; then
    motivo="pr-gate estourou o watchdog de 3.5s analisando o comando (parse patologico ou git lento). Simplifique/separe o comando"
  else
    # sem " nem \ nem controle no path: JSON invalido no stdout faria o harness ignorar o deny
    # (fail-open). So builtins aqui: com `tr` fora do PATH o `set -e` saia 127 sem JSON (lv7 T1 M3).
    real="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null)" || real="${BASH_SOURCE[0]}"
    real="${real//[^[:print:]]/}"; real="${real//[\"\\]/}"
    motivo="pr-gate quebrou (rc=$rc: erro de sintaxe no hook, python3 ausente ou falha interna) e nega todo Bash ate ser consertado. Destrave: corrija $real com a tool Edit (ela nao passa por este hook) ou, no terminal, volte o arquivo pro master com git checkout"
  fi
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s. Fail-closed de proposito: gate que nao consegue decidir nao libera."}}\n' "$motivo"
fi
exit 0
