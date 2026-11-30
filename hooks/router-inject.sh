#!/usr/bin/env bash
# UserPromptSubmit (L1): inject condensed routing directive on WORK prompts only.
# Automatic steering — keeps Router Protocol fresh at top of context, zero friction.
# Filtered by work-intent verbs to avoid burning tokens on greetings/chit-chat.
set -euo pipefail
INPUT="$(cat)"
PROMPT="$(printf '%s' "$INPUT" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("prompt",""))' 2>/dev/null || echo "")"

# Only inject on work-intent prompts (PT + EN stems). No match -> stay silent.
# Stems match at a word start only (BSD/GNU-portable left anchor), so 'prefix'/'latest'/'credito'
# stay silent while PT stems keep matching as prefixes (corrig-e, implementa-r); optional 're'
# keeps rewrite/rebuild/reescrev. 'add' is also right-bounded ('address'). No hook/skill/query:
# meta-conversation noise (audit 2026-10-08 RC-09).
# Known trade-offs: stems other than 'add' are not right-bounded, so 'planet'/'plant'/'editor'/
# 'building' still match; mid-word stems no longer match ('hotfix', 'pentest', 'addColumn', 'sobrescreva').
# Here-string, not `printf | grep -q`: under pipefail the early grep exit SIGPIPEs printf and the
# `|| exit 0` dropped the injection on multiline prompts over ~64 KB (pipe capacity) whose matching
# line ends before the tail.
grep -qiE '(^|[^[:alnum:]])(re)?(implementa|implement|cria|criar|create|refator|refactor|corrig|conserta|fix|bug|plano|planeja|plan|build|constro|edita|edit|adiciona|add(s|ed|ing)?([^[:alnum:]]|$)|escrev|write|migra|migrat|deploy|review|revis|test|debug|otimiza|optimi|seguranc|secur|component|endpoint|schema)' <<<"$PROMPT" || exit 0

# Repo fora do padrão da casa sai do Router com um marcador versionado na raiz,
# sem caminho fixo aqui. Sobe do cwd da sessão e do CLAUDE_PROJECT_DIR, então worktree aninhada no repo
# (`<repo>/.claude/worktrees/<x>`) herda o da raiz antes de mergear. Para antes do $HOME e da
# raiz do disco: um marcador solto ali desligaria o Router em todo repo.
MARCADOR='.auc-no-router'
tem_marcador() {
  local d="${1:-}" home="${HOME:-}"
  # só caminho absoluto: num relativo sem '/', o ${d%/*} não encurta e o laço não termina
  [[ "$d" == /* ]] || return 1
  # canônico (barra final, '..', symlink): comparado só como texto, "$HOME/" ou "$HOME/x/.." passavam
  # pela guarda do $HOME. Dir que não existe mais não tem marcador.
  d="$(cd -P -- "$d" 2>/dev/null && pwd -P)" || return 1
  if [ -n "$home" ]; then home="$(cd -P -- "$home" 2>/dev/null && pwd -P)" || home=""; fi
  while [ -n "$d" ] && [ "$d" != "/" ] && [ "$d" != "$home" ]; do
    [ -f "$d/$MARCADOR" ] && return 0
    d="${d%/*}"
  done
  return 1
}
CWD="$(printf '%s' "$INPUT" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("cwd",""))' 2>/dev/null || echo "")"
if tem_marcador "$CWD" || tem_marcador "${CLAUDE_PROJECT_DIR:-}"; then exit 0; fi

read -r -d '' DIRECTIVE <<'EOF' || true
## Router (antes de Edit/Write codigo OU skill Custo 2/3, declare 1 linha)
`Router: task=<X>, stack=<evidence|n/a>, risco=<L/M/H>, skill=<nome|none>, veto=<motivo>`
Freios -> skill=none: edit <30 LOC sem mudar fluxo | docs-only | bug obvio | stack mismatch | UI sem mudanca visual. Custo + hot-path: skills-routing.md (ja no contexto).
EOF

# -I: sem o cwd no sys.path (um json.py no projeto sombreava a stdlib; mesma classe do pr-gate, lv7 T2 item 1)
python3 -I - "$DIRECTIVE" <<'PYEOF'
import json, sys
print(json.dumps({"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":sys.argv[1]}}))
PYEOF
