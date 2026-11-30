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

# A repo outside the house standard leaves the Router through a versioned marker at the root,
# with no fixed path here. It walks up from the session cwd and from CLAUDE_PROJECT_DIR, so a worktree nested
# in the repo (`<repo>/.claude/worktrees/<x>`) inherits the root one before merging. It stops before $HOME and
# the disk root: a stray marker there would turn the Router off in every repo.
MARCADOR='.auc-no-router'
tem_marcador() {
  local d="${1:-}" home="${HOME:-}"
  # absolute path only: on a relative one without '/', ${d%/*} does not shorten and the loop does not end
  [[ "$d" == /* ]] || return 1
  # canonical (trailing slash, '..', symlink): compared only as text, "$HOME/" or "$HOME/x/.." slipped through
  # the $HOME guard. A dir that no longer exists has no marker.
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

# -I: without the cwd in sys.path (a json.py in the project shadowed the stdlib; same class as pr-gate, lv7 T2 item 1)
python3 -I - "$DIRECTIVE" <<'PYEOF'
import json, sys
print(json.dumps({"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":sys.argv[1]}}))
PYEOF
