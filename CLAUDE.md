# CLAUDE.md — agents-under-contract

## Identificação

Implementação de referência do método "Agentes sob contrato": hooks de portão para o Claude Code, validador
do contrato de contexto e os testes. Node ESM sem dependência, bash e python3. Não é produto, não tem banco.

## Mapa

- `hooks/` — os quatro hooks (`pr-gate.sh`, `fs-guard.mjs`, `lint-typecheck.mjs`, `router-inject.sh`).
- `scripts/escopo-check.mjs` — validador do contrato de contexto.
- `test/` — um arquivo de teste por hook e um do validador.
- `docs/` — o contrato de contexto e a regra de git citada nas mensagens de negação.
- `agents/` e `rules/` — subagentes de papel fechado e o modelo de regra de sessões.

## Comandos

- `npm test` — todas as suítes. O `pr-gate` é o mais lento.
- `npm run escopo:check -- <caminho>` — valida o contexto de um repositório.

## Decisões locais

- Zero dependência: só builtins do Node, bash e python3.
- O `pr-gate.sh` é um programa Python dentro de uma string bash entre aspas simples. Nenhuma aspa simples
  pode entrar no corpo do programa.
- Teste de hook roda o processo real, com JSON no stdin e no stdout.
- Comentários de código ficam em inglês. Mensagens de negação, nomes de teste e identificadores ficam em
  português.

## Divergências

- Sem TypeScript, sem build e com `npm`: diferente de um padrão da casa com stack web porque isto é Node ESM
  puro e sem dependência.

## Ponteiros

`README.md` · `SCRUB.md` · `docs/contrato-escopo-v1.md` · `docs/git-workflow.md`.

<!-- contrato-escopo v1 -->
