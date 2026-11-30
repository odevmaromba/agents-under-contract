# SCRUB

What was removed or renamed between the private source and this repository, and where. The removed names
are not repeated here.

Copied from the private source and cleaned: 4 hooks, 1 validator, 5 test files, 1 contract document,
2 subagent files. Written new for this repository: `README.md`, `README.pt-BR.md`, `rules/sessions.md`,
`rules/sessions.pt-BR.md`, `docs/git-workflow.md`, `settings.example.json`, `CLAUDE.md`, `AGENTS.md`,
`package.json`, `.gitignore`, `NOTICE` and this file. `LICENSE` is the unchanged Apache License 2.0 text.

The author's name was removed from the copied code. It appears, by decision, only in `README.md`,
`README.pt-BR.md`, `NOTICE` and `package.json`.

## Third-party origin kept

The base sandbox profile in `hooks/lint-typecheck.mjs` derives from `@anthropic-ai/sandbox-runtime` 0.0.78
(Apache License 2.0). The attribution comment in that file keeps the package name, the version, the copyright
holder and the license. Its prose was translated to English with the other comments. `NOTICE` repeats it.

## Renamed identifiers

| Was | Now | Where |
| --- | --- | --- |
| Company brand as prefix of 5 environment variables | `AUC_HOOKS_OFF`, `AUC_TSC_BUDGET_MS`, `AUC_WARM_MAX_MS`, `AUC_SEM_SANDBOX`, `AUC_ROTEAMENTO_DIR` | `hooks/fs-guard.mjs`, `hooks/lint-typecheck.mjs`, `hooks/pr-gate.sh` (1 comment), `scripts/escopo-check.mjs`, 3 test files |
| Brand in temporary folder names | `auc-hooks-<uid>`, `.auc-hook-test-*`, `auc-sbx-*` | `hooks/lint-typecheck.mjs`, `test/hooks/lint-typecheck.test.mjs` |
| Brand in the opt-out marker file name | `.auc-no-router` | `hooks/router-inject.sh`, `test/hooks/router-inject.test.mjs` |
| Brand in the name of a reviewer subagent | `revisor-da-casa` | `scripts/escopo-check.mjs` (budget table), `test/escopo-check.test.mjs` |
| Folder of the review seal | `/tmp/auc-review-ok.d` | `hooks/pr-gate.sh` (6 lines), `test/hooks/pr-gate.test.mjs` (12 lines) |
| Name of the document cited by the deny messages | `git-workflow.md`, now shipped as `docs/git-workflow.md` | `hooks/pr-gate.sh` (9 lines), `hooks/fs-guard.mjs` (1), 2 test files |

The seal folder was renamed for a practical reason too: a copy of the gate that used the original folder would
share live state with the original gate.

## Removed

| What | Replaced by | Where |
| --- | --- | --- |
| Names of clients and products used as examples | "caso real", "um repo real", "Projeto" | `scripts/escopo-check.mjs` (10 comment lines), `test/escopo-check.test.mjs` (3 lines), `docs/contrato-escopo-v1.md` (1 line) |
| Name of the private governance repository | "este repo", "outro repo", repo-relative paths | `scripts/escopo-check.mjs` (9 lines, 3 of them code paths), `hooks/pr-gate.sh` (1), `test/escopo-check.test.mjs` (1), `test/hooks/pr-gate.test.mjs` (1), `agents/auditor-escopo.md` (2), `docs/contrato-escopo-v1.md` (2) |
| Name of a private configuration repository, with an issue number | "config do sandbox", or nothing | `hooks/pr-gate.sh` (4 lines), `hooks/fs-guard.mjs` (1), `hooks/lint-typecheck.mjs` (1), 2 test files (1 line each) |
| Name of one more private repository | Neutral wording | `hooks/pr-gate.sh` (1 comment), `hooks/router-inject.sh` (2 comment lines), `test/hooks/pr-gate.test.mjs` (1), `test/hooks/router-inject.test.mjs` (1) |
| Names taken from that repository and used in fixtures (1 branch name, 1 worktree name, 1 folder name) | `develop`, `wt`, `optout` | `test/hooks/pr-gate.test.mjs` (1 line), `test/hooks/router-inject.test.mjs` (13 occurrences) |
| A fixture file name | `antigo.ts` | `test/hooks/lint-typecheck.test.mjs` (4 occurrences) |
| References to private issues and pull requests (4 numbers, 2 ranges) | Removed | `hooks/pr-gate.sh` (6 lines), `test/hooks/pr-gate.test.mjs` (7 lines), `test/hooks/lint-typecheck.test.mjs` (1 line) |
| Labels of review findings written as a hash sign plus a number | "item N" | `hooks/pr-gate.sh`, `hooks/fs-guard.mjs`, `hooks/router-inject.sh`, `test/hooks/pr-gate.test.mjs` |
| Name of a private branch | Removed | `test/hooks/pr-gate.test.mjs` (1 comment) |
| Short commit hashes of the private repository (2) | "before the port", "de um commit anterior" | `test/hooks/pr-gate.test.mjs` (1 comment, 1 test name) |
| Names of private scripts and internal documents that are not shipped (9) | Neutral wording ("a log probe", "the operator checklist", "an internal context audit", "another gate of the original setup", "a private backlog") | `hooks/pr-gate.sh` (2 comments), `scripts/escopo-check.mjs` (2 comments), `test/hooks/pr-gate.test.mjs` (3 comments) |
| Absolute home path | `<CAMINHO-DESTE-REPO>` placeholder | `agents/auditor-escopo.md` (`tools:` line and 1 instruction) |
| Home-relative paths into the private folder layout | `AUC_FROTA_DIR`, or a path relative to the script | `scripts/escopo-check.mjs` (3 code paths), `test/hooks/fs-guard.test.mjs` (3 command strings, now `~/dev/acme/...`) |
| Name of a personal notes folder | `~/Notes` | `test/hooks/fs-guard.test.mjs` (1 line) |
| A tool inventory copied from a real session | Neutral tool names | `test/hooks/pr-gate.test.mjs` (1 command string) |
| Paths of internal audit documents | "auditoria de contexto (interna, não incluída neste repo)" | `scripts/escopo-check.mjs` (header) |
| References to private rule files | "as do seu `~/.claude/CLAUDE.md` e `~/.claude/rules/`" | `agents/auditor-seguranca.md` (2 lines) |
| A common Portuguese noun that is spelled like the brand | "regra", "item" | `hooks/pr-gate.sh` (1), `hooks/lint-typecheck.mjs` (1), `scripts/escopo-check.mjs` (3), `test/escopo-check.test.mjs` (1) |
| Sections of the contract document with fleet measurements, rollout notes, the budget tables and the routing rules | Dropped. A 4-line note about the budget numbers was added. | `docs/contrato-escopo-v1.md` (source lines 104 to 306, except "Como auditar") |

## Behaviour changes

Small, and on purpose. Everything else behaves as in the source.

1. `scripts/escopo-check.mjs`: the fleet root comes from the environment variable `AUC_FROTA_DIR`. It was a
   fixed path under the home folder. One test was added for it (55 cases, were 54).
2. `scripts/escopo-check.mjs`: the list of approved MCP servers is read from `config/mcp-aprovados.json` next
   to the script. It was read from the private repository. The fallback list is unchanged.
3. `scripts/escopo-check.mjs`: the routing log is looked up only next to the script or in
   `AUC_ROTEAMENTO_DIR`. The fallback to a fixed path under the home folder is gone.
4. `test/hooks/pr-gate.test.mjs`: one assertion was removed from one test, because it ran a script that is
   not shipped. The number of test cases is the same (369 at run time).
5. `hooks/pr-gate.sh` and `hooks/fs-guard.mjs`: deny messages cite `git-workflow.md`.
6. `hooks/pr-gate.sh`: the seal folder is `/tmp/auc-review-ok.d`.
7. `package.json`: `engines.node` is `>=22` (was `>=18`). The suite was run on Node 22, 24 and 26 only, and
   Node 18 and 20 are past their end of life.

## Comments translated to English

Done after the scrub, on 2026-11-30. The tables above describe the scrub as it was done on the Portuguese
text. The replacement words they quote now appear in English inside comments.

- Scope: comments and docstrings of the 4 hooks, the validator and the 5 test files. 2,616 comment lines:
  2,531 changed, 85 were already English or hold only code.
- Not translated, because code or tests depend on them: deny messages, program output, test names,
  identifiers and the section names of the contract. Text between backticks and quoted literals inside
  comments also stayed as they were.
- Not translated, because they are documents and not comments: `docs/`, `agents/`, `CLAUDE.md`.
- Review: a second pass by other reviewers read all 1,208 comment blocks against the Portuguese text and
  corrected 54 of them (meaning lost or turned around, wrong technical sense, unclear English).
- Only comment text changed. Checked by script against the Portuguese version: outside comment text the 10
  files are byte-identical; the syntax tree of the 8 JavaScript files is equal; the syntax tree of the
  Python program inside `hooks/pr-gate.sh` is equal, docstrings aside; the test suite gives the same result
  (604 of 604).

## Left out, and why

| What | Why |
| --- | --- |
| The reviewer subagent | The brand is in its name, it depends on rule files that are not shipped, and its prompt derives from third-party MIT-licensed work. Attribution and license are decisions for the owner. |
| The review command (`lv7`) | It is not part of the source folder used here. Without it, "one reviewer per diff" is described, not enforced. |
| Code for clauses 3, 4 and 8 | It lives in another private repository. |
| Telemetry scripts, git hooks, the session CLI | Outside the scope of the 8 clauses, and tied to the private folder layout. |

## Left in: decide before publishing

- Deny messages, program output, test names and identifiers are in Portuguese. Code comments are in English.
- The word `lv7` (name of the review gate) appears in messages and comments.
- Internal audit labels and dates remain in comments (examples: `HS-04`, `EC003`, `M18`, `rev-12`, `D9`,
  "round 17"). They point to documents that are not shipped. The README glossary says so.
- The budget numbers in `scripts/escopo-check.mjs` are measurements of one fleet.
- `hooks/fs-guard.mjs` allows recursive delete under `~/dev`. That is a folder convention.
- The example list of approved MCP servers in `scripts/escopo-check.mjs` names four public servers.
- The hooks know how to unwrap two third-party command wrappers (`rtk`, `lean-ctx`).
- The routing directive in `hooks/router-inject.sh` is the original text. It mentions a rules file that is
  not shipped.

## How to check again

```bash
gitleaks detect --no-git --source . --redact
```

```bash
grep -rniE --exclude-dir=.git 'YOUR|TERMS|HERE' .
```

Both returned nothing on 2026-11-30. The list of terms used for the second command is private and is not
in this repository.
