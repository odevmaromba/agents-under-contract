# Agents under contract

> A coding agent does not need one more prompt asking it to be careful. It needs a contract.

**The promise:** each of the 8 clauses below names the file in this repository that enforces it, with the
tests that cover it. Where no file here enforces a clause, the table says so.

This is a reference implementation taken from a governance setup that runs every day with Claude Code. It is
not a package. Read it, run the tests, copy what fits.

Português: [README.pt-BR.md](README.pt-BR.md).

## The 8 clauses

| # | Clause | What it means in practice | File in this repository |
| --- | --- | --- | --- |
| 1 | A gate is code, not an instruction | A hook blocks pull request creation through 5 routes (CLI, API, MCP, raw HTTP, code inside an interpreter) when the review seal is missing. | `hooks/pr-gate.sh`, `hooks/fs-guard.mjs` |
| 2 | When in doubt, the gate denies | A timeout becomes a denial. A crash of the gate becomes a denial. 369 test cases cover the gate. | `hooks/pr-gate.sh` (time budget, and the wrapper at the end of the file), `test/hooks/pr-gate.test.mjs` |
| 3 | Approval is not passed along | An OK counts only when the operator types it in the session that executes. A relayed OK does not count. | No file here. Closest mechanism: the review seal in `hooks/pr-gate.sh` is bound to repository, branch and diff, and is used once. |
| 4 | Proof is a receipt, not a report | A test result counts only with a receipt (4 states) and evidence with a hash. | No file here. |
| 5 | Parallelism has a measured ceiling | A ceiling of 4 working sessions, set after a peak of 43 open sessions (measured on 2026-11-21). | `rules/sessions.md` |
| 6 | Closed role | Subagents have no editing tool. One reviewer per diff. | `agents/auditor-escopo.md`, `agents/auditor-seguranca.md` |
| 7 | Context has a budget | A ceiling of 2,500 tokens per local instruction file, checked by a validator. | `scripts/escopo-check.mjs`, `docs/contrato-escopo-v1.md` |
| 8 | The last step has no AI | The publisher and the patrol job run without a model. Approval uses a key kept in hardware. | No file here. |

Notes on the table:

- Clauses 3, 4 and 8 are practiced in a private setup. Their code is not in this repository.
- Clause 6: the two subagents have no `Edit` and no `Write` tool. `auditor-seguranca` has unrestricted `Bash`,
  so "closed" here means "no editing tool", not "cannot write". "One reviewer per diff" is a rule of the review
  command, which is not in this repository.

## What is here

| Path | What it does |
| --- | --- |
| `hooks/pr-gate.sh` | PreToolUse. Only denies, never allows. Blocks pull request creation without the review seal, `git push` to `main`/`master`, and reads of `.env` and key files through the shell. |
| `hooks/fs-guard.mjs` | PreToolUse. Denies recursive delete outside `~/dev` and `/tmp`, asks before a write to `.env*`, denies force-push to `main`/`master`. |
| `hooks/lint-typecheck.mjs` | PostToolUse and Stop. ESLint on each edited file, `tsc` once at the end of the turn, both inside a macOS sandbox. |
| `hooks/router-inject.sh` | UserPromptSubmit. Injects a short routing directive only when the prompt has a work verb. The directive text is an example: replace it with yours. |
| `scripts/escopo-check.mjs` | Validator of the context contract. Exit 0 = pass, 1 = a rule failed, 2 = the validator itself failed. |
| `docs/contrato-escopo-v1.md` | The context contract the validator enforces. |
| `docs/git-workflow.md` | The git rule that the deny messages cite. |
| `agents/` | Two closed-role subagents. |
| `rules/sessions.md` | Session rules template (ceiling, no coordinating session, written handoff). Also in `rules/sessions.pt-BR.md`. |
| `settings.example.json` | How the four hooks are registered in Claude Code. |
| `CLAUDE.md`, `AGENTS.md` | The context of this repository, written under its own contract. |
| `test/` | The tests. |
| `SCRUB.md` | What was removed or renamed to make this publishable. |

## Run the tests

```bash
npm test
```

Needs Node 22 or later, `bash`, `python3` and `git`. No dependency to install. Last run: Node 22.15.1, 24.19.0
and 26.13.1 on macOS, 2026-11-30.

| Suite | Test cases |
| --- | ---: |
| `test/hooks/pr-gate.test.mjs` | 369 |
| `test/hooks/lint-typecheck.test.mjs` | 107 |
| `test/hooks/fs-guard.test.mjs` | 57 |
| `test/escopo-check.test.mjs` | 55 |
| `test/hooks/router-inject.test.mjs` | 16 |
| Total | 604 |

Two things to know before running:

- `test/hooks/lint-typecheck.test.mjs` creates a temporary folder in your home (`~/.auc-hook-test-*`) and
  removes it at the end.
- The sandbox, ESLint and `tsc` tests of that suite need macOS (`/usr/bin/sandbox-exec`). On other systems
  they are skipped.

## Use the validator

```bash
node scripts/escopo-check.mjs /path/to/your/repo
```

It expects a `CLAUDE.md` with the six sections of the contract (names in Portuguese) and the footer
`contrato-escopo v1`. The template is in `docs/contrato-escopo-v1.md`.

This repository has its own `CLAUDE.md` and passes the validator: `node scripts/escopo-check.mjs .` ends in
`PASS`. Warnings about your global configuration may appear. They do not fail the check.

## Install the hooks in Claude Code

1. Copy the four files in `hooks/` to `~/.claude/hooks/`.
2. Merge the `hooks` block of `settings.example.json` into `~/.claude/settings.json`.
3. After a review, run `bash ~/.claude/hooks/pr-gate.sh --arm` from inside the reviewed repository. This
   writes the seal for that repository, branch and diff in `/tmp/auc-review-ok.d`. One seal opens one pull
   request.

`settings.example.json` mirrors a working registration, with absolute paths replaced by `$HOME`. The example
file itself has not been loaded into Claude Code as is.

Two warnings:

- `pr-gate.sh` fails closed. If the gate breaks (syntax error, `python3` missing), it denies every Bash call
  until it is fixed. The deny message says how to fix it.
- `AUC_HOOKS_OFF=1` pauses `fs-guard.mjs` and `lint-typecheck.mjs`. `pr-gate.sh` ignores it on purpose.

## What the gates do not do

- `fs-guard.mjs` is not a sandbox. A compiled binary or a script already on disk can still delete files. It
  stops the common accident.
- The secret-read guard in `pr-gate.sh` is a second layer. The real boundary is the sandbox of the Bash tool.
- `lint-typecheck.mjs` runs nothing outside macOS and says so once per session.
- `escopo-check.mjs` is a text heuristic for instruction files written in Portuguese, with some English. It
  measures what a file tells the agent to read, not what the agent read.
- The budget numbers in `escopo-check.mjs` (startup per scenario, cost per executor, routing) are the
  calibration of one fleet. Measure yours before you enforce them.

## Words you will find in the code

| Word | Meaning |
| --- | --- |
| `lv7` | Name of the pre-PR review gate in the original setup: CI always, one reviewer, at most one specialist when the diff asks for it. The review command is not in this repository. |
| `sentinel` | The review seal. |
| `casa` | "House": the defaults that apply to every repository of one organization. |
| `AUC_` | Prefix of the environment variables. |
| `HS-04`, `D9`, `EC003`, `M18`, `rev-12`, "round 17" | Labels of internal review findings and audit rounds. They point to records that are not in this repository. |

Code comments are in English. Deny messages, program output, test names, identifiers and the documents in
`docs/` and `agents/` are in Portuguese.

## Author

Mayson D'Lucas.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.

The base sandbox profile in `hooks/lint-typecheck.mjs` derives from `@anthropic-ai/sandbox-runtime` 0.0.78
(Copyright 2025 Anthropic, Apache License 2.0). The changes are listed in the comment next to it in that file.
