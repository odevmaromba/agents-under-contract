# Session rules

Template. Copy it to `.claude/rules/sessions.md` in your repository and replace the two numbers with the
ones you measured. Portuguese version: `rules/sessions.pt-BR.md`.

Every rule below can be checked by reading the session list. None of them depends on the agent being careful.

## 1. Ceiling

- At most **4** sessions working at the same time.
- The number is measured, not chosen. Count how many sessions your machine and your own review time
  sustain, then write that number here.

## 2. Opening a session

- A new session starts only from a written request by the operator.
- The request states the model and the effort level.

## 3. No coordinating session

- No session coordinates, supervises or assigns work to another session.
- Sessions report to the operator. Coordination is the operator's job.

## 4. Loops and timers

- No loop, polling or timer without a written request that says when it ends.

## 5. Waiting

- Waiting for an external resource (test lab, queue, CI) lasts at most **6 hours**.
- At the cap, the session stops waiting and reports it to the operator.

## 6. Ending

- A session ends with a written handoff.
- After the handoff, the session asks the operator for an OK to archive. It does not archive itself.

### Handoff, minimum content

1. What was asked.
2. What was done, and where it lives (branch, pull request, files).
3. What was not done.
4. What was verified, with the command and its result.
5. What the next session needs to know.
