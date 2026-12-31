---
name: pi-acp-subagent
description: Spawn pinned-model Pi subagent sessions over ACP (develop + review lanes) with fail-closed model/thought verification
---

# Pi ACP subagents

Use when a harness cannot pin which model/thought level a subagent runs.
Two persistent Pi ACP lanes, verified exact before every send:

| Role | Job | Default model | Default thought |
|---|---|---|---|
| `sol` | develop / implement | `$PI_ACP_SOL_MODEL` (`gpt-6.2-sol`) | `high` |
| `astra` | review / verdict | `$PI_ACP_ASTRA_MODEL` (`gpt-6.3-astra`) | `high` |

Model IDs are provider-specific in Pi (usually `provider/model`); set the
`PI_ACP_*_MODEL` / `PI_ACP_*_THOUGHT` env vars for your provider.

## Use

```bash
S=/path/to/pi-acp/pi_subagent.py

# Check local setup before first use or after a spawn failure
python3 $S doctor

# One-shot; session stays open for delta follow-ups
python3 $S run sol   --name <project>-sol-<slice> --cwd /path/repo --file brief.md --permission allow
python3 $S run astra --name <project>-astra-<pr>  --cwd /path/repo --file review-brief.md

# Explicit lifecycle
python3 $S spawn sol --name <name> --cwd /path/repo --permission allow
python3 $S send <name> --file brief.md --wait
python3 $S send <name> --prompt "<delta only>" --wait
python3 $S wait <name> --turn <turn_id>    # retrieve a queued turn, sends nothing
python3 $S cancel <name> --turn <turn_id>  # cancel only the running turn
python3 $S list --role sol               # omit --role to list all sessions
python3 $S status <name>
python3 $S close <name>
python3 $S resume <name>                 # lane-verified resume of a closed session
```

Rules:

- `events <name> [--tail N] [--role sol|astra]` is a bounded (default
  100, max 1000, 1 MiB byte budget, `truncated: true` when cut),
  re-redacted event-log tail; it sends nothing. Prefer it over raw
  `acp_session.py events`, which dumps the whole log by default.
- `permission <name> --request-id ID --token-stdin`
  --decision approve|deny [--role sol|astra]` answers one pending `ask`
  request with the decision-matching single-use token from `status`
  `pending_permissions[].decision_tokens` (status output is sensitive;
  do not log it).
  Pipe the token on stdin (`--token-stdin`, one line) so it stays out of
  argv (`ps`/`/proc/*/cmdline`, shell history); `--token=<token>` still works
  but exposes it there. The wrapper forwards on stdin, never child argv.
  Approving can authorize writes: monitor decision only, never automatic.
  `--role` on `events`/`permission` checks the reported role only (wrong-
  name guard), not lane verification.
- `undo <name> --to <new-name> [--turns N]` forks a lane-verified session
  seeded with the kept transcript minus the last completed turn(s); the
  fork is permission-`deny` by default (`--allow-active-reseed` opts into
  inheriting the source permission). Source is untouched; kept history is
  rebilled and could influence later turns, so only undo trusted history.
- `list` is read-only discovery: it sends nothing and returns compact status
  rows. `lane_verified` is reported state, not a new check; `send` still re-verifies.
- `resume <name> [--role sol|astra]` resumes a closed lane session with lane
  verification: the saved checkpoint must still match the current lane preset
  (role/model/thought/permission, Astra blocks included) before any daemon
  starts, and the resumed daemon re-verifies like `spawn` or is closed again.
  A preset change since spawn is refused; spawn fresh instead. An already
  live session returns `already_running: true` after verification. Still
  requires adapter `loadSession` + saved sessionId. Prefer this over raw
  `acp_session.py resume`, which skips lane checks.
- A send without `--wait` queues the turn and prints its `turn_id`;
  retrieve the result with `wait <name> --turn <turn_id>`, which sends
  no prompt. If the waiting client died, `wait` the same turn instead
  of resending — a resend queues a duplicate turn. `send --role
  sol|astra` requires the session to match that lane role.
- `cancel <name> --turn <turn_id>` cancels only the running turn and
  leaves queued prompts alone (a `--turn` naming a queued or finished
  turn is rejected); plain `cancel <name>` also marks queued
  turns `skipped`. Neither closes the session. `run --close` closes its
  session when the turn finishes, even if send or wait fails; without
  it the session stays open for delta follow-ups.
- On spawn failure, use `doctor` to check local prerequisites, adapter
  resolution, session directory permissions, and lane settings. Read the
  JSON diagnostics and follow any remediation; it doesn't start a session
  or verify provider credentials.
- Verification is fail-closed: model + thought must match the lane pin
  exactly, else nothing is prompted. Never relabel a lane that did not
  verify (e.g. never call `high` "max").
- `--permission allow` auto-approves eligible requests; use it only for
  develop work in a scoped repo/worktree. `astra` refuses `allow`.
  `deny` (the default) auto-denies requests. `ask` lets a monitor approve
  or deny with single-use tokens (timeout denies) and is not read-only.
  Prefer `--token-stdin`; else use `--token=<token>` with
  `acp_session.py permission` so a leading `-` is parsed as part of the token.
- `--permission-scope all|mutating` (default `all`) only affects `ask`.
  `mutating` auto-approves `read`, `search`, `fetch`, and `think`, and asks
  for `edit`, `delete`, `move`, `execute`, `other`, and unrecognized kinds
  (fail-closed). The `astra` lane rejects
  `--permission ask --permission-scope mutating` with `lane_blocked`.
  `deny` and `allow` are unchanged by scope.
- Permission modes only govern ACP `session/request_permission` requests
  the adapter sends. Pi and the adapter run as your user; no mode is a
  sandbox or gates actions the adapter does not ask about. Use OS or
  container controls for hard isolation; worktrees are not a sandbox.
- First send carries full context (files/diff, prior verdicts, CI,
  constraints); follow-ups in the same session send the delta only.
  Never switch lanes mid-task.
- Lane context caps at 272k tokens; on `context_blocked`, start a fresh
  session with a compacted brief instead of forcing the send.
- `send --timeout` sets the prompt timeout; if omitted, the turn inherits
  the session timeout. `send --wait` waits the effective prompt timeout +
  120s cancel grace. Standalone `wait --timeout` is unchanged.
- `run` and `send --wait` accept `--max-resumes N` (0–3, default 0).
  A positive limit requires `cancel_intent_tracking_runtime: true` and
  `linked_continuations: true` in live `daemon_capabilities`. The legacy
  `cancel_intent_tracking` flag is not accepted.
  Close an older daemon first, then use `pi_subagent.py resume <name>` with
  the updated code if the adapter supports `loadSession`; otherwise use
  `pi_subagent.py spawn` with a fresh name (`close` keeps the saved state).
  A clean `max_tokens` stop can trigger a delta prompt to verify state and
  not repeat completed actions. Lane and context checks still apply.
  On prompt timeout or a socket-class adapter error, partial output is
  checkpointed and queued turns are skipped. Recovery requires a positive
  `--max-resumes` and terminal proof for that exact prompt: `cancel_ack`
  for timeout or `prompt_response` for a structured socket error. A terminal
  outcome received during cancel grace is preserved, not turned into a
  timeout. A continuation is rejected if another turn has intervened.
  The recovery prompt asks the model to verify state and report uncertain
  effects rather than replay actions.
  `terminal_proof: uncertain` stops the client and session from accepting
  prompts. Neither `uncertain` nor `transport_closed` allows same-session
  continuation. After confirming adapter cleanup, explicitly use
  `pi_subagent.py resume <name>` if the adapter supports `loadSession`.
  This loads history without replaying the failed prompt or its queue;
  inspect side effects before sending anything new.
  Cancellation (including `cancel_requested: true` on failed or `max_tokens`
  turns), refusal, context/lane blocks, and `max_turn_requests` never
  auto-resume.
- Each continuation is a separate turn with its own timeout, not a
  provider resumption token. Prior output re-enters context as billable
  input (subject to provider caching/pricing), so the feature defaults off.
- With a positive limit, read `resume_count`, `resumed_turn_ids`,
  `stop_reasons` and the separate `segments` (including reported context
  occupancy, not billing; `billed_cost` is `null`). `result.text` joins
  segment text without a separator. Check `completed_successfully` from
  the final segment; clean incomplete stops exit 0 with
  `completed_successfully: false`, including `resume_exhausted` at the cap.
- Failed or blocked continuations exit 1 with JSON diagnostics and the
  trace on stderr. If the failed row was retrieved, `result` includes the
  accumulated text. Error diagnostics redact recognized credentials in
  copied rows and may replace all diagnostic segment and accumulated
  result text with `[redacted]` when a secret crosses segment boundaries
  (fail-closed on both views). Normal output preserves the
  original text. First-turn retrieval behavior is unchanged even if the
  row reports an error; a zero or omitted limit adds no resume trace.
- One writer per session; one subagent per task, disjoint cwd/worktree per parallel lane.
- A sent brief is not a result: verify the returned turn against the
  actual diff/tests/CI before reporting done.

## Approval modes (Qwen Code pattern)

Prefer `--approval-mode` over raw permission flags on `spawn`/`run`:
`plan` (deny adapter permission requests — NOT a read-only sandbox;
tools the adapter does not gate, e.g. Pi write/edit, still run),
`default` (ask on every adapter permission request),
`auto-edit` (read-only kinds auto, mutating kinds ask — develop lane
only; same adapter-gating caveat),
`yolo` (allow all, scoped worktree only; review lane rejects it).
Check `context_advisory` in status: at `compact_or_fresh_session`
(≤13k effective tokens left after cap/headroom) compact or start a fresh session before sending more.
