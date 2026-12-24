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
python3 $S status <name>
python3 $S close <name>
```

Rules:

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
  Pass `--token=<token>` to `acp_session.py permission`, including the `=`.
- Permission modes only govern ACP `session/request_permission` requests
  the adapter sends. Pi and the adapter run as your user; no mode is a
  sandbox or gates actions the adapter does not ask about. Use OS or
  container controls for hard isolation; worktrees are not a sandbox.
- First send carries full context (files/diff, prior verdicts, CI,
  constraints); follow-ups in the same session send the delta only.
  Never switch lanes mid-task.
- Lane context caps at 272k tokens; on `context_blocked`, start a fresh
  session with a compacted brief instead of forcing the send.
- `run` and `send --wait` accept `--max-resumes N` (0–3, default 0).
  A positive limit requires `daemon_capabilities.cancel_intent_tracking_runtime: true`
  in live daemon status. The legacy `cancel_intent_tracking` flag is not accepted.
  Close an older daemon first, then use `acp_session.py resume <name>` with
  the updated code if the adapter supports `loadSession`; otherwise use
  `pi_subagent.py spawn` with a fresh name (`close` keeps the saved state).
  Only a clean `max_tokens` stop triggers a new delta prompt in the same
  session. It tells the model to verify state and not repeat completed
  actions. Lane and context checks still apply. Timeout can leave side
  effects uncertain; cancellation, refusal, failures, context/lane blocks
  and `max_turn_requests` never trigger a continuation. A recorded
  cancel request blocks auto-resume even if the adapter reports `max_tokens`.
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
