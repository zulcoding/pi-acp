# pi-acp

Persistent [Pi](https://github.com/earendil-works/pi) subagent sessions over
the [Agent Client Protocol](https://agentclientprotocol.com) (ACP), with
fail-closed model verification.

Most agent harnesses can spawn subagents but cannot pin *which* model and
thinking level a subagent actually runs. pi-acp fixes that for Pi: each lane
(`sol` = develop, `astra` = review) pins an exact model ID + thought level,
verifies both against the live ACP session audit before every send, and
refuses to prompt at all on any mismatch. Sessions are persistent daemons, so
follow-ups send only the delta instead of replaying full context.

## Pieces

| File | What it is |
|---|---|
| `pi_subagent.py` | Setup check (`doctor`) and lane wrapper (`run`, `spawn`, `send`, `wait`, `list`, `status`, `events`, `permission`, `undo`, `close`, `cancel`) for the pinned `sol` and `astra` lanes. JSON output. |
| `acp_session.py` | Persistent session daemon + CLI (`start`, `send`/`steer`, `status`, `events`, `cancel`/`interrupt`, `close`, `resume`, `wait`, `permission`, `list`). Unix only. |
| `acp.py` | One-turn ACP client over NDJSON; also the shared protocol/redaction layer. |
| `lane_policy.py` | Shared lane presets, budgets, permission checks, and continuation policy. |
| `agents.json` | Adapter registry (command + env per agent). Override with `ACP_AGENTS_JSON`. |
| `SKILL.md` | Agent-facing usage notes (drop into your harness's skill dir). |

## Install

Prerequisites: Python 3.10+, Node.js 22+, and the Pi coding agent
(`npm install -g @earendil-works/pi-coding-agent`, with your model provider
already configured in Pi — credentials live in Pi's config, never in this
repo).

Note: this repo is the *client/session layer*. The ACP adapter it drives is
the separate upstream [`pi-acp`](https://github.com/svkozak/pi-acp) package,
pinned in `package.json`.

```bash
git clone https://github.com/zulcoding/pi-acp.git
cd pi-acp
npm ci                      # pinned pi-acp adapter (package-lock.json)
export PATH="$PWD/node_modules/.bin:$PATH"
```

Pi model IDs are provider-specific (usually `provider/model`). Point the
lanes at your provider:

```bash
export PI_ACP_SOL_MODEL="myprovider/gpt-6.2-sol"      # default: gpt-6.2-sol
export PI_ACP_ASTRA_MODEL="myprovider/gpt-6.3-astra"  # default: gpt-6.3-astra
export PI_ACP_SOL_THOUGHT="high"                      # default: high
export PI_ACP_ASTRA_THOUGHT="high"                    # default: high; use max if your adapter exposes it
```

Any model IDs work — the lane names are just labels for "develop" and
"review". What matters is that verification is exact: if the session reports
a different effective model or thought level than the lane pins, spawn/send
fails closed and no prompt is delivered.

## Usage

Before the first run (or after a spawn failure), check local setup:

```bash
python3 pi_subagent.py doctor
```

Doctor checks Python, Node.js, Pi, the adapter registry and executable, the
repo-local adapter version, session directory permissions, and lane settings.
Adapter resolution mirrors spawn: the registry command and env values
expand against your environment (`$ACP_ADAPTER_DIR/pi-acp` works), and a
bare adapter name is looked up on the effective PATH (registry `env.PATH`
if set, else your PATH), then the repo's `node_modules/.bin`. Node and Pi
are checked on that same effective PATH. Commands
with `/` are checked as paths. If the adapter is found only in the repo it
warns (installed, not yet discoverable by spawn): follow the
effective-PATH remediation before spawning. A lane model without a
`provider/` prefix warns: set `PI_ACP_*_MODEL` to a provider/model ID you
configured in Pi. Either part can contain `/`, so doctor cannot tell which
slash separates the provider and model. A slashed ID fails only if no slash
can split it into two non-empty parts without whitespace the adapter would
trim from either part's edges. An empty or padded bare ID also fails. Doctor
doesn't install, start a session, or verify that Pi exposes the model/thought
or that provider credentials work — spawn verifies model/thought fail-closed
before any prompt. It prints JSON and exits 1 if any check fails, or 0 if
none fail (warnings are allowed).

Example (other checks omitted):

```json
{
  "ok": false,
  "checks": [
    {"name": "node", "status": "pass", "detail": "Node.js major version 22 meets the minimum (22)."},
    {"name": "pi", "status": "fail", "detail": "Pi is not on PATH.", "remediation": "Run npm install -g @earendil-works/pi-coding-agent, or install it locally (npm install --no-save @earendil-works/pi-coding-agent) and add node_modules/.bin to PATH."}
  ]
}
```

One-shot (session stays open for delta follow-ups):

```bash
python3 pi_subagent.py run sol   --name myproj-sol-1   --cwd /path/to/repo --file brief.md --permission allow
python3 pi_subagent.py run astra --name myproj-astra-1 --cwd /path/to/repo --file review-brief.md
```

Explicit lifecycle:

```bash
python3 pi_subagent.py spawn sol --name myproj-sol-1 --cwd /path/to/repo --permission allow
python3 pi_subagent.py send myproj-sol-1 --file brief.md --wait
python3 pi_subagent.py send myproj-sol-1 --prompt "<delta only>" --wait
python3 pi_subagent.py list --role sol     # omit --role to list all sessions
python3 pi_subagent.py status myproj-sol-1   # model/thought verified, context used/size
python3 pi_subagent.py close myproj-sol-1
python3 pi_subagent.py resume myproj-sol-1   # lane-verified resume of the closed session
```

```bash
python3 pi_subagent.py events myproj-sol-1 --tail 50   # default --tail 100
python3 pi_subagent.py status myproj-sol-1             # pending_permissions carry request_id + decision_tokens (sensitive)
printf '%s' "$TOKEN" | python3 pi_subagent.py permission myproj-sol-1 --request-id ID --token-stdin --decision approve
```

`events` reads a bounded, re-redacted tail of the session event log
without sending a prompt (raw `acp_session.py events` dumps the whole
log by default): `--tail` defaults to 100 and is capped at 1000, and
output is capped at a 1 MiB streaming byte budget — over-budget reads
return complete lines only with `truncated: true`. Malformed rows fail
closed without echoing contents.
`permission` answers one pending `ask` request: pick the token matching
your decision from `status` `pending_permissions[].decision_tokens`
(`approve`/`deny` keys; status output is sensitive, do not log it). The
single-use token binds the decision to that exact request, and approving
can authorize writes, so it is a monitor decision, never automatic.
Prefer `--token-stdin` (one line on stdin, also on raw
`acp_session.py permission`): `--token=<token>` puts the token in argv,
visible to other users via `ps`/`/proc/*/cmdline` on a shared host and
kept in shell history. The wrapper always forwards the token to the raw
CLI on stdin, never in the child's argv; `--token` remains for
compatibility. Empty, multi-line, whitespace-bearing, or oversized
stdin tokens fail closed without echoing the input. The producer must
close stdin after the one line: the read waits for EOF (bounded), so a
pipe held open blocks the decision.
Both accept `--role sol|astra` as a guard against the wrong session
name; that checks the reported role only, not lane verification —
`send` still re-verifies fail-closed.

`list` returns a count and compact status rows without pending permissions.
It sends no prompts and does not verify lanes: `lane_verified` is reported
state, and `send` still re-verifies the lane.

`resume <name> [--role sol|astra]` resumes a closed lane session through the
wrapper instead of raw `acp_session.py resume`: the saved checkpoint must
still match the current lane preset (role, model, thought, permission rules
including the Astra blocks) before any daemon starts, and the resumed daemon
must re-verify exactly like `spawn` or it is closed again. If the lane preset
changed since spawn, resume is refused — spawn a fresh session. An already
live session is verified and reported with `already_running: true` without
starting a second daemon. `--timeout` is a minimum startup wait, extended to
the saved session timeout so the wrapper never kills the launcher before its
own cleanup path finishes. Resume still requires the adapter to advertise
`loadSession` with a saved sessionId; raw resume errors propagate unchanged.

Retrieving or stopping a turn without resending the prompt:

```bash
python3 pi_subagent.py send myproj-sol-1 --file brief.md          # queues, prints turn_id
python3 pi_subagent.py wait myproj-sol-1 --turn <turn_id>         # retrieve that turn's result
python3 pi_subagent.py cancel myproj-sol-1 --turn <turn_id>       # cancel only the running turn
python3 pi_subagent.py cancel myproj-sol-1                        # cancel current, skip queued
```

`wait --turn` never sends a prompt: use it after a send without `--wait`,
or when the waiting client died, instead of resending (a resend queues a
duplicate turn). `send --role sol|astra` additionally requires the session
to match that lane role. `cancel --turn` targets only the running turn and
leaves queued prompts alone (a `--turn` naming a queued or finished turn
is rejected); plain `cancel` also marks queued turns
`skipped`. Neither form closes the session — `close` does. `run --close`
closes its session when the turn finishes, even if send or wait fails;
without it the session stays open for delta follow-ups.

Lower level, without lane pinning:

```bash
python3 acp_session.py start pi --name s1 --cwd /path/to/repo --model myprovider/some-model --thought-level high
python3 acp_session.py send s1 --prompt "hello" --wait
python3 acp.py run pi --cwd /path/to/repo --model myprovider/some-model --prompt "hello"   # single turn, no daemon
```

`send --timeout` sets the prompt timeout; omitted, the turn inherits the
session timeout from spawn/start. Either way `send --wait` waits the
effective prompt timeout + 120s cancel grace (the daemon echoes the
effective timeout in its acceptance), so a terminal-proven timeout result
is observed instead of raced. Standalone `wait --timeout` is unchanged.

### Opt-in continuation after `max_tokens` or a confirmed terminal error

```bash
python3 pi_subagent.py send myproj-sol-1 --prompt "<delta only>" --wait --max-resumes 2
```

`--max-resumes N` accepts 0–3 additional turns. It works with `run` (which
always waits) or `send --wait`, and defaults to 0. A positive limit requires
a running daemon whose live `daemon_capabilities` advertises both
`cancel_intent_tracking_runtime: true` and `linked_continuations: true`.
The legacy `cancel_intent_tracking` flag is not
accepted because an older daemon can echo it from a checkpoint.
To upgrade an older daemon, close it, then use `pi_subagent.py resume <name>`
with the updated code if the adapter supports `loadSession`. Otherwise,
use `pi_subagent.py spawn` with a fresh name (`close` keeps the saved state).
The default and `0` still work with older daemons. Use only with one writer per session.
After a clean `max_tokens` stop, the wrapper sends a short
continuation prompt to the same verified daemon, telling the model to check
state and not repeat completed actions. The daemon still enforces its context
cap. A terminal outcome received during timeout-cancel grace is preserved:
a late refusal, request limit, or completed turn does not trigger recovery.
For an actual timeout or socket error, partial output is checkpointed and
queued turns are marked `skipped`. A positive `--max-resumes` can recover
only from a timeout with `cancel_ack` proof or a structured socket error
with `prompt_response` proof. The daemon accepts a linked continuation only
when no other turn has intervened. The recovery prompt tells the model to
verify state and report uncertain effects rather than replay them.
A terminal reply proves the turn ended, not what its actions did.

If `terminal_proof` is `uncertain`, the client and session stop accepting
prompts. `transport_closed` also forbids same-session continuation. Neither
case triggers a new prompt. After adapter cleanup is confirmed, recovery is
a separate, explicit `pi_subagent.py resume <name>` if supported; it loads
history without replaying the failed prompt or its queue. Inspect side effects
before deciding what to send next. Cancellation (including
`cancel_requested: true` on a failed or `max_tokens` turn), refusal,
lane/context blocks and `max_turn_requests` never trigger auto-resume.

`PI_ACP_SILENCE_TIMEOUT=<seconds>` optionally fails a prompt early when the
adapter sends nothing for that long (default off). The silence window starts
at dispatch and resets with inbound activity, but never extends the wall-clock
request deadline. Long silent thinking can be legitimate.

This is a new ACP turn, not Anthropic Resumable Messages or a provider
resumption token. Each turn has its own timeout. Prior output re-enters the
model context and is billed as input under the provider's pricing/cache
policy, so continuation is off by default.

With a positive limit, JSON adds `resume_count`, `resumed_turn_ids`,
`stop_reasons`, `segments` and `resume_exhausted`. `segments` contains the
original result rows, including any reported context occupancy before/after
(`usage`); `billed_cost` stays `null`. `result.text` concatenates segment text
in order without a separator. `turn_id`, the other `result` fields (including
`usage`), and `completed_successfully` describe the final segment. If the
limit is reached and the final result is still eligible for continuation,
`resume_exhausted` is `true` on a normal return. Clean incomplete stops, such as
refusal, cancellation, or `max_turn_requests`, exit 0 with `ok: true` and
`completed_successfully: false`.

A failed continuation (an error message, a non-`none` error class, or a
`context_blocked` or `lane_blocked` stop) exits 1 with JSON diagnostics and
the trace on stderr. Its `result` is the failed row with the accumulated
text. Error diagnostics redact recognized credentials in copied segment and
result rows. If redaction depends on segment boundaries (for example, a
credential spans two segments), all diagnostic segment text and the
accumulated result text are replaced with `[redacted]` (fail-closed:
the joined scrub may catch a different secret and miss the split one). Normal result output preserves the original text. A
continuation send/wait failure also exits 1; if the turn was
accepted but its wait failed, the trace includes its ID and a `null` stop
reason, but no row for it. First-turn result retrieval is unchanged: a
failed first-turn row still returns normally, with or without opt-in.
Omitting `--max-resumes` or setting it to `0` adds no continuation metadata.

### Undo by fork-seed

```sh
python3 pi_subagent.py undo myproj-sol-1 --to myproj-sol-2 --turns 1
```

The adapter cannot rewind Pi context, so undo forks: a new lane-verified
session (same role/cwd) is seeded with the kept transcript minus the last
`--turns` completed turns. Kept history is rebilled as input and the
source session is left untouched. A clean continuation chain counts as one
completed turn. Undo can read a stable saved checkpoint and transcript
if the provider rejected a message and the source daemon has exited. It
requires a regular transcript owned by the current user with mode `0600`,
and refuses to seed if the snapshot does not reconcile with source state.

By default the fork is spawned with permission `deny` (permission-denied
reseed): mediated tool requests are refused whatever the source
permission was; the guarantee extends only to the adapter's permission
mediation, not to unmediated side effects. Kept history
still reaches the fork's model as a seed turn (nonce-delimited JSON,
framed as untrusted data, acknowledgement-only) and could influence
later turns, so only undo history you trust. `--allow-active-reseed` is
the explicit opt-in to inherit the source permission/scope instead;
that is a best-effort active reseed, not an enforceable context-only
import. The seed must complete with the exact acknowledgement or the
fork is closed. Seed text travels via a temporary owner-only file rather
than argv; failed-seed diagnostics omit transcript and result text.

## Safety properties

- **Fail-closed lanes.** Spawn and every send re-verify role, agent, exact
  model, exact thought level, daemon instance, and permission mode against
  the session audit. Mismatch ⇒ error, no prompt sent. A lane that verified
  at spawn but drifts later blocks already-queued turns too.
- **The review lane cannot auto-approve permission requests.** `astra`
  refuses `--permission allow`, which auto-approves eligible requests.
  `deny` (the default) automatically denies requests. `ask` lets a
  monitor approve or deny requests with single-use tokens (timeout denies),
  so it can authorize writes and is not read-only. Prefer `--token-stdin`
  so the token stays out of argv (`ps`/`/proc/*/cmdline`, shell history);
  if you must use `--token=<token>`, the equals form keeps a leading `-`
  parsed as part of the token.
- **Permission modes are not a sandbox.** `deny`, `ask`, and `allow` only
  govern ACP `session/request_permission` requests the adapter sends.
- **Permission scope** (`--permission-scope all|mutating`, default
  `all`): with `--permission ask`, `mutating` auto-approves read-only
  tool kinds (`read`/`search`/`fetch`/`think`) and asks the monitor
  only for mutating or unknown kinds (`edit`/`delete`/`move`/
  `execute`/`other`/unrecognized, fail-closed). The `astra` lane rejects
  `--permission ask --permission-scope mutating` with `lane_blocked`.
  `deny` and `allow` semantics are unchanged by scope. If the adapter
  offers multiple `allow_once` choices, none is approved.
- **Event log coalescing + loud adapter failure:** contiguous text deltas
  are buffered until the run ends so credentials split across frames can
  be redacted. If a credential may continue, that text stream is masked
  until the turn ends, even across intervening events. Event frames are
  bounded (32 chunks / 8 KiB, order preserved); runs beyond 64 frames are
  omitted. If the adapter exits, an explicit
  `adapter_exit` event is recorded and a mid-turn prompt fails as `adapter exited mid-turn`
  instead of hanging. `usage_update` context occupancy and the
  context cap are unchanged.
  Pi and the adapter run as your user; actions the adapter never asks about
  are not gated here. Use OS or container controls for hard isolation.
  Separate worktrees and review discipline help manage changes but do not
  restrict filesystem access.
- **Context cap.** Lane sessions cap context at 272k tokens (with headroom):
  a send that would cross the cap returns `context_blocked` instead of
  silently compacting or truncating. Queued prompts and native steering
  share the same live occupancy check. Each dispatch attempt reserves its
  sample even if the adapter does not confirm it; another dispatch requires
  a newer sample. Start a fresh session if occupancy is unavailable or full.
- **Secret hygiene.** Adapter params are untrusted: secret-like keys and
  credential-bearing headers are redacted before anything is written to
  event logs or diagnostics; adapter stderr is discarded rather than
  surfaced raw. Session state lives in `~/.local/state/pi-acp/sessions`
  (override `ACP_SESSION_DIR`). The root and each named session directory
  must be owned by the current user, not be symlinks, and have mode `0700`
  or `02700` (setgid, but still no group or other access). If a directory is
  rejected, check the reported path's type, owner and mode before changing
  anything. For a real directory you own, remove any group/other permissions
  and unwanted special bits manually, or point `ACP_SESSION_DIR` at a new
  private location. The tool never changes permissions on existing session
  directories.
- **Honest accounting.** ACP `usage_update` is context occupancy, not
  in/out/cache token splits; those fields are reported as `null`, never
  estimated.

Optional: an agent entry in `agents.json` may declare
`surrogate_env`/`surrogate_envs` + `surrogate_script` — a local script that
prints a credential on stdout, injected only into the child process
environment. Nothing credential-shaped belongs in `agents.json` itself.

## Tests

Offline, no credentials, fake ACP adapter:

```bash
python3 run_tests.py -v  # also fails on leaked subprocesses/pipes
```

## Limitations

- Unix only (the session daemon uses Unix sockets/`fcntl`).
- Thought-level values depend on what your Pi/adapter exposes; an
  unexposed level fails verification rather than silently downgrading.
- One writer per session; parallel lanes should use disjoint
  working directories/worktrees.

## License

MIT — see [LICENSE](LICENSE).

## Qwen Code patterns

Patterns borrowed from Qwen Code (Alibaba's terminal coding agent), mapped
onto this client/session layer:

| Qwen Code pattern | pi-acp equivalent |
|---|---|
| Subagent `approvalMode`: `plan` / `default` / `auto-edit` / `yolo` | `--approval-mode` on `spawn`/`run`: plan=`deny`, default=`ask` all, auto-edit=`ask` mutating-only (read-only kinds auto-approved; ACP kinds are coarser than Qwen's edit-vs-shell split, so this never auto-approves a mutation), yolo=`allow` all. Modes govern only permission requests the adapter emits — `plan` is not a read-only sandbox for ungated Pi write/edit. Conflicting `--permission`/`--permission-scope` flags fail closed. The review lane still rejects `yolo`/`auto-edit`. Status reports the derived `approval_mode`. |
| Autocompact buffer (13,000 tokens) | `status` reports `context_remaining` and `context_advisory`: `compact_or_fresh_session` once ≤13,000 effective tokens remain (272k cap minus 16,384 dispatch headroom, occupancy warning only — a large next prompt can still hit `context_blocked`), `ok` above that, `null` when usage is unknown (never guessed). |
| Declarative subagent definitions (name/model/approval/tools) | Lanes are declarative already: `PI_ACP_<LANE>_MODEL` / `_THOUGHT` env pins + fail-closed verification; approval mode is now part of that declaration at spawn. |
| Persistent sessions, `/resume`, delta follow-ups | Session daemons + `resume`; follow-ups send only the delta. |
| Loop guards (max turns, bounded retries) | `--max-resumes` (0–3, terminal-proof only), silence/wait deadlines, cancel grace. |

Deliberately not copied: lifecycle hooks, checkpoint/rewind of file edits,
trusted-folder prompts, and hierarchical `QWEN.md`/`AGENTS.md` injection
belong to the agent harness (Pi), not this ACP client layer; duplicating
them here would create a second, divergent source of truth.
