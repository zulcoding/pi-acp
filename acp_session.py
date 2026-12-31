#!/usr/bin/env python3
"""Manage persistent local ACP sessions (Unix only)."""
import argparse
import hashlib
from collections import deque
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from acp import ACPClient, AdapterRPCError, PromptBlocked, SAME_SESSION_PROOFS, load_registry, redact_diagnostic
from lane_policy import (CONTEXT_HEADROOM, MAX_TOKENS, PI_ROLES, SEND_WAIT_GRACE,
                         config_thought, continuation_prompt, valid_lane_permission)

SCHEMA_VERSION = 1
SILENCE_WARN = 120
SILENCE_HANG = 600
_LIVE_LIFECYCLES = ('starting', 'ready', 'idle', 'busy', 'closing')
CONTEXT_SAMPLE_WAIT = 3.0
NATIVE_STEER_TIMEOUT = 30
_CONFIG_UNREAD = object()
MAX_LINE = 14_000_000  # JSON may escape each Unicode character as a surrogate pair


def session_dir(name=None):
    root = Path(os.environ.get('ACP_SESSION_DIR', '~/.local/state/pi-acp/sessions')).expanduser().absolute()
    if name is None:
        return root
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
        raise ValueError('invalid session name')
    return root / name


def control_socket_path(path):
    """AF_UNIX sun_path is ~104 bytes on macOS, 108 on Linux. Session
    dirs under long temp/home paths (macOS /var/folders/...) overflow
    it and the daemon cannot bind. Fall back to a deterministic short
    socket in /tmp; clients validate owner+0600 before
    connecting, and the sticky temp dir prevents other users from
    unlinking or replacing it."""
    sock = path / 'control.sock'
    if len(str(sock).encode()) <= 100:
        return sock
    digest = hashlib.sha256(str(path).encode()).hexdigest()[:20]
    # Always /tmp, never tempfile.gettempdir(): TMPDIR differs between
    # the daemon launch and later CLI processes (e.g. /tmp vs macOS
    # /var/folders/.../T), and every process must resolve the same
    # endpoint from session identity alone.
    return Path('/tmp') / f'pi-acp-{os.getuid()}-{digest}.sock'


def validate_private(path, kind, *modes):
    info = path.lstat()
    if not kind(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) not in modes:
        expected = ' or '.join(f'{mode:o}' for mode in modes)
        raise ValueError(f'untrusted session path: {path} (expected owner-only mode {expected})')
    return info


def validate_private_dir(path):
    # A directory may inherit setgid without granting any group access.
    validate_private(path, stat.S_ISDIR, 0o700, 0o2700)


def validate_session(path):
    validate_private_dir(path.parent)
    validate_private_dir(path)


def private_file(path, mode):
    if mode == 'r':
        # Refuse special files before opening, then validate the actual fd.
        before = validate_private(path, stat.S_ISREG, 0o600)
        flags = os.O_RDONLY
    else:
        flags = (os.O_RDWR if mode == 'a+' else os.O_WRONLY) | os.O_CREAT | os.O_APPEND
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError('session file must be a regular file owned by the current user')
        if mode == 'r':
            if stat.S_IMODE(info.st_mode) != 0o600 or not os.path.samestat(before, info):
                raise ValueError('session file is not private or changed during open')
        else:
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, mode, encoding='utf-8', newline='\n' if mode == 'r' else None)
    except BaseException:
        os.close(fd)
        raise


def dump_line(stream, obj):
    stream.write(json.dumps(obj) + '\n')
    stream.flush()


def inspect_transcript(rows, expected_generation=None):
    """Pure reconciliation of accepted vs terminal turn identities (read-only)."""
    accepted, terminal = {}, {}
    duplicate_user = duplicate_terminal = orphan_terminal = generation_mismatch = 0
    generations = set()
    for row in rows:
        if not isinstance(row, dict) or 'turn_id' not in row:
            continue
        if row.get('generation'):
            generations.add(row['generation'])
            if expected_generation and row['generation'] != expected_generation:
                generation_mismatch += 1
        if row.get('role') == 'user':
            if row['turn_id'] in accepted:
                duplicate_user += 1
            accepted.setdefault(row['turn_id'], row)
        elif row.get('role') == 'assistant':
            if row['turn_id'] in terminal:
                duplicate_terminal += 1
            elif row['turn_id'] not in accepted:
                orphan_terminal += 1
            terminal.setdefault(row['turn_id'], row)
    pending = [t for t in accepted if t not in terminal]
    completed = len([t for t in terminal if t in accepted])
    return dict(accepted=len(accepted), completed=completed, pending=len(pending),
                pending_turn_ids=pending, duplicate_user_records=duplicate_user,
                duplicate_terminal_records=duplicate_terminal,
                orphan_terminal_records=orphan_terminal,
                generations=sorted(generations), generation_mismatch_records=generation_mismatch,
                legacy_unversioned=bool(accepted) and not any(r.get('generation') for r in accepted.values()),
                partially_versioned=(any(r.get('generation') for r in accepted.values())
                                     and any(not r.get('generation') for r in accepted.values())),
                unversioned_terminal_records=sum(
                    1 for r in terminal.values() if not r.get('generation')),
                history_consistent=not (duplicate_user or duplicate_terminal or orphan_terminal
                                        or generation_mismatch or len(generations) > 1))


def recover_transcript(stream, generation=None):
    """Compat wrapper over reconcile_transcript; returns terminal count after."""
    updates, _ = reconcile_transcript(stream, generation=generation)
    return updates['history_accounting']['terminal_after']


def reconcile_transcript(stream, generation=None, prior_turns=0, transcript_existed=True):
    """Authoritative resume reconciliation: inspect -> decide -> recover -> project.

    Interior JSON corruption (valid data after a malformed record) is never
    truncated: history is preserved and classified inconsistent. Only a
    malformed/unterminated FINAL fragment may be truncated.
    Returns (state_updates, report_after).
    """
    stream.seek(0)
    rows, valid_end, corrupt_interior = [], 0, False
    while True:
        offset = stream.tell()
        line = stream.readline()
        if not line:
            break
        if not line.endswith('\n'):
            break  # unterminated final fragment
        try:
            rows.append(json.loads(line))
        except ValueError:
            corrupt_interior = bool(stream.read(1))
            break
        valid_end = stream.tell()
    pre = inspect_transcript(rows, expected_generation=generation)
    synthetic = 0
    if not corrupt_interior:
        stream.truncate(valid_end)
        stream.seek(valid_end)
        if pre['history_consistent']:
            accepted = {r['turn_id']: r for r in rows
                        if isinstance(r, dict) and r.get('role') == 'user'}
            for turn_id in pre['pending_turn_ids']:
                row = dict(role='assistant', turn_id=turn_id, stopReason='interrupted', text='',
                           error='previous daemon stopped before recording a result', usage=None,
                           generation=accepted.get(turn_id, {}).get('generation') or generation,
                           **turn_outcome('interrupted'))
                versioned(row)
                dump_line(stream, row)
                rows.append(row)
                synthetic += 1
    report = inspect_transcript(rows, expected_generation=generation)
    if corrupt_interior or not pre['history_consistent']:
        status = 'inconsistent'
    elif not transcript_existed or pre['completed'] < prior_turns:
        status = 'missing_or_incomplete'
    elif pre['legacy_unversioned']:
        status = 'legacy_unversioned'
    elif pre['partially_versioned']:
        status = 'partially_versioned'
    else:
        status = 'ok'
    updates = dict(
        history_status=status, history_report=report, history_report_before=pre,
        history_accounting=dict(prior_completed=prior_turns,
                                observed_terminal_before=pre['completed'],
                                synthetic_interrupted=synthetic,
                                terminal_after=pre['completed'] + synthetic,
                                corrupt_interior=corrupt_interior),
        turns_completed=max(pre['completed'] + synthetic, prior_turns))
    terminals = [r for r in rows if isinstance(r, dict) and r.get('role') == 'assistant']
    if terminals:
        last = terminals[-1]
        updates.update(last_stopReason=last.get('stopReason'),
                       last_completed_turn_id=last.get('turn_id'),
                       last_turn_usage=last.get('usage'))
        for row in reversed(terminals):
            usage = row.get('usage')
            if usage and usage.get('fresh_this_turn'):
                updates.update(last_usage=usage, last_usage_turn_id=row.get('turn_id'),
                               last_usage_observed_ts=(usage.get('after') or {}).get('observed_ts'))
                break
    return updates, report


def read_state(path):
    return json.loads((path / 'state.json').read_text(encoding='utf-8'))


def provider_rejection(text):
    if re.search(r'(?<![\w./-])429(?![\w/-]|\.\w)|rate[ _-]?limit|too[ _-]?many[ _-]?requests', text, re.I):
        return 'rate_limit_429'
    if re.search(r'(?<![\w./-])503(?![\w/-]|\.\w)|service[ _-]?unavailable', text, re.I):
        return 'upstream_503'
    if re.search(r'(?<![\w./-])(?:401|403)(?![\w/-]|\.\w)|unauthori[sz]ed|forbidden', text, re.I):
        return 'adapter_error'
    if re.search(r'\bHTTP(?:/\d(?:\.\d)?)?\s*\d{3}\b|\b\d{3}\s+(?:Bad Request|Payment Required|Unprocessable Entity|Client Error)\b', text, re.I):
        return 'adapter_error'
    return None


def classify_error(error=None, stop=None):
    if stop in ('context_blocked', 'lane_blocked'):
        return stop
    if isinstance(error, PromptBlocked):
        return error.stop
    if isinstance(error, ControlRejected):
        return error.error_class
    if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
        return 'timeout'
    if isinstance(error, AdapterRPCError) and error.structured:
        code = error.code
        if str(code) == '429':
            return 'rate_limit_429'
        if str(code) == '503':
            return 'upstream_503'
        # Adapters can wrap HTTP failures in a generic negative JSON-RPC
        # code. Explicit provider rejection still takes priority over socket wording.
        rejection = provider_rejection(error.adapter_message)
        if rejection:
            return rejection
        if code >= 0:
            return 'adapter_error'
        if re.search(r'(?<![\w./\\-])(?:und_err_socket|other side closed|econnreset|socket hang up|connection reset)(?![\w/\\-])',
                     error.adapter_message, re.I):
            return 'socket_error'
    # Local exceptions can contain arbitrary paths or user arguments, not provider status.
    if isinstance(error, (OSError, ValueError, TypeError)):
        return 'adapter_error'
    code = getattr(error, 'code', None)
    text = str(error or '').lower()
    if str(code) in ('429', '503'):
        return 'rate_limit_429' if str(code) == '429' else 'upstream_503'
    rejection = provider_rejection(text)
    if rejection:
        return rejection
    if re.search(r'timed?\s*out|time[ _-]?out|deadline exceeded', text):
        return 'timeout'
    if re.search(r'context[ _-]blocked|context headroom|no fresh context', text):
        return 'context_blocked'
    if re.search(r'lane[ _-]blocked|lane verification|daemon instance', text):
        return 'lane_blocked'
    return 'adapter_error' if error or stop == 'error' else 'none'


def diagnostic(exc, fallback):
    message = exc.adapter_message if isinstance(exc, AdapterRPCError) else str(exc)
    return redact_diagnostic(message) if message else fallback


def versioned(result):
    result.setdefault('schema_version', SCHEMA_VERSION)
    if 'error_class' not in result:
        result['error_class'] = classify_error(result.get('error') or result.get('last_error'),
                                               result.get('stopReason'))
    for key in ('error', 'last_error', 'cancel_send_error', 'cleanup_error'):
        if isinstance(result.get(key), str):
            result[key] = redact_diagnostic(result[key])
    terminal = result.get('terminal_error')
    if isinstance(terminal, dict) and isinstance(terminal.get('message'), str):
        result['terminal_error'] = dict(terminal, message=redact_diagnostic(terminal['message']))
    return result


def lifecycle(state):
    if state.get('stale'):
        return 'stale'
    legacy = state.get('status')
    if state.get('lifecycle') == 'closing' and legacy in ('idle', 'running'):
        return 'closing'
    if legacy == 'error' and (state.get('lifecycle') == 'starting' or
                              ('lifecycle' not in state and state.get('last_error') == 'starting')):
        return 'starting'
    if legacy == 'running':
        return 'busy'
    return legacy if legacy in (*_LIVE_LIFECYCLES, 'error', 'closed', 'stale') else 'error'


def status_view(state, phase=None, *, activity_live=True):
    out = dict(state)
    activity = out.pop('_activity_clock', None)
    turn = out.pop('_turn_clock', None)
    phase = phase or lifecycle(state)
    busy = phase == 'busy'
    now = time.monotonic()
    elapsed = max(0, now - turn[0]) if busy and turn else None
    silence = max(0, now - activity[0]) if activity else None
    if busy and turn:
        # A new turn gets its own silence window, even after a long idle period.
        silence = min(silence, elapsed) if silence is not None else elapsed
    if not activity_live:
        activity = silence = None
    silence_state = 'ok'
    if busy and silence is not None:
        silence_state = 'hang' if silence >= SILENCE_HANG else 'warn' if silence >= SILENCE_WARN else 'ok'
    out.update(lifecycle=phase, last_activity_at=activity[1] if activity else None,
               silence_seconds=silence, silence_state=silence_state,
               turn_started_at=turn[1] if busy and turn else None, turn_elapsed_seconds=elapsed)
    if phase == 'starting':
        out['error_class'] = 'none'
    return versioned(out)


def status(path):
    """Read the last checkpoint, checking daemon liveness without contacting the socket."""
    validate_session(path)
    state = read_state(path)
    if lifecycle(state) in _LIVE_LIFECYCLES:
        # Readers can coexist; only the daemon's exclusive lock blocks the probe.
        with private_file(path / 'daemon.lock', 'a+') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                state = read_state(path)
                if lifecycle(state) in _LIVE_LIFECYCLES:
                    state.update(status='error', stale=True, last_error='session daemon is not running',
                                 error_class='adapter_error')
    state.pop('daemon_capabilities', None)  # Legacy checkpoints aren't runtime evidence.
    return status_view(state, activity_live=lifecycle(state) == 'closed' or
                       state.get('adapter_cleanup_confirmed') is True)


def atomic_state(path, state):
    fd, tmp = tempfile.mkstemp(dir=path, prefix='.state-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            dump_line(stream, state)
        os.replace(tmp, path / 'state.json')
    finally:
        Path(tmp).unlink(missing_ok=True)


def turn_outcome(stop):
    """Separate result retrieval from task completion."""
    if stop == 'end_turn':
        return dict(outcome='completed', completed_successfully=True)
    if stop == 'max_tokens':
        return dict(outcome='incomplete', completed_successfully=False)
    if stop in ('skipped', 'context_blocked', 'lane_blocked'):
        return dict(outcome='not_executed', completed_successfully=False)
    if stop in ('cancelled', 'interrupted', 'error'):
        return dict(outcome=stop, completed_successfully=False)
    return dict(outcome='unknown', completed_successfully=False)


def validate_prompt(prompt):
    if not isinstance(prompt, str) or not prompt or len(prompt) // 4 > MAX_TOKENS:
        raise ValueError('prompt required and must not exceed estimated 272k tokens')


def positive(value):
    value = int(value)
    if value <= 0:
        raise ValueError('timeout must be positive')
    return value


def send_wait_limit(explicit, acceptance):
    """Client wait for an accepted send: effective prompt timeout + grace.

    The daemon resolves the effective timeout (explicit, else inherited
    session timeout) and echoes it in the acceptance; trusting only the
    explicit value races the deadline when --timeout is omitted on a
    session spawned with a custom timeout. Fail closed when neither the
    acceptance nor the caller proves the effective timeout (old daemon):
    the turn is accepted, so surface its id for a manual wait instead of
    guessing a limit that could expire before terminal proof.
    """
    raw = acceptance.get('timeout') if isinstance(acceptance, dict) else None
    if raw is None:
        raw = explicit
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        turn_id = acceptance.get('turn_id') if isinstance(acceptance, dict) else None
        raise ControlRejected(
            'send accepted but effective prompt timeout unknown; '
            'wait for the turn manually', turn_id=turn_id)
    return raw + SEND_WAIT_GRACE


class Session:
    def __init__(self, path, client, state, transcript):
        self.path, self.client, self.state, self.transcript = path, client, state, transcript
        self.cv = threading.Condition()
        self.queue = deque()
        self.current = self.turn_clock = None
        self.cancel_requested_turn = None
        self.continuable_turn = self.continuable_prompt = None
        self.cancelled = threading.Event()
        self.closing = False
        self.worker = threading.Thread(target=self.work, daemon=True)
        self.transcript_broken = False
        self.steering_inflight = self.steering_uncertain = False
        self.usage_floor = 0  # only live samples newer than the last prompt dispatch qualify

    def turn_scope(self, turn_id):
        return (self.state.get('generation'), turn_id)

    def lane_status(self, config=_CONFIG_UNREAD):
        role = self.state.get('role')
        if role not in PI_ROLES:
            return None
        model, thought = PI_ROLES[role]
        audit = self.state.get('model_audit') or {}
        if config is _CONFIG_UNREAD:
            # Read the live config and its alias registry under the same lock.
            with self.client.lock:
                return self.lane_status(self.client.live_config)
        effective_model = config.get('model') if isinstance(config, dict) else None
        effective_thought = config_thought(config, audit)
        verified = (self.state.get('agent') == 'pi' and self.state.get('model_requested') == model
                    and self.state.get('thought_level_requested') == thought
                    and self.state.get('model_effective') == model and audit.get('effective') == model
                    and self.state.get('model_verified') is True and audit.get('model_verified') is True
                    and audit.get('thought_level_effective') == thought and audit.get('thought_level_verified') is True
                    and effective_model == model and effective_thought == thought
                    and valid_lane_permission(role, self.state.get('permission'),
                                              self.state.get('permission_scope', 'all'))
                    and self.client.permission == self.state['permission'])
        return dict(role=role, model=effective_model, thought=effective_thought, verified=verified,
                    instance=self.state.get('daemon_instance'))

    def context_capped(self):
        model = self.state.get('model_requested') or self.state.get('model_effective') or ''
        return self.state.get('agent') == 'pi' and self.state.get('role') in PI_ROLES

    def fresh_context(self, usage):
        if (usage and usage.get('session_id') == self.state.get('sessionId')
                and type(usage.get('seq')) is int and usage['seq'] > self.usage_floor
                and type(usage.get('used')) is int
                and type(usage.get('size')) is int and usage['used'] >= 0 and usage['size'] > 0):
            return usage
        return None

    @staticmethod
    def context_error(prompt, usage):
        if usage is None:
            return 'no fresh context occupancy; start a fresh session if it remains unavailable'
        cap = min(MAX_TOKENS, usage['size'])
        # Budget by UTF-8 bytes, conservatively rather than assuming English prose.
        if usage['used'] + len(prompt.encode('utf-8')) + CONTEXT_HEADROOM >= cap:
            return f'context headroom exhausted ({usage["used"]} used, {cap} cap); shorten the prompt or start a fresh session'
        return None

    def reserve_dispatch(self, prompt, config, usage):
        # ACP calls this under its lock for both prompt and native steering,
        # immediately before writing. Never reuse a sample after a write
        # attempt: a missing or negative reply does not prove occupancy.
        lane = self.lane_status(config)
        if lane and not lane['verified']:
            raise PromptBlocked('lane_blocked', 'Pi lane verification failed at dispatch')
        if self.context_capped():
            usage = self.fresh_context(usage)
            error = self.context_error(prompt, usage)
            if error:
                raise PromptBlocked('context_blocked', error)
            self.usage_floor = usage['seq']
        return usage

    def record(self, obj):
        if self.transcript_broken:
            raise OSError('transcript unavailable after a partial write')
        try:
            dump_line(self.transcript, obj)
        except Exception:
            self.transcript_broken = True
            raise

    def snapshot(self, *, live=False):
        phase = lifecycle(self.state)
        if self.closing and phase in _LIVE_LIFECYCLES:
            phase = 'closing'
        activity = getattr(self.client, 'last_activity', None)
        out = dict(self.state, lifecycle=phase, _turn_clock=self.turn_clock,
                   _activity_clock=activity if isinstance(activity, tuple) else None)
        # Advertise code running in this daemon, never in a resumable checkpoint.
        if live:
            out['daemon_capabilities'] = dict(cancel_intent_tracking_runtime=True, linked_continuations=True)
        else:
            out.pop('daemon_capabilities', None)
        return out

    def save(self):
        self.state.update(queue_length=len(self.queue), current_turn_id=self.current, updated_ts=time.time())
        atomic_state(self.path, versioned(self.snapshot()))

    def finish(self, turn_id, stop, text='', error=None, usage=None, error_class=None, terminal_proof='not_dispatched'):
        error_class = error_class or classify_error(error, stop)
        row = dict(role='assistant', turn_id=turn_id, stopReason=stop, text=text, error=error,
                   usage=usage, generation=self.state.get('generation'), error_class=error_class,
                   terminal_proof=terminal_proof, **turn_outcome(stop))
        if turn_id == self.cancel_requested_turn:
            row['cancel_requested'] = True
        self.record(versioned(row))
        if row.get('cancel_requested'):
            self.cancel_requested_turn = None
        self.state['last_turn_usage'] = usage
        if usage:
            if usage.get('fresh_this_turn'):
                # last_usage family = latest actual measurement only.
                self.state['last_usage'] = usage
                self.state['last_usage_turn_id'] = turn_id
                self.state['last_usage_observed_ts'] = (usage.get('after') or {}).get('observed_ts')
        self.state['turns_completed'] += 1
        self.state.update(last_stopReason=stop, last_completed_turn_id=turn_id)
        # Sticky terminal failure: queue cleanup (skipped, error=None) must not
        # erase the initiating session error from status/list.
        if not self.state.get('terminal_error'):
            self.state.update(last_error=error, error_class=error_class)
        else:
            self.state['last_error'] = self.state['terminal_error']['message']
        return row

    def work(self):
        try:
            self.run_queue()
        except Exception:
            with self.cv:
                self.fail('session worker failed (state or transcript may be incomplete)')

    def run_queue(self):
        sample_deadline, sample_turn = None, None
        with self.cv:
            while True:
                self.cv.wait_for(lambda: self.closing or (self.queue and not self.steering_inflight) or self.state['status'] == 'error', timeout=0.5)
                if self.closing or self.state['status'] == 'error':
                    return
                if self.client.reader_closed:
                    self.fail('adapter transport closed', terminal_proof='transport_closed')
                    return
                if getattr(self.client, 'prompt_frozen', False) is True:
                    self.fail('adapter prompt termination unconfirmed', terminal_proof='uncertain')
                    return
                if not self.queue or self.steering_inflight:
                    continue  # wait_for can return on timeout with a false predicate
                turn_id, prompt, timeout = self.queue[0]
                if self.context_capped() and self.fresh_context(self.client.usage_snapshot()) is None:
                    now = time.monotonic()
                    if sample_turn != turn_id:
                        sample_turn, sample_deadline = turn_id, now + CONTEXT_SAMPLE_WAIT
                    if now < sample_deadline:
                        self.cv.wait(min(0.05, sample_deadline - now))
                        continue
                self.queue.popleft()
                self.current = turn_id
                self.turn_clock = (time.monotonic(), time.time())
                self.cancelled.clear()
                self.state['status'] = 'running'
                self.state.pop('recoverable_error', None)
                self.save()
                usage_before = self.client.usage_snapshot() if hasattr(self.client, 'usage_snapshot') else None

                def check(config, usage):
                    nonlocal usage_before
                    usage_before = self.reserve_dispatch(prompt, config, usage)

                self.cv.release()
                try:
                    stop, text = self.client.prompt_turn(prompt, timeout, self.cancelled,
                        permission_scope=self.turn_scope(turn_id), dispatch_check=check)
                    error = error_class = None
                except PromptBlocked as exc:
                    stop, text, error = exc.stop, '', str(exc)
                    error_class = classify_error(exc)
                except Exception as exc:
                    stop, text = 'error', ''.join(self.client.text_parts)
                    error = diagnostic(exc, 'adapter prompt failed')
                    error_class = classify_error(exc, stop)
                    if self.closing and self.cancelled.is_set():
                        stop = 'interrupted'
                finally:
                    self.cv.acquire()
                proof = 'transport_closed' if self.client.reader_closed else self.client.terminal_proof
                usage_after = self.client.usage_snapshot() if hasattr(self.client, 'usage_snapshot') else None
                usage = dict(before=usage_before, after=None, context_used_delta=None,
                             fresh_this_turn=False, measurement_status='not_reported_this_turn',
                             semantics='context_occupancy', input_tokens=None, output_tokens=None,
                             cache_read_tokens=None, cache_write_tokens=None, billed_cost=None,
                             note='no usage_update ever received from adapter')
                if usage_after:
                    # Fresh only if a new usage_update arrived this turn (seq moved).
                    # Absent update = unknown (null), never a fabricated zero delta.
                    fresh = usage_before is None or usage_after.get('seq') != usage_before.get('seq')
                    delta = None
                    if fresh and usage_before and isinstance(usage_before.get('used'), (int, float)) and isinstance(usage_after.get('used'), (int, float)):
                        delta = usage_after['used'] - usage_before['used']
                    usage = dict(before=usage_before, after=usage_after, context_used_delta=delta,
                                 fresh_this_turn=bool(fresh),
                                 measurement_status='reported_this_turn' if fresh else 'not_reported_this_turn',
                                 semantics='context_occupancy',
                                 input_tokens=None, output_tokens=None,
                                 cache_read_tokens=None, cache_write_tokens=None, billed_cost=None,
                                 note='ACP usage_update = context occupancy tokens; in/out/cache split not exposed by pi-acp adapter')
                terminal = self.finish(turn_id, stop, text, error, usage=usage, error_class=error_class,
                                       terminal_proof=proof)
                self.continuable_prompt = continuation_prompt(terminal)
                self.continuable_turn = turn_id if self.continuable_prompt else None
                self.current = self.turn_clock = None
                if stop == 'error' and not self.closing:
                    if error_class in ('timeout', 'socket_error') and proof in SAME_SESSION_PROOFS:
                        # A valid reply permits a new send, not dispatch of work queued before the failure.
                        self.skip_queue('skipped')
                        self.state.update(status='idle', last_error=error, error_class=error_class,
                                          recoverable_error=dict(message=error, error_class=error_class,
                                              terminal_proof=proof, turn_id=turn_id, ts=time.time()))
                        self.save()
                        continue
                    self.fail(error, turn_id=turn_id, error_class=error_class, terminal_proof=proof)
                    return
                if proof == 'transport_closed' and not self.closing:
                    self.fail('adapter transport closed', turn_id=turn_id, terminal_proof=proof)
                    return
                if self.state['status'] != 'error':
                    self.state['status'] = 'idle'
                self.save()

    def skip_queue(self, stop):
        if self.queue:
            self.continuable_turn = self.continuable_prompt = None
        while self.queue:
            self.finish(self.queue.popleft()[0], stop)

    def fail(self, error, turn_id=None, error_class=None, terminal_proof=None):
        # Condition uses an RLock: safe whether or not caller already holds cv.
        with self.cv:
            self._fail_locked(error, turn_id, error_class, terminal_proof)

    def _fail_locked(self, error, turn_id, error_class, terminal_proof):
        terminal = self.state.get('terminal_error')
        if not terminal:
            terminal = self.state['terminal_error'] = dict(message=error, error_class=error_class or classify_error(error),
                turn_id=turn_id if turn_id is not None else self.current, ts=time.time())
            if terminal_proof is not None:
                terminal['terminal_proof'] = terminal_proof
        self.state.update(status='error', last_error=terminal['message'],
                          error_class=terminal['error_class'])
        self.cv.notify_all()
        try:
            self.skip_queue('skipped')
        except Exception:
            pass  # Resume accounts for unfinished transcript rows.
        try:
            self.save()
        except Exception:
            pass  # If storage stays unavailable, status detects the released daemon lock.

    @contextmanager
    def persist_action(self):
        try:
            yield
        except Exception:
            self.fail('could not persist control action')
            raise ValueError('session stopped after a persistence failure') from None

    def audit(self, action, actor, **extra):
        # Intercept audit: who/when/session/action; never prompt text/secrets.
        self.record(dict(role='intercept', turn_id=self.current, action=action,
                         actor=str(actor or 'local-cli')[:80], ts=time.time(),
                         generation=self.state.get('generation'), **extra))

    def request_cancel(self):
        turn_id = self.current
        if turn_id is None:
            return dict(cancel_sent=False)
        # The adapter can still return max_tokens despite cancellation. Record
        # intent before notifying it, independently of whether the send succeeds.
        self.cancel_requested_turn = turn_id
        try:
            return dict(cancel_sent=self.client.cancel_current(scope=self.turn_scope(turn_id),
                                                               cancelled=self.cancelled))
        except (OSError, ValueError, RuntimeError) as exc:
            error = diagnostic(exc, 'could not send cancellation')
            error_class = classify_error(exc)
            self.state.update(cancel_send_error=error, cancel_send_error_class=error_class)
            return dict(cancel_sent=False, cancel_send_error=error, cancel_send_error_class=error_class,
                        error_class=error_class)

    def action(self, req):
        action = req.get('action')
        actor = req.get('actor') or 'local-cli'
        with self.cv:
            if action in ('ping', 'status'):
                out = self.snapshot(live=True)
                out['pending_permissions'] = (self.client.pending_permission_list()
                    if hasattr(self.client, 'pending_permission_list') else [])
                out['controllable'] = True
                out['steering_uncertain'] = self.steering_uncertain
                out['lane'] = self.lane_status()
                out['steer_semantics'] = 'queued-next-turn'
                out['intercept_capabilities'] = (self.client.intercept_capabilities()
                    if hasattr(self.client, 'intercept_capabilities') else
                    dict(supportsInterrupt=True, supportsActiveSteering=False,
                         supportsSteeringByInterruptRestart=True, supportsQueuedMessages=True))
                return status_view(out, out['lifecycle'])
            if action == 'permission':
                decision = req.get('decision')
                if decision not in ('approve', 'deny'):
                    raise ValueError('decision must be approve or deny')
                with self.persist_action():
                    self.audit('permission_' + decision + '_intent', actor,
                               request_id=str(req.get('request_id')))
                ok = (not self.closing and self.state['status'] == 'running'
                      and not self.cancelled.is_set() and self.current is not None
                      and hasattr(self.client, 'decide_permission')
                      and self.client.decide_permission(req.get('request_id'), decision, actor,
                          token=req.get('token'), scope=self.turn_scope(self.current)))
                with self.persist_action():
                    self.audit('permission_' + decision, actor,
                               request_id=str(req.get('request_id')), applied=bool(ok))
                if not ok:
                    raise ControlRejected('stale or invalid permission decision')
                return versioned(dict(status='permission_' + decision, request_id=str(req.get('request_id'))))
            if action == 'send':
                if (self.closing or self.state['status'] == 'error' or not self.worker.is_alive()
                        or self.client.reader_closed or getattr(self.client, 'prompt_frozen', False) is True):
                    raise ValueError('session is not accepting prompts')
                if self.steering_uncertain:
                    raise ControlRejected('native steering is unresolved; close the session before further prompts')
                lane = self.lane_status()
                expected_instance = req.get('lane_instance')
                if ((lane and not lane['verified']) or
                        (expected_instance is not None and (not lane or expected_instance != lane['instance']))):
                    raise ControlRejected('Pi lane verification failed or daemon instance changed', 'lane_blocked')
                prompt = req.get('prompt')
                validate_prompt(prompt)
                mode = req.get('mode') or 'queue'
                if mode not in ('queue', 'native', 'interrupt_restart'):
                    raise ValueError('mode must be queue, native, or interrupt_restart')
                parent = req.get('continuation_of')
                if parent is not None and (mode != 'queue' or self.current or self.queue or not parent
                        or parent != self.continuable_turn or prompt != self.continuable_prompt):
                    raise ControlRejected('continuation requires the immediately preceding resumable turn')
                if mode == 'native':
                    if (not self.current or self.cancelled.is_set() or self.steering_inflight
                            or ('target_turn_id' in req and req['target_turn_id'] != self.current)):
                        raise ControlRejected('native steering needs the same running turn with no interrupt or steer in flight')
                    # Bind to current turn: block next turn starting until resolved.
                    target_turn = self.current
                    self.steering_inflight = True
                    steer_error, steer_timed_out = None, False
                    self.cv.release()
                    try:
                        res = self.client.steer_native(prompt, NATIVE_STEER_TIMEOUT, scope=self.turn_scope(target_turn),
                            dispatch_check=lambda config, usage: self.reserve_dispatch(prompt, config, usage))
                    except PromptBlocked as exc:
                        res, steer_error = None, ControlRejected(str(exc), classify_error(exc))
                    except TimeoutError:
                        res, steer_timed_out = None, True
                        steer_error = ControlRejected('native steering timed out; close the session before further prompts', 'timeout')
                    finally:
                        self.cv.acquire()
                        self.steering_inflight = False
                        self.cv.notify_all()
                    if self.closing or self.state['status'] == 'error':
                        raise ControlRejected('session stopped before steering completed')
                    outcome = res.get('outcome') if isinstance(res, dict) else None
                    with self.persist_action():
                        self.audit('steer_native', actor, outcome=outcome, target_turn_id=target_turn,
                                   prompt_chars=len(prompt),
                                   prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest())
                        if steer_timed_out:
                            # A delayed request could still reach a later turn.
                            self.steering_uncertain = True
                            self.skip_queue('skipped')
                            self.save()
                    if steer_error:
                        raise steer_error
                    if outcome == 'promptRequired':
                        raise ControlRejected('adapter returned promptRequired; input not consumed, use queue')
                    if outcome != 'injected':
                        raise ControlRejected('adapter did not confirm native steering; inspect the turn before retrying')
                    return versioned(dict(status='steered_native', outcome=outcome))
                if mode == 'interrupt_restart' and self.current:
                    turn_id = uuid.uuid4().hex
                    timeout = positive(req.get('timeout') or self.state['timeout'])
                    with self.persist_action():
                        self.record(dict(role='user', turn_id=turn_id, text=prompt,
                                         generation=self.state.get('generation'), continuation_of=None))
                        self.audit('steer_interrupt_restart', actor, queued_turn_id=turn_id,
                                   prompt_chars=len(prompt),
                                   prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest())
                        self.queue.appendleft((turn_id, prompt, timeout))
                        self.save()
                    cancellation = self.request_cancel()
                    if 'cancel_send_error' in cancellation:
                        with self.persist_action():
                            self.save()
                    self.cv.notify()
                    return versioned(dict(status='interrupt_restart_queued', turn_id=turn_id,
                                          timeout=timeout, **cancellation))
                timeout = positive(req.get('timeout') or self.state['timeout'])
                turn_id = uuid.uuid4().hex
                with self.persist_action():
                    self.record(dict(role='user', turn_id=turn_id, text=prompt,
                                     generation=self.state.get('generation'), continuation_of=parent))
                    self.continuable_turn = self.continuable_prompt = None
                    self.audit('steer' if self.current else 'send', actor,
                               queued_turn_id=turn_id, prompt_chars=len(prompt),
                               prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest())
                    self.queue.append((turn_id, prompt, timeout))
                    self.save()
                self.cv.notify()
                return versioned(dict(status='queued', turn_id=turn_id, timeout=timeout))
            if action in ('cancel', 'close'):
                expected = req.get('lane_instance') if action == 'close' else None
                if expected is not None and expected != self.state.get('daemon_instance'):
                    raise ControlRejected('refusing to close a different daemon instance', 'lane_blocked')
                target = req.get('turn_id') if action == 'cancel' else None
                if target is not None and (not isinstance(target, str) or not target.strip() or target != self.current):
                    raise ControlRejected('cancel target is not the running turn')
                if action == 'close':
                    self.closing = True
                    self.cv.notify()
                skipped = len(self.queue) if target is None else 0
                with self.persist_action():
                    self.audit('interrupt' if action == 'cancel' else 'close', actor, skipped=skipped)
                    if target is None:
                        self.skip_queue('skipped')
                cancellation = self.request_cancel()
                with self.persist_action():
                    self.save()
                return versioned(dict(status='closing' if self.closing else self.state['status'],
                                      lifecycle=self.snapshot()['lifecycle'], skipped=skipped,
                                      turn_id=self.current, **cancellation))
            raise ValueError('unknown control action')

    def shutdown(self):
        try:
            self.action({'action': 'close'})
        finally:
            try:
                self.client.close()
            finally:
                self.worker.join(5)
        with self.cv:
            self.state['adapter_cleanup_confirmed'] = not self.worker.is_alive() and self.client.close_ok
            if not self.state['adapter_cleanup_confirmed']:
                self.state.update(cleanup_error='adapter cleanup incomplete', cleanup_error_class='adapter_error')
                terminal = self.state.get('terminal_error') or {}
                self.state.update(status='error', last_error=terminal.get('message') or 'adapter cleanup incomplete',
                                  error_class=terminal.get('error_class', 'adapter_error'))
            else:
                if self.current:
                    self.finish(self.current, 'interrupted', error='session interrupted')
                    self.current = self.turn_clock = None
                if self.state['status'] != 'error':
                    self.state['status'] = 'closed'
            self.save()


def daemon(name, resume, ready_fd):
    os.umask(0o077)
    path = session_dir(name)
    validate_session(path)
    opts = json.loads(os.environ.pop('_ACP_SESSION_OPTIONS'))
    with os.fdopen(ready_fd, 'w', encoding='utf-8') as ready, private_file(path / 'daemon.lock', 'a+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            dump_line(ready, versioned(dict(error='session already has a daemon')))
            return 1
        sock_path = control_socket_path(path)
        client = listener = session = None
        phase = 'could not read session state'
        ready_sent = False
        state = None
        try:
            if resume:
                state = read_state(path)
                if state.get('capabilities', {}).get('loadSession') is not True or not state.get('sessionId'):
                    state = None
                    raise ValueError('resume unsupported')
                prior_proof = (state.get('terminal_error') or {}).get('terminal_proof')
                if prior_proof in ('uncertain', 'transport_closed') and state.get('adapter_cleanup_confirmed') is not True:
                    state = None  # Preserve the prior checkpoint; do not start another adapter.
                    phase = 'prior adapter cleanup was not confirmed; cannot resume this session'
                    raise ValueError(phase)
            elif (path / 'state.json').exists():
                phase = 'session already exists; use resume or a different name'
                raise ValueError(phase)
            else:
                if (path / 'transcript.jsonl').exists() and (path / 'transcript.jsonl').stat().st_size:
                    # Orphan history: refuse without persisting a minted state.
                    phase = 'orphan transcript exists without session state; archive it or use a different name'
                    raise ValueError(phase)
                state = opts['state']
                state.update(created_ts=time.time(), turns_completed=0, sessionId=None, capabilities={},
                             generation=uuid.uuid4().hex, history_status='new')
            state.pop('daemon_capabilities', None)
            phase = 'could not open session files'
            transcript_existed = (path / 'transcript.jsonl').exists()
            with private_file(path / 'events.jsonl', 'a') as events, private_file(path / 'transcript.jsonl', 'a+') as transcript:
                if resume:
                    prior_turns = state.get('turns_completed') or 0
                    state.setdefault('generation', uuid.uuid4().hex)
                    updates, _report = reconcile_transcript(
                        transcript, generation=state['generation'],
                        prior_turns=prior_turns, transcript_existed=transcript_existed)
                    state.update(updates)
                    if updates.get('history_status') == 'inconsistent':
                        # Fail closed (review finding): never start adapter/accept
                        # sends over unreadable history; preserve bytes for repair.
                        state.update(status='error', last_error='history inconsistent; repair required before resume',
                                     error_class='adapter_error', lifecycle='error', updated_ts=time.time())
                        atomic_state(path, versioned(state))
                        raise ValueError('history inconsistent; repair required before resume')
                state.update(daemon_pid=os.getpid(), daemon_started_ts=time.time(), daemon_instance=uuid.uuid4().hex,
                             status='error', last_error='starting', terminal_error=None, error_class='none',
                             lifecycle='starting', _activity_clock=None, _turn_clock=None,
                             queue_length=0, current_turn_id=None, updated_ts=time.time())
                for key in ('cleanup_error', 'cleanup_error_class', 'adapter_cleanup_confirmed',
                            'cancel_send_error', 'cancel_send_error_class', 'recoverable_error'):
                    state.pop(key, None)
                state = versioned(state)
                atomic_state(path, state)
                phase = 'adapter startup failed'
                spec = load_registry()[state['agent']]
                timeout = state['timeout']
                client = ACPClient(state['agent'], spec, events, state['permission'], opts.get('env'),
                                   time.monotonic() + timeout, quiet=True,
                                   thought_level=state.get('thought_level_requested'),
                                   permission_scope=state.get('permission_scope') or 'all')
                try:
                    client.start()
                    phase = 'adapter initialize failed'
                    client.initialize(timeout)
                    phase = 'session/load or model setup failed' if resume else 'session/new or model setup failed'
                    if resume:
                        client.load_session(state['sessionId'], state['cwd'], state['model_requested'], timeout)
                    else:
                        client.new_session(state['cwd'], state['model_requested'], timeout)
                    client.deadline = None
                    state.update(capabilities=client.capabilities, steering_supported=getattr(client, 'steering_supported', False),
                                 sessionId=client.session_id, model_effective=client.session_model['effective'],
                                 model_verified=client.session_model['model_verified'],
                                 model_audit=client.session_model, agent_info=client.agent_info,
                                 session_options_supported=client.session_model.get('session_options_supported', False),
                                 pre_session_config=client.session_model.get('pre_session_config', {}),
                                 status='idle', lifecycle='idle', last_error=None, last_stopReason=state.get('last_stopReason'))
                    phase = 'could not open control socket'
                    sock_path.unlink(missing_ok=True)
                    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    listener.bind(str(sock_path))
                    os.chmod(sock_path, 0o600)
                    listener.listen()
                    listener.settimeout(0.5)
                    session = Session(path, client, state, transcript)
                    session.save()
                    session.worker.start()
                    dump_line(ready, status_view({**session.snapshot(live=True), 'lane': session.lane_status()}, 'ready'))
                    ready.close()
                    ready_sent = True
                    phase = 'session daemon failed'
                    serve(listener, session)
                finally:
                    primary = sys.exc_info()[1]
                    try:
                        if session and session.worker.ident is not None:
                            session.shutdown()
                        elif client:
                            client.close()
                    except Exception as cleanup:
                        state.update(cleanup_error=diagnostic(cleanup, 'adapter cleanup failed'),
                                     cleanup_error_class=classify_error(cleanup))
                        if primary is None:
                            raise
        except (Exception, KeyboardInterrupt) as exc:
            error_class = classify_error(exc, 'error')
            error = phase
            if phase.startswith(('adapter ', 'session/load', 'session/new')):
                detail = diagnostic(exc, '')
                if detail:
                    error = f'{phase}: {detail}'
            if state is not None:
                if not ready_sent or state['status'] != 'error':
                    state.update(status='error', lifecycle='error', last_error=error, error_class=error_class,
                                 _activity_clock=getattr(client, 'last_activity', None), updated_ts=time.time())
                try:
                    atomic_state(path, versioned(session.snapshot() if session else state))
                except OSError:
                    pass  # Still report startup failure and release the daemon lock.
            if not ready_sent and not ready.closed:
                cleanup = {key: state[key] for key in ('cleanup_error', 'cleanup_error_class') if state and key in state}
                dump_line(ready, versioned(dict(error=error, error_class=error_class, **cleanup)))
            return 1
        finally:
            if listener:
                listener.close()
                sock_path.unlink(missing_ok=True)
    return 0


class ControlRejected(ValueError):
    """A diagnostic and optional classification safe to return to the CLI."""
    def __init__(self, message, error_class=None, **details):
        super().__init__(redact_diagnostic(message))
        self.error_class = error_class or 'adapter_error'
        self.details = details


def reply(conn, result):
    try:
        conn.sendall((json.dumps(versioned(result)) + '\n').encode())
    except OSError:
        pass  # client disconnected; an accepted prompt still runs


def execute_control(session, req):
    try:
        result = session.action(req) if isinstance(req, dict) else {'error': 'invalid request'}
    except ControlRejected as exc:
        result = dict(error=str(exc), error_class=exc.error_class)
    except (AdapterRPCError, TimeoutError) as exc:
        result = dict(error=diagnostic(exc, 'adapter request failed'), error_class=classify_error(exc))
    except (ValueError, OSError, TypeError, RuntimeError):
        result = {'error': 'invalid or unavailable control request'}
    return versioned(result)


def serve(listener, session):
    def steer(conn, req):
        with conn:
            reply(conn, execute_control(session, req))

    native_worker = None
    while not session.closing and session.state['status'] != 'error':
        if not session.worker.is_alive():
            with session.cv:
                if not session.closing and session.state['status'] != 'error':
                    session.fail('session worker exited unexpectedly')
            return
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        with conn:
            conn.settimeout(5)
            try:
                with conn.makefile('rb') as stream:
                    line = stream.readline(MAX_LINE + 1)
                if len(line) > MAX_LINE:
                    raise ValueError('control message too large')
                req = json.loads(line)
            except (ValueError, OSError):
                reply(conn, {'error': 'invalid or unavailable control request'})
                continue
            if isinstance(req, dict) and req.get('action') == 'send' and req.get('mode') == 'native':
                # Only one blocking steer; keep status, permission and cancel responsive.
                if native_worker is not None and native_worker.is_alive():
                    reply(conn, {'error': 'native steering already in flight'})
                    continue
                with session.cv:
                    req['target_turn_id'] = session.current
                owned = conn.dup()
                native_worker = threading.Thread(target=steer, args=(owned, req), daemon=True)
                try:
                    native_worker.start()
                except BaseException:
                    owned.close()
                    raise
            else:
                reply(conn, execute_control(session, req))


def launch(path, opts, timeout, resume=False):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    validate_private_dir(path.parent)
    path.mkdir(mode=0o700, exist_ok=True)
    validate_session(path)
    # Use the dedicated readiness pipe for the startup result, never argv or logs for env overrides.
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, 'r', encoding='utf-8') as ready:
        try:
            cmd = [sys.executable, str(Path(__file__).resolve()), '_daemon', path.name, str(write_fd)]
            if resume:
                cmd.append('--resume')
            with private_file(path / 'daemon.log', 'a') as log:
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                        start_new_session=True, pass_fds=(write_fd,),
                                        env=dict(os.environ, _ACP_SESSION_OPTIONS=json.dumps(opts)))
        finally:
            os.close(write_fd)
        try:
            if not select.select([ready], [], [], timeout + 8)[0]:
                raise TimeoutError('session startup timed out')
            line = ready.readline()
            if not line:
                raise ValueError('daemon exited before reporting readiness')
            result = json.loads(line)
        except (Exception, KeyboardInterrupt):
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=6)
            raise
        if 'error' in result:
            proc.wait(timeout=6)
            cleanup = {key: result[key] for key in ('cleanup_error', 'cleanup_error_class') if key in result}
            raise ControlRejected(result['error'], result.get('error_class'), **cleanup)
        return versioned(result)


def control(path, **req):
    validate_session(path)
    sock_path = control_socket_path(path)
    validate_private(sock_path, stat.S_ISSOCK, 0o600)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(NATIVE_STEER_TIMEOUT + 8 if req.get('mode') == 'native' else 8)
        conn.connect(str(sock_path))
        conn.sendall((json.dumps(req) + '\n').encode())
        with conn.makefile('rb') as stream:
            result = json.loads(stream.readline())
    if 'error' in result:
        raise ControlRejected(result['error'], result.get('error_class'))
    if req.get('action') in ('status', 'ping') and 'lifecycle' not in result:
        return status_view(result, activity_live=False)  # A legacy daemon has no live clock.
    return versioned(result)


def wait_turn(path, turn_id, timeout=900):
    validate_session(path)
    deadline = time.monotonic() + timeout
    known = False
    with (path / 'transcript.jsonl').open(encoding='utf-8') as stream:
        while True:
            state = status(path)
            while True:
                offset = stream.tell()
                line = stream.readline()
                if not line.endswith('\n'):
                    stream.seek(offset)
                    break
                row = json.loads(line)
                if row['turn_id'] == turn_id:
                    if row['role'] == 'assistant':
                        row.setdefault('outcome', turn_outcome(row.get('stopReason'))['outcome'])
                        row.setdefault('completed_successfully',
                                       turn_outcome(row.get('stopReason'))['completed_successfully'])
                        return versioned(row)
                    known = True
                if time.monotonic() >= deadline:
                    raise TimeoutError('timed out waiting for turn result')
            if not known:
                raise ValueError('unknown turn ID')
            if state['status'] in ('error', 'closed'):
                raise ValueError('session stopped before recording a result for this turn')
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('timed out waiting for turn result')
            time.sleep(min(0.1, remaining))


def wait_result(path, turn_id, timeout):
    try:
        return wait_turn(path, turn_id, timeout)
    except TimeoutError as exc:
        return versioned(dict(status='wait_timeout', turn_id=turn_id, error=str(exc), error_class='timeout'))


def tail_lines(path, count, chunk=65536, max_bytes=None):
    """Last `count` complete (newline-terminated) lines, bounded reverse reads.

    With `max_bytes`, memory stays O(max_bytes + chunk) however large a
    single row is: reading stops at the first (from the end) row that
    would exceed the budget, keeping only complete recent rows that fit.
    Returns (lines, truncated) when max_bytes is set, else lines.
    """
    lines, buf, kept = [], b'', 0
    truncated = False
    with path.open('rb') as stream:
        stream.seek(0, os.SEEK_END)
        pos = stream.tell()
        ends_nl = True
        if pos:
            stream.seek(pos - 1)
            ends_nl = stream.read(1) == b'\n'
        partial_pending = not ends_nl
        while pos > 0 and len(lines) <= count:
            step = min(chunk, pos)
            pos -= step
            stream.seek(pos)
            buf = stream.read(step) + buf
            parts = buf.split(b'\n')
            buf = parts[0]
            fresh = [p + b'\n' for p in parts[1:] if p]
            if partial_pending and fresh:
                fresh = fresh[:-1]  # unterminated final fragment, not a row
                partial_pending = False
            if max_bytes is None:
                lines = fresh + lines
                continue
            # Admit fresh rows newest-first until count/byte budget fills;
            # stop (truncated) rather than skipping an oversized row.
            admitted = []
            for row in reversed(fresh):
                if len(lines) + len(admitted) >= count:
                    break
                if kept + len(row) > max_bytes:
                    truncated = True
                    break
                admitted.append(row)
                kept += len(row)
            lines = list(reversed(admitted)) + lines
            if truncated or len(lines) >= count:
                break
            if len(buf) > max_bytes:
                # The next complete row starts with this fragment, so it
                # alone exceeds the budget; do not keep reading it in.
                truncated = True
                break
        if pos == 0 and buf.strip() and not truncated and len(lines) < count:
            row = buf + b'\n'
            if max_bytes is not None and kept + len(row) > max_bytes:
                truncated = True
            else:
                lines = [row] + lines
    if partial_pending and lines:
        lines = lines[:-1]  # unterminated final fragment is not complete
    decoded = [l.decode('utf-8', 'replace') for l in lines[-count:]]
    return (decoded, truncated) if max_bytes is not None else decoded

def start_options(a):
    agents = load_registry()
    if a.agent not in agents:
        raise ValueError('unknown agent')
    cwd = Path(a.cwd).resolve(strict=True)
    if not cwd.is_dir():
        raise ValueError('cwd must be a directory')
    env = {}
    for item in a.env:
        key, sep, val = item.partition('=')
        if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', key):
            raise ValueError('--env requires KEY=VAL')
        env[key] = val
    model = a.model if a.model is not None else agents[a.agent].get('default_model')
    role = getattr(a, 'role', None)
    thought = getattr(a, 'thought_level', None)
    if role is not None and (a.agent != 'pi' or PI_ROLES.get(role) != (model, thought)):
        raise ControlRejected('Pi role requires its exact model and thought level', 'lane_blocked')
    scope = getattr(a, 'permission_scope', 'all')
    if not valid_lane_permission(role, a.permission, scope):
        message = ('Astra review sessions cannot use permission allow' if a.permission == 'allow'
                   else 'Astra review sessions cannot auto-approve read-only tools')
        raise ControlRejected(message, 'lane_blocked')
    return dict(env=env, state=dict(name=a.name, agent=a.agent, cwd=str(cwd), role=role,
                                   model_requested=None if model == 'none' else model,
                                   model_effective=None, permission=a.permission, timeout=a.timeout,
                                   permission_scope=scope,
                                   thought_level_requested=thought))


def read_permission_token(stream=None):
    """Read one single-use permission token from stdin, bounded.

    Keeps the token out of argv (visible in ps / /proc/*/cmdline to
    other users on a shared host, and in shell history). Exactly one
    non-empty line, no whitespace; anything else fails closed without
    echoing the input.
    """
    stream = sys.stdin if stream is None else stream
    if getattr(stream, 'isatty', None) is not None and stream.isatty():
        raise ValueError('permission token from stdin must be piped, not typed')
    text = stream.read(1027)
    if text.endswith('\r\n'):
        text = text[:-2]
    elif text.endswith(('\n', '\r')):
        text = text[:-1]
    if len(text) > 1024:
        raise ValueError('permission token from stdin is too long')
    if not text or any(ch.isspace() for ch in text):
        raise ValueError('permission token from stdin must be one non-empty line')
    return text


def main():
    # Internal entry point is intentionally omitted from public argparse help.
    if sys.argv[1:2] == ['_daemon']:
        def interrupt(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, interrupt)
        return daemon(sys.argv[2], sys.argv[4:] == ['--resume'], int(sys.argv[3]))
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)
    start = sub.add_parser('start')
    start.add_argument('agent')
    start.add_argument('--name', required=True)
    start.add_argument('--cwd', required=True)
    start.add_argument('--model')
    start.add_argument('--permission', choices=('deny', 'allow', 'ask'), default='deny',
                       help='ask = surface pending tool permissions to monitor for approve/deny (timeout denies)')
    start.add_argument('--thought-level', help='ACP thought_level config value, e.g. high')
    start.add_argument('--permission-scope', choices=('all', 'mutating'), default='all',
                       help='with ask: mutating auto-approves read-only tool kinds, asks only for mutating/unknown')
    start.add_argument('--role', choices=PI_ROLES, help='require a verified Pi subagent lane')
    start.add_argument('--env', action='append', default=[])
    start.add_argument('--timeout', type=positive, default=900)
    send = sub.add_parser('send', aliases=['steer'])
    send.add_argument('name')
    source = send.add_mutually_exclusive_group(required=True)
    source.add_argument('--prompt')
    source.add_argument('--file', type=Path)
    send.add_argument('--wait', action='store_true')
    send.add_argument('--mode', choices=('queue', 'native', 'interrupt_restart'), default='queue',
                      help='queue=next turn (default, never interrupts); native=_session/steering if advertised; interrupt_restart=cancel current then run this first')
    send.add_argument('--timeout', type=positive,
                      help='prompt timeout; omitted inherits the session timeout; '
                           '--wait waits effective timeout + 120s cancel grace')
    send.add_argument('--lane-instance', help=argparse.SUPPRESS)
    send.add_argument('--continuation-of', help=argparse.SUPPRESS)
    for cmd in ('status', 'events', 'cancel', 'close', 'resume', 'wait'):
        child = sub.add_parser(cmd, aliases=['interrupt'] if cmd == 'cancel' else [])
        child.add_argument('name')
        if cmd == 'events':
            child.add_argument('--tail', type=positive)
            child.add_argument('--max-bytes', type=positive,
                               help='byte budget for the tail; truncation is reported on stderr as JSON')
        if cmd == 'cancel':
            child.add_argument('--turn', help='cancel only this active turn, leaving queued prompts alone')
        if cmd == 'close':
            child.add_argument('--lane-instance', help=argparse.SUPPRESS)
        if cmd == 'wait':
            child.add_argument('--turn', required=True)
            child.add_argument('--timeout', type=positive, default=900, help='wait limit in seconds')
    perm = sub.add_parser('permission')
    perm.add_argument('name')
    perm.add_argument('--request-id', required=True)
    token_src = perm.add_mutually_exclusive_group(required=True)
    token_src.add_argument('--token', help='single-use decision token from live status (argv: visible in ps/history; prefer --token-stdin)')
    token_src.add_argument('--token-stdin', action='store_true',
                           help='read the single-use token from stdin (one line), keeping it out of argv')
    perm.add_argument('--decision', choices=('approve', 'deny'), required=True)
    perm.add_argument('--actor', default='local-cli')
    for parser_ in (send,):
        parser_.add_argument('--actor', default='local-cli')
    sub.add_parser('list')
    a = parser.parse_args()
    try:
        return dispatch(a)
    except (ValueError, OSError) as exc:
        result = dict(error=str(exc), error_class=classify_error(exc), **getattr(exc, 'details', {}))
        print(json.dumps(versioned(result)), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def close_session(path, expected_instance):
    done = ('closed', 'stale')

    def snapshot():
        state = status(path)
        if expected_instance is not None and state.get('daemon_instance') != expected_instance:
            raise ControlRejected('refusing to close a different daemon instance', 'lane_blocked')
        return state

    result = snapshot()
    if result['lifecycle'] in done:
        return result
    endpoint = control_socket_path(path)
    if result['lifecycle'] not in ('closing', 'error'):
        try:
            control(path, action='close', lane_instance=expected_instance)
        except (ValueError, OSError):
            result = snapshot()
            if result['lifecycle'] not in (*done, 'closing', 'error'):
                raise
    until = time.monotonic() + 12
    while result['lifecycle'] != 'stale' and endpoint.exists():
        if time.monotonic() >= until:
            return dict(result, cleanup_error='session cleanup was not confirmed', cleanup_error_class='timeout')
        time.sleep(0.05)
        result = snapshot()
    result = snapshot()
    if result['lifecycle'] not in done and not result.get('adapter_cleanup_confirmed'):
        result.setdefault('cleanup_error', 'session cleanup was not confirmed')
        result.setdefault('cleanup_error_class', 'adapter_error')
    return result


def dispatch(a):
    if a.cmd == 'list':
        root = session_dir()
        try:
            validate_private_dir(root)
        except FileNotFoundError:
            result = []
        else:
            result = [status(p) for p in sorted(root.iterdir())
                      if not p.is_symlink() and (p / 'state.json').is_file()]
    else:
        path = session_dir(a.name)
        if a.cmd == 'start':
            result = launch(path, start_options(a), a.timeout)
        elif a.cmd == 'status':
            result = status(path)
            if result['lifecycle'] in ('idle', 'busy', 'ready'):
                try:
                    result = control(path, action='status')
                except (ValueError, OSError):
                    result = status(path)  # The daemon may have stopped after the first lock check.
        elif a.cmd == 'resume':
            saved = status(path)
            if saved.get('capabilities', {}).get('loadSession') is not True or not saved.get('sessionId'):
                raise ValueError('resume unsupported: adapter must advertise loadSession and have a saved sessionId')
            if not Path(saved['cwd']).is_dir():
                raise ValueError('saved cwd is not a directory')
            result = launch(path, {}, saved['timeout'], resume=True)
        elif a.cmd == 'events':
            validate_session(path)
            if a.tail is None and a.max_bytes is None:
                with (path / 'events.jsonl').open(encoding='utf-8') as stream:
                    sys.stdout.writelines(stream)
            elif a.max_bytes is None:
                sys.stdout.writelines(tail_lines(path / 'events.jsonl', a.tail))
            else:
                rows, truncated = tail_lines(path / 'events.jsonl', a.tail or 1000,
                                             max_bytes=a.max_bytes)
                sys.stdout.writelines(rows)
                if truncated:
                    print(json.dumps(dict(truncated=True, max_bytes=a.max_bytes)),
                          file=sys.stderr)
            return 0
        elif a.cmd in ('send', 'steer'):
            if a.mode == 'native' and a.wait:
                raise ValueError('--mode native has no turn to wait for; drop --wait')
            prompt = a.file.read_text(encoding='utf-8') if a.file else a.prompt
            validate_prompt(prompt)
            parent = getattr(a, 'continuation_of', None)
            continuation = {} if parent is None else {'continuation_of': parent}
            result = control(path, action='send', prompt=prompt, timeout=a.timeout, actor=a.actor, mode=a.mode,
                             lane_instance=a.lane_instance, **continuation)
            if a.wait:
                cancellation = {key: result[key] for key in ('cancel_sent', 'cancel_send_error', 'cancel_send_error_class')
                                if key in result}
                result = {**wait_result(path, result['turn_id'],
                                        send_wait_limit(a.timeout, result)), **cancellation}
            if a.cmd == 'steer':
                result.setdefault('note', 'queued-next-turn; not injected into the current turn' if a.mode == 'queue' else a.mode)
        elif a.cmd == 'wait':
            result = wait_result(path, a.turn, a.timeout)
        elif a.cmd == 'close':
            result = close_session(path, a.lane_instance)
            if result['lifecycle'] != 'stale' and result.get('cleanup_error'):
                print(json.dumps(result))
                return 1
        elif a.cmd == 'permission':
            token = read_permission_token() if getattr(a, 'token_stdin', False) else a.token
            result = control(path, action='permission', request_id=a.request_id,
                             decision=a.decision, actor=a.actor, token=token)
        else:
            result = control(path, action='cancel' if a.cmd == 'interrupt' else a.cmd,
                             actor=getattr(a, 'actor', 'local-cli'), turn_id=getattr(a, 'turn', None))
    if isinstance(result, dict) and result.get('status') == 'wait_timeout':
        print(json.dumps(result), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return int(isinstance(result, dict) and bool(result.get('error') or
               (a.cmd in ('cancel', 'interrupt') and result.get('cancel_send_error'))))


if __name__ == '__main__':
    raise SystemExit(main())
