#!/usr/bin/env python3
"""Run one ACP turn over NDJSON; stdout is answer, stderr is summary."""
import argparse
import json
import os
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

from lane_policy import (MAX_TOKENS, agreed_thought, config_thought, discover_thought_ids,
                         is_thought_option, valid_thought_option_id)

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTRY = os.path.join(HERE, 'agents.json')
# Optional credential-provider scripts may be declared per agent in
# agents.json (surrogate_env / surrogate_envs + surrogate_script). The
# script prints the credential on stdout; it is passed only through the
# child process environment and never logged or persisted by this layer.

_REDACTED = '[redacted]'
_SECRET_KEY = re.compile(r'(secret|password|passwd|authorization|cookie|api[_-]?key|access[_-]?token|refresh[_-]?token|bearer|credential)|^token$', re.I)
_HEADER_NAME = r'(?:(?:proxy[-_])?authorization|(?:set[-_])?cookie|(?:x[-_])?api[-_]?key)'
_HEADER_CONTAINER = r'(?:(?:raw|request|response|http|proxy)[-_ ]?)?headers'
_HEADER_FIELD = rf'(?:{_HEADER_NAME}|{_HEADER_CONTAINER})'
_HEADER_RECORD_KEY = r'(?:name|key|header[-_]?name)'
_HEADER_KEY = re.compile(_HEADER_NAME, re.I)
_HEADER_FIELDS = re.compile(_HEADER_FIELD, re.I)
_RECORD_KEY = re.compile(_HEADER_RECORD_KEY, re.I)
# Header containers may mix formats or carry unknown credential-bearing custom headers.
# Drop the whole container. Also recognize stand-alone fields, pairs, and name/value records.
_SECRET_HEADER = re.compile(rf'''(?ix)
    (?: (?P<pair_open>[\[(])\s*(?P<pair_quote>\\*["'])\s*{_HEADER_NAME}\s*(?P=pair_quote)\s*,\s*
      | (?P<key_quote>\\*["'])\s*{_HEADER_FIELD}\s*(?P=key_quote)\s*[:=]\s*
      | \b{_HEADER_FIELD}[ \t]*[:=][ \t]* )
''')
_SECRET_RECORD = re.compile(rf'''(?ix)
    (?P<key_quote>\\*["']|\b){_HEADER_RECORD_KEY}(?P=key_quote)\s*:\s*
    (?P<name_quote>\\*["']|\b)\s*{_HEADER_NAME}\s*(?P=name_quote)(?=\s*[,}}]|\s*$)
''')
_ARRAY_HEADER = re.compile(rf'''(?ix)
    [,\[]\s*(?P<quote>\\*["'])\s*{_HEADER_NAME}\s*(?P=quote)\s*(?=[,\])]|$)
''')
_QUOTE = re.compile(r'''(\\*)(["'])''')
_STRUCTURAL = re.compile(r'''\\+["'`]?|["'`\[\]{}()]''')
_CLOSE_DELIMITER = {'[': ']', '{': '}', '(': ')'}
_END_OF_LINE = re.compile(r'[^\r\n]*')
_VALUE_SPACE = re.compile(r'\s*')
_CONTAINER_SUFFIX = re.compile(r'[ \t]*(?:[,}\])\r\n]|$)')
_JSON_SCALAR = re.compile(r'(?:null|true|false|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?=\s*[,}\]]|\s*$)')


def _header_value_end(text, start, quote_slashes, pair_open):
    """Skip the entire value, respecting nesting and escaped quotes. Fail closed if truncated."""
    delimiters = [_CLOSE_DELIMITER[pair_open]] if pair_open else []
    quote = None
    for match in _STRUCTURAL.finditer(text, start):
        token = match[0]
        if token[-1] in ('"', "'", '`') and len(token) == quote_slashes + 1:
            if quote is None:
                quote = token[-1]
            elif quote == token[-1]:
                quote = None
                if not delimiters:
                    return match.end()
        elif quote is None:
            if token in _CLOSE_DELIMITER:
                delimiters.append(_CLOSE_DELIMITER[token])
            elif delimiters and token == delimiters[-1]:
                delimiters.pop()
                if not delimiters:
                    return match.start() if pair_open else match.end()
    return len(text)


# Tuples can hold raw headers too. Don't treat ordinary parentheses in
# prose as a structured prefix, but allow a tuple split after the opener.
_TUPLE_PREFIX = re.compile(r'''\s*(?:\\*["']|[\[({]|$)''')


def _has_open_header_structure(text):
    """An unfinished object or array can contain a value before its header name."""
    delimiters, quote = [], None
    for token in _STRUCTURAL.finditer(text):
        part = token[0]
        if quote is not None:
            if part == quote:
                quote = None
        elif part in _CLOSE_DELIMITER:
            if part != '(' or delimiters or _TUPLE_PREFIX.match(text, token.end()):
                delimiters.append(_CLOSE_DELIMITER[part])
        elif delimiters:
            if part[-1] in ('"', "'", '`'):
                quote = part  # preserve the escape depth of JSON embedded in diagnostics
            elif part == delimiters[-1]:
                delimiters.pop()
    return bool(delimiters)


def _redact_header_records(text):
    parts, pos = [], 0
    while record := _SECRET_RECORD.search(text, pos):
        quote = record['key_quote'] or record['name_quote'] or '"'
        slashes = len(quote) - 1
        stack, string = [], None
        for token in _STRUCTURAL.finditer(text, pos, record.start()):
            ch = token[0][-1]
            if ch in ('"', "'", '`') and len(token[0]) == slashes + 1:
                string = ch if string is None else None if string == ch else string
            elif string is None:
                if token[0] in _CLOSE_DELIMITER:
                    stack.append((token[0], token.start()))
                elif stack and token[0] == _CLOSE_DELIMITER[stack[-1][0]]:
                    stack.pop()
        if not stack or stack[-1][0] != '{' or string is not None:
            # Can't bound the record: don't echo a possibly earlier value.
            return _REDACTED
        start = stack[-1][1]
        end = _header_value_end(text, start, slashes, None)
        parts.extend((text[pos:start], f'{quote}{_REDACTED}{quote}'))
        pos = end
    parts.append(text[pos:])
    return ''.join(parts)


def _redact_headers(text):
    text = _redact_header_records(text)
    parts, pos = [], 0
    while match := _SECRET_HEADER.search(text, pos):
        start = match.end()
        pair = match['pair_quote']
        key_quote = match['key_quote']
        quoted_value = _QUOTE.match(text, start) if key_quote else None
        quote = quoted_value[0] if quoted_value else key_quote or pair or '"'
        if not key_quote and not pair:
            # Node's util.inspect uses bare keys for containers, which may start on the next line.
            container_start = _VALUE_SPACE.match(text, start).end()
            if text[container_start:container_start + 1] in _CLOSE_DELIMITER:
                start = container_start
        if pair:
            end = _header_value_end(text, start, len(quote) - 1, match['pair_open'])
            # The contents may be an alternating raw header list, not one pair.
            parts.extend((text[pos:match.start()], f'{quote}{_REDACTED}{quote}'))
            pos = end + (end < len(text))
            continue
        if quoted_value or text[start:start + 1] in _CLOSE_DELIMITER:
            end = _header_value_end(text, start, len(quote) - 1, None)
            if not key_quote and end < len(text) and not _CONTAINER_SUFFIX.match(text, end):
                end = _END_OF_LINE.match(text, end).end()  # also scrub trailing plain header data
            replacement = f'{quote}{_REDACTED}{quote}' if key_quote else _REDACTED
        elif key_quote:
            scalar = _JSON_SCALAR.match(text, start)
            if not scalar:
                return _REDACTED  # malformed structured value; its end is unknown
            end = scalar.end()
            replacement = f'{quote}[redacted]{quote}'
        else:
            # Plain headers can contain arbitrary auth schemes and multiple cookies.
            end = _END_OF_LINE.match(text, start).end()
            replacement = '[redacted]'
        parts.extend((text[pos:start], replacement))
        pos = end
    parts.append(text[pos:])
    output = ''.join(parts)
    # A remaining array member may be an alternating raw header list without a field name.
    return _REDACTED if _ARRAY_HEADER.search(output) else output


_SCALAR_SECRET_ASSIGNMENT = r'''(?:(?:authorization|(?:set[-_]?)?cookie)(?=[ \t]*=)|api[-_ ]?keys?|
    (?:(?:access|refresh|auth|session|id)[-_ ]?tokens?|token)|passwords?|passwd|secrets?|credentials?)
    (?:\s+(?:provided|is))?["']?\s*[:=]'''
_SECRET_VALUE = re.compile(rf'''(?ix)
    (?P<label>\b(?:[\w.-]+[_-])?{_SCALAR_SECRET_ASSIGNMENT}\s*|\bbearer\s+)
    (?:\[redacted\]|(?:bearer|basic)\s+[^\s,;"']+|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;&]+)
''')


def _redact_scalar(match):
    label = match['label']
    if _SECRET_HEADER.fullmatch(label):
        return match[0]  # let the header scrubber consume the entire value, not just one token
    value = match[0][len(label):]
    quote = value[0] if value.startswith(('"', "'")) and value.endswith(value[0]) else ''
    return f'{label}{quote}{_REDACTED}{quote}'


# Unlabeled credential shapes that appear verbatim in adapter errors
# (connection failures echo DSNs; auth failures echo JWTs / key material).
# Labeled scrubbing above cannot see these, so match the shape itself.
_PEM_BEGIN = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
_PEM_END = re.compile(r'-----END [A-Z0-9 ]*PRIVATE KEY-----')
_PEM_PRIVATE_KEY = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', re.S)
# Orphan END (key material whose BEGIN fell in an earlier frame/chunk):
# everything up to the END marker is presumed key material.
_PEM_ORPHAN_END = re.compile(r'.*-----END [A-Z0-9 ]*PRIVATE KEY-----', re.S)
# Authority only: stop at ?/# so a port+query is never eaten as a password.
# Empty user is valid (redis password-only DSN); apostrophes occur in
# usernames and passwords.
_URL_USERINFO = re.compile(r'(://[^/:@\s"?#]*):[^/@\s"?#]+(@)')
_PEM_COMPLETE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----', re.S)
# A delta can end mid-delimiter; hold that bounded suffix for the next delta.
_PEM_PARTIAL_BEGIN = re.compile(
    r'(?<!-)(?:-{1,5}|-----B(?:E(?:G(?:I(?:N(?: [A-Z0-9 ]{0,24})?)?)?)?)?'
    r'|-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-{0,4})\Z')
_PEM_PARTIAL_END = re.compile(
    r'(?<!-)(?:-{1,5}|-----E(?:N(?:D(?: [A-Z0-9 ]{0,24})?)?)?'
    r'|-----END [A-Z0-9 ]{0,24}PRIVATE KEY-{0,4})\Z')
# Over-limit label still streaming in: too long to hold as carry, so
# suppress conservatively instead of retaining or emitting uncertain text.
_PEM_OVERLIMIT_BEGIN = re.compile(r'-----BEGIN [A-Z0-9 ]{25,}\Z')
_PEM_OVERLIMIT_END = re.compile(r'-----END [A-Z0-9 ]{25,}\Z')
# Segment floors stay low: valid signed JWTs can carry tiny claim sets
# (payload "{}" is "e30"), so only exclude dotted noise like "eyJ1.2.3".
# Header prefixes cover '{"', '{ "' and '{\n"' JSON spellings.
_JWT = re.compile(r'\b(?:eyJ|eyAi|ewoi|ewog)[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}(?![A-Za-z0-9_-])')
_CREDENTIAL_ASSIGNMENT = rf'''(?:(?:\b|(?<=_)){_SCALAR_SECRET_ASSIGNMENT}|\b{_HEADER_FIELD}["']?\s*[:=])'''
_CREDENTIAL_TAIL = re.compile(rf'''(?ix)
    (?: {_CREDENTIAL_ASSIGNMENT}
      | \b(?:authorization|api[-_ ]?key|cookie|token|password|secret|credential)
    )\s*(?:(?:bearer|basic)\s*)?\Z
''')
_CREDENTIAL_START = re.compile(rf'(?ix){_CREDENTIAL_ASSIGNMENT}|\bbearer[ \t]+')
# Use the same structured header markers as the one-shot scrubber. A
# truncated pair/record or escaped field can still introduce a value.
_CREDENTIAL_PREFIXES = (_CREDENTIAL_START, _SECRET_HEADER, _SECRET_RECORD, _ARRAY_HEADER)
_CREDENTIAL_CARRY = 128


def _may_start_credential(text):
    # Scan the full delta: the label can be far from the end of a long
    # first fragment. A newline is not a reliable end for structured values.
    return (any(pattern.search(text) for pattern in _CREDENTIAL_PREFIXES)
            or _CREDENTIAL_TAIL.search(text[-2 * _CREDENTIAL_CARRY:]) is not None)


def _credential_prefix_at_boundary(joined, start):
    # A label may begin at a preserved delta boundary in the bounded carry.
    end = start + 2 * _CREDENTIAL_CARRY
    candidate = joined[start:end]
    return (any(pattern.match(candidate) for pattern in _CREDENTIAL_PREFIXES)
            or (end >= len(joined) and _CREDENTIAL_TAIL.fullmatch(candidate) is not None))


def _redact_non_pem(text):
    text = _SECRET_VALUE.sub(_redact_scalar, _redact_headers(text))
    text = _URL_USERINFO.sub(rf'\1:{_REDACTED}\2', text)
    return _JWT.sub(_REDACTED, text)


def redact_diagnostic(text):
    """Scrub labeled credentials in untrusted errors before storing, printing or truncating."""
    text = _PEM_PRIVATE_KEY.sub(_REDACTED, text)
    if _PEM_END.search(text):
        text = _PEM_ORPHAN_END.sub(_REDACTED, text)
    return _redact_non_pem(text)


def redact_secrets(obj):
    """Best-practice: adapter params are untrusted; never persist secret-like values in events."""
    if isinstance(obj, dict):
        if any(_RECORD_KEY.fullmatch(str(k).strip()) and isinstance(v, str) and _HEADER_KEY.fullmatch(v.strip())
               for k, v in obj.items()):
            return _REDACTED
        return {k: (_REDACTED if _HEADER_FIELDS.fullmatch(str(k).strip()) or _SECRET_KEY.search(str(k))
                    else redact_secrets(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        if len(obj) >= 2 and any(isinstance(v, str) and _HEADER_KEY.fullmatch(v.strip()) for v in obj):
            return _REDACTED  # raw headers or a name/value pair; don't assume consistent arity
        return [redact_secrets(v) for v in obj]
    return redact_diagnostic(obj) if isinstance(obj, str) else obj

# ACP tool kinds that can mutate state or run code. Unknown/other kinds are
# treated as mutating (fail-closed) for permission-scope classification.
MUTATING_TOOL_KINDS = frozenset(('edit', 'delete', 'move', 'execute', 'other'))
READONLY_TOOL_KINDS = frozenset(('read', 'search', 'fetch', 'think'))
COALESCE_MAX_CHUNKS = 32
COALESCE_MAX_BYTES = 8192
REDACTION_MAX_FRAMES = 64  # never emit unredacted prefixes of over-budget runs
REDACTION_MAX_BYTES = REDACTION_MAX_FRAMES * COALESCE_MAX_BYTES
SETUP_MAX_CONFIG_UPDATES = 128
SAME_SESSION_PROOFS = ('prompt_response', 'cancel_ack')
PROMPT_STOPS = ('end_turn', 'max_tokens', 'max_turn_requests', 'refusal', 'cancelled')
TURN_UPDATES = frozenset(('agent_message_chunk', 'agent_thought_chunk', 'user_message_chunk',
                         'tool_call', 'tool_call_update', 'plan', 'usage_update'))

EVENT_MAP = dict(agent_message_chunk='message', agent_thought_chunk='thought',
                 user_message_chunk='user_message', available_commands_update='commands',
                 current_mode_update='mode', config_option_update='config',
                 session_info_update='session_info', usage_update='usage')


def client_info():
    version = '0.1.0'
    try:
        with open(os.path.join(HERE, 'package.json'), encoding='utf-8') as f:
            data = json.load(f)
        candidate = data.get('version') if isinstance(data, dict) else None
        if isinstance(candidate, str) and candidate.strip() and '\x00' not in candidate:
            version = candidate.strip()
    except (OSError, ValueError, RecursionError):
        pass
    return dict(name='pi-acp', version=version)


def load_registry():
    with open(os.environ.get('ACP_AGENTS_JSON', REGISTRY)) as f:
        return json.load(f)['agents']


def expand(s):
    return os.path.expandvars(os.path.expanduser(s))


class PromptBlocked(Exception):
    """A local dispatch check rejected a prompt or steer before writing it."""
    def __init__(self, stop, message):
        super().__init__(message)
        self.stop = stop


def structured_rpc_error(error):
    return (isinstance(error, dict) and type(error.get('code')) is int
            and isinstance(error.get('message'), str))


class AdapterRPCError(RuntimeError):
    def __init__(self, method, error):
        details = error if isinstance(error, dict) else {}
        self.structured = structured_rpc_error(error)
        self.code = details.get('code')
        self.adapter_message = details.get('message') if details else error
        if not isinstance(self.adapter_message, str) or not self.adapter_message:
            self.adapter_message = f'{method} failed without an adapter error message'
        # Keep structured error data and labeled secrets out of all diagnostics.
        self.adapter_message = redact_diagnostic(self.adapter_message)
        super().__init__(f'{method} error: {self.adapter_message}')


def preflight_adapter_command(spec, env):
    """Fail fast with an actionable error when the adapter binary is missing.

    A stale registry path (e.g. node_modules moved) otherwise surfaces as a
    raw FileNotFoundError from Popen after credential scripts already ran.
    Only the command name is reported, never env or argument values.
    """
    command = spec.get('command') or []
    if not command or not isinstance(command[0], str) or not command[0]:
        raise RuntimeError('adapter command is missing from the agents registry; run doctor')
    program = expand(command[0])
    if os.sep in program:
        if not (os.path.isfile(program) and os.access(program, os.X_OK)):
            raise RuntimeError(
                f'adapter executable not found or not executable: {program}; '
                'fix agents.json/ACP_AGENTS_JSON or run doctor')
    elif shutil.which(program, path=env.get('PATH')) is None:
        raise RuntimeError(
            f'adapter executable not on PATH: {program}; '
            'fix agents.json/ACP_AGENTS_JSON or run doctor')

class ACPClient:
    def __init__(self, agent_name, spec, events_out, permission='deny', env=None, deadline=None, quiet=False, thought_level=None, permission_timeout=180, permission_scope='all'):
        self.thought_level = thought_level
        self.last_usage = None
        self.last_activity = None  # reader publishes one (monotonic, wall) snapshot per inbound RPC
        self.usage_seq = 0
        self.agent, self.spec, self.events_out, self.permission = agent_name, spec, events_out, permission
        if permission_scope not in ('all', 'mutating'):
            raise ValueError('permission_scope must be all or mutating')
        self.gate_scope = permission_scope
        self._coalesce = None  # [data, chunks, bytes] contiguous delta buffer
        self._text_frames = []
        self._text_run_kind = self._text_overflow = None
        self._text_run_unsafe = False
        self._text_run_raw = bytearray()  # bounded original run, before stream substitutions
        self._credential_pending = set()
        self._credential_label_tail = {}
        self.env, self.deadline, self.quiet = env or {}, deadline, quiet
        self.capabilities, self.agent_info, self.session_model = {}, None, {}
        self.session_options_supported = False
        self.pre_session_options = None
        self.prompt_gate = threading.Lock()
        self.prompt_request_lock = threading.Lock()  # Serialize prompts, not cancel or steering.
        self.prompt_frozen = self.prompt_dispatched = False
        self.terminal_proof = None
        self.next_id, self.event_count = 1, 0
        self.pending, self.counts = {}, {}
        self.text_parts = []
        self.lock, self.write_lock, self.event_lock = (threading.Lock() for _ in range(3))
        self.reader_closed = self.reader_failed = self.closing = self.close_ok = False
        self.prompt_active = self.cancelling = False
        self.answered = set()
        self.prompt_deadline = 0
        self.proc = self.reader = self.runtime = self.session_id = self.prompt_slot = None
        self.prompt_scope = self.prompt_cancelled = None
        self.model_audit = self.cancel_ack = None
        self.permission_timeout = permission_timeout
        self.pending_permissions = {}
        self.permission_changed = threading.Condition(self.lock)
        self.permission_worker = None
        self.live_config = None
        self._setup_pending = False
        self._setup_prior_updates = []  # matching-session discovery before a setup reply
        self._setup_updates = []
        self._setup_cutoff = None  # index of the first setter's request in setup evidence
        self._setup_evidence = []
        self._reader_sequence = 0
        self.last_response_sequence = None
        self.steering_supported = False

    def remaining(self, cap):
        return cap if self.deadline is None else max(0, min(cap, self.deadline - time.monotonic()))

    def start(self):
        env = dict(os.environ)
        env.update({k: expand(v) for k, v in self.spec.get('env', {}).items()})
        env.update(self.env)
        preflight_adapter_command(self.spec, env)
        scripts = dict(self.spec.get('surrogate_envs', {}))
        if self.spec.get('surrogate_env'):
            if not self.spec.get('surrogate_script'):
                raise RuntimeError('surrogate_env requires an explicit surrogate_script')
            scripts[self.spec['surrogate_env']] = self.spec['surrogate_script']
        for name, script in scripts.items():
            try:
                out = subprocess.run(['python3', expand(script)], capture_output=True,
                                     text=True, timeout=self.remaining(60))
            except (subprocess.TimeoutExpired, UnicodeError):
                raise RuntimeError(f'surrogate fetch failed for {name}') from None
            if out.returncode or not out.stdout.strip():
                raise RuntimeError(f'surrogate fetch failed for {name}')
            env[name] = out.stdout.strip()
        self.proc = subprocess.Popen([expand(c) for c in self.spec['command']],
            # Adapter stderr bypasses protocol redaction; only surface sanitized diagnostics.
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            encoding='utf-8', env=env, start_new_session=True)
        os.set_blocking(self.proc.stdin.fileno(), False)
        self.reader = threading.Thread(target=self._reader, daemon=True)
        self.reader.start()

    def _send(self, msg, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + self.remaining(2)
        if not self.write_lock.acquire(timeout=max(0, deadline - time.monotonic())):
            raise TimeoutError('adapter write timed out')
        try:
            fd = self.proc.stdin.fileno()
            data = memoryview((json.dumps(msg) + '\n').encode())
            while data:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([], [fd], [], left)[1]:
                    raise TimeoutError('adapter write timed out')
                try:
                    data = data[os.write(fd, data):]
                except BlockingIOError:
                    continue
        finally:
            self.write_lock.release()

    def request(self, method, params, timeout, cancelled=None, *, permission_scope=None,
                dispatch_check=None, steer_scope=None):
        if method == 'session/prompt':
            with self.prompt_request_lock:
                return self._prompt_request(params, timeout, cancelled, permission_scope, dispatch_check)
        return self._request(method, params, timeout, steer_scope=steer_scope, dispatch_check=dispatch_check)

    def _prompt_request(self, params, timeout, cancelled, permission_scope, dispatch_check):
        self.text_parts.clear()
        self.cancel_ack = None
        self.terminal_proof = 'not_dispatched'
        return self._request('session/prompt', params, timeout, cancelled,
                             permission_scope=permission_scope, dispatch_check=dispatch_check)

    def _request(self, method, params, timeout, cancelled=None, *, permission_scope=None,
                 dispatch_check=None, steer_scope=None):
        deadline = time.monotonic() + self.remaining(timeout)
        prompt = method == 'session/prompt'
        dispatch_at = None
        with self.lock:
            if self.reader_closed:
                if prompt:
                    self.terminal_proof = 'transport_closed'
                raise RuntimeError('adapter transport closed')
            if prompt and self.prompt_frozen:
                self.terminal_proof = 'uncertain'
                raise RuntimeError('adapter unavailable for prompt: prior termination unconfirmed')
            rid, self.next_id = self.next_id, self.next_id + 1
            # event, result, error, proof, method, requested load ID, reply sequence,
            # pre-response discovery snapshots (only for thought-pinned setup)
            prior_updates = [] if self.thought_level and method in ('session/new', 'session/load') else None
            slot = [threading.Event(), None, None, None, method,
                    params.get('sessionId') if method == 'session/load' else None, None, prior_updates]
            self.pending[rid] = slot
            if (self._setup_pending and self._setup_cutoff is None
                    and method in ('session/set_config_option', 'session/set_model')):
                self._setup_cutoff = self._reader_sequence + 1
        try:
            message = dict(jsonrpc='2.0', id=rid, method=method, params=params)
            if prompt:
                with self.prompt_gate:
                    if cancelled is not None and cancelled.is_set():
                        return {'stopReason': 'cancelled'}
                    with self.lock:
                        if self.reader_closed or self.closing or self.prompt_active:
                            raise RuntimeError('adapter unavailable for prompt')
                        self._check_thought_evidence_locked()
                        if dispatch_check is not None:
                            dispatch_check(self.live_config, self.last_usage)
                        # Once a write is attempted, even a partial write must be treated as dispatched.
                        dispatch_at = time.monotonic()
                        self.prompt_dispatched = True
                        self.prompt_slot = slot
                        self.prompt_scope = permission_scope
                        self.prompt_cancelled = cancelled
                        self.answered.clear()
                        self.prompt_active, self.cancelling = True, False
                        self.prompt_deadline = deadline
                        if dispatch_check is not None or self.thought_level:
                            # Don't apply a config update between the check
                            # and dispatch. Bound the write under the lock.
                            self._send(message, min(deadline, time.monotonic() + 5))
                    if dispatch_check is None and not self.thought_level:
                        self._send(message, min(deadline, time.monotonic() + 5) if cancelled is not None else deadline)
            elif method == '_session/steering':
                with self.prompt_gate, self.lock:
                    if self.prompt_scope != steer_scope or not self._prompt_accepts_permission_locked():
                        return {'outcome': 'promptRequired'}
                    self._check_thought_evidence_locked()
                    if dispatch_check is not None:
                        dispatch_check(self.live_config, self.last_usage)
                    self._send(message, min(deadline, time.monotonic() + 2))
            else:
                self._send(message, deadline)
            silence_limit = 0
            if prompt:
                try:
                    silence_limit = max(0, int(os.environ.get('PI_ACP_SILENCE_TIMEOUT') or 0))
                except ValueError:
                    silence_limit = 0
            while not slot[0].is_set():
                now = time.monotonic()
                if now >= deadline:
                    raise TimeoutError(f'{method} timed out')
                wait_until = deadline
                if silence_limit:
                    activity = self.last_activity
                    silence_epoch = max(dispatch_at, activity[0]) if activity else dispatch_at
                    silence_deadline = silence_epoch + silence_limit
                    if now >= silence_deadline:
                        if activity is not self.last_activity:
                            continue  # An update raced the deadline check; use the new baseline.
                        raise TimeoutError(f'{method} silence timeout ({int(now - silence_epoch)}s no adapter activity)')
                    wait_until = min(deadline, silence_deadline)
                if slot[0].wait(wait_until - now):
                    break
        except TimeoutError as exc:
            if dispatch_at is None:
                raise
            timeout_error = exc
            try:
                self.cancel_current()
            except (OSError, ValueError):
                pass  # Failed cancel writes are not proof; a prompt response still can be.
            slot[0].wait(self.remaining(3))
        else:
            timeout_error = None
        finally:
            with self.lock:
                self.pending.pop(rid, None)
                if prompt:
                    if self.reader_closed:
                        self.terminal_proof = 'transport_closed'
                    elif dispatch_at is not None:
                        self.terminal_proof = slot[3] or 'uncertain'
                        if not slot[3]:
                            # Reject every later prompt on this client, even if a reply arrives now.
                            self.prompt_frozen = True
                    if self.prompt_slot is slot:
                        self._finish_prompt_locked()
        # The locked removal above fixes which reply, if any, arrived within
        # grace. Keep a real terminal reply (including refusal or RPC error).
        # A cancellation acknowledgement proves termination, not completion.
        if timeout_error is not None and slot[3] != 'prompt_response':
            raise timeout_error
        if slot[2] is not None:
            raise AdapterRPCError(method, slot[2])
        if prompt and not slot[3]:
            raise RuntimeError('invalid adapter prompt response')
        with self.lock:
            self.last_response_sequence = slot[6]
        return slot[1]

    def notify(self, method, params):
        self._send(dict(jsonrpc='2.0', method=method, params=params))

    def _reader(self):
        try:
            for line in self.proc.stdout:
                if not line.strip():
                    continue
                msg = json.loads(line)
                if (not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0' or
                        ('id' in msg and type(msg['id']) not in (int, str, type(None)))):
                    raise ValueError('invalid RPC envelope')
                if 'method' in msg:
                    if not isinstance(msg['method'], str) or not isinstance(msg.get('params', {}), dict):
                        raise ValueError('invalid RPC method')
                elif 'id' not in msg or ('result' in msg) == ('error' in msg):
                    raise ValueError('invalid RPC response')
                self.last_activity = (time.monotonic(), time.time())
                with self.lock:
                    self._reader_sequence += 1
                    reader_sequence = self._reader_sequence
                if 'method' in msg:
                    if 'id' in msg:
                        self._handle_agent_request(msg)
                    else:
                        self._handle_notification(msg)
                else:
                    with self.lock:
                        slot = self.pending.pop(msg['id'], None)
                        if slot:
                            slot[1:3] = msg.get('result'), msg.get('error')
                            slot[6] = reader_sequence
                            if (self._setup_pending and slot[4] in
                                    ('session/set_config_option', 'session/set_model')
                                    and msg.get('error') is None):
                                self._setup_evidence.append((reader_sequence, 'setter', msg.get('result') or {}))
                            if slot[4] in ('session/new', 'session/load') and msg.get('error') is None:
                                # A load response need not echo the ID. Bind the
                                # requested session before reading any following update.
                                try:
                                    session_id = self._setup_session_id(slot[1], slot[5])
                                except ValueError:
                                    pass  # the setup caller validates the same response
                                else:
                                    self.session_id = session_id
                                    self.session_model = {}
                                    self.live_config = None
                                    self._setup_pending = True
                                    prior_updates = slot[7]
                                    if prior_updates is None:
                                        self._setup_prior_updates = []
                                    elif len(prior_updates) > SETUP_MAX_CONFIG_UPDATES:
                                        # Unknown new-session identity means we can't
                                        # safely discard any over-budget discovery.
                                        self._setup_prior_updates = None
                                    else:
                                        self._setup_prior_updates = [options for sid, options in prior_updates
                                                                     if sid == session_id]
                                    self._setup_updates = []
                                    self._setup_cutoff = None
                                    self._setup_evidence = []
                            if slot is self.prompt_slot:
                                result, error = slot[1:3]
                                stop = result.get('stopReason') if isinstance(result, dict) else None
                                if stop in PROMPT_STOPS:
                                    if stop == 'cancelled' and self.cancelling:
                                        self.cancel_ack = stop
                                        slot[3] = 'cancel_ack'
                                    else:
                                        slot[3] = 'prompt_response'
                                elif structured_rpc_error(error):
                                    slot[3] = 'prompt_response'
                                self._finish_prompt_locked()
                            slot[0].set()
        except Exception:
            self.reader_failed = True
        finally:
            with self.lock:
                self.reader_failed |= not self.closing
                self.reader_closed = True
                mid_turn = self.prompt_active
                self._finish_prompt_locked()
                for slot in self.pending.values():
                    slot[2] = {'message': 'adapter exited mid-turn' if mid_turn else 'adapter transport failed'}
                    slot[0].set()
                self.pending.clear()
            self.flush_events()
            if not self.closing:
                # Loud fail: adapter death is an explicit event, never a hang.
                self._emit('adapter_exit', dict(mid_turn=mid_turn, reader_failed=self.reader_failed))

    def _finish_prompt_locked(self):
        self.flush_events()
        self.prompt_active = False
        self.prompt_slot = self.prompt_scope = self.prompt_cancelled = None
        self.pending_permissions.clear()  # never send an old reply into the next prompt
        self.permission_changed.notify_all()

    def _prompt_accepts_permission_locked(self):
        return (self.prompt_active and not self.cancelling and not self.closing and not self.reader_closed
                and time.monotonic() < self.prompt_deadline
                and (self.prompt_cancelled is None or not self.prompt_cancelled.is_set()))

    def _emit_locked(self, kind, data):
        self.event_count += 1
        self.counts[kind] = self.counts.get(kind, 0) + 1
        self.events_out.write(json.dumps(dict(ts=round(time.time(), 3), agent=self.agent, type=kind, data=redact_secrets(data))) + '\n')
        self.events_out.flush()

    def _overflow_text_run_locked(self):
        self._text_overflow = True
        self._text_frames.clear()
        self._text_run_raw.clear()
        self._coalesce = None

    def _stage_text_frame_locked(self):
        if self._coalesce is None:
            return
        if len(self._text_frames) == REDACTION_MAX_FRAMES:
            self._overflow_text_run_locked()
        else:
            self._text_frames.append(self._coalesce[0])
        self._coalesce = None

    def _flush_text_run_locked(self, *, interrupted=False):
        kind = self._text_run_kind
        self._stage_text_frame_locked()
        frames, overflow = self._text_frames, self._text_overflow
        self._text_run_kind = self._text_overflow = None
        self._text_frames = []
        unsafe, self._text_run_unsafe = self._text_run_unsafe, False
        raw, self._text_run_raw = self._text_run_raw, bytearray()
        original = raw.decode() if interrupted and raw else None
        if interrupted and (overflow or (original and _has_open_header_structure(original))):
            # A later delta can identify an earlier value as a credential.
            # We can't emit the unfinished structure and retract it later,
            # or delay the intervening event (e.g. a permission request).
            unsafe = True
            self._credential_pending.add(kind)
            self._credential_label_tail.pop(kind, None)
            getattr(self, '_pem_state', {}).pop(kind, None)  # don't release a raw tail
        if overflow:
            self._emit_locked(kind, dict(content=dict(type='text', text=_REDACTED)))
        elif frames:
            joined = ''.join(frame['content']['text'] for frame in frames)
            if not unsafe and joined.encode() != raw:
                if original is None:
                    original = raw.decode()
                # Continuation masking can remove part of a split label.
                # PEM is already handled by the streaming scrubber below.
                unsafe = _redact_non_pem(original) != original
            if unsafe or redact_diagnostic(joined) != joined:
                for frame in frames:
                    frame['content']['text'] = _REDACTED
            for frame in frames:
                self._emit_locked(kind, frame)

    def _release_pem_tails_locked(self, except_kind=None):
        # Emit held fragments before an intervening event so global event
        # order is preserved. The fragment stays in state (emitted prefix
        # length tracked) so a delimiter split across that event is still
        # recognized; the next delta strips the emitted prefix.
        for kind, state in getattr(self, '_pem_state', {}).items():
            if kind == except_kind or state['open']:
                continue
            pending = state['tail'][state.get('emitted_len', 0):]
            if pending:
                update = 'agent_message_chunk' if kind == 'message' else 'agent_thought_chunk'
                self._emit_locked(kind, {'sessionUpdate': update,
                                         'content': {'type': 'text', 'text': pending}})
                state['emitted_len'] = len(state['tail'])

    def flush_events(self):
        with self.event_lock:
            self._flush_text_run_locked()
            # Release bounded PEM delimiter fragments before the turn boundary.
            self._release_pem_tails_locked()
            self._pem_state = {}
            self._credential_pending.clear()
            self._credential_label_tail.clear()

    def _scrub_pem_stream(self, text, kind):
        state = self.__dict__.setdefault('_pem_state', {}).setdefault(
            kind, {'open': False, 'tail': '', 'emitted_len': 0})
        emitted = state['tail'][:state.get('emitted_len', 0)]
        result = self._scrub_pem_stream_inner(text, kind, state)
        pending_same = bool(state['tail']) and result == ''
        if emitted and result.startswith(emitted):
            result = result[len(emitted):]
        state['emitted_len'] = len(emitted) if pending_same else 0
        return result

    def _scrub_pem_stream_inner(self, text, kind, state):
        """Track PEM private-key blocks across message/thought deltas."""
        text = state['tail'] + text
        state['tail'] = ''
        if state['open']:
            end = _PEM_END.search(text)
            if end is None:
                if _PEM_OVERLIMIT_END.search(text):
                    state['tail'] = '-----END '
                else:
                    partial = _PEM_PARTIAL_END.search(text)
                    if partial:
                        state['tail'] = partial[0]
                return ''
            state['open'] = False
            text = _REDACTED + text[end.end():]
        text = _PEM_COMPLETE.sub(_REDACTED, text)
        if _PEM_END.search(text):
            text = _PEM_ORPHAN_END.sub(_REDACTED, text)
        begin = _PEM_BEGIN.search(text)
        if begin is not None:
            state['open'] = True
            partial = _PEM_PARTIAL_END.search(text, begin.end())
            if partial:
                state['tail'] = partial[0]
            return text[:begin.start()] + _REDACTED
        overlimit = _PEM_OVERLIMIT_BEGIN.search(text)
        if overlimit is not None:
            state['open'] = True
            return text[:overlimit.start()] + _REDACTED
        partial = _PEM_PARTIAL_BEGIN.search(text)
        if partial:
            state['tail'] = partial[0]
            text = text[:partial.start()]
        return text

    def _emit(self, kind, data):
        # PEM-stream scrubbing precedes bounded staging across the full text run.
        with self.event_lock:
            self.__dict__.setdefault('_text_frames', [])
            self.__dict__.setdefault('_text_run_kind', None)
            self.__dict__.setdefault('_text_overflow', None)
            self.__dict__.setdefault('_coalesce', None)
            self.__dict__.setdefault('_text_run_unsafe', False)
            self.__dict__.setdefault('_text_run_raw', bytearray())
            self.__dict__.setdefault('_credential_pending', set())
            label_tail = getattr(self, '_credential_label_tail', None)
            if label_tail is None:
                label_tail = self._credential_label_tail = {}
            content = data.get('content') if isinstance(data, dict) else None
            text = (content.get('text') if kind in ('message', 'thought', 'user_message')
                    and isinstance(content, dict) and content.get('type') == 'text' else None)
            previous_kind = self._text_run_kind
            if not isinstance(text, str):
                self._flush_text_run_locked(interrupted=True)
                self._release_pem_tails_locked()
            elif kind != previous_kind:
                self._flush_text_run_locked(interrupted=True)
                if previous_kind in ('message', 'thought'):
                    self._release_pem_tails_locked(except_kind=kind if kind in ('message', 'thought') else None)
            if not isinstance(text, str):
                self._release_pem_tails_locked()
                self._emit_locked(kind, data)
                return
            self._text_run_kind = kind
            # Keep original deltas for the joined check, and check each delta
            # separately in case joining erases its leading word boundary.
            if not self._text_overflow:
                remaining = REDACTION_MAX_BYTES - len(self._text_run_raw)
                raw = text.encode() if len(text) <= remaining else None
                if raw is None or len(raw) > remaining:
                    self._overflow_text_run_locked()
                else:
                    self._text_run_raw.extend(raw)
                    if not self._text_run_unsafe:
                        self._text_run_unsafe = _redact_non_pem(text) != text
            if kind not in self._credential_pending and text:
                # Joining can erase a delta's leading word boundary. Check
                # the original delta, the joined text, and starts of deltas
                # still in the bounded carry (for a label spanning deltas).
                prior, boundaries = label_tail.pop(kind, ('', ()))
                joined = prior + text
                if (_may_start_credential(text) or (prior and _may_start_credential(joined))
                        or any(_credential_prefix_at_boundary(joined, i) for i in boundaries)):
                    self._credential_pending.add(kind)
                else:
                    cut = max(0, len(joined) - _CREDENTIAL_CARRY)
                    label_tail[kind] = (joined[cut:], tuple(i - cut for i in (*boundaries, len(prior)) if i >= cut))
            # Once a value may be streaming, only the turn boundary is a
            # reliable reset. Mask before PEM handling so a held delimiter
            # fragment cannot bypass masking at an intervening event.
            if kind in self._credential_pending and text.strip():
                text = _REDACTED
            if kind in ('message', 'thought'):
                text = self._scrub_pem_stream(text, kind)
            if self._text_overflow:
                return
            encoded = text.encode()
            if len(encoded) > REDACTION_MAX_BYTES:
                self._overflow_text_run_locked()
                return
            offset = 0
            while offset < len(encoded):
                piece = encoded[offset:offset + COALESCE_MAX_BYTES].decode('utf-8', 'ignore')
                size = len(piece.encode())
                buf = self._coalesce
                if buf is not None and buf[2] + size <= COALESCE_MAX_BYTES and buf[1] < COALESCE_MAX_CHUNKS:
                    buf[0]['content']['text'] += piece
                    buf[1] += 1
                    buf[2] += size
                else:
                    self._stage_text_frame_locked()
                    if self._text_overflow:
                        return
                    self._coalesce = [dict(data, content=dict(content, text=piece)), 1, size]
                offset += size

    def _handle_notification(self, msg):
        method, params = msg['method'], msg.get('params', {})
        if method == 'session/update':
            update = params['update']
            kind = update['sessionUpdate']
            session_id = params.get('sessionId')
            with self.lock:
                if kind == 'config_option_update' and self.thought_level and isinstance(session_id, str) and session_id:
                    # A new ID isn't known until its reply. A load already
                    # has an expected ID. Only capture during the request.
                    for slot in self.pending.values():
                        if slot[4] not in ('session/new', 'session/load') or (slot[5] is not None and slot[5] != session_id):
                            continue
                        prior_updates = slot[7]
                        if prior_updates is not None and len(prior_updates) <= SETUP_MAX_CONFIG_UPDATES:
                            prior_updates.append((session_id, update.get('configOptions') or []))
                if self.session_id is not None and session_id != self.session_id:
                    return
                # ACP updates have a session ID but no prompt ID. Preserve setup/replay
                # announcements, but never use idle turn data after the first dispatch.
                if self.prompt_dispatched and not self.prompt_active and kind in TURN_UPDATES:
                    return
                if self.prompt_active and kind == 'agent_message_chunk' and update['content'].get('type') == 'text':
                    text = update['content']['text']
                    if not isinstance(text, str):
                        raise ValueError('invalid text chunk')
                    self.text_parts.append(text)
                if kind in ('config_option_update', 'current_mode_update'):
                    if self._setup_pending:
                        # Replay once, under the reader lock, when the verified
                        # option ID is known. Never replay over newer live updates.
                        if len(self._setup_updates) <= SETUP_MAX_CONFIG_UPDATES:
                            self._setup_updates.append(update)
                            self._setup_evidence.append((self._reader_sequence, 'update', update))
                    elif self.session_id is not None:
                        self._apply_config_update_locked(update, self.session_model)
                elif kind == 'usage_update':
                    self._update_usage_locked(update, session_id)
                self._emit(EVENT_MAP.get(kind, kind), update)
        elif method.startswith('_') and method.rsplit('/',1)[-1] in ('usage','model_audit','compaction') and '/' in method:
            kind = method.split('/')[1]
            if kind == 'model_audit':
                self.model_audit = params
            self._emit(kind, params)
        else:
            self._emit('notification', dict(method=method, params=params))

    def _update_usage_locked(self, update, session_id):
        self.usage_seq += 1
        # Context occupancy only; in/out/cache split is not exposed.
        self.last_usage = dict(used=update.get('used'), size=update.get('size'),
                               cost=update.get('cost'), seq=self.usage_seq, session_id=session_id,
                               observed_ts=time.time(), semantics='context_occupancy',
                               input_tokens=None, output_tokens=None,
                               cache_read_tokens=None, cache_write_tokens=None)

    def _handle_agent_request(self, msg):
        method, rid = msg['method'], msg['id']
        if method != 'session/request_permission':
            self._emit('unsupported_request', dict(method=method))
            self._send(dict(jsonrpc='2.0', id=rid, error=dict(code=-32601, message='not supported')))
            return
        params = msg.get('params', {})
        options = params.get('options')
        if (not isinstance(options, list) or not all(isinstance(o, dict) and
                isinstance(o.get('optionId'), str) and o['optionId'] for o in options) or
                len({o['optionId'] for o in options}) != len(options)):
            options = []
        with self.permission_changed:
            if self.prompt_active and (rid in self.answered or rid in self.pending_permissions):
                return  # one RPC response per ID per prompt, even on duplicate requests
            now = time.monotonic()
            valid = (self.session_id is not None and params.get('sessionId') == self.session_id
                     and self._prompt_accepts_permission_locked() and rid is not None)
            tc0 = params.get('toolCall')
            tool_kind = tc0.get('kind') if isinstance(tc0, dict) else None
            if not isinstance(tool_kind, str):
                tool_kind = None  # malformed kind = unknown = ask/deny, never crash
            readonly = tool_kind in READONLY_TOOL_KINDS
            if (self.permission == 'ask' and valid and self.prompt_scope and options
                    and sum(o.get('kind') == 'allow_once' for o in options) == 1
                    and len(self.pending_permissions) < 32
                    and not (getattr(self, 'gate_scope', 'all') == 'mutating' and readonly)):
                tc = params.get('toolCall')
                tc = tc if isinstance(tc, dict) else {}
                generation, turn_id = self.prompt_scope
                info = dict(request_id=str(rid), generation=generation, turn_id=turn_id,
                            tool=str(tc.get('title') or tc.get('kind') or 'tool')[:160],
                            kind=tc.get('kind'), options=[o.get('kind') for o in options],
                            requested_at=time.time())
                tokens = {decision: secrets.token_urlsafe(24) for decision in ('approve', 'deny')}
                self.pending_permissions[rid] = dict(info=info, tokens=tokens, options=options,
                    scope=self.prompt_scope, decision=None, actor=None,
                    expires=min(now + self.permission_timeout, self.prompt_deadline))
                self._emit('permission_pending', info)  # never record decision tokens
                if self.permission_worker is None:
                    self.permission_worker = threading.Thread(target=self._resolve_permissions, daemon=True)
                    self.permission_worker.start()
                self.permission_changed.notify()
                return
            auto = valid and (self.permission == 'allow' or
                              (self.permission == 'ask' and getattr(self, 'gate_scope', 'all') == 'mutating' and readonly))
            data = self._reply_permission_locked(rid, options, 'approve' if auto else None,
                                                 cancelled=not valid)
            data.update(scope=getattr(self, 'gate_scope', 'all'), tool_kind=tool_kind)
        self._emit('permission', data)

    def _reply_permission_locked(self, rid, options, decision, *, cancelled=False, expires=None):
        choice = None
        if not cancelled:
            if decision == 'approve':
                approvals = [o for o in options if o.get('kind') == 'allow_once']
                if len(approvals) == 1:
                    choice = approvals[0]
            choice = choice or next((o for o in options if o.get('kind') == 'reject_once'), None)
        outcome = dict(outcome='selected', optionId=choice['optionId']) if choice else dict(outcome='cancelled')
        deadline = time.monotonic() + self.remaining(0.25)
        if choice and choice.get('kind') == 'allow_once':
            deadline = min(deadline, self.prompt_deadline, expires if expires is not None else self.prompt_deadline)
        self._send(dict(jsonrpc='2.0', id=rid, result=dict(outcome=outcome)), deadline)
        if self.prompt_active:
            self.answered.add(rid)
        return dict(policy=self.permission, options=[o.get('kind') for o in options],
                    chosen=choice['kind'] if choice else 'cancelled', request_id=str(rid))

    def _resolve_permissions(self):
        # The reader only registers an ask. This worker waits for decisions/expiry
        # so updates, prompt replies and control RPCs keep flowing in the meantime.
        while True:
            with self.permission_changed:
                if self.reader_closed or self.closing:
                    return
                now = time.monotonic()
                ready = next(((rid, entry) for rid, entry in self.pending_permissions.items()
                              if entry['decision'] or now >= entry['expires']), None)
                if ready is None:
                    expiry = min((e['expires'] for e in self.pending_permissions.values()), default=None)
                    self.permission_changed.wait(None if expiry is None else max(0, expiry - now))
                    continue
                rid, entry = ready
                self.pending_permissions.pop(rid)
                cancelled = not self._prompt_accepts_permission_locked()
                decision = entry['decision'] if not cancelled and now < entry['expires'] else None
                try:
                    data = self._reply_permission_locked(rid, entry['options'], decision, cancelled=cancelled,
                                                         expires=entry['expires'])
                except (OSError, ValueError):
                    # A failed permission write leaves the adapter state uncertain.
                    if self.prompt_slot:
                        self.prompt_slot[2] = {'message': 'permission reply failed'}
                        # Remove before waking the waiter; a later prompt reply must
                        # not overwrite the transport error in the pending slot.
                        rid = next(key for key, slot in self.pending.items() if slot is self.prompt_slot)
                        self.pending.pop(rid)[0].set()
                    self._finish_prompt_locked()
                    return
                self._emit('permission', dict(data, decision='cancelled' if cancelled else decision or 'timeout-deny',
                                              actor=entry['actor']))

    def initialize(self, timeout=120):
        init = self.request('initialize', dict(protocolVersion=1, clientCapabilities=dict(
            fs=dict(readTextFile=False, writeTextFile=False), terminal=False),
            clientInfo=client_info()), min(timeout, 120))
        self.capabilities = init.get('agentCapabilities') or {}
        meta = init.get('_meta') or {}
        steer_meta = meta.get('steering') or (self.capabilities.get('_meta') or {}).get('steering') or {}
        self.steering_supported = steer_meta.get('supported') is True
        self.agent_info = init.get('agentInfo')
        self._emit('initialize', dict(protocolVersion=init.get('protocolVersion'), agentInfo=init.get('agentInfo'),
                                     authMethods=[a.get('id') for a in init.get('authMethods', [])]))
    def supports_session_options(self):
        sc = self.capabilities.get('sessionCapabilities') if isinstance(self.capabilities, dict) else None
        return isinstance(sc, dict) and sc.get('options') is not None

    @staticmethod
    def _option_values(opt):
        vals = []
        for v in opt.get('options', []) or []:
            if isinstance(v, dict) and isinstance(v.get('options'), list):
                vals += [x.get('value') for x in v['options'] if isinstance(x, dict)]
            elif isinstance(v, dict):
                vals.append(v.get('value'))
        return vals

    def _check_thought_evidence_locked(self):
        # Also cover clients without a named Pi lane (e.g. acp.py run).
        if self.thought_level:
            effective = config_thought(self.live_config, self.session_model)
            if effective is None:
                raise PromptBlocked('lane_blocked', 'thought-option evidence is incomplete or inconsistent')
            if effective != self.thought_level:
                raise PromptBlocked('lane_blocked', 'live thought level differs from the requested level')

    def probe_session_options(self, cwd, timeout, session_id=None):
        # Spec: MUST NOT call session/options or send configOptions unless advertised.
        self.session_options_supported = self.supports_session_options()
        if not self.session_options_supported:
            self.pre_session_options = None
            self._emit('session_options', dict(supported=False, label='adapter does not advertise sessionCapabilities.options'))
            return None
        params = dict(cwd=os.path.abspath(cwd))
        if session_id:
            params['sessionId'] = session_id
        resp = self.request('session/options', params, min(timeout, 60))
        resp = resp if isinstance(resp, dict) else {}
        self.pre_session_options = resp.get('configOptions') or []
        self._emit('session_options', dict(supported=True, configOptions=[c.get('id') for c in self.pre_session_options],
                                           current={c.get('id'): c.get('currentValue') for c in self.pre_session_options}))
        return self.pre_session_options

    def _initial_config_entries(self, model):
        # Entries only for values the pre-session options actually list; others fall back to setters.
        if not self.session_options_supported or not self.pre_session_options:
            return []
        desired = {}
        if model:
            desired['model'] = model
        thought_ids = set()
        if self.thought_level:
            self._reported_thought(dict(configOptions=self.pre_session_options), thought_ids)
        # If the model value is unlisted it goes through the model setter after
        # setup, and that setter may reset thought level. Defer thought
        # configuration until after the model setter in that case.
        model_opt = next((o for o in self.pre_session_options if o.get('id') == 'model'), None)
        model_via_setter = bool(model) and not (model_opt and model in self._option_values(model_opt))
        if len(thought_ids) == 1 and not model_via_setter:
            desired[next(iter(thought_ids))] = self.thought_level
        entries = []
        for opt in self.pre_session_options:  # agent order: model before thought
            cid = opt.get('id')
            if cid in desired and desired[cid] in self._option_values(opt):
                entries.append(dict(configId=cid, value=desired[cid]))
                if cid in thought_ids:
                    del desired[cid]  # identical duplicate reports need only one setting
        return entries

    @staticmethod
    def _setup_session_id(response, requested=None):
        if not isinstance(response, dict):
            raise ValueError('invalid session setup response')
        session_id = response.get('sessionId', requested)
        if not isinstance(session_id, str) or not session_id:
            raise ValueError('invalid session setup identity')
        if requested is not None and session_id != requested:
            raise ValueError('load response reported a different session identity')
        return session_id

    def new_session(self, cwd, model, timeout):
        self.probe_session_options(cwd, timeout)
        entries = self._initial_config_entries(model)
        params = dict(cwd=os.path.abspath(cwd), mcpServers=[])
        if entries:
            params['configOptions'] = entries
        sess = self.request('session/new', params, min(timeout, 180))
        self._configure_session(self._setup_session_id(sess), sess, model, timeout, 'session_new',
                                initial_entries=entries)

    def load_session(self, session_id, cwd, model, timeout):
        if self.capabilities.get('loadSession') is not True:
            raise RuntimeError('adapter does not support session/load')
        self.probe_session_options(cwd, timeout, session_id=session_id)
        entries = self._initial_config_entries(model)
        params = dict(sessionId=session_id, cwd=os.path.abspath(cwd), mcpServers=[])
        if entries:
            params['configOptions'] = entries
        sess = self.request('session/load', params, min(timeout, 180))
        self._configure_session(self._setup_session_id(sess, session_id), sess, model, timeout, 'session_load',
                                initial_entries=entries)

    def _reported_model(self, response):
        options = [c.get('currentValue') for c in (response.get('configOptions') or [])
                   if c.get('id') == 'model']
        legacy = [(response.get('models') or {}).get('currentModelId'), response.get('currentModelId')]
        reports = list(options)
        for value in legacy:
            if value is None:
                continue
            # Codex can decorate its legacy ID with the effort variant. Do
            # not ignore a different base model, or normalize Pi lane IDs.
            if (self.agent == 'codex' and reports and isinstance(reports[0], str)
                    and isinstance(value, str)
                    and re.fullmatch(re.escape(reports[0]) + r'\[[^\[\]]+\]', value)):
                continue
            reports.append(value)
        if any(not isinstance(v, str) or not v or v != reports[0] for v in reports):
            raise ValueError('adapter reported contradictory effective models')
        return reports[0] if reports else None

    def _reported_thought(self, response, known_ids, *, require_complete=False):
        options = response.get('configOptions') or []
        known_ids.update(discover_thought_ids(options))
        reports, reported_ids = [], set()
        for option in options:
            option_id = option.get('id')
            if is_thought_option(option) and not valid_thought_option_id(option_id):
                raise ValueError('adapter reported an invalid thought option ID')
            if isinstance(option_id, str) and option_id in known_ids:
                # Check before flattening, including duplicate IDs and entries
                # that omit the category of a previously identified alias.
                reports.append(option.get('currentValue'))
                reported_ids.add(option_id)
        if self.agent == 'pi':
            # Pi's legacy mode is its thinking level. It cannot substitute
            # for config IDs, but must agree if reported.
            reports.extend(v for v in ((response.get('modes') or {}).get('currentModeId'),
                                       response.get('currentModeId')) if v is not None)
        thought = agreed_thought(reports)
        if reports and thought is None:
            raise ValueError('adapter reported contradictory effective thought levels')
        if require_complete and (not reported_ids or reported_ids != known_ids):
            return None
        return thought

    def _apply_config_update_locked(self, update, audit):
        thought_id = audit.get('thought_option_id')
        try:
            if update['sessionUpdate'] == 'config_option_update':
                # ACP config option updates are full snapshots, not patches.
                options = update.get('configOptions') or []
                known_ids = set(audit.get('thought_option_ids', []))
                try:
                    self._reported_thought(update, known_ids)
                finally:
                    # Remember aliases even when the snapshot is rejected.
                    if known_ids:
                        audit['thought_option_ids'] = sorted(known_ids)
                config = {o['id']: o.get('currentValue') for o in options
                          if isinstance(o, dict) and isinstance(o.get('id'), str)}
                config['model'] = self._reported_model(update)
            else:
                if self.agent != 'pi':
                    return  # ACP modes are not generally thinking levels
                mode = update.get('currentModeId')
                if not isinstance(mode, str) or not mode:
                    raise ValueError('invalid current mode')
                if (not valid_thought_option_id(thought_id) or self.live_config is None
                        or thought_id not in self.live_config):
                    self.live_config = {}
                    return
                config = dict(self.live_config)
                config[thought_id] = mode  # legacy mode speaks only for the canonical ID
            self.live_config = {} if thought_id is not None and config_thought(config, audit) is None else config
        except (ValueError, AttributeError, TypeError):
            self.live_config = {}  # contradictory or malformed: block dispatch

    def _configure_session(self, session_id, sess, model, timeout, event, initial_entries=None):
        with self.lock:
            self.session_id = session_id
            self.session_model = {}  # never expose a previous setup as evidence for this one
            prior_updates, self._setup_prior_updates = self._setup_prior_updates, []
        if prior_updates is None:
            raise RuntimeError('too many configuration updates before session setup response')
        options = sess.get('configOptions') or []
        ids = [c.get('id') for c in options]
        models = sess.get('models') or {}
        current = models.get('currentModelId')
        model_config = next((c for c in options if c.get('id') == 'model'), {})
        sample = [o.get('value') for o in model_config.get('options', [])][:20]
        self._emit(event, dict(sessionId=self.session_id, configOptions=ids, modelOptions=sample, models=current))
        setup_model = self._reported_model(sess)
        thought_ids = set()
        pre_thought_ids = set()
        if self.thought_level:
            self._reported_thought(dict(configOptions=self.pre_session_options), thought_ids)
            pre_thought_ids = thought_ids.copy()
            self._reported_thought(sess, thought_ids)
        setup_thought_ids = thought_ids.copy()
        for options_before_reply in prior_updates:
            # Discover identities, not values: the setup response and verified
            # setters supersede pre-response snapshots.
            for option in options_before_reply:
                if is_thought_option(option) and not valid_thought_option_id(option.get('id')):
                    raise ValueError('adapter reported an invalid thought option ID')
            thought_ids.update(discover_thought_ids(options_before_reply))
        audit = dict(requested=model, effective=setup_model, model_verified=False, currentModelId=None,
                     initial_model_id=current or model_config.get('currentValue'), setter_reported_model_id=None,
                     verification_source='not_requested' if not model else 'pending', configOptions=ids,
                     session_options_supported=self.session_options_supported,
                     pre_session_config={c.get('id'): c.get('currentValue') for c in (self.pre_session_options or [])},
                     initial_config_entries=initial_entries or [],
                     modelOptions=sample or [m.get('modelId') for m in models.get('availableModels', [])][:20])
        initial = {e.get('configId'): e.get('value') for e in (initial_entries or [])}
        latest_response = sess
        model_setter_used = False
        thought_proof = None
        if model and 'model' in initial:
            if setup_model != model or model_config.get('currentValue') != model:
                self._emit('model_set_failed', dict(model=model, error='setup response did not verify requested model'))
                raise ValueError('session setup ignored model configOption')
            audit.update(effective=model, model_verified=True, setter_reported_model_id=setup_model,
                         currentModelId=setup_model, verification_source='session_options_setup')
            self._emit('model_set', dict(model=model, model_verified=True, source='session_options_setup'))
        elif model:
            try:
                if 'model' in ids:
                    updated = self.request('session/set_config_option', dict(sessionId=self.session_id, configId='model', value=model), min(timeout, 60))
                else:
                    updated = self.request('session/set_model', dict(sessionId=self.session_id, modelId=model), min(timeout, 60))
                updated = updated if isinstance(updated, dict) else {}
                model_setter_used = True
                latest_response = updated
                with self.lock:
                    if not any(kind == 'setter' and payload is updated
                               for _, kind, payload in self._setup_evidence):
                        self._setup_evidence.append((self._reader_sequence + 1, 'setter', updated))
                reported = self._reported_model(updated)
                if reported is not None and reported != model:
                    raise ValueError('adapter reported a different effective model')
                # Only post-set evidence is eligible to verify the requested model.
                audit.update(effective=model, model_verified=reported is not None,
                             setter_reported_model_id=reported, currentModelId=reported,
                             verification_source='setter_response' if reported else 'acknowledged_only')
                self._emit('model_set', dict(model=model, model_verified=reported is not None))
            except Exception as e:
                self._emit('model_set_failed', dict(model=model, error='adapter rejected model setup' if self.quiet else redact_diagnostic(str(e))[:300]))
                raise
        if self.thought_level:
            sent_thought_ids = pre_thought_ids & initial.keys()
            sent_thought_id = next(iter(sent_thought_ids)) if len(sent_thought_ids) == 1 else None

            def set_thought_verified(tid):
                # Explicit verified fallback: setter ack alone is not enough.
                updated = self.request('session/set_config_option',
                                       dict(sessionId=self.session_id, configId=tid, value=self.thought_level),
                                       min(timeout, 60))
                updated = updated if isinstance(updated, dict) else {}
                with self.lock:
                    if not any(kind == 'setter' and payload is updated
                               for _, kind, payload in self._setup_evidence):
                        self._setup_evidence.append((self._reader_sequence + 1, 'setter', updated))
                if self._reported_thought(updated, thought_ids, require_complete=True) != self.thought_level:
                    raise ValueError('adapter did not verify the requested thought level')
                final_model = self._reported_model(updated)
                if final_model is not None:
                    audit['effective'] = final_model
                if model:
                    if final_model is not None and final_model != model:
                        raise ValueError('thought setter changed the effective model')
                    if self.agent == 'pi' and final_model is None:
                        raise ValueError('thought setter did not verify the final Pi model')
                    if final_model is not None:
                        audit.update(effective=final_model, model_verified=True,
                                     currentModelId=final_model, setter_reported_model_id=final_model,
                                     verification_source='thought_setter_response')
                return updated

            try:
                latest_reported = self._reported_thought(latest_response, thought_ids, require_complete=True)
                # Prefer the ID explicitly sent, or one already identified
                # unambiguously before a setter introduced more aliases.
                canonical = sent_thought_id
                for candidates in (pre_thought_ids, setup_thought_ids, thought_ids):
                    if canonical is None and len(candidates) == 1:
                        canonical = next(iter(candidates))
                if canonical is None:
                    raise ValueError('adapter does not advertise an unambiguous thought_level config option')
                if sent_thought_id and not model_setter_used and sent_thought_id in ids:
                    if latest_reported != self.thought_level:
                        raise ValueError('session setup did not verify all thought config options')
                    thought_proof = (sess, sent_thought_id, 'session_options_setup')
                elif (model_setter_used and latest_reported == self.thought_level
                      and (self.agent != 'pi' or not model or audit['model_verified'])):
                    thought_proof = (latest_response, canonical, 'model_setter_response')
                else:
                    # A verified setter can recover an omitted setup report,
                    # but it must report the canonical ID and every known alias.
                    thought_proof = (set_thought_verified(canonical), canonical, 'setter_response')
            except Exception as e:
                self._emit('thought_level_set_failed', dict(thought_level=self.thought_level, error=redact_diagnostic(str(e))[:300]))
                raise
        with self.lock:
            updates, self._setup_updates = self._setup_updates, []
            evidence, self._setup_evidence = self._setup_evidence, []
            cutoff, self._setup_cutoff = self._setup_cutoff, None
            self._setup_pending = False
            if len(updates) > SETUP_MAX_CONFIG_UPDATES:
                raise RuntimeError('too many configuration updates during session setup')
            replay = sorted(evidence or [(index, 'update', update) for index, update in enumerate(updates)],
                            key=lambda item: item[0])
            initial_thought = None
            if thought_proof is not None:
                proof, canonical, source = thought_proof
                if source != 'session_options_setup':
                    # Check setter proof against IDs seen before its reply,
                    # including in buffered updates the caller hasn't read.
                    # New IDs after the proof are reconciled by live replay.
                    for _, kind, payload in replay:
                        if isinstance(payload, dict):
                            thought_ids.update(discover_thought_ids(payload.get('configOptions') or []))
                        if kind == 'setter' and payload is proof:
                            break
                self._reported_thought(dict(configOptions=self.pre_session_options), thought_ids)
                initial_thought = self._reported_thought(sess, thought_ids)
                if self._reported_thought(proof, thought_ids, require_complete=True) != self.thought_level:
                    raise ValueError('adapter did not verify all discovered thought options')
                audit.update(thought_level_requested=self.thought_level, thought_level_effective=self.thought_level,
                             thought_level_verified=True, thought_option_id=canonical,
                             thought_option_ids=sorted(thought_ids), thought_verification_source=source)
            # The setup response is the baseline when no full live snapshot has
            # arrived. An explicit contradictory update still invalidates it.
            if self.live_config is None:
                self._apply_config_update_locked(dict(sess, sessionUpdate='config_option_update'), audit)
            for sequence, evidence_kind, payload in replay:
                update = payload
                if evidence_kind == 'setter':
                    if not isinstance(payload, dict):
                        continue
                    # Preserve validated model aliases and option evidence.
                    update = dict(payload, sessionUpdate='config_option_update')
                    if not isinstance(update.get('configOptions'), list):
                        update['configOptions'] = []
                if (evidence_kind == 'update' and update['sessionUpdate'] == 'config_option_update'
                        and (cutoff is None or sequence < cutoff)):
                    # These snapshots precede any explicit change by a setter;
                    # they are part of the setup response's evidence.
                    model_now = self._reported_model(update)
                    thought_now = self._reported_thought(update, thought_ids) if self.thought_level else None
                    if setup_model is not None and model_now is not None and model_now != setup_model:
                        raise RuntimeError('setup response and snapshot reported contradictory models')
                    if initial_thought is not None and thought_now is not None and thought_now != initial_thought:
                        raise RuntimeError('setup response and snapshot reported contradictory thought levels')
                self._apply_config_update_locked(update, audit)
            self.session_model = audit
            if thought_proof is not None:
                self._emit('thought_level_set', dict(thought_level=self.thought_level,
                                                     thought_level_verified=True, source=source))

    def usage_snapshot(self):
        with self.lock:
            return dict(self.last_usage) if self.last_usage else None
    def config_snapshot(self):
        with self.lock:
            return None if self.live_config is None else dict(self.live_config)

    def pending_permission_list(self):
        with self.lock:
            now = time.monotonic()
            return [dict(e['info'], decision_tokens=dict(e['tokens'])) for e in self.pending_permissions.values()
                    if self._prompt_accepts_permission_locked() and e['scope'] == self.prompt_scope and not e['decision'] and now < e['expires']]

    def decide_permission(self, request_id, decision, actor='monitor', *, token=None, scope=None):
        if decision not in ('approve', 'deny'):
            raise ValueError('decision must be approve or deny')
        if not isinstance(token, str) or not token.isascii():
            return False
        with self.permission_changed:
            if not self._prompt_accepts_permission_locked() or scope != self.prompt_scope:
                return False
            now = time.monotonic()
            for rid, entry in self.pending_permissions.items():
                if (str(rid) == str(request_id) and entry['scope'] == scope and not entry['decision']
                        and now < entry['expires'] and secrets.compare_digest(token, entry['tokens'][decision])):
                    entry['decision'], entry['actor'] = decision, str(actor)[:80]
                    entry['tokens'].clear()
                    self.permission_changed.notify()
                    return True
            return False

    def intercept_capabilities(self):
        # Honest flags (T3/codex-acp concept, clean-room): never claim
        # active steering unless adapter advertised _meta.steering.
        return dict(supportsInterrupt=True,
                    supportsActiveSteering=bool(getattr(self, 'steering_supported', False)),
                    supportsSteeringByInterruptRestart=True,
                    supportsQueuedMessages=True,
                    permissionReverseRequest=True)

    def steer_native(self, prompt, timeout=30, *, scope=None, dispatch_check=None):
        if not getattr(self, 'steering_supported', False):
            raise ValueError('adapter does not advertise _meta.steering.supported')
        return self.request('_session/steering',
            dict(sessionId=self.session_id,
                 prompt=[dict(type='text', text=prompt)],
                 _meta=dict(steering=dict(idleBehavior='promptRequired'))),
            min(timeout, 60), steer_scope=scope, dispatch_check=dispatch_check)

    def cancel_current(self, *, scope=None, cancelled=None):
        with self.prompt_gate, self.permission_changed:
            if self.prompt_active and scope is not None and scope != self.prompt_scope:
                return False
            if cancelled is not None:
                cancelled.set()  # also covers a turn reserved but not yet sent
            if not self.prompt_active or self.cancelling:
                return False
            self.cancelling = True
            if self.prompt_cancelled is not None:
                self.prompt_cancelled.set()
            # Revoke all decisions before sending cancel. Send the notification
            # before releasing the blocked tool, so it cannot resume the prompt.
            entries = list(self.pending_permissions.items())
            self.pending_permissions.clear()
            self.permission_changed.notify_all()
            self.notify('session/cancel', {'sessionId': self.session_id})
            for rid, entry in entries:
                data = self._reply_permission_locked(rid, entry['options'], None, cancelled=True)
                self._emit('permission', dict(data, decision='cancelled'))
            return True

    def prompt_turn(self, prompt, timeout, cancelled=None, *, permission_scope=None, dispatch_check=None):
        with self.prompt_request_lock:
            try:
                budget = self.remaining(timeout)
                result = self._prompt_request(dict(sessionId=self.session_id, prompt=[dict(type='text', text=prompt)]),
                                              budget - min(3, budget * 0.2), cancelled, permission_scope, dispatch_check)
                return result['stopReason'], ''.join(self.text_parts)
            except TimeoutError:
                self._emit('timeout', dict(timeout=timeout, cancelAck=self.cancel_ack, terminal_proof=self.terminal_proof))
                raise

    def run_turn(self, cwd, prompt, model, timeout):
        if self.deadline is None:
            self.deadline = time.monotonic() + timeout
        self.initialize(timeout)
        self.new_session(cwd, model, timeout)
        return self.prompt_turn(prompt, timeout)[0]

    def kill_group(self, sig):
        try:
            os.killpg(self.proc.pid, sig)
        except ProcessLookupError:
            pass

    def close(self):
        try:
            if not self.proc or self.close_ok:
                return self.proc.returncode if self.proc else None
            with self.permission_changed:
                self.closing = self.cancelling = True
                self.permission_changed.notify_all()
            if self.permission_worker:
                self.permission_worker.join(0.5)
            self.proc.stdin.close()  # no buffered writes
            for sig, grace in ((None, 1.5), (signal.SIGTERM, 0.4)):
                if sig:
                    self.kill_group(sig)
                until = time.monotonic() + grace
                while time.monotonic() < until:
                    try:
                        if hasattr(os, 'waitid'):
                            # Peek without reaping: the zombie leader
                            # keeps the process group addressable for
                            # the SIGKILL sweep below.
                            exited = os.waitid(os.P_PID, self.proc.pid,
                                               os.WEXITED | os.WNOHANG | os.WNOWAIT)
                        else:
                            # macOS has no os.waitid. poll() reaps the
                            # leader; killpg still reaches any group
                            # members that remain.
                            exited = self.proc.poll() is not None
                        if exited:
                            break
                    except ChildProcessError:
                        break
                    time.sleep(0.02)
                else:
                    continue
                break
            self.kill_group(signal.SIGKILL)  # even if the leader has exited
            rc = self.proc.wait(timeout=0.8)
            if self.reader:
                self.reader.join(0.8)
            self.close_ok = self.reader is None or not self.reader.is_alive()
            if self.close_ok:
                self.proc.stdout.close()
            return rc
        finally:
            if self.runtime:
                self.runtime.cleanup()


def private_events(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('events path must be a regular file')
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        return os.fdopen(fd, 'w')
    except BaseException:
        os.close(fd)
        raise


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('list')
    r = sub.add_parser('run')
    r.add_argument('agent')
    r.add_argument('--cwd', default='.')
    r.add_argument('--prompt')
    r.add_argument('--file')
    r.add_argument('--model')
    r.add_argument('--thought-level', help='ACP thought_level config value, e.g. max')
    r.add_argument('--timeout', type=int, default=600)
    r.add_argument('--permission', choices=['deny', 'allow', 'ask'], default='deny')
    r.add_argument('--events', help='JSONL events file (default stderr)')
    r.add_argument('--env', action='append', default=[], metavar='KEY=VAL')
    a = ap.parse_args()
    agents = load_registry()
    if a.cmd == 'list':
        for name, spec in agents.items():
            print(f"{name}: {spec.get('description', '')} [{' '.join(spec['command'])}]")
        return 0
    if a.agent not in agents:
        r.error(f"unknown agent {a.agent}; known: {', '.join(agents)}")
    if a.file:
        with open(a.file) as f:
            prompt = f.read()
    else:
        prompt = a.prompt
    if not prompt or len(prompt) // 4 > MAX_TOKENS:
        r.error('prompt required and must not exceed estimated 272k tokens')
    env = {}
    for item in a.env:
        key, sep, value = item.partition('=')
        if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', key):
            r.error('--env requires KEY=VAL')
        env[key] = value
    if a.timeout <= 0:
        r.error('--timeout must be positive')
    model = a.model if a.model is not None else agents[a.agent].get('default_model')
    model = None if model == 'none' else model
    events = private_events(a.events) if a.events else sys.stderr
    t0 = time.monotonic()
    if a.permission == 'ask':
        raise SystemExit('--permission ask needs acp_session.py daemon + monitor; one-turn run has no approval path')
    client = ACPClient(a.agent, agents[a.agent], events, a.permission, env, t0 + a.timeout, thought_level=a.thought_level)
    stop = error = rc = None

    def interrupted(*_):
        raise KeyboardInterrupt

    previous = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        client.start()
        stop = client.run_turn(a.cwd, prompt, model, a.timeout)
    except KeyboardInterrupt:
        error = 'interrupted'
    except PromptBlocked as e:
        stop, error = e.stop, redact_diagnostic(str(e))
    except Exception as e:
        error = redact_diagnostic(f'{type(e).__name__}: {e}')
    finally:
        for sig in previous:
            signal.signal(sig, signal.SIG_IGN)
        try:
            rc = client.close()
        except Exception:
            error = 'adapter cleanup failed'
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        if a.events and (not client.reader or not client.reader.is_alive()):
            events.close()
    text = ''.join(client.text_parts)
    print(json.dumps(dict(agent=a.agent, model=model, stopReason=stop, error=error,
        elapsed_s=round(time.monotonic() - t0, 1), events=client.event_count, event_counts=client.counts,
        adapter_exit=rc, sessionId=client.session_id, text_chars=len(text), reader_failed=client.reader_failed,
        cleanup_ok=client.close_ok, model_audit=client.model_audit, cancel_ack=client.cancel_ack, terminal_proof=client.terminal_proof,
        usage=client.usage_snapshot(), session_model=client.session_model)), file=sys.stderr)
    if text:
        print(text)
    return 0 if stop == 'end_turn' and not error and rc == 0 and client.close_ok and not client.reader_failed else 1


if __name__ == '__main__':
    raise SystemExit(main())
