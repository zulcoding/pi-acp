"""Offline tests for the ACP v1 monitoring and result contract."""
import fcntl
import importlib.util
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import acp
import acp_session as sessions
import test_acp_session as harness

WRAPPER = Path(__file__).resolve().with_name('pi_subagent.py')
wrapper_spec = importlib.util.spec_from_file_location('test_pi_subagent_wrapper', WRAPPER)
wrapper = importlib.util.module_from_spec(wrapper_spec)
wrapper_spec.loader.exec_module(wrapper)

CREDENTIAL_ERROR = ('upstream rejected credentials: OPENAI_API_KEY=fixture-env; Bearer fixture-bearer; '
                    'api_key="fixture-api value", password: "fixture-pass\\\" tail", token=fixture-token, '
                    'access-token=fixture-access, MY_REFRESH_TOKEN=fixture-refresh')
CREDENTIAL_MARKERS = ('fixture-env', 'fixture-bearer', 'fixture-api', 'fixture-pass', 'fixture-token',
                      'fixture-access', 'fixture-refresh')


ARRAY_HEADERS = {'headers': {'Cookie': ['session=fixture-array-C', {'nested': ['fixture-array-N']}],
                             'Authorization': ['token fixture-array-A'],
                             'Set-Cookie': ['id=fixture-array-S; Path=/', 'id=fixture-array-T']},
                 'input_tokens': 17, 'max_tokens': 21}
ARRAY_MARKERS = ('fixture-array-C', 'fixture-array-N', 'fixture-array-A', 'fixture-array-S', 'fixture-array-T')
HEADER_ERRORS = {'records': [{'value': 'Basic fixture-record-A', 'name': 'Authorization'},
                             {'key': 'Set-Cookie', 'values': ['fixture-record-C']}],
                 'response': {'rawHeaders': ['Accept', 'text/plain', 'Authorization', 'Basic fixture-raw-A',
                                             'X-Custom', 'fixture-raw-custom']},
                 'nested': {'X-Api-Key': ['fixture-keys-A', {'value': 'fixture-keys-B'}]},
                 'input_tokens': 17, 'max_tokens': 21}
HEADER_MARKERS = ('fixture-record-A', 'fixture-record-C', 'fixture-raw-A', 'fixture-raw-custom',
                  'fixture-keys-A', 'fixture-keys-B')
# Node util.inspect output (depth: null, compact: false). No Node dependency in tests.
NODE_HEADERS = """{
  response: {
    rawHeaders: [
      'Accept',
      'text/plain',
      'X-Custom',
      'fixture-node-raw',
      'X-Extra',
      'fixture-node-tail'
    ],
    requestHeaders: {
      'X-Custom': [
        'fixture-node-nested',
        {
          raw: 'fixture-node-object'
        }
      ]
    }
  },
  input_tokens: 17,
  max_tokens: 21
}"""
NODE_MARKERS = ('fixture-node-raw', 'fixture-node-tail', 'fixture-node-nested', 'fixture-node-object')


class DiagnosticRedactionTests(unittest.TestCase):
    def test_header_arrays_nested_quoted_and_single_quoted(self):
        expected = dict(ARRAY_HEADERS, headers='[redacted]')
        serialized = json.dumps(ARRAY_HEADERS)
        for text, clean in [(serialized, json.dumps(expected)),
                            (repr(ARRAY_HEADERS), repr(expected)),
                            (json.dumps(serialized), json.dumps(json.dumps(expected))),
                            (json.dumps(repr(ARRAY_HEADERS)), json.dumps(repr(expected)))]:
            with self.subTest(text=text):
                output = acp.redact_diagnostic(f'upstream denied: {text}')
                self.assertEqual(output, f'upstream denied: {clean}')
                self.assertEqual(acp.redact_diagnostic(output), output)
        self.assertEqual(acp.redact_secrets(ARRAY_HEADERS), expected)

    def test_header_pairs_redact_whole_value_and_keep_siblings(self):
        pairs = [['Cookie', ['fixture-1', {'nested': 'fixture-2'}]], ['Authorization', 'token fixture-3'],
                 ['Set-Cookie', 'fixture-4', 'fixture-5'], ['x-request-id', 'trace-1']]
        expected = ['[redacted]'] * 3 + pairs[-1:]
        self.assertEqual(json.loads(acp.redact_diagnostic(json.dumps(pairs))), expected)
        self.assertEqual(acp.redact_secrets(pairs), expected)
        self.assertEqual(acp.redact_diagnostic(repr([tuple(pair) for pair in pairs])),
                         repr(expected[:-1] + [tuple(expected[-1])]))
        self.assertEqual(acp.redact_diagnostic('error: {"Cookie": ["fixture-truncated'),
                         'error: {"Cookie": "[redacted]"')

    def test_structured_header_containers_and_standalone_records(self):
        expected = {'records': ['[redacted]', '[redacted]'], 'response': {'rawHeaders': '[redacted]'},
                    'nested': {'X-Api-Key': '[redacted]'}, 'input_tokens': 17, 'max_tokens': 21}
        self.assertEqual(acp.redact_secrets(HEADER_ERRORS), expected)
        for render in (json.dumps, repr, lambda obj: json.dumps(json.dumps(obj))):
            with self.subTest(render=render):
                actual = acp.redact_diagnostic(render(HEADER_ERRORS))
                self.assertEqual(actual, render(expected))
                self.assertEqual(acp.redact_diagnostic(actual), actual)

    def test_ambiguous_header_representations_fail_closed(self):
        for text in ('{name:Authorization,value:Basic fixture-header}',
                     'value: Basic fixture-header, name: Authorization',
                     '["Accept", "text/plain", "Cookie", "fixture-header"]',
                     '{"rawHeaders": ["X-Custom", "fixture-header"',
                     '{"X-Api-Key": ["fixture-header"',
                     'rawHeaders=["X-Custom", "fixture-header"]'):
            with self.subTest(text=text):
                self.assertIn('[redacted]', acp.redact_diagnostic(text))
                self.assertNotIn('fixture-header', acp.redact_diagnostic(text))
        self.assertEqual(acp.redact_secrets(['Accept', 'text/plain', 'Cookie', 'fixture-header']), '[redacted]')

    def test_unquoted_node_header_containers_consume_multiline_values(self):
        expected = ('{\n  response: {\n    rawHeaders: [redacted],\n    requestHeaders: [redacted]'
                    '\n  },\n  input_tokens: 17,\n  max_tokens: 21\n}')
        output = acp.redact_diagnostic(NODE_HEADERS)
        self.assertEqual(output, expected)
        self.assertEqual(acp.redact_diagnostic(output), expected)
        for text in (NODE_HEADERS.replace('rawHeaders: [', 'rawHeaders:\n    ['),
                     NODE_HEADERS.replace('fixture-node-raw', r"fixture-node-raw ] \' quoted"),
                     NODE_HEADERS.replace("'fixture-node-raw'", '`fixture-node-raw ] " \'`'),
                     NODE_HEADERS.split("'fixture-node-tail'")[0]):
            for marker in NODE_MARKERS:
                self.assertNotIn(marker, acp.redact_diagnostic(text))
        self.assertEqual(acp.redact_diagnostic('Cookie: [unusual]; session=fixture'), 'Cookie: [redacted]')

    def test_full_authorization_and_cookie_header_lines(self):
        text = 'Authorization: token fixture-A\r\nCookie: theme=dark; session=fixture-C'
        expected = 'Authorization: [redacted]\r\nCookie: [redacted]'
        self.assertEqual(acp.redact_diagnostic(text), expected)
        self.assertEqual(acp.redact_diagnostic(expected), expected)

    def test_preserves_token_counts_in_plain_and_structured_diagnostics(self):
        counts = 'input_tokens=17; max_tokens: 21'
        self.assertEqual(acp.redact_diagnostic(f'token=fixture-value; {counts}'), f'token=[redacted]; {counts}')
        diagnostic = dict(Authorization='token fixture-A', Cookie='theme=dark; session=fixture-C',
                          input_tokens=17, max_tokens=21)
        expected = dict(Authorization='[redacted]', Cookie='[redacted]', input_tokens=17, max_tokens=21)
        scrubbed = acp.redact_diagnostic(json.dumps(diagnostic))
        self.assertEqual(json.loads(scrubbed), expected)
        self.assertEqual(acp.redact_diagnostic(scrubbed), scrubbed)
        self.assertEqual(acp.redact_secrets(diagnostic), expected)


class SilenceTests(unittest.TestCase):
    def test_inbound_activity_resets_monotonic_silence(self):
        client = acp.ACPClient('fake', {}, io.StringIO())
        client.session_id = 'session'
        session = sessions.Session(None, client, dict(status='running'), io.StringIO())
        session.turn_clock = (100, 1000)
        clock = Mock()
        observations = []

        def observe(mono, wall, label):
            clock.monotonic.return_value = mono
            clock.time.return_value = wall
            observations.append((label, session.action({'action': 'status'})))

        def rpc(**body):
            return json.dumps(dict(jsonrpc='2.0', **body))

        def messages():
            observe(5, 905, 'before turn')
            yield rpc(id=42, result={})  # response before the current turn
            observe(100, 1000, 'start')
            observe(219.999, 1, 'before warn')  # wall clock can go backwards
            observe(220, 2, 'warn')
            observe(700, 3, 'hang')
            yield rpc(method='session/update', params=dict(sessionId='session', update=dict(
                sessionUpdate='usage_update', used=10, size=100)))
            observe(701, 4, 'usage')
            yield rpc(method='other/notification')
            observe(702, 5, 'notification')
            yield rpc(id=43, result={})  # even an unmatched response counts
            observe(703, 6, 'response')
            yield '{malformed'

        client.proc = SimpleNamespace(stdout=messages())
        with patch.object(sessions, 'time', clock), patch.object(acp, 'time', clock):
            client._reader()
            after_invalid = session.action({'action': 'status'})
        self.assertEqual([label for label, _ in observations],
                         ['before turn', 'start', 'before warn', 'warn', 'hang', 'usage', 'notification', 'response'])
        states = dict(observations)
        self.assertEqual(states['start']['last_activity_at'], 905)
        self.assertEqual(states['start']['silence_seconds'], 0)
        self.assertEqual(states['before warn']['silence_state'], 'ok')
        self.assertEqual((states['warn']['silence_seconds'], states['warn']['silence_state']), (120, 'warn'))
        self.assertEqual((states['hang']['silence_seconds'], states['hang']['silence_state']), (600, 'hang'))
        for label, last_activity in [('usage', 3), ('notification', 4), ('response', 5)]:
            self.assertEqual(states[label]['last_activity_at'], last_activity)
            self.assertEqual((states[label]['silence_seconds'], states[label]['silence_state']), (1, 'ok'))
        self.assertEqual(client.last_usage['used'], 10)
        self.assertEqual(after_invalid['last_activity_at'], 5)
        self.assertEqual(after_invalid['turn_started_at'], 1000)
        self.assertEqual(after_invalid['turn_elapsed_seconds'], 603)
        self.assertFalse(session.cancelled.is_set())

    def test_lifecycle_precedence_and_nonbusy_timing(self):
        states = [({'status': 'error', 'last_error': 'starting'}, 'starting'),
                  ({'status': 'ready'}, 'ready'), ({'status': 'idle'}, 'idle'),
                  ({'status': 'running'}, 'busy'), ({'status': 'error'}, 'error'),
                  ({'status': 'running', 'lifecycle': 'closing'}, 'closing'),
                  ({'status': 'closed'}, 'closed'), ({'status': 'error', 'stale': True}, 'stale')]
        with patch.object(sessions.time, 'monotonic', return_value=900):
            for saved, lifecycle in states:
                with self.subTest(lifecycle=lifecycle):
                    out = sessions.status_view(dict(saved, _activity_clock=(5, 1005), _turn_clock=(10, 1010)))
                    self.assertEqual(out['lifecycle'], lifecycle)
                    self.assertEqual(out['schema_version'], 1)
                    if lifecycle == 'busy':
                        self.assertEqual(out['silence_state'], 'hang')
                        self.assertEqual(out['turn_elapsed_seconds'], 890)
                    else:
                        self.assertEqual(out['silence_state'], 'ok')
                        self.assertIsNone(out['turn_started_at'])
                        self.assertIsNone(out['turn_elapsed_seconds'])

    def test_close_action_keeps_legacy_status_during_teardown(self):
        session = sessions.Session(None, Mock(), dict(status='idle', turns_completed=0), io.StringIO())
        with patch.object(sessions, 'atomic_state') as save:
            result = session.action({'action': 'close'})
        self.assertEqual((result['status'], result['lifecycle'], result['schema_version']), ('closing', 'closing', 1))
        checkpoint = save.call_args.args[1]
        self.assertEqual((checkpoint['status'], checkpoint['lifecycle']), ('idle', 'closing'))
        self.assertEqual(session.action({'action': 'status'})['lifecycle'], 'closing')

    def test_queue_cleanup_preserves_explicit_terminal_class(self):
        transcript = io.StringIO()
        session = sessions.Session(None, Mock(), dict(status='running', turns_completed=0), transcript)
        session.queue.append(('queued', 'prompt', 10))
        with patch.object(sessions, 'atomic_state'):
            session.fail('provider declined', turn_id='active', error_class='upstream_503')
        skipped = json.loads(transcript.getvalue())
        self.assertEqual((skipped['stopReason'], skipped['error_class']), ('skipped', 'none'))
        status = session.action({'action': 'status'})
        self.assertEqual((status['last_error'], status['error_class']), ('provider declined', 'upstream_503'))

    def test_cancel_transport_error_preserves_queue_acceptance(self):
        for action in ('cancel', 'send', 'close'):
            with self.subTest(action=action):
                client = Mock(reader_closed=False)
                client.cancel_current.side_effect = (TimeoutError('adapter write timed out') if action == 'cancel'
                                                     else BrokenPipeError(CREDENTIAL_ERROR))
                session = sessions.Session(None, client, dict(status='running', timeout=10, turns_completed=0), io.StringIO())
                session.worker = Mock()
                session.current = 'active'
                with patch.object(sessions, 'atomic_state'):
                    result = sessions.execute_control(session, dict(action=action, mode='interrupt_restart', prompt='next'))
                self.assertFalse(result['cancel_sent'])
                self.assertEqual(result['error_class'], 'timeout' if action == 'cancel' else 'adapter_error')
                self.assertEqual(result['cancel_send_error_class'], result['error_class'])
                self.assertIn('timed out' if action == 'cancel' else 'upstream rejected', result['cancel_send_error'])
                for value in CREDENTIAL_MARKERS:
                    self.assertNotIn(value, result['cancel_send_error'])
                self.assertEqual(session.action(dict(action='status'))['cancel_send_error'], result['cancel_send_error'])
                if action == 'send':
                    self.assertEqual(result['status'], 'interrupt_restart_queued')
                    self.assertEqual(session.queue[0][:2], (result['turn_id'], 'next'))
                client.cancel_current.side_effect = None
                client.cancel_current.return_value = False
                with patch.object(sessions, 'atomic_state'):
                    retry = sessions.execute_control(session, dict(action='cancel'))
                self.assertFalse(retry['cancel_sent'])
                self.assertNotIn('cancel_send_error', retry)
                self.assertEqual(retry['error_class'], 'none')
                session.finish('active', 'max_tokens')
                row = json.loads(session.transcript.getvalue().splitlines()[-1])
                self.assertIs(row['cancel_requested'], True)

    def test_cancel_cli_signals_failure_but_restart_keeps_accepted_id(self):
        failure = dict(cancel_sent=False, cancel_send_error='pipe closed', cancel_send_error_class='adapter_error',
                       error_class='adapter_error', turn_id='accepted')
        for args, code in [(['cancel', 'test'], 1),
                           (['send', 'test', '--mode', 'interrupt_restart', '--prompt', 'next'], 0)]:
            with self.subTest(args=args), patch.object(sys, 'argv', ['acp_session.py', *args]), \
                 patch.object(sessions, 'control', return_value=failure), patch('sys.stdout', io.StringIO()) as stdout:
                self.assertEqual(sessions.main(), code)
                self.assertEqual(json.loads(stdout.getvalue()), failure)

    def test_typed_local_exceptions_precede_text_heuristics(self):
        for exc in (FileNotFoundError(2, 'No such file', 'pr-429.md'),
                    PermissionError(13, 'Permission denied', '/tmp/review-503'),
                    ValueError('Invalid cwd: too-many-requests')):
            self.assertEqual(sessions.classify_error(exc), 'adapter_error')
        for text in ('missing pr-429.md', 'missing path/review-503'):
            self.assertEqual(sessions.classify_error(text), 'adapter_error')
        self.assertEqual(sessions.classify_error(acp.AdapterRPCError('test', {'code': 429, 'message': 'busy'})),
                         'rate_limit_429')

    def test_classification(self):
        for exc, label in [(RuntimeError('429: Too Many Requests'), 'rate_limit_429'),
                           (RuntimeError('HTTP 503'), 'upstream_503'),
                           (TimeoutError(), 'timeout'), (RuntimeError('request timed out'), 'timeout'),
                           (RuntimeError('transport failed'), 'adapter_error'),
                           (acp.PromptBlocked('context_blocked', 'hold'), 'context_blocked'),
                           (acp.PromptBlocked('lane_blocked', 'hold'), 'lane_blocked'), (None, 'none')]:
            with self.subTest(label=label):
                self.assertEqual(sessions.classify_error(exc), label)


class SchemaIntegrationTests(unittest.TestCase):
    setUp = harness.SessionTests.setUp
    cleanup_session = harness.SessionTests.cleanup_session
    call = harness.SessionTests.call
    start = harness.SessionTests.start
    send = harness.SessionTests.send
    until = harness.SessionTests.until

    def test_live_status_actions_and_turn_results(self):
        start = self.start()
        self.assertEqual((start['lifecycle'], start['status'], start['schema_version']), ('ready', 'idle', 1))
        idle = self.call('status', 'task')
        self.assertEqual((idle['lifecycle'], idle['error_class']), ('idle', 'none'))
        self.assertIs(idle['daemon_capabilities']['cancel_intent_tracking_runtime'], True)
        self.assertIsInstance(idle['last_activity_at'], (int, float))
        queued = self.send('long')
        self.assertEqual((queued['status'], queued['schema_version']), ('queued', 1))
        self.until(lambda: (self.root / 'count').exists())
        busy = self.call('status', 'task')
        self.assertEqual((busy['status'], busy['lifecycle']), ('running', 'busy'))
        self.assertIsInstance(busy['turn_started_at'], (int, float))
        self.assertGreaterEqual(busy['turn_elapsed_seconds'], busy['silence_seconds'])
        turn = queued['turn_id']
        proc = self.call('wait', 'task', '--turn', turn, '--timeout', '1', check=False)
        self.assertEqual(proc.returncode, 1)
        out = json.loads(proc.stderr)
        self.assertEqual((out['schema_version'], out['error_class']), (1, 'timeout'))
        self.assertEqual(self.call('cancel', 'task')['schema_version'], 1)
        result = json.loads(self.call('wait', 'task', '--turn', turn, check=False).stdout)
        self.assertEqual((result['schema_version'], result['stopReason'], result['error_class']), (1, 'cancelled', 'none'))
        self.assertEqual(self.call('list')[0]['schema_version'], 1)
        for _ in range(2):
            closed = self.call('close', 'task')
            self.assertEqual((closed['schema_version'], closed['lifecycle'], closed['status']), (1, 'closed', 'closed'))

    def test_stale_close_keeps_legacy_status_and_does_not_contact_socket(self):
        self.path.parent.mkdir(mode=0o700)
        self.path.mkdir(mode=0o700)
        for state in [dict(status='running'), dict(status='error', last_error='starting'),
                      dict(status='idle', lifecycle='closing')]:
            with self.subTest(state=state), socket.socket(socket.AF_UNIX) as sock:
                # Simulate a dead daemon: saved live state and abandoned socket, no lock owner.
                endpoint = self.path / 'control.sock'
                endpoint.unlink(missing_ok=True)
                sock.bind(str(endpoint))
                endpoint.chmod(0o600)
                sessions.atomic_state(self.path, dict(state, daemon_instance='old'))
                for args in [('status', 'task'), ('close', 'task', '--lane-instance', 'old'), ('close', 'task')]:
                    out = self.call(*args)
                    self.assertEqual((out['status'], out['lifecycle'], out['stale']), ('error', 'stale', True))
                    self.assertEqual((out['schema_version'], out['silence_state']), (1, 'ok'))
                wrong = self.call('close', 'task', '--lane-instance', 'different', check=False)
                self.assertEqual(wrong.returncode, 1)
                self.assertEqual(json.loads(wrong.stderr)['error_class'], 'lane_blocked')

    def test_rpc_error_preserves_message_and_class_across_turn_and_status(self):
        source = harness.FAKE.replace("        ignore_cancel = prompt == 'ignore-cancel'", """
        if prompt == 'reject':
            send(id=rid, error=dict(code=429, message='provider declined; please retry',
                                    data={'api_key': 'fixture-structured-value'}))
            pending = None
            continue
        ignore_cancel = prompt == 'ignore-cancel'""")
        (self.root / 'fake.py').write_text(source)
        self.start()
        proc = self.call('send', 'task', '--prompt', 'reject', '--wait', check=False)
        self.assertEqual(proc.returncode, 1)
        row = json.loads(proc.stdout)
        self.assertEqual((row['schema_version'], row['stopReason'], row['error_class']), (1, 'error', 'rate_limit_429'))
        self.assertEqual(row['error'], 'provider declined; please retry')
        status = self.call('status', 'task')
        self.assertEqual((status['lifecycle'], status['error_class']), ('error', row['error_class']))
        self.assertEqual(status['last_error'], row['error'])
        self.assertEqual(status['terminal_error']['error_class'], row['error_class'])
        for name in ('state.json', 'transcript.jsonl', 'events.jsonl', 'daemon.log'):
            self.assertNotIn('fixture-structured-value', (self.path / name).read_text())

    def test_startup_error_class_and_redaction_on_cli(self):
        source = harness.FAKE.replace("message='bad model'",
            "message='HTTP 503 unavailable (Authorization: Bearer fixture-sensitive-value)'")
        (self.root / 'fake.py').write_text(source)
        proc = self.call('start', 'fake', '--name', 'task', '--cwd', str(self.root), '--model', 'bad', check=False)
        self.assertEqual(proc.returncode, 1)
        out = json.loads(proc.stderr)
        self.assertEqual((out['schema_version'], out['error_class']), (1, 'upstream_503'))
        self.assertIn('HTTP 503 unavailable', out['error'])
        self.assertNotIn('fixture-sensitive-value', out['error'])
        self.assertEqual(self.call('status', 'task')['last_error'], out['error'])

    def test_readers_do_not_look_like_a_live_daemon(self):
        self.path.parent.mkdir(mode=0o700)
        self.path.mkdir(mode=0o700)
        sessions.atomic_state(self.path, {'status': 'running'})
        with sessions.private_file(self.path / 'daemon.lock', 'a+') as reader:
            fcntl.flock(reader, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.assertEqual(self.call('status', 'task')['lifecycle'], 'stale')
            self.assertEqual(self.call('list')[0]['lifecycle'], 'stale')
            self.assertEqual(self.call('close', 'task')['lifecycle'], 'stale')
            fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.call('status', 'task')['lifecycle'], 'busy')

    def test_busy_checkpoint_never_reports_a_hang(self):
        self.start()
        active = self.send('long')['turn_id']
        self.until(lambda: (self.root / 'count').exists())
        saved = sessions.read_state(self.path)
        saved['_activity_clock'] = saved['_turn_clock'] = (sessions.time.monotonic() - 900, 1000)
        sessions.atomic_state(self.path, saved)
        # The actual adapter has sent recent activity; the checkpoint is intentionally stale.
        live = self.call('status', 'task')
        self.assertEqual(live['silence_state'], 'ok')
        self.assertIsNotNone(live['silence_seconds'])
        self.assertGreater(live['last_activity_at'], 1000)
        fallback = self.call('list')[0]
        with patch.object(sessions, 'session_dir', return_value=self.path), \
             patch.object(sessions, 'control', side_effect=TimeoutError), patch('sys.stdout', io.StringIO()) as stdout:
            self.assertEqual(sessions.dispatch(SimpleNamespace(cmd='status', name='task')), 0)
            unavailable = json.loads(stdout.getvalue())
        for out in (fallback, unavailable):
            self.assertEqual((out['lifecycle'], out['current_turn_id']), ('busy', active))
            self.assertEqual(out['silence_state'], 'ok')
            self.assertIsNone(out['last_activity_at'])
            self.assertIsNone(out['silence_seconds'])
        self.call('cancel', 'task')

    def test_rpc_diagnostics_scrub_credentials_in_setup_events_and_direct_cli(self):
        source = harness.FAKE.replace("        if p['configId'] == 'model':", f"""
        if p['configId'] == 'thought_level':
            print('token=fixture-stderr', file=sys.stderr, flush=True)
            send(id=rid, error=dict(code=503, message={CREDENTIAL_ERROR!r}))
            continue
        if p['configId'] == 'model':""")
        (self.root / 'fake.py').write_text(source)
        arguments = ('--cwd', str(self.root), '--thought-level', 'max')
        startup = self.call('start', 'pi', '--name', 'task', *arguments, check=False)
        direct = subprocess.run([sys.executable, str(harness.CLI.with_name('acp.py')), 'run', 'pi',
                                 '--prompt', 'unused', *arguments], env=self.env, capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(startup.returncode, 1)
        self.assertEqual(direct.returncode, 1)
        self.assertEqual(json.loads(startup.stderr)['error_class'], 'upstream_503')
        state = self.call('status', 'task')
        self.assertIn('upstream rejected credentials', state['last_error'])
        events = (self.path / 'events.jsonl').read_text()
        self.assertIn('thought_level_set_failed', events)
        self.assertIn('thought_level_set_failed', direct.stderr)
        for output in (startup.stderr, direct.stderr, events, (self.path / 'daemon.log').read_text(),
                       json.dumps(state), (self.path / 'state.json').read_text()):
            for value in (*CREDENTIAL_MARKERS, 'fixture-stderr'):
                self.assertNotIn(value, output)

    def test_wrapper_and_daemon_scrub_nested_array_headers(self):
        variants = (json.dumps(ARRAY_HEADERS), repr(ARRAY_HEADERS), json.dumps(json.dumps(ARRAY_HEADERS)))
        message = 'HTTP 429: ' + '\n'.join(variants)
        source = harness.FAKE.replace("        ignore_cancel = prompt == 'ignore-cancel'", f"""
        if prompt == 'array-headers':
            send(id=rid, error=dict(code=429, message={message!r}))
            pending = None
            continue
        ignore_cancel = prompt == 'ignore-cancel'""")
        (self.root / 'fake.py').write_text(source)
        proc = subprocess.run([sys.executable, str(WRAPPER), 'run', 'sol', '--name', 'task',
                               '--cwd', str(self.root), '--prompt', 'array-headers', '--timeout', '10', '--close'],
                              env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)['result']
        state = self.call('status', 'task')
        wrapped = subprocess.run([sys.executable, str(WRAPPER), 'status', 'task'],
                                 env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(wrapped.returncode, 0, wrapped.stderr)
        self.assertEqual(result['error_class'], 'rate_limit_429')
        for diagnostic in (result['error'], state['last_error'], json.loads(wrapped.stdout)['last_error']):
            self.assertEqual(diagnostic.count('[redacted]'), 3)
            self.assertIn('"input_tokens": 17', diagnostic)
            self.assertIn('"max_tokens": 21', diagnostic)
        for output in (proc.stdout, proc.stderr, wrapped.stdout, wrapped.stderr, json.dumps(state),
                       (self.path / 'state.json').read_text(), (self.path / 'transcript.jsonl').read_text()):
            for value in ARRAY_MARKERS:
                self.assertNotIn(value, output)

    def test_header_records_raw_headers_and_api_key_arrays_do_not_escape(self):
        message = 'HTTP 429: ' + json.dumps(HEADER_ERRORS) + '\nNode inspect: ' + NODE_HEADERS
        source = harness.FAKE.replace("        ignore_cancel = prompt == 'ignore-cancel'", f"""
        if prompt == 'header-errors':
            update('diagnostic', payload={HEADER_ERRORS!r}, message={message!r})
            send(id=rid, error=dict(code=429, message={message!r}))
            pending = None
            continue
        ignore_cancel = prompt == 'ignore-cancel'""")
        (self.root / 'fake.py').write_text(source)
        args = [sys.executable, str(WRAPPER)]
        run = subprocess.run([*args, 'run', 'sol', '--name', 'task', '--cwd', str(self.root),
                              '--prompt', 'header-errors', '--timeout', '10', '--close'],
                             env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout)['result']['error_class'], 'rate_limit_429')
        status = subprocess.run([*args, 'status', 'task'], env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(status.returncode, 0, status.stderr)
        diagnostic = json.loads(status.stdout)['last_error']
        self.assertIn('"input_tokens": 17', diagnostic)
        self.assertIn('rawHeaders: [redacted],\n    requestHeaders: [redacted]', diagnostic)
        self.assertIn('max_tokens: 21', diagnostic)
        events = (self.path / 'events.jsonl').read_text()
        event = next(row for row in map(json.loads, events.splitlines()) if row['type'] == 'diagnostic')
        self.assertEqual(event['data']['payload']['response']['rawHeaders'], '[redacted]')
        self.assertEqual(event['data']['payload']['max_tokens'], 21)
        for output in (run.stdout, run.stderr, status.stdout, status.stderr, events,
                       json.dumps(self.call('status', 'task')), (self.path / 'state.json').read_text(),
                       (self.path / 'transcript.jsonl').read_text()):
            for value in (*HEADER_MARKERS, *NODE_MARKERS):
                self.assertNotIn(value, output)

    def test_wrapper_close_after_429_keeps_primary_failure(self):
        message = (CREDENTIAL_ERROR + '\nAuthorization: token fixture-A\n'
                   'Cookie: theme=dark; session=fixture-C\ninput_tokens=17; max_tokens: 21')
        source = harness.FAKE.replace("        ignore_cancel = prompt == 'ignore-cancel'", f"""
        if prompt == 'reject':
            send(id=rid, error=dict(code=429, message={message!r}))
            pending = None
            continue
        ignore_cancel = prompt == 'ignore-cancel'""")
        (self.root / 'fake.py').write_text(source)
        proc = subprocess.run([sys.executable, str(WRAPPER), 'run', 'sol', '--name', 'task',
                               '--cwd', str(self.root), '--prompt', 'reject', '--timeout', '10', '--close'],
                              env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)  # successful result retrieval, not successful turn
        out = json.loads(proc.stdout)
        self.assertEqual((out['error_class'], out['completed_successfully']), ('rate_limit_429', False))
        self.assertTrue(out['closed']['adapter_cleanup_confirmed'])
        self.assertEqual(out['closed']['lifecycle'], 'error')
        status = self.call('status', 'task')
        for diagnostic in (out['result']['error'], status['last_error'], status['terminal_error']['message']):
            self.assertIn('Authorization: [redacted]\nCookie: [redacted]', diagnostic)
            self.assertIn('input_tokens=17; max_tokens: 21', diagnostic)
        for output in (proc.stdout, proc.stderr, json.dumps(status), (self.path / 'state.json').read_text(),
                       (self.path / 'transcript.jsonl').read_text()):
            for value in (*CREDENTIAL_MARKERS, 'fixture-A', 'theme=dark', 'fixture-C'):
                self.assertNotIn(value, output)

    def test_wrapper_does_not_resume_max_tokens_after_cancel_request(self):
        source = harness.FAKE.replace("prompt not in ('long',", "prompt not in ('cancel-race', 'long',")
        source = source.replace("            finish('cancelled')",
                                "            finish('max_tokens' if prompt == 'cancel-race' else 'cancelled')")
        (self.root / 'fake.py').write_text(source)
        args = [sys.executable, str(WRAPPER), 'run', 'sol', '--name', 'task', '--cwd', str(self.root),
                '--prompt', 'cancel-race', '--timeout', '10', '--max-resumes', '2']
        with subprocess.Popen(args, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            self.until(lambda: (self.root / 'count').exists())
            active = self.call('status', 'task')['current_turn_id']
            self.assertTrue(active)
            cancel = self.call('cancel', 'task', '--turn', active)
            self.assertTrue(cancel['cancel_sent'])
            stdout, stderr = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, stderr)
        out = json.loads(stdout)
        self.assertTrue(out['ok'])
        self.assertEqual(out['turn_id'], active)
        self.assertEqual(out['stop_reasons'], ['max_tokens'])
        self.assertIs(out['result']['cancel_requested'], True)
        self.assertFalse(out['completed_successfully'])
        self.assertFalse(out['resume_exhausted'])
        self.assertEqual(out['resume_count'], 0)
        self.assertEqual(out['resumed_turn_ids'], [])
        self.assertEqual((self.root / 'count').read_text(), '1')
        self.assertEqual(self.call('wait', 'task', '--turn', active), out['segments'][0])

    def test_wrapper_continuation_429_exits_one_with_redacted_trace_and_closes(self):
        api_secret, split_secret = 'fixture-api-secret', 'fixture-split'
        texts = ['prefix', f'api_key={api_secret}\nAuthorization: Bearer ', split_secret]
        self.assert_continuation_429_masks_trace(texts, api_secret, split_secret)

    def test_wrapper_continuation_429_masks_header_split_before_final_turn(self):
        marker = 'fixture-boundary-value'
        texts = [f'{{"value":"{marker}","name":"Authoriz', 'ation"', '\nFollow-up failed']
        self.assert_continuation_429_masks_trace(texts, marker)

    def assert_continuation_429_masks_trace(self, texts, *secrets):
        message = 'HTTP 429: provider busy'
        source = harness.FAKE.replace("        ignore_cancel = prompt == 'ignore-cancel'", f"""
        if prompt in ('original', {wrapper.CONTINUE_PROMPT!r}):
            update('agent_message_chunk', content=dict(type='text', text={texts!r}[count - 1]))
            if count < 3:
                update('usage_update', used=1000, size=272000)
                send(id=rid, result=dict(stopReason='max_tokens'))
            else:
                send(id=rid, error=dict(code=429, message={message!r}))
            pending = None
            continue
        ignore_cancel = prompt == 'ignore-cancel'""")
        (self.root / 'fake.py').write_text(source)
        proc = subprocess.run([sys.executable, str(WRAPPER), 'run', 'sol', '--name', 'task',
                               '--cwd', str(self.root), '--prompt', 'original', '--timeout', '10',
                               '--close', '--max-resumes', '2'],
                              env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 1, (proc.stdout, proc.stderr))
        self.assertEqual(proc.stdout, '')
        out = json.loads(proc.stderr)
        self.assertFalse(out['ok'])
        self.assertEqual((out['error_class'], out['error']), ('rate_limit_429', message))
        self.assertEqual(out['name'], 'task')
        self.assertEqual(out['resume_count'], 2)
        self.assertEqual(out['stop_reasons'], ['max_tokens', 'max_tokens', 'error'])
        self.assertEqual(out['resumed_turn_ids'], [row['turn_id'] for row in out['segments'][1:]])
        self.assertEqual(out['turn_id'], out['segments'][-1]['turn_id'])
        for secret in secrets:
            self.assertNotIn(secret, proc.stderr)
        self.assertEqual([row['text'] for row in out['segments']], ['[redacted]'] * 3)
        self.assertEqual(out['result'], dict(out['segments'][-1], text='[redacted]'))
        self.assertFalse(out['resume_exhausted'])
        self.assertFalse(out['completed_successfully'])
        self.assertTrue(self.call('status', 'task')['adapter_cleanup_confirmed'])

    def test_close_cli_keeps_primary_and_secondary_diagnostics(self):
        state = {'status': 'error', 'terminal_error': {'message': 'provider busy', 'error_class': 'rate_limit_429'},
                 'error_class': 'rate_limit_429', 'last_error': 'provider busy',
                 'cleanup_error': 'adapter cleanup incomplete', 'cleanup_error_class': 'adapter_error'}
        self.path.parent.mkdir(mode=0o700)
        self.path.mkdir(mode=0o700)
        sessions.atomic_state(self.path, state)
        proc = self.call('close', 'task', check=False)
        self.assertEqual(proc.returncode, 1)
        out = json.loads(proc.stdout)
        self.assertEqual((out['error_class'], out['cleanup_error_class']), ('rate_limit_429', 'adapter_error'))
        self.assertEqual(out['last_error'], 'provider busy')
        with patch.object(wrapper.subprocess, 'run', return_value=proc):
            with self.assertRaises(wrapper.CallError) as raised:
                wrapper.call('close', 'task')
        self.assertEqual(raised.exception.details['error_class'], 'rate_limit_429')
        self.assertEqual(raised.exception.details['cleanup_error_class'], 'adapter_error')

    def test_wrapper_close_failure_preserves_turn_and_cleanup_classes(self):
        sent = {'turn_id': 'T', 'result': {'error_class': 'rate_limit_429', 'error': 'retry later'}}
        cleanup = wrapper.CallError('could not confirm cleanup', error_class='timeout')
        with patch.object(wrapper, 'spawn', return_value={'lane_instance': 'instance'}), \
             patch.object(wrapper, 'send', return_value=sent), patch.object(wrapper, 'close_spawned', side_effect=cleanup):
            with self.assertRaises(wrapper.CallError) as raised:
                wrapper.run('sol', 'test', '.', 'deny', 'prompt', None, 10, True)
        self.assertEqual(raised.exception.details['error_class'], 'rate_limit_429')
        self.assertEqual(raised.exception.details['cleanup_error_class'], 'timeout')
        self.assertEqual(raised.exception.details['cleanup_error'], 'could not confirm cleanup')
        self.assertEqual(str(raised.exception), 'retry later')

    def test_astra_permission_allow_is_a_lane_error(self):
        with patch.object(wrapper, 'call') as call:
            with self.assertRaises(wrapper.CallError) as raised:
                wrapper.spawn('astra', 'test', '.', 'allow', 10)
        call.assert_not_called()
        self.assertEqual(raised.exception.details['error_class'], 'lane_blocked')

    def test_wrapper_status_preserves_legacy_fields_and_exposes_v1(self):
        self.start()
        proc = subprocess.run([sys.executable, str(WRAPPER), 'status', 'task'],
                              env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual((out['ok'], out['name'], out['status']), (True, 'task', 'idle'))
        self.assertEqual((out['schema_version'], out['lifecycle'], out['error_class']), (1, 'idle', 'none'))
        self.assertEqual(out['silence_state'], 'ok')
        self.assertIsNotNone(out['last_activity_at'])
        self.assertIsNone(out['turn_elapsed_seconds'])


if __name__ == '__main__':
    unittest.main()
