"""Offline regression tests for prompt termination proof and silence deadlines."""
import io
import json
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import acp
import acp_session
import pi_subagent
from acp import ACPClient, AdapterRPCError
import test_acp_session as fixtures


class Classify(unittest.TestCase):
    def test_structured_socket(self):
        for msg in ('UND_ERR_SOCKET other side closed', 'read ECONNRESET', 'Error: socket hang up'):
            error = AdapterRPCError('session/prompt', {'code': -32603, 'message': msg})
            self.assertEqual(acp_session.classify_error(error), 'socket_error', msg)
        for error in (OSError('/tmp/socket hang up/file'), RuntimeError('/tmp/ECONNRESET'),
                      AdapterRPCError('session/prompt', 'socket hang up'),
                      AdapterRPCError('session/prompt', {'code': -32603, 'message': 'open /tmp/ECONNRESET'})):
            self.assertNotEqual(acp_session.classify_error(error), 'socket_error')

    def test_timeout(self):
        self.assertEqual(acp_session.classify_error(TimeoutError('x')), 'timeout')

    def test_auth_rejections_beat_socket_phrases(self):
        for status in (401, 403):
            error = AdapterRPCError('session/prompt', {'code': -32603,
                'message': f'HTTP {status} Forbidden; socket hang up'})
            self.assertEqual(acp_session.classify_error(error), 'adapter_error')

    def test_structured_rate_and_upstream_errors_beat_socket_phrases(self):
        for code, message, expected in ((429, 'Too many requests; other side closed', 'rate_limit_429'),
                                        (503, 'Service unavailable; socket hang up', 'upstream_503')):
            with self.subTest(code=code):
                error = acp.AdapterRPCError('session/prompt', {'code': code, 'message': message})
                self.assertEqual(acp_session.classify_error(error), expected)


class CanResume(unittest.TestCase):
    def test_timeout_socket_requires_prompt_proof(self):
        for error_class in ('timeout', 'socket_error'):
            for proof in (None, 'not_dispatched', 'uncertain', 'transport_closed', 'prompt_response', 'cancel_ack'):
                with self.subTest(error_class=error_class, proof=proof):
                    row = dict(stopReason='error', error_class=error_class, error='x', terminal_proof=proof)
                    expected = 'cancel_ack' if error_class == 'timeout' else 'prompt_response'
                    self.assertEqual(pi_subagent.can_resume(row), proof == expected)
                    self.assertFalse(pi_subagent.can_resume(dict(row, cancel_requested=True)))

    def test_other_stops(self):
        self.assertFalse(pi_subagent.can_resume(dict(stopReason='error', error_class='adapter_error',
                                                    terminal_proof='prompt_response')))
        self.assertTrue(pi_subagent.can_resume(dict(stopReason='max_tokens')))
        for extra in (dict(cancel_requested=True), dict(terminal_proof='transport_closed')):
            self.assertFalse(pi_subagent.can_resume(dict(stopReason='max_tokens', **extra)))


class RequestTests(unittest.TestCase):
    def test_prompt_deadline_with_old_and_boundary_activity(self):
        for boundary_activity, wall, write_time, expected_waits in [
                (False, 20, 0, [2, 3]), (True, 20, 0, [2, 2, 3]),
                (True, 3, 0, [2, 1, 3]), (False, 20, 1, [1, 3])]:
            with self.subTest(boundary_activity=boundary_activity, wall=wall, write_time=write_time):
                clock = Mock()
                now = 100
                clock.monotonic.side_effect = lambda: now
                event = Mock()
                event.is_set.return_value = False
                waits = []
                client = ACPClient('fake', {}, io.StringIO())
                client.last_activity = (1, 1)  # Previous turn, then a long idle.

                def send(message, deadline=None):
                    nonlocal now
                    if message['method'] == 'session/prompt':
                        now += write_time

                client._send = send

                def wait(delay):
                    nonlocal now
                    waits.append(delay)
                    now += delay
                    if boundary_activity and len(waits) == 1:
                        client.last_activity = (now, now)  # Inbound just at the old silence deadline.
                    return False

                event.wait.side_effect = wait
                with patch.object(acp, 'time', clock), patch.object(acp.threading, 'Event', return_value=event), \
                        patch.dict(acp.os.environ, PI_ACP_SILENCE_TIMEOUT='2'):
                    with self.assertRaisesRegex(TimeoutError, 'timed out' if wall == 3 else 'silence timeout'):
                        client.request('session/prompt', {}, wall)
                self.assertEqual(waits, expected_waits)
                self.assertTrue(client.prompt_frozen)

    def test_failed_cancel_write_freezes_client_even_if_late_response_arrives(self):
        client = ACPClient('fake', {}, io.StringIO())
        client.session_id = 'fake-session'
        client._send = Mock(side_effect=[TimeoutError('partial prompt write'), BrokenPipeError('cancel write')])
        # Neither write proves that the prompt wasn't delivered.
        with patch.object(client, 'remaining', side_effect=lambda n: 0 if n == 3 else n):
            with self.assertRaises(TimeoutError):
                client.prompt_turn('A', 10)
        self.assertEqual(client.terminal_proof, 'uncertain')
        self.assertTrue(client.prompt_frozen)

        observed = Mock()

        def late_input():
            yield json.dumps(dict(jsonrpc='2.0', id=1, result=dict(stopReason='cancelled')))
            yield json.dumps(dict(jsonrpc='2.0', method='session/update', params=dict(sessionId=client.session_id,
                                  update=dict(sessionUpdate='usage_update', used=99, size=100))))
            # The reader is still live. Observe the public dispatch API before EOF.
            try:
                client.request('session/prompt', {}, 10)
            except RuntimeError as exc:
                observed(str(exc), client.reader_closed, client.usage_snapshot(), client.terminal_proof)

        client.proc = SimpleNamespace(stdout=late_input())
        client._reader()
        observed.assert_called_once_with('adapter unavailable for prompt: prior termination unconfirmed',
                                         False, None, 'uncertain')
        self.assertEqual([c.args[0]['method'] for c in client._send.call_args_list], ['session/prompt', 'session/cancel'])


class TimeoutSessionTests(unittest.TestCase):
    def test_structured_rate_and_upstream_socket_errors_during_cancel_grace_keep_class(self):
        cases = ((429, 429, 'rate_limit_429'), (503, 503, 'upstream_503'),
                 (-32603, 429, 'rate_limit_429'), (-32000, 503, 'upstream_503'))
        for index, (code, status, expected) in enumerate(cases):
            with self.subTest(code=code, http_status=status):
                source = fixtures.FAKE.replace("'long', 'ignore-cancel', 'drift-on-cancel'",
                                              "'long', 'ignore-cancel', 'grace-structured', 'drift-on-cancel'")
                source = source.replace("        if pending is not None and prompt == 'exit-on-cancel':", f"""        if pending is not None and prompt == 'grace-structured':
            send(id=pending, error=dict(code={code}, message='HTTP {status}: provider rejected; socket hang up'))
            pending = None
        elif pending is not None and prompt == 'exit-on-cancel':""")
                source = source.replace("ignore_cancel = prompt == 'ignore-cancel'",
                                        "ignore_cancel = prompt in ('ignore-cancel', 'grace-structured')")
                if index:
                    self.cleanup_session()
                    self.setUp()
                (self.root / 'fake.py').write_text(source)
                self.env.update(PI_ACP_SILENCE_TIMEOUT='1', PI_ACP_SOL_MODEL='gpt-6.2-sol', PI_ACP_SOL_THOUGHT='high')
                fixtures.SessionTests.start_sol(self)
                cmd = [sys.executable, pi_subagent.__file__, 'send', 'task', '--prompt', 'grace-structured',
                       '--wait', '--timeout', '2', '--max-resumes', '2']
                proc = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                out = json.loads(proc.stdout)
                row = out['result']
                self.assertEqual((row['error_class'], row['terminal_proof']), (expected, 'prompt_response'))
                self.assertEqual(out['resume_count'], 0)
                self.assertFalse(out['completed_successfully'])
                self.assertEqual((self.root / 'count').read_text(), '1')
                self.call('close', 'task', check=False)

    def test_generic_http_rejection_socket_errors_during_cancel_grace_are_not_resumed(self):
        for index, status in enumerate((400, 402, 422)):
            with self.subTest(http_status=status):
                if index:
                    self.cleanup_session(); self.setUp()
                source = fixtures.FAKE.replace("'long', 'ignore-cancel', 'drift-on-cancel'",
                                              "'long', 'ignore-cancel', 'grace-structured', 'drift-on-cancel'")
                source = source.replace("        if pending is not None and prompt == 'exit-on-cancel':", f"""        if pending is not None and prompt == 'grace-structured':
            send(id=pending, error=dict(code=-32603, message='HTTP {status} rejection; UND_ERR_SOCKET other side closed'))
            send(id=pending, result=dict(stopReason='cancelled'))
            pending = None
        elif pending is not None and prompt == 'exit-on-cancel':""")
                source = source.replace("ignore_cancel = prompt == 'ignore-cancel'",
                                        "ignore_cancel = prompt in ('ignore-cancel', 'grace-structured')")
                (self.root / 'fake.py').write_text(source)
                self.env.update(PI_ACP_SILENCE_TIMEOUT='1', PI_ACP_SOL_MODEL='gpt-6.2-sol', PI_ACP_SOL_THOUGHT='high')
                fixtures.SessionTests.start_sol(self)
                cmd = [sys.executable, pi_subagent.__file__, 'send', 'task', '--prompt', 'grace-structured',
                       '--wait', '--timeout', '2', '--max-resumes', '2']
                proc = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                out = json.loads(proc.stdout); row = out['result']
                self.assertEqual((row['error_class'], row['terminal_proof']), ('adapter_error', 'prompt_response'))
                self.assertEqual((out['resume_count'], out['completed_successfully']), (0, False))
                self.assertEqual((self.root / 'count').read_text(), '1')
                self.call('close', 'task', check=False)

    def test_auth_rejection_socket_errors_during_cancel_grace_are_not_resumed(self):
        for index, status in enumerate((401, 403)):
            with self.subTest(http_status=status):
                if index:
                    self.cleanup_session(); self.setUp()
                source = fixtures.FAKE.replace("'long', 'ignore-cancel', 'drift-on-cancel'",
                                              "'long', 'ignore-cancel', 'grace-structured', 'drift-on-cancel'")
                source = source.replace("        if pending is not None and prompt == 'exit-on-cancel':", f"""        if pending is not None and prompt == 'grace-structured':
            send(id=pending, error=dict(code=-32603, message='HTTP {status}: forbidden; socket hang up'))
            pending = None
        elif pending is not None and prompt == 'exit-on-cancel':""")
                source = source.replace("ignore_cancel = prompt == 'ignore-cancel'",
                                        "ignore_cancel = prompt in ('ignore-cancel', 'grace-structured')")
                (self.root / 'fake.py').write_text(source)
                self.env.update(PI_ACP_SILENCE_TIMEOUT='1', PI_ACP_SOL_MODEL='gpt-6.2-sol', PI_ACP_SOL_THOUGHT='high')
                fixtures.SessionTests.start_sol(self)
                cmd = [sys.executable, pi_subagent.__file__, 'send', 'task', '--prompt', 'grace-structured',
                       '--wait', '--timeout', '2', '--max-resumes', '2']
                proc = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                out = json.loads(proc.stdout); row = out['result']
                self.assertEqual((row['error_class'], row['terminal_proof']), ('adapter_error', 'prompt_response'))
                self.assertEqual(out['resume_count'], 0)
                self.assertFalse(out['completed_successfully'])
                self.assertEqual((self.root / 'count').read_text(), '1')
                self.call('close', 'task', check=False)

    # Reuse the test harness but not SessionTests' test cases.
    setUp = fixtures.SessionTests.setUp
    cleanup_session = fixtures.SessionTests.cleanup_session
    call = fixtures.SessionTests.call
    start = fixtures.SessionTests.start
    send = fixtures.SessionTests.send
    rows = fixtures.SessionTests.rows
    until = fixtures.SessionTests.until

    def start_failure(self, prompt, *, timeout='10'):
        self.start()
        active = self.call('send', 'task', '--prompt', prompt, '--timeout', timeout)['turn_id']
        self.until(lambda: (self.root / 'count').exists())
        queued = self.send('B')['turn_id']
        return active, queued

    def result(self, turn, code=1):
        proc = self.call('wait', 'task', '--turn', turn, '--timeout', '10', check=False)
        self.assertEqual(proc.returncode, code, proc.stderr)
        return json.loads(proc.stdout)

    def assert_queue_skipped(self, queued):
        row = self.result(queued, code=0)
        self.assertEqual((row['stopReason'], row['completed_successfully']), ('skipped', False))
        self.assertEqual((self.root / 'count').read_text(), '1')

    def test_no_ack_freezes_session_and_discards_prior_queue_at_zero_resumes(self):
        # Exercise the real wrapper, daemon, and adapter together.
        self.env.update(PI_ACP_SILENCE_TIMEOUT='2', PI_ACP_SOL_MODEL='gpt-6.2-sol', PI_ACP_SOL_THOUGHT='high')
        fixtures.SessionTests.start_sol(self)
        cmd = [sys.executable, pi_subagent.__file__, 'send', 'task', '--prompt', 'ignore-cancel',
               '--wait', '--timeout', '10', '--max-resumes', '0']
        with subprocess.Popen(cmd, env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                self.until(lambda: (self.root / 'count').exists())
                queued = self.send('B')['turn_id']
                stdout, stderr = proc.communicate(timeout=12)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertEqual(proc.returncode, 0, stderr)
        out = json.loads(stdout)
        self.assertNotIn('resume_count', out)
        row = out['result']
        self.assertEqual((row['stopReason'], row['error_class'], row['terminal_proof']), ('error', 'timeout', 'uncertain'))
        self.assertFalse(pi_subagent.can_resume(row))
        self.assert_queue_skipped(queued)
        state = self.call('close', 'task')
        self.assertEqual(state['status'], 'error')
        self.assertIs(state['adapter_cleanup_confirmed'], True)
        # Explicit recovery loads history but does not replay either A or B.
        checkpoint = self.path / 'state.json'
        checkpoint.write_text(json.dumps(dict(state, adapter_cleanup_confirmed=False)))
        before = checkpoint.read_bytes()
        refused = self.call('resume', 'task', check=False)
        self.assertEqual(refused.returncode, 1)
        self.assertIn('prior adapter cleanup was not confirmed', refused.stderr)
        self.assertEqual(checkpoint.read_bytes(), before)
        checkpoint.write_text(json.dumps(state))
        self.call('resume', 'task')
        self.assertEqual(self.send('inspect', True)['text'], '2:inspect')

    def test_timeout_with_cancel_ack_skips_queue_and_accepts_only_fresh_send(self):
        active, queued = self.start_failure('long', timeout='2')
        row = self.result(active)
        self.assertEqual((row['error_class'], row['terminal_proof']), ('timeout', 'cancel_ack'))
        self.assertNotIn('cancel_requested', row)  # Watchdog cancel is not an operator cancel.
        self.assertTrue(pi_subagent.can_resume(row))
        self.assert_queue_skipped(queued)
        self.assertEqual(self.call('status', 'task')['error_class'], 'timeout')
        self.assertEqual(self.send('inspect', True)['text'], '2:inspect')

    def test_socket_rpc_proof_and_late_updates_with_explicit_cancel_race(self):
        active, queued = self.start_failure('socket-on-cancel')
        # Targeted cancel normally retains the queue, but not on a timeout or socket error.
        self.assertTrue(self.call('cancel', 'task', '--turn', active)['cancel_sent'])
        row = self.result(active)
        self.assertEqual((row['error_class'], row['terminal_proof']), ('socket_error', 'prompt_response'))
        self.assertIs(row['cancel_requested'], True)
        self.assertFalse(pi_subagent.can_resume(row))
        self.assert_queue_skipped(queued)
        # Wait for a marker following the invalid late chunks, while no prompt is running.
        self.until(lambda: any(e['type'] == 'commands' for e in self.rows('events.jsonl')))
        self.assertFalse(any(e['type'] in ('message', 'thought', 'usage') for e in self.rows('events.jsonl')))
        new = self.send('inspect', True)
        self.assertEqual(new['text'], '2:inspect')
        self.assertIsNone(new['usage']['before'])
        self.assertEqual(new['terminal_proof'], 'prompt_response')
        self.assertNotIn('cancel_requested', new)

    def test_malformed_prompt_reply_is_not_terminal_proof(self):
        active, queued = self.start_failure('invalid-on-cancel')
        self.assertTrue(self.call('cancel', 'task', '--turn', active)['cancel_sent'])
        row = self.result(active)
        self.assertEqual((row['error_class'], row['terminal_proof']), ('adapter_error', 'uncertain'))
        self.assertTrue(row['cancel_requested'])
        self.assert_queue_skipped(queued)

    def test_reader_death_during_timeout_is_not_same_session_proof(self):
        active, queued = self.start_failure('exit-on-cancel', timeout='2')
        row = self.result(active)
        self.assertEqual((row['error_class'], row['terminal_proof']), ('timeout', 'transport_closed'))
        self.assertFalse(pi_subagent.can_resume(row))
        self.assert_queue_skipped(queued)
        self.assertEqual(self.call('close', 'task')['status'], 'error')


if __name__ == '__main__':
    unittest.main()
