"""Offline continuation tests at the wrapper/daemon call boundary."""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import call, patch

import pi_subagent as wrapper


class AutoResumeTest(unittest.TestCase):
    def setUp(self):
        preset = wrapper.ROLES['sol']
        self.state = dict(name='task', status='idle', agent='pi', role='sol', permission='deny',
                          daemon_instance='daemon', model_effective=preset['model'], model_verified=True,
                          model_audit=dict(model_verified=True, thought_level_verified=True),
                          daemon_capabilities=dict(cancel_intent_tracking_runtime=True, linked_continuations=True),
                          lane=dict(role='sol', instance='daemon', verified=True,
                                    model=preset['model'], thought=preset['thought']))
        self.responses = []
        self.turns = []
        mock = patch.object(wrapper, 'call', side_effect=self.daemon)
        self.cli_call = mock.start()
        self.addCleanup(mock.stop)

    def daemon(self, action, *args, **kwargs):
        if action in ('status', 'start', 'close'):
            return self.state
        if action == 'send':
            turn = f'T{len(self.turns) + 1}'
            self.turns.append(call(action, *args, **kwargs))
            return {'turn_id': turn}
        if action == 'wait':
            stop = self.responses[len(self.turns) - 1]
            if isinstance(stop, wrapper.CallError):
                raise stop
            if isinstance(stop, dict):
                return dict(role='assistant', turn_id=args[2], **stop)
            use = len(self.turns) * 10
            return dict(role='assistant', turn_id=args[2], stopReason=stop, text=f'part{len(self.turns)}',
                        outcome={'max_tokens': 'incomplete', 'end_turn': 'completed'}.get(stop, stop),
                        completed_successfully=stop == 'end_turn',
                        error_class=stop if stop in ('context_blocked', 'lane_blocked', 'timeout') else 'none',
                        usage=dict(before={'used': use, 'size': 272000}, after={'used': use + 8, 'size': 272000},
                                   fresh_this_turn=True, billed_cost=None))
        raise AssertionError(f'unexpected daemon action: {action}')

    def cli(self, *args):
        with patch('sys.argv', ['pi_subagent.py', *args]), redirect_stdout(io.StringIO()) as output:
            wrapper.main()
        return json.loads(output.getvalue())

    def send(self, *args):
        return self.cli('send', 'task', '--file', 'brief.md', '--wait', '--timeout', '10', *args)

    def test_continue_then_complete(self):
        self.responses = ['max_tokens', 'end_turn']
        out = self.send('--max-resumes', '2')
        self.assertEqual(self.turns[0], call('send', 'task', '--lane-instance', 'daemon', '--file', 'brief.md',
                                            '--timeout', '10'))
        continuation = self.turns[1].args
        self.assertEqual(continuation[:5], ('send', 'task', '--lane-instance', 'daemon', '--prompt'))
        self.assertEqual(continuation[6:], ('--timeout', '10', '--continuation-of', 'T1'))
        for fragment in ('output limit', 'Continue the task from where it stopped',
                         'Do not repeat completed tool actions or side effects',
                         'Verify the current state before any mutating action', 'If the task is already complete'):
            self.assertIn(fragment, continuation[5])
        self.assertEqual([step.args[0] for step in self.cli_call.call_args_list],
                         ['status', *(['status', 'send', 'wait'] * 2)])
        self.assertEqual(out['resume_count'], 1)
        self.assertEqual(out['stop_reasons'], ['max_tokens', 'end_turn'])
        self.assertEqual(out['resumed_turn_ids'], ['T2'])
        self.assertEqual(out['turn_id'], out['result']['turn_id'])
        self.assertEqual(out['turn_id'], 'T2')
        self.assertEqual(out['result']['text'], 'part1part2')
        self.assertEqual([row['text'] for row in out['segments']], ['part1', 'part2'])
        self.assertEqual([(row['usage']['before']['used'], row['usage']['after']['used']) for row in out['segments']],
                         [(10, 18), (20, 28)])
        self.assertTrue(all(row['usage']['billed_cost'] is None for row in out['segments']))
        self.assertEqual(out['result']['usage'], out['segments'][1]['usage'])
        self.assertEqual(out['session']['context_used'], 28)
        self.assertTrue(out['completed_successfully'])
        self.assertFalse(out['resume_exhausted'])

    def test_run_exhausts_cap_and_closes_once(self):
        self.responses = ['max_tokens'] * 3
        out = self.cli('run', 'sol', '--name', 'task', '--cwd', '.', '--prompt', 'original',
                       '--timeout', '10', '--close', '--max-resumes', '2')
        self.assertEqual([step.args[0] for step in self.cli_call.call_args_list],
                         ['start', 'status', *(['status', 'send', 'wait'] * 3), 'close'])
        self.assertEqual(out['resume_count'], 2)
        self.assertEqual(out['stop_reasons'], self.responses)
        self.assertEqual(out['resumed_turn_ids'], ['T2', 'T3'])
        self.assertEqual(out['result']['outcome'], 'incomplete')
        self.assertFalse(out['completed_successfully'])
        self.assertTrue(out['resume_exhausted'])
        self.assertIn('spawned', out)
        self.assertIn('closed', out)

    def test_does_not_resume_other_stops(self):
        for stop in ('cancelled', 'refusal', 'error', 'context_blocked', 'lane_blocked', 'max_turn_requests',
                     'timeout', 'end_turn'):
            with self.subTest(stop=stop):
                self.responses = [stop]
                self.turns.clear()
                out = self.send('--max-resumes', '3')
                self.assertEqual(len(self.turns), 1)
                self.assertEqual(out['stop_reasons'], [stop])
                self.assertEqual(out['resume_count'], 0)
                self.assertFalse(out['resume_exhausted'])

    def test_cancel_intent_takes_precedence_over_max_tokens(self):
        row = dict(stopReason='max_tokens', error_class='none', completed_successfully=False,
                   cancel_requested=True, text='partial')
        self.assertFalse(wrapper.can_resume(row))
        self.responses = [row]
        out = self.send('--max-resumes', '3')
        self.assertEqual(len(self.turns), 1)
        self.assertTrue(out['ok'])
        self.assertEqual(out['resume_count'], 0)
        self.assertFalse(out['completed_successfully'])
        self.assertFalse(out['resume_exhausted'])

    def test_confirmed_timeout_and_socket_require_opt_in_and_use_recovery_prompt(self):
        for limit in (0, 1):
            for error_class, proof in (('timeout', 'cancel_ack'), ('socket_error', 'prompt_response')):
                with self.subTest(limit=limit, error_class=error_class):
                    self.turns.clear()
                    self.responses = [dict(stopReason='error', error_class=error_class, error='failed', text='partial',
                                           terminal_proof=proof, completed_successfully=False), 'end_turn']
                    out = self.send('--max-resumes', str(limit))
                    self.assertEqual(len(self.turns), 1 + limit)
                    self.assertEqual(out['completed_successfully'], bool(limit))
                    if limit:
                        next_prompt = self.turns[1].args[5]
                        self.assertEqual(next_prompt, wrapper.RECOVERY_PROMPT)
                        self.assertIn('completed or uncertain side effects', next_prompt)
                        self.assertEqual(out['segments'][0]['terminal_proof'], proof)

    def test_uncertain_or_closed_timeout_never_sends_a_continuation(self):
        for limit in (0, 3):
            for proof in (None, 'uncertain', 'transport_closed'):
                with self.subTest(limit=limit, proof=proof):
                    self.turns.clear()
                    self.responses = [dict(stopReason='error', error_class='timeout', error='failed',
                                           terminal_proof=proof, completed_successfully=False)]
                    out = self.send('--max-resumes', str(limit))
                    self.assertFalse(out['completed_successfully'])
                    self.assertFalse(out.get('resume_exhausted'))
                    self.assertEqual(len(self.turns), 1)

    def test_failure_takes_precedence_over_max_tokens(self):
        self.responses = [dict(stopReason='max_tokens', error_class='timeout', completed_successfully=False)]
        out = self.send('--max-resumes', '3')
        self.assertEqual(len(self.turns), 1)
        self.assertEqual(out['error_class'], 'timeout')
        self.assertFalse(out['resume_exhausted'])

    def test_default_and_explicit_zero_keep_legacy_result(self):
        self.responses = ['max_tokens']
        for args in ((), ('--max-resumes', '0')):
            with self.subTest(args=args):
                self.turns.clear()
                out = self.send(*args)
                self.assertEqual(len(self.turns), 1)
                self.assertEqual(out['result']['stopReason'], 'max_tokens')
                self.assertFalse(out['completed_successfully'])
                self.assertNotIn('resume_count', out)

    def test_validation_before_any_acp_call(self):
        for args in (('send', 'task', '--prompt', 'origin', '--wait', '--max-resumes', '4'),
                     ('run', 'sol', '--name', 'task', '--cwd', '.', '--prompt', 'origin', '--max-resumes', '-1'),
                     ('send', 'task', '--prompt', 'origin', '--max-resumes', '1'),
                     ('send', 'task', '--prompt', 'origin', '--max-resumes', '0')):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                self.cli(*args)
            self.assertEqual(err.exception.code, 2)
        self.cli_call.assert_not_called()

    def test_direct_send_rejects_invalid_resume_options_before_side_effects(self):
        cases = [(False, 1, 'requires --wait')]
        cases += [(True, limit, 'between 0 and 3') for limit in (4, -1)]
        cases += [(True, limit, 'must be an integer') for limit in (True, 1.5, '2')]
        with patch.object(wrapper, 'send_once') as send_once:
            for wait, limit, message in cases:
                with self.subTest(wait=wait, limit=limit):
                    with self.assertRaisesRegex(ValueError, message):
                        wrapper.send('task', 'original', None, wait, 10, max_resumes=limit)
                    send_once.assert_not_called()
                    self.cli_call.assert_not_called()

    def test_direct_run_rejects_invalid_resume_limits_before_side_effects(self):
        with patch.object(wrapper, 'spawn') as spawn, patch.object(wrapper, 'send_once') as send_once:
            for limit in (4, -1, True, 1.5, '2'):
                with self.subTest(limit=limit):
                    with self.assertRaises(ValueError):
                        wrapper.run('sol', 'task', '.', 'deny', 'original', None, 10, True, max_resumes=limit)
                    spawn.assert_not_called()
                    send_once.assert_not_called()
                    self.cli_call.assert_not_called()

    def test_positive_limit_requires_runtime_cancel_intent_tracking(self):
        for capabilities in ({}, {'daemon_capabilities': dict(cancel_intent_tracking=True)},
                             {'daemon_capabilities': dict(cancel_intent_tracking_runtime=False)},
                             {'daemon_capabilities': dict(cancel_intent_tracking_runtime=1)},
                             {'daemon_capabilities': dict(cancel_intent_tracking_runtime=True)},
                             {'daemon_capabilities': dict(cancel_intent_tracking_runtime=True, linked_continuations=1)}):
            with self.subTest(capabilities=capabilities):
                self.cli_call.reset_mock()
                self.state.pop('daemon_capabilities', None)
                self.state.update(capabilities)
                with patch.object(wrapper, 'send_once') as send_once:
                    with self.assertRaisesRegex(wrapper.CallError, 'runtime cancel-intent tracking') as raised:
                        self.send('--max-resumes', '2')
                    send_once.assert_not_called()
                self.assertEqual(raised.exception.details['error_class'], 'lane_blocked')
                self.cli_call.assert_called_once_with('status', 'task')
                self.assertEqual(self.turns, [])

    def test_initial_prompt_does_not_reach_daemon_replaced_after_preflight(self):
        old_daemon = dict(self.state, daemon_instance='old', lane=dict(self.state['lane'], instance='old'))
        del old_daemon['daemon_capabilities']
        self.cli_call.side_effect = [self.state, old_daemon]
        with self.assertRaisesRegex(wrapper.CallError, 'lane verification failed'):
            self.send('--max-resumes', '2')
        self.assertEqual(self.cli_call.call_args_list, [call('status', 'task')] * 2)

    def test_direct_send_allows_explicit_zero_without_wait_on_old_daemon(self):
        del self.state['daemon_capabilities']
        out = wrapper.send('task', 'original', None, False, 10, max_resumes=0)
        self.assertEqual([step.args[0] for step in self.cli_call.call_args_list], ['status', 'send'])
        self.assertEqual(out['turn_id'], 'T1')
        self.assertIsNone(out['completed_successfully'])
        self.assertNotIn('resume_count', out)

    def test_direct_run_allows_three_resumes(self):
        self.responses = ['max_tokens'] * 4
        out = wrapper.run('sol', 'task', '.', 'deny', 'original', None, 10, True, max_resumes=3)
        self.assertEqual([step.args[0] for step in self.cli_call.call_args_list],
                         ['start', 'status', *(['status', 'send', 'wait'] * 4), 'close'])
        self.assertEqual(out['resume_count'], 3)
        self.assertTrue(out['resume_exhausted'])

    def test_failed_continuation_row_raises_with_trace(self):
        cases = [
            (dict(stopReason='error', error_class='rate_limit_429', error='HTTP 429: retry later'),
             'rate_limit_429', 'HTTP 429: retry later'),
            (dict(stopReason='end_turn', error_class='none', error='provider error'),
             'adapter_error', 'provider error'),
            (dict(stopReason='max_tokens', error_class='timeout'), 'timeout', 'max_tokens'),
            (dict(stopReason='context_blocked', error_class='context_blocked', error='context headroom exhausted'),
             'context_blocked', 'context headroom exhausted'),
            (dict(stopReason='lane_blocked'), 'lane_blocked', 'lane_blocked'),
        ]
        for row, error_class, error in cases:
            with self.subTest(row=row):
                self.turns.clear()
                self.responses = ['max_tokens', dict(row, text='partial2', completed_successfully=False)]
                with self.assertRaises(wrapper.CallError) as raised:
                    wrapper.send('task', 'original', None, True, 10, max_resumes=3)
                details = raised.exception.details
                self.assertEqual(len(self.turns), 2)
                self.assertFalse(details['ok'])
                self.assertEqual((details['error_class'], details['error']), (error_class, error))
                self.assertEqual((details['name'], details['turn_id']), ('task', 'T2'))
                self.assertEqual(details['resume_count'], 1)
                self.assertEqual(details['resumed_turn_ids'], ['T2'])
                self.assertEqual(details['stop_reasons'], ['max_tokens', row['stopReason']])
                self.assertEqual([segment['text'] for segment in details['segments']], ['part1', 'partial2'])
                self.assertEqual(details['result'], dict(details['segments'][1], text='part1partial2'))
                self.assertFalse(details['completed_successfully'])
                self.assertFalse(details['resume_exhausted'])

    def test_clean_incomplete_continuation_returns_normally(self):
        for stop in ('refusal', 'cancelled', 'max_turn_requests'):
            with self.subTest(stop=stop):
                self.turns.clear()
                self.responses = ['max_tokens', stop]
                out = self.send('--max-resumes', '3')
                self.assertEqual(len(self.turns), 2)
                self.assertTrue(out['ok'])
                self.assertFalse(out['completed_successfully'])
                self.assertFalse(out['resume_exhausted'])
                self.assertEqual(out['stop_reasons'], self.responses)

    def test_first_turn_error_row_keeps_retrieval_semantics(self):
        self.responses = [dict(stopReason='error', error_class='rate_limit_429', error='HTTP 429: retry later',
                               text='partial1', completed_successfully=False)]
        for args in ((), ('--max-resumes', '0'), ('--max-resumes', '2')):
            with self.subTest(args=args):
                self.turns.clear()
                out = self.send(*args)
                self.assertEqual(len(self.turns), 1)
                self.assertTrue(out['ok'])
                self.assertFalse(out['completed_successfully'])
                self.assertEqual(out['error_class'], 'rate_limit_429')
                self.assertEqual(out['result']['error'], 'HTTP 429: retry later')
                if args == ('--max-resumes', '2'):
                    self.assertEqual(out['resume_count'], 0)
                    self.assertFalse(out['resume_exhausted'])
                else:
                    self.assertNotIn('resume_count', out)

    def test_replacement_daemon_is_not_prompted(self):
        self.responses = ['max_tokens']
        original = self.daemon

        def replacement(action, *args, **kwargs):
            if action == 'status' and self.turns:
                return dict(self.state, daemon_instance='new', lane=dict(self.state['lane'], instance='new'))
            return original(action, *args, **kwargs)

        self.cli_call.side_effect = replacement
        with self.assertRaises(wrapper.CallError) as err:
            self.send('--max-resumes', '3')
        self.assertEqual(len(self.turns), 1)
        details = err.exception.details
        self.assertEqual(details['error_class'], 'lane_blocked')
        self.assertEqual(details['stop_reasons'], ['max_tokens'])
        self.assertEqual(details['resume_count'], 0)
        self.assertFalse(details['completed_successfully'])

    def test_run_cleanup_failure_keeps_resume_trace_and_primary_result(self):
        self.responses = ['max_tokens', 'context_blocked']
        original = self.daemon

        def close_fails(action, *args, **kwargs):
            if action == 'close':
                raise wrapper.CallError('cleanup timed out', error_class='timeout')
            return original(action, *args, **kwargs)

        self.cli_call.side_effect = close_fails
        with self.assertRaises(wrapper.CallError) as err:
            self.cli('run', 'sol', '--name', 'task', '--cwd', '.', '--prompt', 'original',
                     '--close', '--max-resumes', '2')
        details = err.exception.details
        self.assertEqual([step.args[0] for step in self.cli_call.call_args_list],
                         ['start', 'status', *(['status', 'send', 'wait'] * 2), 'close'])
        self.assertEqual(details['stop_reasons'], self.responses)
        self.assertEqual(details['resumed_turn_ids'], ['T2'])
        self.assertEqual(details['result']['text'], 'part1part2')
        self.assertEqual(details['error_class'], 'context_blocked')
        self.assertEqual(details['cleanup_error_class'], 'timeout')
        self.assertEqual(details['cleanup_error'], 'cleanup timed out')
        self.assertFalse(details['completed_successfully'])

    def test_resume_error_redacts_copies_without_mutating_results(self):
        first = dict(turn_id='T1', stopReason='max_tokens', text='api_key=fixture-first\n')
        last = dict(turn_id='T2', stopReason='error', error='provider busy',
                    error_class='rate_limit_429', text='Authorization: Bearer fixture-last')
        session = dict(role='sol', lane_instance='daemon')
        initial = dict(turn_id='T1', session=session, result=first, completed_successfully=False)
        failed = dict(turn_id='T2', session=session, result=last, completed_successfully=False)
        timeout = wrapper.CallError('wait timed out', turn_id='T2', result=last)
        for continuation in (failed, timeout):
            with self.subTest(continuation=type(continuation).__name__):
                with patch.object(wrapper, 'send_once', side_effect=[initial, continuation]):
                    with self.assertRaises(wrapper.CallError) as err:
                        wrapper.send('task', 'original', None, True, 10, max_resumes=2)
                details = err.exception.details
                self.assertEqual(details['segments'][0]['text'], 'api_key=[redacted]\n')
                self.assertTrue(details['result']['text'].endswith('Authorization: [redacted]'))
                self.assertNotIn('fixture-', json.dumps(details))
                self.assertEqual(details['resumed_turn_ids'], ['T2'])
                self.assertEqual(first['text'], 'api_key=fixture-first\n')
                self.assertEqual(last['text'], 'Authorization: Bearer fixture-last')

    def test_failed_continuation_redacts_split_credentials_in_both_views(self):
        for left, right in (
            ('Authorization: Bearer ', 'fixture-bearer-suffix'),
            ('token=fixture-', 'secret-suffix'),
        ):
            with self.subTest(left=left):
                self.turns.clear()
                self.responses = [dict(stopReason='max_tokens', text=left, completed_successfully=False),
                                  dict(stopReason='error', error_class='rate_limit_429', error='provider busy',
                                       text=right, completed_successfully=False)]
                with self.assertRaises(wrapper.CallError) as err:
                    self.send('--max-resumes', '2')
                details = err.exception.details
                self.assertEqual([row['text'] for row in details['segments']], ['[redacted]'] * 2)
                self.assertEqual(details['result']['text'], '[redacted]')
                self.assertNotIn(right, json.dumps(details))
                self.assertEqual(details['resumed_turn_ids'], ['T2'])
                self.assertEqual([row['text'] for row in self.responses], [left, right])

    def test_mixed_boundary_and_ordinary_secret_mask_both_views(self):
        # R2 counterexample: boundary-split api_key in segment 1 plus an
        # ordinary password line in segment 2. The joined scrub catches
        # only the password; neither view may expose the first credential.
        segments = [dict(turn_id='T1', stopReason='max_tokens', text='api_'),
                    dict(turn_id='T2', stopReason='error', error_class='rate_limit_429',
                         text='key=fixture-boundary-value\npassword=fixture-ordinary-value\n')]
        details = wrapper.resume_diagnostics(segments, include_result=True)
        self.assertEqual([row['text'] for row in details['segments']], ['[redacted]'] * 2)
        self.assertEqual(details['result']['text'], '[redacted]')
        self.assertNotIn('fixture-', json.dumps(details))
        self.assertEqual(details['resumed_turn_ids'], ['T2'])
        self.assertEqual(segments[1]['text'],
                         'key=fixture-boundary-value\npassword=fixture-ordinary-value\n')

    def test_three_turn_split_credential_masked_despite_prior_text(self):
        # Earlier text glues onto the split label in the full join, so the
        # full joined and per-segment scrubs both miss it; the suffix join
        # from the split boundary recognizes it.
        segments = [dict(turn_id='T1', stopReason='max_tokens', text='prior output'),
                    dict(turn_id='T2', stopReason='max_tokens', text='api_'),
                    dict(turn_id='T3', stopReason='error', error_class='rate_limit_429',
                         text='key=fixture-three-turn-value\n')]
        details = wrapper.resume_diagnostics(segments, include_result=True)
        self.assertEqual([row['text'] for row in details['segments']], ['[redacted]'] * 3)
        self.assertEqual(details['result']['text'], '[redacted]')
        self.assertNotIn('fixture-', json.dumps(details))
        self.assertEqual(details['resumed_turn_ids'], ['T2', 'T3'])

    def test_span_credential_ending_before_final_segment_masked(self):
        # Sol P2: credential record spans segments 1-3, final segment is
        # an ordinary error tail; suffix-only checks can miss the span.
        segments = [dict(turn_id='T1', stopReason='max_tokens', text='{"Author'),
                    dict(turn_id='T2', stopReason='max_tokens',
                         text='ization":"Bearer fixture-span-'),
                    dict(turn_id='T3', stopReason='max_tokens', text='value"}'),
                    dict(turn_id='T4', stopReason='error', error_class='rate_limit_429',
                         text='HTTP 429: provider busy')]
        details = wrapper.resume_diagnostics(segments, include_result=True)
        self.assertEqual([row['text'] for row in details['segments']], ['[redacted]'] * 4)
        self.assertEqual(details['result']['text'], '[redacted]')
        self.assertNotIn('fixture-', json.dumps(details))
        self.assertEqual(details['resumed_turn_ids'], ['T2', 'T3', 'T4'])
    def test_diagnostics_check_spans_with_both_ends_trimmed(self):
        # The prior text glues onto the bare name key; the follow-up text
        # invalidates the end of the record. Only the middle span matches.
        texts = ['prior output', 'name: "Authoriz', 'ation"', '\nFollow-up failed']
        segments = [dict(turn_id=f'T{i}', stopReason='max_tokens' if i < 4 else 'error', text=text)
                    for i, text in enumerate(texts, 1)]
        details = wrapper.resume_diagnostics(segments, include_result=True)
        self.assertEqual([row['text'] for row in details['segments']], ['[redacted]'] * 4)
        self.assertEqual(details['result']['text'], '[redacted]')
        self.assertEqual([row['text'] for row in segments], texts)

    def test_diagnostics_keep_unaffected_segment_text(self):
        for text, expected in (('token=fixture-inside', 'token=[redacted]'), ('partial output', 'partial output')):
            with self.subTest(text=text):
                segments = [dict(turn_id='T1', stopReason='max_tokens', text='prior output\n'),
                            dict(turn_id='T2', stopReason='error', text=text)]
                details = wrapper.resume_diagnostics(segments, include_result=True)
                self.assertEqual([row['text'] for row in details['segments']], ['prior output\n', expected])
                self.assertEqual(details['result']['text'], 'prior output\n' + expected)
                self.assertEqual(segments[1]['text'], text)

    def test_wait_error_redacts_split_credentials_without_a_result_row(self):
        first = dict(turn_id='T1', stopReason='max_tokens', text='token=fixture-')
        second = dict(turn_id='T2', stopReason='max_tokens', text='secret-suffix')
        timeout = wrapper.CallError('wait timed out', turn_id='T3')
        session = dict(role='sol', lane_instance='daemon')
        replies = [dict(turn_id=row['turn_id'], session=session, result=row) for row in (first, second)]
        with patch.object(wrapper, 'send_once', side_effect=[*replies, timeout]):
            with self.assertRaises(wrapper.CallError) as err:
                self.send('--max-resumes', '2')
        details = err.exception.details
        self.assertEqual([row['text'] for row in details['segments']], ['[redacted]'] * 2)
        self.assertNotIn('secret-suffix', json.dumps(details))
        self.assertNotIn('result', details)
        self.assertEqual(details['resumed_turn_ids'], ['T2', 'T3'])
        self.assertEqual(details['stop_reasons'], ['max_tokens', 'max_tokens', None])
        self.assertEqual([first['text'], second['text']], ['token=fixture-', 'secret-suffix'])

    def test_success_preserves_text_but_cleanup_failure_redacts_it(self):
        text = 'api_key=fixture-success\n'
        self.responses = ['max_tokens', dict(stopReason='end_turn', text=text, completed_successfully=True)]
        args = ('sol', 'task', '.', 'deny', 'original', None, 10, True)
        out = wrapper.run(*args, max_resumes=2)
        self.assertTrue(out['completed_successfully'])
        self.assertEqual(out['segments'][1]['text'], text)
        self.assertEqual(out['result']['text'], 'part1' + text)

        self.turns.clear()
        cleanup = wrapper.CallError('cleanup timed out', error_class='timeout')
        with patch.object(wrapper, 'close_spawned', side_effect=cleanup):
            with self.assertRaises(wrapper.CallError) as err:
                wrapper.run(*args, max_resumes=2)
        details = err.exception.details
        self.assertEqual([row['text'] for row in details['segments']], ['[redacted]'] * 2)
        self.assertEqual(details['result']['text'], '[redacted]')
        self.assertNotIn('fixture-success', json.dumps(details))
        self.assertEqual(details['resumed_turn_ids'], ['T2'])
        self.assertTrue(details['completed_successfully'])
        self.assertEqual(details['cleanup_error'], 'cleanup timed out')

    def test_wait_timeout_never_retries(self):
        for prefix in ([], ['max_tokens']):
            with self.subTest(prefix=prefix):
                self.turns.clear()
                self.responses = [*prefix, wrapper.CallError('wait timed out', error_class='timeout',
                                                             status='wait_timeout')]
                with self.assertRaises(wrapper.CallError) as err:
                    self.send('--max-resumes', '3')
                self.assertEqual(len(self.turns), len(prefix) + 1)
                details = err.exception.details
                self.assertEqual(details['error_class'], 'timeout')
                self.assertEqual(details['turn_id'], f'T{len(self.turns)}')
                if prefix:
                    self.assertEqual(details['stop_reasons'], ['max_tokens', None])
                    self.assertEqual(details['resumed_turn_ids'], ['T2'])
                    self.assertFalse(details['completed_successfully'])


if __name__ == '__main__':
    unittest.main()
