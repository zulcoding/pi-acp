#!/usr/bin/env python3
"""Behavior proof for the wait/cancel lifecycle documented in README/SKILL.

The doc-drift guards in test_best_practice.py only assert the words exist;
these tests assert the semantics those words claim, at the wrapper/daemon
call boundary (daemon queue behavior itself is covered end-to-end by
test_acp_session.py: scoped cancel leaves the queued turn to complete,
plain cancel skips it and the session stays usable):

- send without --wait queues and prints turn_id; wait --turn retrieves
  that turn and sends no prompt (no duplicate queued turn).
- cancel --turn forwards only that target; plain cancel forwards no
  target; neither form closes the session.
- send --role rejects a session of the other lane before any prompt.
- run --close closes even when send or wait fails; without --close the
  session stays open.
- acp_session steer/interrupt aliases dispatch to send/cancel.
"""
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import acp_session
import pi_subagent as wrapper


class LifecycleBehavior(unittest.TestCase):
    def setUp(self):
        preset = wrapper.ROLES['sol']
        self.state = dict(
            name='task', status='idle', agent='pi', role='sol',
            permission='deny', daemon_instance='daemon',
            model_effective=preset['model'], model_verified=True,
            model_audit=dict(model_verified=True, thought_level_verified=True),
            daemon_capabilities=dict(cancel_intent_tracking_runtime=True, linked_continuations=True),
            lane=dict(role='sol', instance='daemon', verified=True,
                      model=preset['model'], thought=preset['thought']))
        self.actions = []
        self.fail_at = None
        mock = patch.object(wrapper, 'call', side_effect=self.daemon)
        mock.start()
        self.addCleanup(mock.stop)

    def daemon(self, action, *args, **kwargs):
        self.actions.append((action, args))
        if action == self.fail_at:
            raise wrapper.CallError(f'{action} failed')
        if action in ('status', 'start', 'close'):
            return self.state
        if action == 'send':
            return {'turn_id': 'T1', 'timeout': 10}
        if action == 'wait':
            return dict(role='assistant', turn_id=args[2],
                        stopReason='end_turn', text='done',
                        completed_successfully=True)
        if action == 'cancel':
            return dict(cancel_sent=True, status='idle', lifecycle='idle',
                        turn_id='T1', skipped=0 if '--turn' in args else 2)
        raise AssertionError(f'unexpected daemon action: {action}')

    def cli(self, *args):
        with patch('sys.argv', ['pi_subagent.py', *args]), \
                redirect_stdout(io.StringIO()) as output:
            wrapper.main()
        return json.loads(output.getvalue())

    def action_names(self):
        return [action for action, _ in self.actions]

    def test_send_without_wait_queues_then_wait_sends_nothing(self):
        out = self.cli('send', 'task', '--prompt', 'hi')
        self.assertEqual(out['turn_id'], 'T1')
        self.assertIsNone(out['completed_successfully'])
        self.assertEqual(self.action_names(), ['status', 'send'])

        out = self.cli('wait', 'task', '--turn', 'T1')
        self.assertEqual(out['turn_id'], 'T1')
        self.assertEqual(out['result']['text'], 'done')
        self.assertTrue(out['completed_successfully'])
        # Retrieval added exactly one wait and no second send, so no
        # duplicate turn was queued.
        self.assertEqual(self.action_names(), ['status', 'send', 'wait'])
        self.assertEqual(self.actions[-1],
                         ('wait', ('task', '--turn', 'T1',
                                   '--timeout', str(wrapper.DEFAULT_WAIT))))

    def test_cancel_turn_and_plain_cancel_never_close(self):
        out = self.cli('cancel', 'task', '--turn', 'T1')
        self.assertTrue(out['cancel_sent'])
        self.assertEqual(out['skipped'], 0)
        out = self.cli('cancel', 'task')
        self.assertEqual(out['skipped'], 2)
        self.assertEqual(self.actions,
                         [('cancel', ('task', '--turn', 'T1')),
                          ('cancel', ('task',))])
        self.assertNotIn('close', self.action_names())

    def test_send_role_mismatch_rejected_before_any_prompt(self):
        with self.assertRaises(wrapper.CallError) as caught:
            self.cli('send', 'task', '--prompt', 'hi', '--role', 'astra')
        self.assertEqual(caught.exception.details['error_class'],
                         'lane_blocked')
        self.assertEqual(self.action_names(), ['status'])

        out = self.cli('send', 'task', '--prompt', 'hi', '--role', 'sol')
        self.assertEqual(out['turn_id'], 'T1')
        self.assertEqual(self.action_names(), ['status', 'status', 'send'])

    def test_run_close_closes_even_when_send_or_wait_fails(self):
        for fail_at in ('send', 'wait'):
            with self.subTest(fail_at=fail_at):
                self.actions.clear()
                self.fail_at = fail_at
                with self.assertRaises(wrapper.CallError):
                    self.cli('run', 'sol', '--name', 'task', '--cwd', '.',
                             '--prompt', 'hi', '--timeout', '10', '--close')
                self.assertEqual(self.action_names()[-1], 'close')
                self.assertEqual(self.action_names().count('close'), 1)

    def test_run_without_close_leaves_session_open(self):
        out = self.cli('run', 'sol', '--name', 'task', '--cwd', '.',
                       '--prompt', 'hi', '--timeout', '10')
        self.assertTrue(out['completed_successfully'])
        self.assertNotIn('closed', out)
        self.assertEqual(self.action_names(),
                         ['start', 'status', 'send', 'wait'])

        self.actions.clear()
        self.fail_at = 'wait'
        with self.assertRaises(wrapper.CallError):
            self.cli('run', 'sol', '--name', 'task', '--cwd', '.',
                     '--prompt', 'hi', '--timeout', '10')
        self.assertNotIn('close', self.action_names())


class AcpSessionAliases(unittest.TestCase):
    def dispatch(self, namespace, control_result):
        calls = []

        def fake_control(path, **kwargs):
            calls.append(kwargs)
            return dict(control_result)

        with patch.object(acp_session, 'session_dir',
                          return_value=Path('/nonexistent/task')), \
                patch.object(acp_session, 'control',
                             side_effect=fake_control), \
                redirect_stdout(io.StringIO()) as output:
            code = acp_session.dispatch(namespace)
        return code, json.loads(output.getvalue()), calls

    def test_interrupt_alias_dispatches_to_cancel(self):
        code, out, calls = self.dispatch(
            SimpleNamespace(cmd='interrupt', name='task', turn='T1'),
            dict(cancel_sent=True, skipped=0))
        self.assertEqual(code, 0)
        self.assertTrue(out['cancel_sent'])
        self.assertEqual(calls, [dict(action='cancel', actor='local-cli',
                                      turn_id='T1')])

    def cli(self, argv, control_result):
        """Run acp_session.main() so argv goes through the real parser.

        Direct dispatch() calls cannot catch a removed CLI alias: the
        parser would reject `interrupt`/`steer` before dispatch runs.
        """
        calls = []

        def fake_control(path, **kwargs):
            calls.append(kwargs)
            return dict(control_result)

        with patch('sys.argv', ['acp_session.py', *argv]), \
                patch.object(acp_session, 'session_dir',
                             return_value=Path('/nonexistent/task')), \
                patch.object(acp_session, 'control',
                             side_effect=fake_control), \
                redirect_stdout(io.StringIO()) as output:
            code = acp_session.main()
        return code, json.loads(output.getvalue()), calls

    def test_interrupt_alias_via_cli_parser(self):
        code, out, calls = self.cli(
            ['interrupt', 'task', '--turn', 'T1'],
            dict(cancel_sent=True, skipped=0))
        self.assertEqual(code, 0)
        self.assertTrue(out['cancel_sent'])
        self.assertEqual(calls, [dict(action='cancel', actor='local-cli',
                                      turn_id='T1')])

    def test_steer_alias_via_cli_parser(self):
        code, out, calls = self.cli(
            ['steer', 'task', '--prompt', 'next'],
            dict(status='queued', turn_id='T2', timeout=900))
        self.assertEqual(code, 0)
        self.assertEqual(out['turn_id'], 'T2')
        self.assertIn('queued-next-turn', out['note'])
        self.assertEqual(calls[0]['action'], 'send')
        self.assertEqual(calls[0]['mode'], 'queue')

    def test_steer_alias_dispatches_to_queued_send(self):
        code, out, calls = self.dispatch(
            SimpleNamespace(cmd='steer', name='task', mode='queue',
                            wait=False, prompt='next', file=None,
                            timeout=None, actor='local-cli',
                            lane_instance=None),
            dict(status='queued', turn_id='T2', timeout=900))
        self.assertEqual(code, 0)
        self.assertEqual(out['turn_id'], 'T2')
        self.assertIn('queued-next-turn', out['note'])
        self.assertEqual(calls[0]['action'], 'send')
        self.assertEqual(calls[0]['mode'], 'queue')


if __name__ == '__main__':
    unittest.main()
