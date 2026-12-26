#!/usr/bin/env python3
"""Regression: send --wait outlives the effective prompt deadline.

Dot R1 pi-acp #12 P2: with --timeout omitted the client waited exactly
1800s while the daemon inherited the session timeout (custom spawn can
exceed 1800), racing terminal proof. The daemon now echoes the effective
timeout in its acceptance and both clients wait effective + 120s grace.
"""
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import acp_session
import pi_subagent


class SendWaitLimit(unittest.TestCase):
    def test_explicit_override(self):
        self.assertEqual(acp_session.send_wait_limit(60, dict(turn_id='t', timeout=60)), 180)

    def test_omitted_default_spawn(self):
        self.assertEqual(acp_session.send_wait_limit(None, dict(turn_id='t', timeout=1800)), 1920)

    def test_omitted_custom_spawn_over_default(self):
        self.assertEqual(acp_session.send_wait_limit(None, dict(turn_id='t', timeout=3600)), 3720)

    def test_acceptance_wins_over_explicit(self):
        # Daemon-resolved effective timeout is authoritative.
        self.assertEqual(acp_session.send_wait_limit(60, dict(turn_id='t', timeout=3600)), 3720)

    def test_explicit_fallback_for_old_daemon(self):
        self.assertEqual(acp_session.send_wait_limit(60, dict(turn_id='t')), 180)

    def test_unknown_effective_fails_closed_with_turn_id(self):
        for acceptance in (dict(turn_id='t'), dict(turn_id='t', timeout=0),
                           dict(turn_id='t', timeout=-5), dict(turn_id='t', timeout=True),
                           dict(turn_id='t', timeout='3600'), dict(turn_id='t', timeout=1.5)):
            with self.subTest(acceptance=acceptance):
                with self.assertRaises(ValueError) as caught:
                    acp_session.send_wait_limit(None, acceptance)
                self.assertEqual(caught.exception.details['turn_id'], 't')


class SendOnceWaitLimit(unittest.TestCase):
    def run_send(self, timeout, acceptance):
        waits = []

        def fake_call(*args, **kwargs):
            if args[0] == 'status':
                return dict(status='idle')
            return acceptance

        def fake_wait(name, turn_id, limit):
            waits.append(limit)
            return dict(stopReason='end_turn', completed_successfully=True)

        with patch.object(pi_subagent, 'verify_lane',
                          return_value=dict(lane_instance='inst')), \
                patch.object(pi_subagent, 'call', side_effect=fake_call), \
                patch.object(pi_subagent, 'wait_for_turn', side_effect=fake_wait):
            out = pi_subagent.send_once('s1', 'hi', None, True, timeout, None, None)
        return out, waits

    def test_omitted_custom_spawn_waits_effective_plus_grace(self):
        out, waits = self.run_send(None, dict(turn_id='t', timeout=3600))
        self.assertEqual(waits, [3720])
        self.assertTrue(out['completed_successfully'])

    def test_omitted_default_spawn(self):
        _, waits = self.run_send(None, dict(turn_id='t', timeout=1800))
        self.assertEqual(waits, [1920])

    def test_explicit_override(self):
        _, waits = self.run_send(60, dict(turn_id='t', timeout=60))
        self.assertEqual(waits, [180])

    def test_missing_effective_fails_closed_no_wait(self):
        with self.assertRaises(pi_subagent.CallError) as caught:
            self.run_send(None, dict(turn_id='t'))
        self.assertEqual(caught.exception.details['turn_id'], 't')


class DispatchSendWait(unittest.TestCase):
    def run_dispatch(self, timeout, acceptance):
        waits = []
        args = SimpleNamespace(cmd='send', name='s1', mode='queue', file=None,
                               prompt='hi', wait=True, timeout=timeout,
                               actor='test', lane_instance=None)
        with patch.object(acp_session, 'session_dir', return_value=Path('/nonexistent')), \
                patch.object(acp_session, 'validate_prompt'), \
                patch.object(acp_session, 'control', return_value=acceptance), \
                patch.object(acp_session, 'wait_result',
                             side_effect=lambda path, turn, limit: waits.append(limit) or
                             dict(stopReason='end_turn')):
            out = acp_session.dispatch(args)
        return out, waits

    def test_omitted_custom_spawn(self):
        out, waits = self.run_dispatch(None, dict(turn_id='t', timeout=3600))
        self.assertEqual(waits, [3720])
        self.assertEqual(out, 0)

    def test_explicit_override(self):
        _, waits = self.run_dispatch(60, dict(turn_id='t', timeout=60))
        self.assertEqual(waits, [180])

    def test_missing_effective_fails_closed(self):
        with self.assertRaises(ValueError):
            self.run_dispatch(None, dict(turn_id='t'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
