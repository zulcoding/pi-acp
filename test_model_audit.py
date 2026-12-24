"""Regression tests for model-audit findings."""
import io, json, tempfile, unittest
from pathlib import Path
from unittest.mock import Mock

import acp_session
from acp import ACPClient
from acp_session import Session, inspect_transcript, recover_transcript, tail_lines, turn_outcome


class AuditUsageTests(unittest.TestCase):
    def client(self):
        c = ACPClient('fake', {}, io.StringIO(), quiet=True)
        c.session_id = 's'
        return c

    def test_model_audit_initial_vs_setter(self):
        c = self.client()
        c.request = Mock(return_value=dict(configOptions=[dict(id='model', currentValue='provider/gpt-example')]))
        c._configure_session('s', dict(models=dict(currentModelId='provider/glm-example')),
                             'provider/gpt-example', 10, 'session_new')
        a = c.session_model
        self.assertEqual(a['initial_model_id'], 'provider/glm-example')
        self.assertEqual(a['currentModelId'], 'provider/gpt-example')
        self.assertEqual(a['setter_reported_model_id'], 'provider/gpt-example')
        self.assertEqual(a['verification_source'], 'setter_response')
        self.assertTrue(a['model_verified'])

    def test_model_audit_empty_setter_unverified(self):
        c = self.client()
        c.request = Mock(return_value={})
        c._configure_session('s', dict(models=dict(currentModelId='base')), 'good', 10, 'session_new')
        a = c.session_model
        self.assertIsNone(a['currentModelId'])
        self.assertIsNone(a['setter_reported_model_id'])
        self.assertEqual(a['verification_source'], 'acknowledged_only')
        self.assertFalse(a['model_verified'])
        self.assertEqual(a['initial_model_id'], 'base')

    def test_usage_seq_and_null_split(self):
        c = self.client()
        for used in (100, 100):
            c._handle_notification(dict(method='session/update', params=dict(update=dict(
                sessionUpdate='usage_update', used=used, size=1000), sessionId=c.session_id)))
        snap = c.usage_snapshot()
        self.assertEqual(snap['seq'], 2)
        self.assertIsNone(snap['cache_read_tokens'])
        self.assertIsNone(snap['input_tokens'])


class HistoryTests(unittest.TestCase):
    def test_duplicate_terminal_not_double_counted(self):
        rows = [dict(role='user', turn_id='A'), dict(role='assistant', turn_id='A'),
                dict(role='assistant', turn_id='A'), dict(role='assistant', turn_id='orphan')]
        r = inspect_transcript(rows)
        self.assertEqual((r['accepted'], r['completed'], r['duplicate_terminal_records'],
                          r['orphan_terminal_records']), (1, 1, 1, 1))
        self.assertFalse(r['history_consistent'])

    def test_recovery_idempotent_unique(self):
        text = '{"role":"user","turn_id":"A"}\n{"role":"assistant","turn_id":"A"}\n{"role":"assistant","turn_id":"A"}\n{"role":"user","turn_id":"B"}\n'
        stream = io.StringIO(text)
        # Duplicate terminal = inconsistent: synthesis gated, B stays pending.
        self.assertEqual(recover_transcript(stream), 1)
        self.assertEqual(stream.getvalue(), text)  # no mutation
        stream.seek(0)
        self.assertEqual(recover_transcript(stream), 1)


class SessionDiagTests(unittest.TestCase):
    def make(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)
        transcript = io.StringIO()
        state = dict(status='running', turns_completed=0, generation='g1')
        return Session(path, Mock(), state, transcript), state

    def test_terminal_error_sticky_over_skipped(self):
        s, state = self.make()
        s.current = 'A'
        s.queue.append(('B', 'p', 10)); s.queue.append(('C', 'p', 10))
        s.fail('prompt timed out')
        self.assertEqual(state['status'], 'error')
        self.assertEqual(state['last_error'], 'prompt timed out')
        self.assertEqual(state['terminal_error']['message'], 'prompt timed out')

    def test_outcome_matrix(self):
        self.assertTrue(turn_outcome('end_turn')['completed_successfully'])
        for stop in ('skipped', 'cancelled', 'interrupted', 'error', 'max_tokens', 'weird'):
            self.assertFalse(turn_outcome(stop)['completed_successfully'], stop)
        self.assertEqual(turn_outcome('skipped')['outcome'], 'not_executed')

    def test_tail_lines_bounded(self):
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write(''.join(f'line{i}\n' for i in range(1000)))
            name = f.name
        self.assertEqual(tail_lines(Path(name), 3), ['line997\n', 'line998\n', 'line999\n'])




class LifecycleGateTests(unittest.TestCase):
    def test_no_model_audit_no_post_set_evidence(self):
        c = ACPClient('fake', {}, io.StringIO(), quiet=True)
        c._configure_session('s', dict(configOptions=[dict(id='model', currentValue='cfg-model', options=[])]),
                             None, 10, 'session_new')
        a = c.session_model
        self.assertIsNone(a['currentModelId'])
        self.assertEqual(a['initial_model_id'], 'cfg-model')
        self.assertEqual(a['verification_source'], 'not_requested')

    def test_generation_mismatch_inconsistent(self):
        rows = [dict(role='user', turn_id='A', generation='other'),
                dict(role='assistant', turn_id='A', generation='other')]
        r = inspect_transcript(rows, expected_generation='mine')
        self.assertFalse(r['history_consistent'])
        self.assertEqual(r['generation_mismatch_records'], 2)

    def test_recovery_canonical_record(self):
        stream = io.StringIO('{"role":"user","turn_id":"A","generation":"g1"}\n')
        recover_transcript(stream, generation='g1')
        row = json.loads(stream.getvalue().splitlines()[1])
        self.assertEqual((row['generation'], row['outcome'], row['completed_successfully']),
                         ('g1', 'interrupted', False))
        self.assertIn('usage', row)

    def test_tail_multichunk_partial_excluded(self):
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write(''.join(f'line{i}\n' for i in range(5000)) + 'partial')
            name = f.name
        self.assertEqual(tail_lines(Path(name), 2, chunk=1024), ['line4998\n', 'line4999\n'])



class ReconcileTests(unittest.TestCase):
    def test_interior_corruption_preserved(self):
        from acp_session import reconcile_transcript
        text = ('{"role":"user","turn_id":"A"}\n{"role":"assistant","turn_id":"A","stopReason":"end_turn"}\n'
                'NOT-JSON\n{"role":"user","turn_id":"B"}\n')
        stream = io.StringIO(text)
        updates, _ = reconcile_transcript(stream, generation='g', prior_turns=1)
        self.assertEqual(stream.getvalue(), text)
        self.assertEqual(updates['history_status'], 'inconsistent')
        self.assertTrue(updates['history_accounting']['corrupt_interior'])

    def test_report_after_recovery_and_projection(self):
        from acp_session import reconcile_transcript
        text = ('{"role":"user","turn_id":"A","generation":"g"}\n'
                '{"role":"assistant","turn_id":"A","stopReason":"end_turn","generation":"g"}\n'
                '{"role":"user","turn_id":"B","generation":"g"}\n')
        stream = io.StringIO(text)
        updates, report = reconcile_transcript(stream, generation='g', prior_turns=1)
        self.assertEqual(report['pending'], 0)
        self.assertEqual(updates['last_completed_turn_id'], 'B')
        self.assertIsNone(updates['last_turn_usage'])
        self.assertEqual(updates['turns_completed'], 2)

if __name__ == '__main__':
    unittest.main()
