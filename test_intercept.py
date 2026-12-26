#!/usr/bin/env python3
"""Intercept controls: permission ask approve/deny/timeout + session audit."""
import io, json, sys, threading, time, unittest
sys.path.insert(0, '.')
from acp import ACPClient
import acp_session

OPTS = [dict(optionId='a1', kind='allow_once'), dict(optionId='r1', kind='reject_once')]

def make_client(permission='ask', timeout=5):
    c = ACPClient('claude', {}, io.StringIO(), permission=permission, permission_timeout=timeout)
    c.session_id = 's1'; c.prompt_active = True
    c.prompt_deadline = time.monotonic() + 60
    c.prompt_scope = ('g1', 't1')
    c.sent, c.emitted = [], []
    c.replied = threading.Event()
    c._send = lambda msg, deadline=None: c.sent.append(msg)
    def emit(kind, data):
        c.emitted.append((kind, data))
        if kind == 'permission':
            c.replied.set()
    c._emit = emit
    return c

def request(c, rid=7):
    t = threading.Thread(target=c._handle_agent_request, args=(dict(
        method='session/request_permission', id=rid,
        params=dict(sessionId='s1', options=OPTS,
                    toolCall=dict(title='Edit file', kind='edit'))),))
    t.start(); return t

class PermissionAsk(unittest.TestCase):
    def start_ask(self, rid=7, timeout=5):
        c = make_client(timeout=timeout)
        def stop_broker():
            with c.permission_changed:
                c.closing = True
                c.permission_changed.notify_all()
            if c.permission_worker:
                c.permission_worker.join(2)
        self.addCleanup(stop_broker)
        handler = request(c, rid)
        handler.join(1)
        self.assertFalse(handler.is_alive(), 'RPC reader must not wait for permission')
        return c

    def test_approve(self):
        c = self.start_ask()
        info, = c.pending_permission_list()
        self.assertEqual(info['tool'], 'Edit file')
        token = info['decision_tokens']['approve']
        self.assertFalse(c.decide_permission('7', 'approve', token=token, scope=('g1', 'wrong')))
        self.assertFalse(c.decide_permission('7', 'deny', token=token, scope=c.prompt_scope))
        self.assertTrue(c.decide_permission('7', 'approve', 'monitor-1', token=token, scope=c.prompt_scope))
        self.assertFalse(c.decide_permission('7', 'approve', token=token, scope=c.prompt_scope))
        self.assertTrue(c.replied.wait(2))
        self.assertEqual(c.sent[0]['result']['outcome'], dict(outcome='selected', optionId='a1'))
        self.assertEqual(c.emitted[-1][1]['actor'], 'monitor-1')
        self.assertNotIn(token, json.dumps(c.emitted))

    def test_deny_and_unknown(self):
        c = self.start_ask(8)
        token = c.pending_permission_list()[0]['decision_tokens']['deny']
        self.assertFalse(c.decide_permission('nope', 'deny', token=token, scope=c.prompt_scope))
        self.assertFalse(c.decide_permission(8, 'deny'))
        self.assertTrue(c.decide_permission(8, 'deny', 'monitor-1', token=token, scope=c.prompt_scope))
        self.assertTrue(c.replied.wait(2))
        self.assertEqual(c.sent[0]['result']['outcome']['optionId'], 'r1')

    def test_timeout_denies(self):
        c = self.start_ask(9, timeout=0.2)
        self.assertTrue(c.replied.wait(2))
        self.assertEqual(c.sent[0]['result']['outcome']['optionId'], 'r1')
        self.assertEqual(c.emitted[-1][1]['decision'], 'timeout-deny')
        self.assertEqual(c.pending_permission_list(), [])

    def test_deny_policy_unchanged(self):
        c = make_client(permission='deny'); t = request(c, 10); t.join(2)
        self.assertEqual(c.sent[0]['result']['outcome']['optionId'], 'r1')
        self.assertEqual(c.pending_permission_list(), [])

class FakeClient:
    reader_closed = False; close_ok = True
    def __init__(self): self.cancelled = False; self.decided = None
    def pending_permission_list(self): return [dict(request_id='7', tool='Edit')]
    def decide_permission(self, rid, decision, actor, *, token, scope):
        self.decided = (rid, decision, actor, token, scope); return rid == '7'
    def cancel_current(self, *, scope, cancelled):
        cancelled.set()
        self.cancelled = True
        return True
    def close(self): pass

class SessionAudit(unittest.TestCase):
    def make(self):
        import tempfile, pathlib
        d = pathlib.Path(tempfile.mkdtemp())
        state = dict(status='idle', timeout=60, turns_completed=0, generation='g1')
        tr = io.StringIO()
        s = acp_session.Session(d, FakeClient(), state, tr)
        s.save = lambda: None
        return s, tr

    def test_status_pending_and_permission_audit(self):
        s, tr = self.make()
        st = s.action(dict(action='status'))
        self.assertTrue(st['controllable']); self.assertEqual(st['steer_semantics'], 'queued-next-turn')
        self.assertEqual(st['pending_permissions'][0]['request_id'], '7')
        s.current, s.state['status'] = 't1', 'running'
        out = s.action(dict(action='permission', request_id='7', decision='deny', actor='monitor-1', token='opaque'))
        self.assertEqual(out['status'], 'permission_deny')
        self.assertEqual(s.client.decided, ('7', 'deny', 'monitor-1', 'opaque', ('g1', 't1')))
        self.assertNotIn('opaque', tr.getvalue())
        rows = [json.loads(x) for x in tr.getvalue().splitlines()]
        self.assertEqual(rows[-1]['role'], 'intercept')
        self.assertEqual(rows[-1]['actor'], 'monitor-1')

    def test_send_audit_no_prompt_text(self):
        s, tr = self.make(); s.worker = type('W', (), {'is_alive': lambda self: True})()
        out = s.action(dict(action='send', prompt='secret prompt text', actor='monitor-1'))
        rows = [json.loads(x) for x in tr.getvalue().splitlines()]
        audit = [r for r in rows if r['role'] == 'intercept'][0]
        self.assertNotIn('secret prompt', json.dumps(audit))
        self.assertEqual(audit['prompt_chars'], 18)
        self.assertEqual(out['status'], 'queued')
        # Acceptance echoes the effective (inherited) prompt timeout so
        # send --wait can outlive the deadline instead of racing it.
        self.assertEqual(out['timeout'], 60)

class CapabilityModes(unittest.TestCase):
    def test_flags_honest(self):
        c = make_client()
        caps = c.intercept_capabilities()
        self.assertFalse(caps['supportsActiveSteering'])
        self.assertTrue(caps['supportsInterrupt'] and caps['supportsQueuedMessages'])
        with self.assertRaises(ValueError):
            c.steer_native('x')
        c.steering_supported = True
        c.request = lambda m, params, timeout, cancelled=None: dict(outcome='injected')
        self.assertEqual(c.steer_native('x')['outcome'], 'injected')

    def test_interrupt_restart_front_of_queue(self):
        s, tr = SessionAudit().make()
        s.worker = type('W', (), {'is_alive': lambda self: True})()
        s.current = 'cur'
        s.queue.append(('old', 'old prompt', 60))
        out = s.action(dict(action='send', prompt='new direction', mode='interrupt_restart', actor='monitor-1'))
        self.assertEqual(out['status'], 'interrupt_restart_queued')
        self.assertEqual(out['timeout'], 60)
        self.assertEqual(s.queue[0][1], 'new direction')
        self.assertTrue(s.client.cancelled)
        s.finish('cur', 'max_tokens')
        s.finish(out['turn_id'], 'end_turn')
        interrupted, replacement = [r for r in map(json.loads, tr.getvalue().splitlines())
                                    if r['role'] == 'assistant']
        self.assertIs(interrupted['cancel_requested'], True)
        self.assertNotIn('cancel_requested', replacement)


if __name__ == '__main__':
    unittest.main(verbosity=2)
