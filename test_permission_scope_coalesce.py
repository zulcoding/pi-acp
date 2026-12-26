import io, json, sys, time, unittest
from acp import ACPClient

def client(permission='ask', scope='mutating'):
    out = io.StringIO()
    c = ACPClient('pi', {'command': ['true']}, out, permission=permission,
                  permission_scope=scope)
    c.session_id = 's1'
    c.prompt_active = True
    c.prompt_scope = ('gen', 'turn')
    c.prompt_deadline = time.monotonic() + 60
    c.sent = []
    c._send = lambda msg, deadline=None: c.sent.append(msg)
    return c, out

def perm_req(rid, kind):
    return dict(method='session/request_permission', id=rid, params=dict(
        sessionId='s1',
        toolCall=dict(title='tool', kind=kind),
        options=[dict(optionId='a', kind='allow_once'),
                  dict(optionId='r', kind='reject_once')]))

class PermissionScope(unittest.TestCase):
    def test_readonly_auto_approved_mutating_scope(self):
        c, _ = client()
        c._handle_agent_request(perm_req(1, 'read'))
        self.assertEqual(c.sent[0]['result']['outcome'],
                         dict(outcome='selected', optionId='a'))
        self.assertEqual(c.pending_permissions, {})

    def test_mutating_and_unknown_still_ask(self):
        for kind in ('edit', 'execute', 'other', None, 'weird'):
            c, _ = client()
            c._handle_agent_request(perm_req(1, kind))
            self.assertEqual(len(c.pending_permissions), 1, kind)
            self.assertEqual(c.sent, [], kind)

    def test_scope_all_asks_readonly(self):
        c, _ = client(scope='all')
        c._handle_agent_request(perm_req(1, 'read'))
        self.assertEqual(len(c.pending_permissions), 1)

    def test_deny_unchanged_by_scope(self):
        c, _ = client(permission='deny')
        c._handle_agent_request(perm_req(1, 'read'))
        self.assertEqual(c.sent[0]['result']['outcome'],
                         dict(outcome='selected', optionId='r'))

class Coalesce(unittest.TestCase):
    def test_contiguous_deltas_merge_order_preserved(self):
        c, out = client()
        for txt in ('he', 'llo', ' world'):
            c._emit('message', dict(content=dict(type='text', text=txt)))
        c._emit('usage', dict(used=10, size=100))
        c._emit('thought', dict(content=dict(type='text', text='think')))
        c.flush_events()
        rows = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual([r['type'] for r in rows], ['message', 'usage', 'thought'])
        self.assertEqual(rows[0]['data']['content']['text'], 'hello world')

    def test_bounded_flush(self):
        c, out = client()
        for i in range(40):
            c._emit('message', dict(content=dict(type='text', text='x')))
        c.flush_events()
        rows = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual(len(rows), 2)  # 32-chunk bound + remainder
        self.assertEqual(sum(len(r['data']['content']['text']) for r in rows), 40)

class LoudFail(unittest.TestCase):
    def test_adapter_exit_event_on_eof(self):
        out = io.StringIO()
        c = ACPClient('pi', {'command': [sys.executable, '-c', 'pass']}, out)
        c.start()
        try:
            c.reader.join(timeout=10)
            rows = [json.loads(l) for l in out.getvalue().splitlines()]
            self.assertIn('adapter_exit', [r['type'] for r in rows])
            self.assertTrue(c.reader_closed)
        finally:
            rc = c.close()
        self.assertEqual(rc, 0)
        self.assertTrue(c.proc.stdin.closed)
        self.assertTrue(c.proc.stdout.closed)

class DotR1Regressions(unittest.TestCase):
    def test_oversize_single_delta_split_bounded(self):
        c, out = client()
        c._emit('message', dict(content=dict(type='text', text='é' * 6000)))  # 12000 bytes
        c.flush_events()
        rows = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertTrue(all(len(r['data']['content']['text'].encode()) <= 8192 for r in rows))
        self.assertEqual(''.join(r['data']['content']['text'] for r in rows), 'é' * 6000)

    def test_malformed_kind_asks_not_crashes(self):
        c, _ = client()
        c._handle_agent_request(perm_req(1, ['read']))
        self.assertEqual(len(c.pending_permissions), 1)

    def test_astra_ask_mutating_rejected_wrapper(self):
        import pi_subagent
        with self.assertRaises(pi_subagent.CallError):
            pi_subagent.spawn('astra', 'x', '/tmp', 'ask', 10, 'mutating')

if __name__ == '__main__':
    unittest.main()
