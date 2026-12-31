import io, json, sys, time, unittest
from acp import (ACPClient, COALESCE_MAX_BYTES, COALESCE_MAX_CHUNKS,
                 REDACTION_MAX_BYTES, REDACTION_MAX_FRAMES, redact_diagnostic)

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

    def test_ambiguous_allow_once_fails_closed_in_ask_and_auto_modes(self):
        for permission, scope, kind in (('ask', 'all', 'edit'), ('ask', 'mutating', 'read'), ('allow', 'all', 'edit')):
            for with_reject in (True, False):
                with self.subTest(permission=permission, scope=scope, with_reject=with_reject):
                    c, out = client(permission, scope)
                    req = perm_req(1, kind)
                    opts = req['params']['options']
                    if not with_reject:
                        opts.pop()
                    opts[0]['name'] = 'allow local read'
                    opts.append(dict(optionId='b', kind='allow_once', name='allow remote write'))
                    c._handle_agent_request(req)
                    expected = dict(outcome='selected', optionId='r') if with_reject else dict(outcome='cancelled')
                    self.assertEqual(c.sent[0]['result']['outcome'], expected)
                    self.assertFalse(c.pending_permission_list())
                    self.assertNotIn('permission_pending', out.getvalue())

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

    def test_credentials_crossing_chunk_and_byte_boundaries_are_not_logged(self):
        for kind in ('message', 'thought', 'user_message'):
            for chunks in (
                ['x '] * (COALESCE_MAX_CHUNKS - 1) + ['Authorization: Bearer ', 'fixture-token'],
                ['x '] * (COALESCE_MAX_CHUNKS - 1) + ['api_', 'key=fixture-token'],
                [' ' * (COALESCE_MAX_BYTES - 4) + 'api_key=fixture-token'],
            ):
                with self.subTest(kind=kind, chunks=len(chunks)):
                    c, out = client()
                    for text in chunks:
                        c._emit(kind, dict(content=dict(type='text', text=text)))
                    self.assertEqual(out.getvalue(), '')  # no raw prefix written early
                    c.flush_events()
                    self.assertNotIn('fixture-token', out.getvalue())
                    self.assertIn('[redacted]', out.getvalue())

    def test_per_delta_credentials_are_redacted_before_frames_coalesce(self):
        for kind in ('user_message', 'message', 'thought'):
            with self.subTest(kind=kind):
                c, out = client()
                c._emit(kind, dict(content=dict(type='text', text='report')))
                c._emit(kind, dict(content=dict(type='text', text='Authorization: Basic fixture-token')))
                c.flush_events()
                self.assertNotIn('fixture-token', out.getvalue())
                self.assertIn('[redacted]', out.getvalue())

    def test_pending_token_does_not_hide_header_from_delta_redaction(self):
        chunks = ['report token\n', 'Authorization: Basic fixture-token']
        baseline = ''.join(map(redact_diagnostic, chunks))
        self.assertNotIn('fixture-token', baseline)
        for kind in ('message', 'thought', 'user_message'):
            for intervening in (False, True):
                with self.subTest(kind=kind, intervening=intervening):
                    c, out = client()
                    c._emit(kind, dict(content=dict(type='text', text=chunks[0])))
                    if intervening:
                        c._emit('usage', dict(used=1))
                    c._emit(kind, dict(content=dict(type='text', text=chunks[1])))
                    c.flush_events()
                    self.assertNotIn('fixture-token', out.getvalue())
                    self.assertIn('[redacted]', out.getvalue())

    def test_pending_token_does_not_hide_split_authorization_label(self):
        chunks = ('report token\n', 'Authoriz', 'ation: Basic fixture-split-value')
        for kind in ('message', 'thought', 'user_message'):
            for cross_frame in (False, True):
                with self.subTest(kind=kind, cross_frame=cross_frame):
                    c, out = client()
                    prefix = ('safe ',) * (COALESCE_MAX_CHUNKS - 2) if cross_frame else ()
                    for text in prefix + chunks:
                        c._emit(kind, dict(content=dict(type='text', text=text)))
                    c.flush_events()
                    self.assertNotIn('fixture-split-value', out.getvalue())
                    rows = [json.loads(line) for line in out.getvalue().splitlines()]
                    self.assertEqual([row['type'] for row in rows], [kind] * (1 + cross_frame))
                    self.assertTrue(all(row['data']['content']['text'] == '[redacted]' for row in rows))

    def test_interleaved_streams_keep_independent_credential_continuations(self):
        def delta(c, kind, text):
            c._emit(kind, dict(content=dict(type='text', text=text)))

        kinds = ('message', 'thought', 'user_message')
        for index, kind in enumerate(kinds):
            other = kinds[(index + 1) % len(kinds)]
            with self.subTest(kind=kind, other=other):
                c, out = client()
                delta(c, kind, 'Authorization: ')
                delta(c, other, 'unrelated checking')
                delta(c, kind, '\n ')
                delta(c, other, 'Password: ')
                delta(c, kind, 'Basic ')
                delta(c, other, 'fixture-password')
                delta(c, kind, 'fixture-token')
                c.flush_events()
                delta(c, kind, 'token=')
                c.flush_events()
                delta(c, kind, 'safe next turn')
                c.flush_events()
                rows = [json.loads(line) for line in out.getvalue().splitlines()]
                self.assertEqual(rows[1]['data']['content']['text'], 'unrelated checking')
                self.assertNotIn('fixture-token', out.getvalue())
                self.assertNotIn('fixture-password', out.getvalue())
                self.assertEqual(rows[-1]['data']['content']['text'], 'safe next turn')

    def test_split_credential_labels_survive_intervening_events(self):
        for kind in ('message', 'thought', 'user_message'):
            for label_parts in (('Author', 'ization: Basic '), ('OPENAI_', 'API_KEY=')):
                with self.subTest(kind=kind, label=label_parts):
                    c, out = client()
                    c._emit(kind, dict(content=dict(type='text', text=label_parts[0])))
                    c._emit('plan', dict(entries=[]))
                    c._emit('usage', dict(used=1))
                    other = {'message':'thought','thought':'user_message','user_message':'message'}[kind]
                    c._emit(other, dict(content=dict(type='text', text='unrelated safe text')))
                    c._emit(kind, dict(content=dict(type='text', text=label_parts[1])))
                    c._emit(kind, dict(content=dict(type='text', text='fixture-secret-fragment')))
                    c.flush_events()
                    self.assertNotIn('fixture-secret-fragment', out.getvalue())

    def test_structured_header_fragments_do_not_escape_across_notifications(self):
        kinds = ('agent_message_chunk', 'agent_thought_chunk', 'user_message_chunk')
        events = ('message', 'thought', 'user_message')
        forms = (
            ('["Authorization", "Basic first', '"]'),
            ('{"name":"Authorization","value":"Basic first', '"}'),
            (r'{\"Authorization\":\"Basic first', r'\"}'),
            ('requestHeaders: {\n  Custom: "first\n', '"}'),
            ('["Accept", "text/html", "Authorization", "first', '"]'),
        )
        for index, kind in enumerate(kinds):
            other = (index + 1) % len(kinds)
            for prefix, suffix in forms:
                for separator in (None, 'plan', 'usage_update', kinds[other]):
                    for split in (False, True):
                        with self.subTest(kind=kind, prefix=prefix, separator=separator, split=split):
                            c, out = client()

                            def update(update_kind, **data):
                                c._handle_notification(dict(method='session/update', params=dict(
                                    sessionId='s1', update=dict(sessionUpdate=update_kind, **data))))

                            def delta(stream, text):
                                update(stream, content=dict(type='text', text=text))

                            def interleave():
                                if separator == 'plan':
                                    update('plan', entries=[])
                                elif separator == 'usage_update':
                                    update('usage_update', used=1, size=272000)
                                elif separator:
                                    delta(separator, 'ordinary text')

                            if split:
                                i = prefix.index('uthorization') + 5 if 'uthorization' in prefix else 10
                                delta(kind, prefix[:i])
                                interleave()
                                delta(kind, prefix[i:])
                            else:
                                delta(kind, prefix)
                            interleave()
                            delta(kind, 'fixture-tail' + suffix)
                            c.flush_events()
                            delta(kind, 'safe next turn')
                            c.flush_events()
                            self.assertNotIn('first', out.getvalue())
                            self.assertNotIn('fixture-tail', out.getvalue())
                            rows = list(map(json.loads, out.getvalue().splitlines()))
                            self.assertEqual(rows[-1]['data']['content']['text'], 'safe next turn')
                            if separator:
                                separator_event = events[other] if separator == kinds[other] else {
                                    'plan': 'plan', 'usage_update': 'usage'}[separator]
                                self.assertEqual([row['type'] for row in rows],
                                                 ([events[index], separator_event] * (1 + split))
                                                 + [events[index], events[index]])
                                if separator == kinds[other]:
                                    self.assertTrue(all(row['data']['content']['text'] == 'ordinary text'
                                                        for row in rows[1:-1:2]))

    def test_value_first_header_record_split_by_an_intervening_event(self):
        streams = ('agent_message_chunk', 'agent_thought_chunk', 'user_message_chunk')
        events = ('message', 'thought', 'user_message')
        record = json.dumps({'value': 'Basic fixture-record-A', 'name': 'Authorization'})
        split = record.index('oriz')
        for i, stream in enumerate(streams):
            other = (i + 1) % len(streams)
            for separator in ('plan', 'usage_update', streams[other]):
                with self.subTest(stream=stream, separator=separator):
                    c, out = client()

                    def update(kind, **data):
                        c._handle_notification(dict(method='session/update', params=dict(
                            sessionId='s1', update=dict(sessionUpdate=kind, **data))))

                    def delta(kind, text):
                        update(kind, content=dict(type='text', text=text))

                    delta(stream, record[:split])
                    if separator == 'plan':
                        update('plan', entries=[])
                        separator_event = 'plan'
                    elif separator == 'usage_update':
                        update('usage_update', used=1, size=272000)
                        separator_event = 'usage'
                    else:
                        delta(separator, 'ordinary text')
                        separator_event = events[other]
                    self.assertNotIn('fixture-record-A', out.getvalue())

                    delta(stream, record[split:])
                    c.flush_events()
                    delta(stream, 'safe next turn')
                    c.flush_events()
                    self.assertNotIn('fixture-record-A', out.getvalue())
                    rows = list(map(json.loads, out.getvalue().splitlines()))
                    self.assertEqual([row['type'] for row in rows],
                                     [events[i], separator_event, events[i], events[i]])
                    for row in (rows[0], rows[2]):
                        self.assertEqual(row['data']['content']['text'], '[redacted]')
                    if separator == streams[other]:
                        self.assertEqual(rows[1]['data']['content']['text'], 'ordinary text')
                    self.assertEqual(rows[-1]['data']['content']['text'], 'safe next turn')

    def test_long_value_first_header_fragments_remain_masked_across_events(self):
        c, out = client()
        for text in ('{"value":"Basic fixture-first',
                     'x' * COALESCE_MAX_BYTES + 'fixture-middle',
                     'fixture-tail","name":"Authoriz', 'ation"}'):
            c._emit('message', dict(content=dict(type='text', text=text)))
            c._emit('usage', dict(used=1))
        c.flush_events()
        rows = list(map(json.loads, out.getvalue().splitlines()))
        self.assertEqual([row['type'] for row in rows], ['message', 'usage'] * 4)
        self.assertTrue(all(row['data']['content']['text'] == '[redacted]' for row in rows[::2]))
        self.assertNotIn('fixture-', out.getvalue())

    def test_completed_nonsensitive_record_is_kept_at_intervening_event(self):
        c, out = client()
        record = json.dumps({'value': 'text/html', 'name': 'Accept'})
        for text in (record[:10], record[10:]):
            c._emit('message', dict(content=dict(type='text', text=text)))
        c._emit('plan', dict(entries=[]))
        c._emit('message', dict(content=dict(type='text', text='ordinary text')))
        c.flush_events()
        rows = list(map(json.loads, out.getvalue().splitlines()))
        self.assertEqual([row['type'] for row in rows], ['message', 'plan', 'message'])
        self.assertEqual(rows[0]['data']['content']['text'], record)
        self.assertEqual(rows[2]['data']['content']['text'], 'ordinary text')

    def test_credential_value_across_intervening_events_is_redacted(self):
        for kind in ('message', 'thought', 'user_message'):
            with self.subTest(kind=kind):
                c, out = client()
                c._emit(kind, dict(content=dict(type='text', text='Authorization: Bearer ')))
                c._emit('usage', dict(used=1))
                c._emit('plan', dict(entries=[]))
                c._emit(kind, dict(content=dict(type='text', text='fixture-token')))
                c.flush_events()
                self.assertNotIn('fixture-token', out.getvalue())
                rows = [json.loads(line)['type'] for line in out.getvalue().splitlines()]
                self.assertEqual(rows[:3], [kind, 'usage', 'plan'])

    def test_original_delta_boundary_survives_joined_credential_check(self):
        for kind in ('message', 'thought', 'user_message'):
            with self.subTest(kind=kind):
                c, out = client()
                c._emit(kind, dict(content=dict(type='text', text='report')))
                c._emit(kind, dict(content=dict(type='text', text='Authorization: Basic ')))
                c._emit('plan', dict(entries=[]))
                c._emit(kind, dict(content=dict(type='text', text='fixture-value')))
                c.flush_events()
                self.assertNotIn('fixture-value', out.getvalue())
                rows = [json.loads(line) for line in out.getvalue().splitlines()]
                self.assertEqual([row['type'] for row in rows], [kind, 'plan', kind])
                self.assertEqual(rows[-1]['data']['content']['text'], '[redacted]')

    def test_split_label_keeps_its_original_boundary_after_interleaving(self):
        for kind in ('message', 'thought', 'user_message'):
            with self.subTest(kind=kind):
                c, out = client()
                for text in ('report', 'Authoriz'):
                    c._emit(kind, dict(content=dict(type='text', text=text)))
                c._emit('usage', dict(used=1))
                c._emit(kind, dict(content=dict(type='text', text='ation: Basic fixture-first')))
                c._emit('plan', dict(entries=[]))
                c._emit(kind, dict(content=dict(type='text', text='fixture-tail')))
                c.flush_events()
                self.assertNotIn('fixture-', out.getvalue())

    def test_partial_values_keep_continuations_masked_across_events(self):
        for kind in ('message', 'thought', 'user_message'):
            for initial in ('access_token=first', 'Authorization: Basic first', 'OPENAI_API_KEY=first',
                            'Authorization: Basic first' + 'x' * COALESCE_MAX_BYTES,
                            'requestHeaders: {\n  Custom: "first\n'):
                with self.subTest(kind=kind, label=initial.split('first')[0]):
                    c, out = client()
                    c._emit(kind, dict(content=dict(type='text', text=initial)))
                    c._emit('plan', dict(entries=[]))
                    c._emit(kind, dict(content=dict(type='text', text='fixture-tail')))
                    c._emit('usage', dict(used=1))
                    c._emit(kind, dict(content=dict(type='text', text='fixture-last-')))
                    c._emit('plan', dict(entries=[]))
                    c.flush_events()
                    c._emit(kind, dict(content=dict(type='text', text='safe next turn')))
                    c.flush_events()
                    for marker in ('first', 'fixture-tail', 'fixture-last'):
                        self.assertNotIn(marker, out.getvalue())
                    rows = [json.loads(line) for line in out.getvalue().splitlines()]
                    self.assertEqual([row['type'] for row in rows],
                                     [kind, 'plan', kind, 'usage', kind, 'plan', kind])
                    self.assertEqual(rows[-1]['data']['content']['text'], 'safe next turn')

    def test_prefixed_token_values_across_plan_events_are_redacted(self):
        for kind in ('message', 'thought', 'user_message'):
            for label in ('access_token', 'refresh_token', 'auth_token'):
                with self.subTest(kind=kind, label=label):
                    c, out = client()
                    c._emit(kind, dict(content=dict(type='text', text=f'{label}=')))
                    c._emit('plan', dict(entries=[]))
                    c._emit(kind, dict(content=dict(type='text', text='fixture-prefixed-value')))
                    c.flush_events()
                    self.assertNotIn('fixture-prefixed-value', out.getvalue())
                    rows = [json.loads(line) for line in out.getvalue().splitlines()]
                    self.assertEqual([row['type'] for row in rows], [kind, 'plan', kind])
                    self.assertEqual(rows[-1]['data']['content']['text'], '[redacted]')

    def test_over_budget_contiguous_run_is_omitted_not_partially_logged(self):
        c, out = client()
        for _ in range(REDACTION_MAX_FRAMES + 1):
            c._emit('message', dict(content=dict(type='text', text='private-prefix' * 580)))
        c.flush_events()
        self.assertNotIn('private-prefix', out.getvalue())
        self.assertEqual(json.loads(out.getvalue())['data']['content']['text'], '[redacted]')

    def test_raw_run_budget_applies_even_when_continuations_shrink_output(self):
        c, out = client()
        for _ in range(2):
            c._emit('message', dict(content=dict(type='text', text='token=\n')))
            c._emit('message', dict(content=dict(type='text', text='x' * (REDACTION_MAX_BYTES // 2) + '\n')))
        c.flush_events()
        self.assertEqual(json.loads(out.getvalue())['data']['content']['text'], '[redacted]')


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
