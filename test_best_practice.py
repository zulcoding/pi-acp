import io, json, re, unittest
from pathlib import Path

from acp import redact_diagnostic, redact_secrets, ACPClient

class TestRedact(unittest.TestCase):
    def test_secret_keys_redacted_nested(self):
        out = redact_secrets({'api_key': 'x', 'nested': [{'Authorization': 'Bearer y', 'input_tokens': 5}], 'used': 10})
        self.assertEqual(out['api_key'], '[redacted]')
        self.assertEqual(out['nested'][0]['Authorization'], '[redacted]')
        self.assertEqual(out['nested'][0]['input_tokens'], 5)
        self.assertEqual(out['used'], 10)
    def test_emit_redacts(self):
        buf = io.StringIO()
        c = ACPClient.__new__(ACPClient)
        import threading
        c.event_lock = threading.Lock(); c.event_count = 0; c.counts = {}; c.agent = 't'; c.events_out = buf
        c._emit('notification', {'params': {'access_token': 'sekret', 'ok': 1}})
        line = buf.getvalue()
        self.assertNotIn('sekret', line)
        self.assertIn('[redacted]', line)
    def test_url_userinfo_password_redacted(self):
        for text, expected in (
            ('connect postgres://svc:MARKERPASS@db.internal:5432/app failed',
             'connect postgres://svc:[redacted]@db.internal:5432/app failed'),
            ('GET https://user:MARKERPASS@host.example/x 401',
             'GET https://user:[redacted]@host.example/x 401'),
            # No password: userinfo and host:port stay readable.
            ('GET https://user@host.example:8443/x', 'GET https://user@host.example:8443/x'),
            ('GET https://host.example:8443/x', 'GET https://host.example:8443/x'),
        ):
            self.assertEqual(redact_diagnostic(text), expected)
            self.assertEqual(redact_diagnostic(expected), expected)  # idempotent
        out = redact_secrets({'error': 'redis://default:MARKERPASS@cache:6379/0 down'})
        self.assertNotIn('MARKERPASS', out['error'])
        # Password-only DSN (empty user) and apostrophe-bearing password.
        self.assertEqual(redact_diagnostic('redis://:MARKERPASS@cache:6379/0'),
                         'redis://:[redacted]@cache:6379/0')
        self.assertEqual(redact_diagnostic("redis://:MARKER'PASS@cache:6379/0"),
                         'redis://:[redacted]@cache:6379/0')
        self.assertEqual(redact_diagnostic("postgres://o'brien:MARKERPASS@db:5432/app"),
                         "postgres://o'brien:[redacted]@db:5432/app")
        # Authority boundary: port + query email is not a password.
        self.assertEqual(redact_diagnostic('https://host.example:8443?to=dev@example.org'),
                         'https://host.example:8443?to=dev@example.org')
    def test_jwt_shape_redacted(self):
        jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.MARKERsignaturepart'
        self.assertEqual(redact_diagnostic(f'auth failed for {jwt} retry'),
                         'auth failed for [redacted] retry')
        # Short dotted tokens are not JWT-shaped; leave them readable.
        self.assertEqual(redact_diagnostic('version eyJ1.2.3 noted'), 'version eyJ1.2.3 noted')
        # Small claim sets are still valid signed JWTs (payload "{}" = e30).
        small = 'eyJhbGciOiJIUzI1NiJ9.e30.MARKERsignaturepart'
        self.assertEqual(redact_diagnostic(f'auth failed for {small} retry'),
                         'auth failed for [redacted] retry')
        # Whitespace-formatted JSON header ('{ "alg"...') starts eyAi.
        spaced = 'eyAiYWxnIjoiSFMyNTYifQ.e30.MARKERsignaturepart'
        self.assertEqual(redact_diagnostic(f'auth failed for {spaced} retry'),
                         'auth failed for [redacted] retry')
        # Indented JSON header (json.dumps(indent=2)) starts ewog.
        indented = 'ewogICJhbGciOiAiSFMyNTYiCn0.e30.MARKERsignaturepart'
        self.assertEqual(redact_diagnostic(f'auth failed for {indented} retry'),
                         'auth failed for [redacted] retry')
    def test_pem_private_key_redacted(self):
        pem = '-----BEGIN RSA PRIVATE KEY-----\nMARKERKEYMATERIAL\n-----END RSA PRIVATE KEY-----'
        self.assertEqual(redact_diagnostic(f'load failed:\n{pem}\ndone'),
                         'load failed:\n[redacted]\ndone')
        # Truncated paste (no END): fail closed to end of text.
        out = redact_diagnostic('key: -----BEGIN PRIVATE KEY-----\nMARKERKEYMATERIAL')
        self.assertNotIn('MARKERKEYMATERIAL', out)
        # Public certificate blocks are not secret.
        cert = '-----BEGIN CERTIFICATE-----\nPUBLICDATA\n-----END CERTIFICATE-----'
        self.assertEqual(redact_diagnostic(cert), cert)
        # Orphan END: BEGIN fell in an earlier frame; key material before
        # the END marker must not survive.
        out = redact_diagnostic('MARKERKEYMATERIAL\n-----END PRIVATE KEY-----\nafter')
        self.assertNotIn('MARKERKEYMATERIAL', out)
        self.assertIn('after', out)
    def test_pem_split_across_event_frames(self):
        import threading
        buf = io.StringIO()
        c = ACPClient.__new__(ACPClient)
        c.event_lock = threading.Lock(); c.event_count = 0; c.counts = {}; c.agent = 't'; c.events_out = buf
        def delta(text):
            return {'content': {'type': 'text', 'text': text}}
        # Oversize single delta: BEGIN ends at the 8 KiB frame boundary.
        pad = 'x' * (8192 - len('-----BEGIN PRIVATE KEY-----'))
        c._emit('message', delta(pad + '-----BEGIN PRIVATE KEY-----\nMARKERKEYONE\n-----END PRIVATE KEY-----'))
        c.flush_events()
        self.assertNotIn('MARKERKEYONE', buf.getvalue())
        # Multi-delta: pure key-material continuation frame has no marker.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('key:\n-----BEGIN PRIVATE KEY-----\nMARKERKEYTWO\n'))
        c._emit('message', delta('MARKERKEYTHREE\n'))
        c._emit('message', delta('-----END PRIVATE KEY-----\ndone'))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYTWO', out)
        self.assertNotIn('MARKERKEYTHREE', out)
        self.assertIn('done', out)
        # Complete block inside one oversize delta: middle frame must not
        # carry pure key material.
        buf.truncate(0); buf.seek(0)
        big = ('-----BEGIN PRIVATE KEY-----\n' + 'A' * 9000 + 'MARKERKEYFOUR'
               + 'A' * 9000 + '\n-----END PRIVATE KEY-----\ndone')
        c._emit('message', delta(big))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYFOUR', out)
        self.assertIn('done', out)
        # Split END delimiter, then a fresh turn must not be suppressed.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('-----BEGIN PRIVATE KEY-----\n'))
        c._emit('message', delta('MARKERKEYFIVE\n'))
        c._emit('message', delta('-----END PRI'))
        c._emit('message', delta('VATE KEY-----\ndone'))
        c.flush_events()
        c._emit('message', delta('normal diagnostic text'))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYFIVE', out)
        self.assertIn('normal diagnostic text', out)
        # Split BEGIN delimiter across deltas.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('key: -----BEGIN PRIV'))
        c._emit('message', delta('ATE KEY-----\nMARKERKEYSIX\n-----END PRIVATE KEY-----\ndone'))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYSIX', out)
        self.assertIn('done', out)
        # Truncated block at turn end does not suppress the next turn.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('-----BEGIN PRIVATE KEY-----\nMARKERKEYSEVEN\n'))
        c.flush_events()
        c._emit('message', delta('next turn text'))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYSEVEN', out)
        self.assertIn('next turn text', out)
        # Partition independence: same stream chunked at many sizes must
        # never persist key material, and ordinary text survives.
        stream = ('before\n-----BEGIN RSA PRIVATE KEY-----\nMARKERKEYEIGHT\n'
                   '-----END RSA PRIVATE KEY-----\nafter')
        for size in (1, 2, 3, 5, 7, 16, 64, 4096):
            buf.truncate(0); buf.seek(0)
            for i in range(0, len(stream), size):
                c._emit('message', delta(stream[i:i + size]))
            c.flush_events()
            out = buf.getvalue()
            self.assertNotIn('MARKERKEYEIGHT', out, f'chunk size {size}')
            self.assertIn('before', out, f'chunk size {size}')
            self.assertIn('after', out, f'chunk size {size}')
        # Interleaved thought must not consume a message delimiter carry.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('-----BEGIN PRIV'))
        c._emit('thought', delta('checking'))
        c._emit('message', delta('ATE KEY-----\nMARKERKEYNINE\n'))
        c._emit('message', delta('-----END PRIVATE KEY-----\ndone'))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYNINE', out)
        self.assertIn('checking', out)
        self.assertIn('done', out)
        # Ordinary Markdown: held hyphens keep their newline and kind.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('Summary\n---\n'))
        c._emit('message', delta('First line'))
        c.flush_events()
        texts = [json.loads(line)['data']['content']['text']
                 for line in buf.getvalue().splitlines()]
        self.assertEqual(''.join(texts), 'Summary\n---\nFirst line')
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('pre-'))
        c._emit('thought', delta('checking'))
        c._emit('message', delta('flight'))
        c.flush_events()
        rows = [(json.loads(line)['type'], json.loads(line)['data']['content']['text'])
                for line in buf.getvalue().splitlines()]
        self.assertEqual(''.join(t for k, t in rows if k == 'message'), 'pre-flight')
        self.assertEqual(''.join(t for k, t in rows if k == 'thought'), 'checking')
        # Oversized uncertain suffix: carry stays bounded, frames bounded,
        # and key material after an over-limit label never persists.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('note -----BEGIN ' + 'A' * 100000))
        self.assertLessEqual(len(c._pem_state['message']['tail']), 64)
        c._emit('message', delta(' PRIVATE KEY-----\nMARKERKEYTEN\n-----END PRIVATE KEY-----\ndone'))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYTEN', out)
        for line in out.splitlines():
            self.assertLess(len(line), 9000)
        # Held suffix is released before an intervening event (global
        # order), yet a delimiter split across that event still redacts.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('Summary\n---'))
        c._emit('usage', {'sessionUpdate': 'usage_update', 'used': 1})
        c._emit('message', delta('\nFirst line'))
        c.flush_events()
        rows = [json.loads(line) for line in buf.getvalue().splitlines()]
        self.assertEqual([r['type'] for r in rows], ['message', 'message', 'usage', 'message'])
        self.assertEqual(rows[1]['data']['sessionUpdate'], 'agent_message_chunk')
        self.assertEqual(''.join(r['data']['content']['text'] for r in rows
                                 if r['type'] == 'message'),
                         'Summary\n---\nFirst line')
        # A distinct later suffix identical to the emitted one is kept.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('state-'))
        c._emit('usage', {'sessionUpdate': 'usage_update', 'used': 4})
        c._emit('message', delta('of-the-'))
        c._emit('message', delta('art'))
        c.flush_events()
        rows = [json.loads(line) for line in buf.getvalue().splitlines()]
        self.assertEqual(''.join(r['data']['content']['text'] for r in rows
                                 if r['type'] == 'message'),
                         'state-of-the-art')
        # Public certificate split across an intervening event round-trips.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('-----BEGIN CERTIFICATE'))
        c._emit('usage', {'sessionUpdate': 'usage_update', 'used': 5})
        c._emit('message', delta('-----'))
        c._emit('message', delta('\nPUBLICDATA\n-----END CERTIFICATE-----\n'))
        c.flush_events()
        rows = [json.loads(line) for line in buf.getvalue().splitlines()]
        self.assertEqual(''.join(r['data']['content']['text'] for r in rows
                                 if r['type'] == 'message'),
                         '-----BEGIN CERTIFICATE-----\nPUBLICDATA\n'
                         '-----END CERTIFICATE-----\n')
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('-----BEGIN PRIV'))
        c._emit('usage', {'sessionUpdate': 'usage_update', 'used': 2})
        c._emit('message', delta('ATE KEY-----\nMARKERKEYELEVEN\n-----END PRIVATE KEY-----\ndone'))
        c.flush_events()
        out = buf.getvalue()
        self.assertNotIn('MARKERKEYELEVEN', out)
        self.assertIn('done', out)
        # Global order across text-stream switches.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('pre-'))
        c._emit('thought', delta('checking'))
        c._emit('message', delta('flight'))
        c.flush_events()
        rows = [(json.loads(line)['type'], json.loads(line)['data']['content']['text'])
                for line in buf.getvalue().splitlines()]
        self.assertEqual(rows, [('message', 'pre'), ('message', '-'),
                                ('thought', 'checking'), ('message', 'flight')])
        # Already-emitted suffix extended by later deltas is not duplicated.
        buf.truncate(0); buf.seek(0)
        c._emit('message', delta('Summary\n-'))
        c._emit('usage', {'sessionUpdate': 'usage_update', 'used': 3})
        c._emit('message', delta('--'))
        c._emit('message', delta('\nFirst line'))
        c.flush_events()
        rows = [json.loads(line) for line in buf.getvalue().splitlines()]
        self.assertEqual(''.join(r['data']['content']['text'] for r in rows
                                 if r['type'] == 'message'),
                         'Summary\n---\nFirst line')
class TestCiWorkflowHardening(unittest.TestCase):
    def test_actions_pinned_permissions_readonly_doctor_unmasked(self):
        workflow = (Path(__file__).resolve().parent / '.github' / 'workflows' / 'ci.yml').read_text(encoding='utf-8')
        uses = re.findall(r'uses:\s*(\S+)', workflow)
        self.assertTrue(uses)
        for action in uses:
            self.assertRegex(action, r'^[\w.-]+/[\w.-]+@[0-9a-f]{40}$', action)
        self.assertIn('permissions:\n  contents: read', workflow)
        self.assertNotIn('|| true', workflow)
        # README promises Python 3.10+: keep the floor in the base matrix
        # and a current release covered (ubuntu-only include, macOS scarce).
        self.assertIn('python-version: ["3.10", "3.12"]', workflow)
        self.assertRegex(
            workflow,
            r'include:\s*\n\s*- os: ubuntu-latest\s*\n\s*python-version: "3\.13"',
        )
        self.assertIn('DOCTOR_EXIT', workflow)


class TestSkillDocumentation(unittest.TestCase):
    def setUp(self):
        text = Path(__file__).with_name('SKILL.md').read_text(encoding='utf-8')
        self.skill = ' '.join(text.replace('`', '').lower().split())

    def test_continuation_requires_terminal_proof(self):
        self.assertIn('terminal_proof of prompt_response or cancel_ack', self.skill)
        self.assertIn(
            'neither uncertain nor transport_closed allows same-session continuation',
            self.skill,
        )

    def test_terminal_error_recovery_requires_explicit_resume(self):
        self.assertIn(
            'after confirming adapter cleanup, explicitly use pi_subagent.py resume <name>',
            self.skill,
        )
        self.assertIn('without replaying the failed prompt or its queue', self.skill)

    def test_mutating_permission_scope(self):
        self.assertIn('--permission-scope all|mutating', self.skill)
        rule = re.search(r'mutating auto-approves ([^.]+?)\basks\b ([^.]+)', self.skill)
        self.assertIsNotNone(rule, 'mutating scope must distinguish auto-approval from asking')
        approved, reviewed = rule.groups()
        for kind in ('read', 'search', 'fetch', 'think'):
            self.assertRegex(approved, rf'\b{kind}\b')
        for kind in ('edit', 'delete', 'move', 'execute', 'other', 'unrecognized'):
            self.assertNotRegex(approved, rf'\b{kind}\b')
            self.assertRegex(reviewed, rf'\b{kind}\b')
        self.assertIn('fail-closed', reviewed)
        self.assertIn(
            'astra lane rejects --permission ask --permission-scope mutating with lane_blocked',
            self.skill,
        )

    def test_send_wait_includes_cancel_grace(self):
        self.assertIn('send --wait waits the effective prompt timeout + 120s', self.skill)

    def test_wait_retrieves_without_resending(self):
        self.assertIn('wait <name> --turn <turn_id>', self.skill)
        self.assertIn('which sends no prompt', self.skill)
        self.assertIn('a resend queues a duplicate turn', self.skill)
        self.assertIn('send --role sol|astra', self.skill)

    def test_cancel_and_run_close_semantics(self):
        self.assertIn('cancel <name> --turn <turn_id>', self.skill)
        self.assertIn('leaves queued prompts alone', self.skill)
        self.assertIn('naming a queued or finished turn is rejected', self.skill)
        self.assertIn('plain cancel <name> also marks queued turns skipped', self.skill)
        self.assertIn('neither closes the session', self.skill)
        self.assertIn('run --close closes its session', self.skill)
        self.assertIn('even if send or wait fails', self.skill)

    def test_readme_documents_aliases_and_lifecycle(self):
        text = Path(__file__).with_name('README.md').read_text(encoding='utf-8')
        readme = ' '.join(text.replace('`', '').lower().split())
        self.assertIn('send/steer', readme)
        self.assertIn('cancel/interrupt', readme)
        self.assertIn('wait --turn never sends a prompt', readme)
        self.assertIn('run --close', readme)

    def test_permission_token_preserves_leading_dash(self):
        self.assertIn('--token-stdin', self.skill)
        self.assertRegex(
            self.skill,
            r'--token=<token> with acp_session\.py permission\b[^.]*'
            r'\bleading - is parsed as part of the token\.',
        )


if __name__ == '__main__':
    unittest.main()
