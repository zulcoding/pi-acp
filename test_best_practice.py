import io, json, re, unittest
from pathlib import Path

from acp import redact_secrets, ACPClient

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
