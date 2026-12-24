import io, json, unittest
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
        import re
        from pathlib import Path
        workflow = (Path(__file__).resolve().parent / '.github' / 'workflows' / 'ci.yml').read_text(encoding='utf-8')
        uses = re.findall(r'uses:\s*(\S+)', workflow)
        self.assertTrue(uses)
        for action in uses:
            self.assertRegex(action, r'^[\w.-]+/[\w.-]+@[0-9a-f]{40}$', action)
        self.assertIn('permissions:\n  contents: read', workflow)
        self.assertNotIn('|| true', workflow)
        self.assertIn('DOCTOR_EXIT', workflow)


if __name__ == '__main__':
    unittest.main()
