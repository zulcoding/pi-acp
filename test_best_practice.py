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
if __name__ == '__main__':
    unittest.main()
