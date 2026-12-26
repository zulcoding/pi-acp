import unittest
from acp_session import classify_error
from pi_subagent import can_resume

class Classify(unittest.TestCase):
    def test_socket(self):
        for s in ('UND_ERR_SOCKET other side closed', 'ECONNRESET', 'socket hang up'):
            self.assertEqual(classify_error(RuntimeError(s)), 'socket_error', s)
    def test_timeout(self):
        self.assertEqual(classify_error(TimeoutError('x')), 'timeout')

class CanResume(unittest.TestCase):
    def test_timeout_socket_resume(self):
        for ec in ('timeout', 'socket_error'):
            self.assertTrue(can_resume(dict(stopReason='error', error_class=ec, error='x')))
    def test_cancel_never_resumes(self):
        self.assertFalse(can_resume(dict(stopReason='error', error_class='timeout',
                                         cancel_requested=True)))
        self.assertFalse(can_resume(dict(stopReason='max_tokens', cancel_requested=True)))
    def test_other_errors_no_resume(self):
        self.assertFalse(can_resume(dict(stopReason='error', error_class='adapter_error')))
        self.assertTrue(can_resume(dict(stopReason='max_tokens')))

if __name__ == '__main__':
    unittest.main()
