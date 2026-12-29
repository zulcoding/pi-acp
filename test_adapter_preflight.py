import os
import stat
import sys
import tempfile
import unittest

from acp import ACPClient, preflight_adapter_command


class AdapterPreflightTests(unittest.TestCase):
    def test_missing_path_adapter_fails_with_doctor_hint(self):
        with self.assertRaisesRegex(RuntimeError, 'not found or not executable.*run doctor'):
            preflight_adapter_command({'command': ['/nonexistent/pi-acp']}, {})

    def test_non_executable_file_fails(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
        try:
            os.chmod(path, stat.S_IRUSR)
            with self.assertRaisesRegex(RuntimeError, 'not executable'):
                preflight_adapter_command({'command': [path]}, {})
        finally:
            os.unlink(path)

    def test_executable_path_and_path_lookup_pass(self):
        preflight_adapter_command({'command': [sys.executable]}, {})
        preflight_adapter_command({'command': [os.path.basename(sys.executable)]},
                                  {'PATH': os.path.dirname(sys.executable)})

    def test_missing_name_on_path_fails(self):
        with self.assertRaisesRegex(RuntimeError, 'not on PATH.*run doctor'):
            preflight_adapter_command({'command': ['pi-acp-missing-xyz']}, {'PATH': '/bin'})

    def test_empty_command_fails(self):
        with self.assertRaisesRegex(RuntimeError, 'command is missing'):
            preflight_adapter_command({'command': []}, {})

    def test_start_fails_before_surrogate_fetch(self):
        # A missing adapter must fail before any credential script runs.
        spec = {'command': ['/nonexistent/pi-acp'],
                'surrogate_env': 'X', 'surrogate_script': '/nonexistent/fetch.py'}
        client = ACPClient('pi', spec, events_out=None)
        with self.assertRaisesRegex(RuntimeError, 'adapter executable not found'):
            client.start()


if __name__ == '__main__':
    unittest.main()
