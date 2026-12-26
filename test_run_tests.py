import gc
import os
import tempfile
import unittest

from run_tests import install_resource_warning_collector


class ResourceWarningCollector(unittest.TestCase):
    def test_unclosed_file_is_collected(self):
        seen, restore = install_resource_warning_collector()
        try:
            fd, path = tempfile.mkstemp()
            os.close(fd)
            leaked = open(path)  # deliberately never closed
            del leaked
            gc.collect()
        finally:
            restore()
            os.unlink(path)
        self.assertTrue(any('unclosed file' in m for m in seen), seen)

    def test_closed_file_is_clean(self):
        seen, restore = install_resource_warning_collector()
        try:
            fd, path = tempfile.mkstemp()
            os.close(fd)
            with open(path) as fh:
                fh.read()
            gc.collect()
        finally:
            restore()
            os.unlink(path)
        self.assertEqual(seen, [])


if __name__ == '__main__':
    unittest.main()
