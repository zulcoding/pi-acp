#!/usr/bin/env python3
"""Run the unittest suite and fail on leaked resources.

-W error::ResourceWarning cannot gate leaks: Popen/file finalizers raise
ResourceWarning inside __del__, where the error filter turns it into an
unraisable exception that sys.unraisablehook merely prints -- the suite
still exits 0. So collect ResourceWarnings through a custom unraisable
hook, force gc before and after the suite so finalizers run while the
hook is installed, and exit nonzero if any were seen.
"""
import gc
import sys
import unittest
import warnings


def install_resource_warning_collector():
    """Return (seen, restore): seen collects ResourceWarning messages."""
    seen = []
    previous = sys.unraisablehook
    previous_filters = warnings.filters[:]
    # Error filter makes finalizer warnings raise, routing them to the
    # unraisable hook below instead of the default print-and-pass path.
    warnings.simplefilter('error', ResourceWarning)

    def hook(args):
        if issubclass(args.exc_type, ResourceWarning):
            # Record the message only; retaining the object or traceback
            # would keep the leaked resource alive.
            seen.append(str(args.exc_value))
        else:
            previous(args)

    sys.unraisablehook = hook

    def restore():
        sys.unraisablehook = previous
        warnings.filters[:] = previous_filters

    return seen, restore


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    verbosity = 2 if '-v' in argv else 1
    seen, restore = install_resource_warning_collector()
    try:
        gc.collect()
        suite = unittest.defaultTestLoader.discover('.')
        result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
        gc.collect()
    finally:
        restore()
    for message in seen:
        print(f'ResourceWarning (leaked resource): {message}', file=sys.stderr)
    if seen:
        print(f'{len(seen)} leaked resource(s); failing', file=sys.stderr)
    return 0 if result.wasSuccessful() and not seen else 1


if __name__ == '__main__':
    sys.exit(main())
