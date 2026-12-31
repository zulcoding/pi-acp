"""Offline tests for wrapper events/permission verbs (no prompt sent)."""
import io
import os
import time
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import acp_session
import pi_subagent as wrapper


def proc(stdout="", code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class FakeEventsProc:
    """Real pipe stdout so the streaming byte cap is exercised for real."""

    def __init__(self, data=b"", code=0, stderr=b"", stderr_file=None):
        if stderr_file is not None and stderr:
            stderr_file.write(stderr)
        read_fd, write_fd = os.pipe()
        os.write(write_fd, data)
        os.close(write_fd)
        self.stdout = os.fdopen(read_fd, "rb")
        self.returncode = code
        self._stderr = stderr
        self.killed = False

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.killed = True
        if self.returncode == 0:
            self.returncode = -9


class EventsTests(unittest.TestCase):
    def test_bounded_tail_parsed_and_redacted(self):
        rows = [{"type": "message", "data": {"text": "hi"}},
                {"type": "tool_call", "data": {"token": "secret-marker",
                                               "api_key": "key-marker"}}]
        out_text = "\n".join(json.dumps(r) for r in rows) + "\n\n"
        fake = FakeEventsProc(out_text.encode())
        with patch.object(wrapper.subprocess, "Popen", return_value=fake) as popen:
            out = wrapper.session_events("demo")
        args, kwargs = popen.call_args
        self.assertEqual(args[0], [sys.executable, str(wrapper.ACP), "events", "demo",
                                   "--tail", "100", "--max-bytes",
                                   str(wrapper.EVENTS_MAX_BYTES)])
        self.assertEqual(kwargs["stdout"], subprocess.PIPE)
        self.assertIs(out["truncated"], False)
        self.assertEqual((out["ok"], out["name"], out["tail"], out["count"]),
                         (True, "demo", 100, 2))
        self.assertEqual(out["events"][0], rows[0])
        serialized = json.dumps(out)
        self.assertNotIn("secret-marker", serialized)
        self.assertNotIn("key-marker", serialized)

    def test_explicit_tail_and_role_guard(self):
        with patch.object(wrapper.subprocess, "run",
                          return_value=proc(json.dumps({"role": "sol"}) + "\n")), \
                patch.object(wrapper.subprocess, "Popen",
                             return_value=FakeEventsProc()) as popen:
            out = wrapper.session_events("demo", tail=5, role="sol")
        self.assertEqual(out["count"], 0)
        self.assertEqual(popen.call_args.args[0][4:6], ["--tail", "5"])

    def test_role_mismatch_fetches_no_events(self):
        with patch.object(wrapper.subprocess, "run",
                          return_value=proc(json.dumps({"role": "astra"}) + "\n")) as run, \
                self.assertRaises(wrapper.CallError) as caught:
            wrapper.session_events("demo", role="sol")
        self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
        run.assert_called_once()  # status only

    def test_malformed_row_fails_closed_without_echo(self):
        for text in ("not-json secret-marker\n", '["secret-marker"]\n'):
            with self.subTest(text=text), \
                    patch.object(wrapper.subprocess, "Popen",
                                 return_value=FakeEventsProc(text.encode())), \
                    self.assertRaises(wrapper.CallError) as caught:
                wrapper.session_events("demo")
            self.assertNotIn("secret-marker", json.dumps(caught.exception.details))

    def test_invalid_tail_and_nonzero_exit(self):
        for tail in (0, -1, True, "5", wrapper.EVENTS_MAX_TAIL + 1):
            with self.subTest(tail=tail), self.assertRaises(wrapper.CallError):
                wrapper.session_events("demo", tail=tail)
        error = {"error": "no such session", "error_class": "adapter_error"}
        def fake_popen(*args, **kwargs):
            return FakeEventsProc(b"secret-marker\n", 1, json.dumps(error).encode(),
                                  kwargs["stderr"])
        with patch.object(wrapper.subprocess, "Popen", side_effect=fake_popen), \
                self.assertRaises(wrapper.CallError) as caught:
            wrapper.session_events("demo")
        self.assertEqual(caught.exception.details["error"], "no such session")
        self.assertNotIn("secret-marker", json.dumps(caught.exception.details))


    def test_byte_budget_truncates_to_complete_lines(self):
        line = json.dumps({"type": "x", "pad": "a" * 40}) + "\n"
        data = (line * 10).encode()
        fake = FakeEventsProc(data)
        with patch.object(wrapper, "EVENTS_MAX_BYTES", 250), \
                patch.object(wrapper.subprocess, "Popen", return_value=fake):
            out = wrapper.session_events("demo", tail=1000)
        self.assertIs(out["truncated"], True)
        self.assertEqual(out["byte_budget"], 250)
        self.assertTrue(fake.killed)
        self.assertGreaterEqual(out["count"], 1)  # complete lines, envelope included
        self.assertEqual(out["events"][0]["pad"], "a" * 40)

    def test_read_bounded_real_pipe(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"x" * 5000)
        os.close(write_fd)
        with os.fdopen(read_fd, "rb") as stream:
            data, exceeded = wrapper._read_bounded(stream, 100, time.monotonic() + 5)
        self.assertTrue(exceeded)
        self.assertLessEqual(len(data), 101)


    def test_producer_tail_byte_budget_oversized_log(self):
        import tempfile
        from pathlib import Path
        from acp_session import tail_lines
        rows = [json.dumps({"i": i, "pad": "a" * 50}) + "\n" for i in range(20)]
        huge = json.dumps({"i": "huge", "pad": "b" * 100000}) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text("".join(rows[:10]) + huge + "".join(rows[10:]))
            kept, truncated = tail_lines(path, 100, chunk=1024, max_bytes=500)
            self.assertTrue(truncated)
            self.assertLessEqual(sum(len(r.encode()) for r in kept), 500)
            self.assertTrue(all(json.loads(r)["i"] >= 10 for r in kept))
            self.assertEqual(json.loads(kept[-1])["i"], 19)
            # No budget: legacy behaviour unchanged.
            self.assertEqual(len(tail_lines(path, 3, chunk=1024)), 3)

    def test_serialized_redaction_expansion_capped(self):
        row = {"items": [{"token": "x"} for _ in range(50)]}
        data = (json.dumps(row) + "\n").encode() * 5
        with patch.object(wrapper, "EVENTS_MAX_BYTES", 2000), \
                patch.object(wrapper.subprocess, "Popen",
                             return_value=FakeEventsProc(data)):
            out = wrapper.session_events("demo")
        self.assertIs(out["truncated"], True)
        self.assertLessEqual(len(json.dumps(out["events"]).encode()), 2000)
        self.assertNotIn('"x"', json.dumps(out["events"]))


    def test_producer_oversized_newest_row_and_partial(self):
        import tempfile
        from pathlib import Path
        from acp_session import tail_lines
        small = json.dumps({"i": 1}) + "\n"
        huge = json.dumps({"i": 2, "pad": "b" * 5000}) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text(small + huge)
            kept, truncated = tail_lines(path, 100, chunk=512, max_bytes=500)
            self.assertEqual((kept, truncated), ([], True))
            path.write_text(small + huge + "partial-no-newline")
            kept, truncated = tail_lines(path, 100, chunk=512, max_bytes=500)
            self.assertEqual((kept, truncated), ([], True))

    def test_envelope_and_unicode_within_budget(self):
        row = {"text": "\u00e9\u4e2d" * 100}
        data = (json.dumps(row, ensure_ascii=False) + "\n").encode() * 10
        with patch.object(wrapper, "EVENTS_MAX_BYTES", 1500), \
                patch.object(wrapper.subprocess, "Popen",
                             return_value=FakeEventsProc(data)):
            out = wrapper.session_events("demo")
        emitted = json.dumps({**out, "schema_version": 1, "error_class": "none"},
                             ensure_ascii=False).encode()
        self.assertLessEqual(len(emitted), 1500)
        self.assertIs(out["truncated"], True)


class PermissionTests(unittest.TestCase):
    def test_decision_forwards_token_on_stdin_not_argv_and_strips_token(self):
        reply = {"status": "permission_approve", "request_id": "r1",
                 "token": "secret-marker", "schema_version": 1}
        with patch.object(wrapper.subprocess, "run",
                          return_value=proc(json.dumps(reply) + "\n")) as run:
            out = wrapper.decide_permission("demo", "r1", "-leading", "approve")
        run.assert_called_once_with(
            [sys.executable, str(wrapper.ACP), "permission", "demo",
             "--request-id", "r1", "--token-stdin", "--decision", "approve",
             "--actor", "local-cli"],
            capture_output=True, text=True, timeout=120, input="-leading\n")
        self.assertNotIn("-leading", " ".join(run.call_args.args[0]))
        self.assertEqual(out["status"], "permission_approve")
        self.assertNotIn("secret-marker", json.dumps(out))
        self.assertNotIn("token", out)

    def test_invalid_inputs_never_call_daemon(self):
        bad = [("demo", "r1", "t", "maybe"), ("demo", "", "t", "deny"),
               ("demo", "r1", "", "deny"), ("demo", "r1", "t", "deny")]
        with patch.object(wrapper.subprocess, "run") as run:
            for args in bad[:3]:
                with self.subTest(args=args), self.assertRaises(wrapper.CallError):
                    wrapper.decide_permission(*args)
            with self.assertRaises(wrapper.CallError):
                wrapper.decide_permission(*bad[3], actor="")
        run.assert_not_called()

    def test_role_mismatch_never_decides(self):
        with patch.object(wrapper.subprocess, "run",
                          return_value=proc(json.dumps({"role": "sol"}) + "\n")) as run, \
                self.assertRaises(wrapper.CallError) as caught:
            wrapper.decide_permission("demo", "r1", "t", "approve", role="astra")
        self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
        run.assert_called_once()  # status only, no permission call

    def test_main_events_and_permission(self):
        with patch.object(sys, "argv", ["pi_subagent.py", "events", "demo", "--tail", "2"]), \
                patch.object(wrapper.subprocess, "Popen",
                             return_value=FakeEventsProc(b'{"type":"x"}\n')), \
                redirect_stdout(io.StringIO()) as stdout:
            wrapper.main()
        out = json.loads(stdout.getvalue())
        self.assertEqual((out["schema_version"], out["error_class"], out["count"]),
                         (1, "none", 1))
        reply = {"status": "permission_deny", "request_id": "r1"}
        argv = ["pi_subagent.py", "permission", "demo", "--request-id", "r1",
                "--token=-x", "--decision", "deny"]
        with patch.object(sys, "argv", argv), \
                patch.object(wrapper.subprocess, "run",
                             return_value=proc(json.dumps(reply) + "\n")), \
                redirect_stdout(io.StringIO()) as stdout:
            wrapper.main()
        out = json.loads(stdout.getvalue())
        self.assertEqual((out["ok"], out["decision"], out["status"]),
                         (True, "deny", "permission_deny"))


class TokenStdinTests(unittest.TestCase):
    def test_wrapper_main_token_stdin_keeps_token_out_of_argv(self):
        reply = {"status": "permission_approve", "request_id": "r1"}
        argv = ["pi_subagent.py", "permission", "demo", "--request-id", "r1",
                "--token-stdin", "--decision", "approve"]
        with patch.object(sys, "argv", argv), \
                patch.object(sys, "stdin", io.StringIO("secret-marker\n")), \
                patch.object(wrapper.subprocess, "run",
                             return_value=proc(json.dumps(reply) + "\n")) as run, \
                redirect_stdout(io.StringIO()) as stdout:
            wrapper.main()
        child_argv = run.call_args.args[0]
        self.assertIn("--token-stdin", child_argv)
        self.assertNotIn("secret-marker", " ".join(child_argv))
        self.assertEqual(run.call_args.kwargs["input"], "secret-marker\n")
        self.assertNotIn("secret-marker", stdout.getvalue())

    def test_wrapper_token_sources_are_exclusive_and_required(self):
        base = ["pi_subagent.py", "permission", "demo", "--request-id", "r1",
                "--decision", "deny"]
        for extra in ([], ["--token=x", "--token-stdin"]):
            with self.subTest(extra=extra), \
                    patch.object(sys, "argv", base + extra), \
                    redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as caught:
                wrapper.main()
            self.assertEqual(caught.exception.code, 2)

    def test_bad_stdin_token_fails_closed_without_echo_or_daemon_call(self):
        argv = ["pi_subagent.py", "permission", "demo", "--request-id", "r1",
                "--token-stdin", "--decision", "deny"]
        for text in ("", "\n", "two words\n", "line1\nline2\n",
                     "x" * 2000 + "\n"):
            with self.subTest(text=text[:12]), \
                    patch.object(sys, "argv", argv), \
                    patch.object(sys, "stdin", io.StringIO(text)), \
                    patch.object(wrapper.subprocess, "run") as run, \
                    self.assertRaises(wrapper.CallError) as caught:
                wrapper.main()
            run.assert_not_called()
            self.assertNotIn("line1", json.dumps(caught.exception.details))

    def test_whitespace_token_via_api_never_calls_daemon(self):
        with patch.object(wrapper.subprocess, "run") as run, \
                self.assertRaises(wrapper.CallError):
            wrapper.decide_permission("demo", "r1", "a b", "deny")
        run.assert_not_called()

    def test_raw_dispatch_token_stdin_and_argv_compat(self):
        for token_stdin, stdin_text in ((True, "secret-marker\r\n"),
                                        (False, "")):
            args = SimpleNamespace(cmd="permission", name="demo",
                                   request_id="r1", decision="approve",
                                   actor="local-cli",
                                   token=None if token_stdin else "argv-marker",
                                   token_stdin=token_stdin)
            with self.subTest(token_stdin=token_stdin), \
                    patch.object(sys, "stdin", io.StringIO(stdin_text)), \
                    patch.object(acp_session, "control",
                                 return_value={"status": "ok"}) as control, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(acp_session.dispatch(args), 0)
            sent = control.call_args.kwargs["token"]
            self.assertEqual(sent, "secret-marker" if token_stdin else "argv-marker")

    def test_raw_bad_stdin_token_never_reaches_control(self):
        args = SimpleNamespace(cmd="permission", name="demo", request_id="r1",
                               decision="deny", actor="local-cli", token=None,
                               token_stdin=True)
        with patch.object(sys, "stdin", io.StringIO("  \n")), \
                patch.object(acp_session, "control") as control, \
                self.assertRaises(ValueError):
            acp_session.dispatch(args)
        control.assert_not_called()

    def test_read_permission_token_bounds(self):
        self.assertEqual(acp_session.read_permission_token(io.StringIO("abc")),
                         "abc")
        self.assertEqual(
            acp_session.read_permission_token(io.StringIO("-dash\n")), "-dash")
        self.assertEqual(
            acp_session.read_permission_token(io.StringIO("x" * 1024 + "\n")),
            "x" * 1024)
        for text in ("", "a b", "a\tb", "x" * 1025, "abc\n\n", "abc\r\n\r\n"):
            with self.subTest(text=text[:8]), self.assertRaises(ValueError):
                acp_session.read_permission_token(io.StringIO(text))


if __name__ == "__main__":
    unittest.main()
