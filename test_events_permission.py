"""Offline tests for wrapper events/permission verbs (no prompt sent)."""
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import pi_subagent as wrapper


def proc(stdout="", code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class EventsTests(unittest.TestCase):
    def test_bounded_tail_parsed_and_redacted(self):
        rows = [{"type": "message", "data": {"text": "hi"}},
                {"type": "tool_call", "data": {"token": "secret-marker",
                                               "api_key": "key-marker"}}]
        out_text = "\n".join(json.dumps(r) for r in rows) + "\n\n"
        with patch.object(wrapper.subprocess, "run", return_value=proc(out_text)) as run:
            out = wrapper.session_events("demo")
        run.assert_called_once_with(
            [sys.executable, str(wrapper.ACP), "events", "demo", "--tail", "100"],
            capture_output=True, text=True, timeout=120)
        self.assertEqual((out["ok"], out["name"], out["tail"], out["count"]),
                         (True, "demo", 100, 2))
        self.assertEqual(out["events"][0], rows[0])
        serialized = json.dumps(out)
        self.assertNotIn("secret-marker", serialized)
        self.assertNotIn("key-marker", serialized)

    def test_explicit_tail_and_role_guard(self):
        calls = [proc(json.dumps({"role": "sol"}) + "\n"), proc("")]
        with patch.object(wrapper.subprocess, "run", side_effect=calls) as run:
            out = wrapper.session_events("demo", tail=5, role="sol")
        self.assertEqual(out["count"], 0)
        self.assertEqual(run.call_args_list[1].args[0][-2:], ["--tail", "5"])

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
                    patch.object(wrapper.subprocess, "run", return_value=proc(text)), \
                    self.assertRaises(wrapper.CallError) as caught:
                wrapper.session_events("demo")
            self.assertNotIn("secret-marker", json.dumps(caught.exception.details))

    def test_invalid_tail_and_nonzero_exit(self):
        for tail in (0, -1, True, "5"):
            with self.subTest(tail=tail), self.assertRaises(wrapper.CallError):
                wrapper.session_events("demo", tail=tail)
        error = {"error": "no such session", "error_class": "adapter_error"}
        with patch.object(wrapper.subprocess, "run",
                          return_value=proc("secret-marker\n", 1, json.dumps(error))), \
                self.assertRaises(wrapper.CallError) as caught:
            wrapper.session_events("demo")
        self.assertEqual(caught.exception.details["error"], "no such session")
        self.assertNotIn("secret-marker", json.dumps(caught.exception.details))


class PermissionTests(unittest.TestCase):
    def test_decision_uses_token_equals_form_and_strips_token(self):
        reply = {"status": "permission_approve", "request_id": "r1",
                 "token": "secret-marker", "schema_version": 1}
        with patch.object(wrapper.subprocess, "run",
                          return_value=proc(json.dumps(reply) + "\n")) as run:
            out = wrapper.decide_permission("demo", "r1", "-leading", "approve")
        run.assert_called_once_with(
            [sys.executable, str(wrapper.ACP), "permission", "demo",
             "--request-id", "r1", "--token=-leading", "--decision", "approve",
             "--actor", "local-cli"],
            capture_output=True, text=True, timeout=120)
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
                patch.object(wrapper.subprocess, "run", return_value=proc('{"type":"x"}\n')), \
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


if __name__ == "__main__":
    unittest.main()
