"""Offline tests for compact session discovery via the wrapper CLI."""
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import pi_subagent as wrapper


def acp_result(payload, *, code=0, stderr=""):
    return subprocess.CompletedProcess([], code, json.dumps(payload) + "\n", stderr)


class ListCommandTests(unittest.TestCase):
    def test_empty_list(self):
        with patch.object(wrapper.subprocess, "run", return_value=acp_result([])) as run:
            self.assertEqual(wrapper.list_sessions(), {"ok": True, "count": 0, "sessions": []})
        run.assert_called_once_with([sys.executable, str(wrapper.ACP), "list"],
                                    capture_output=True, text=True, timeout=120)

    def test_rows_are_compact_and_preserve_order(self):
        rows = [
            {"name": "second", "role": "sol", "permission": "ask", "permission_scope": "mutating",
             "lane": {"verified": True}, "last_usage": {"after": {"used": 265000, "size": 272000}},
             "pending_permissions": [{"token": "permission-marker"}], "token": "raw-marker"},
            {"name": "first", "role": "astra", "permission": "deny"},
            {"name": "unassigned"},
        ]
        with patch.object(wrapper.subprocess, "run", return_value=acp_result(rows)):
            out = wrapper.list_sessions()
        self.assertEqual(out["count"], 3)
        self.assertEqual(out["sessions"], [wrapper.compact(row) for row in rows])
        sol = out["sessions"][0]
        self.assertEqual(sol["approval_mode"], "auto-edit")
        self.assertEqual(sol["context_remaining"], 7000)
        self.assertEqual(sol["context_advisory"], "compact_or_fresh_session")
        self.assertIs(sol["lane_verified"], True)
        serialized = json.dumps(out)
        for private in ("pending_permissions", '"token"', "permission-marker", "raw-marker"):
            self.assertNotIn(private, serialized)

    def test_role_filter_keeps_order_and_counts_matches(self):
        rows = [{"role": "sol", "name": "a"}, {"name": "b"},
                {"role": "astra", "name": "c"}, {"role": "sol", "name": "d"}]
        with patch.object(wrapper.subprocess, "run", return_value=acp_result(rows)):
            for role, names in [("sol", ["a", "d"]), ("astra", ["c"])]:
                with self.subTest(role=role):
                    out = wrapper.list_sessions(role)
                    self.assertEqual(out["count"], len(names))
                    self.assertEqual([row["name"] for row in out["sessions"]], names)

    def test_malformed_payload_or_row_fails_before_filtering(self):
        for payload in ({"sessions": []}, None, [{"role": "sol"}, "unexpected"]):
            with self.subTest(payload=payload), \
                    patch.object(wrapper.subprocess, "run", return_value=acp_result(payload)), \
                    self.assertRaisesRegex(wrapper.CallError, "ACP list returned no valid JSON array"):
                wrapper.list_sessions("sol")

    def test_malformed_nested_fields_fail_before_filtering(self):
        for field in ("model_audit", "lane", "last_usage", "last_usage.after"):
            for value in ("private-marker", ["private-marker"], "", []):
                for role in (None, "sol"):
                    row = {"role": "astra", "name": "private-marker"}
                    if field == "last_usage.after":
                        row["last_usage"] = {"after": value}
                    else:
                        row[field] = value
                    with self.subTest(field=field, value=value, role=role):
                        with patch.object(wrapper.subprocess, "run",
                                          return_value=acp_result([{"role": "sol"}, row])), \
                                self.assertRaises(wrapper.CallError) as caught:
                            wrapper.list_sessions(role)
                        self.assertEqual(caught.exception.details, {
                            "ok": False, "schema_version": 1, "error_class": "adapter_error",
                            "error": f"ACP list row 2 has invalid {field}; expected an object or null",
                        })

    def test_optional_nested_fields_accept_null(self):
        rows = [{"model_audit": None, "lane": None, "last_usage": None},
                {"last_usage": {"after": None}}]
        with patch.object(wrapper.subprocess, "run", return_value=acp_result(rows)):
            out = wrapper.list_sessions()
        self.assertEqual(out["sessions"], [wrapper.compact(row) for row in rows])
        for row in out["sessions"]:
            self.assertIsNone(row["lane_verified"])
            self.assertIsNone(row["context_advisory"])

    def test_existing_call_still_rejects_arrays(self):
        with patch.object(wrapper.subprocess, "run", return_value=acp_result([])), \
                self.assertRaisesRegex(wrapper.CallError, "ACP status returned no valid JSON response"):
            wrapper.call("status", "demo")

    def test_nonzero_exit_preserves_reported_error(self):
        error = {"error": "session directory unavailable", "error_class": "socket_error"}
        for payload, stderr in [([], json.dumps(error)), (error, "")]:
            with self.subTest(stderr=stderr), \
                    patch.object(wrapper.subprocess, "run", return_value=acp_result(payload, code=1, stderr=stderr)), \
                    self.assertRaises(wrapper.CallError) as caught:
                wrapper.list_sessions()
            self.assertEqual(caught.exception.details, {"ok": False, "schema_version": 1, **error})

    def test_timeout_is_a_call_error(self):
        with patch.object(wrapper.subprocess, "run", side_effect=subprocess.TimeoutExpired("list", 120)), \
                self.assertRaisesRegex(wrapper.CallError, "ACP list subprocess timed out") as caught:
            wrapper.list_sessions()
        self.assertEqual(caught.exception.details["error_class"], "timeout")
        self.assertEqual(caught.exception.details["status"], "subprocess_timeout")

    def test_main_prints_schema_and_passes_role(self):
        row = {"name": "demo", "role": "astra"}
        with patch.object(sys, "argv", ["pi_subagent.py", "list", "--role", "astra"]), \
                patch.object(wrapper.subprocess, "run", return_value=acp_result([{"role": "sol"}, row])), \
                redirect_stdout(io.StringIO()) as stdout:
            wrapper.main()
        self.assertEqual(json.loads(stdout.getvalue()), {
            "ok": True, "schema_version": 1, "error_class": "none",
            "count": 1, "sessions": [wrapper.compact(row)],
        })


if __name__ == "__main__":
    unittest.main()
