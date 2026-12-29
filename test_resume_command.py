#!/usr/bin/env python3
"""Offline tests for lane-verified resume via the wrapper CLI."""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import pi_subagent as wrapper


def lane_state(role="sol", status="closed", **overrides):
    preset = wrapper.ROLES[role]
    state = dict(
        name="task", status=status, agent="pi", role=role, timeout=900,
        permission="deny", permission_scope="all",
        daemon_instance="daemon-1",
        model_requested=preset["model"],
        thought_level_requested=preset["thought"],
        model_effective=preset["model"], model_verified=True,
        model_audit=dict(model_verified=True, thought_level_verified=True),
        lane=dict(role=role, instance="daemon-1", verified=True,
                  model=preset["model"], thought=preset["thought"]),
        pending_permissions=[{"token": "permission-marker"}],
        token="raw-marker",
    )
    state.update(overrides)
    return state


class ResumeCommandTests(unittest.TestCase):
    def setUp(self):
        self.actions = []
        self.status_state = lane_state()
        self.resume_state = lane_state(status="idle", daemon_instance="daemon-2",
                                       lane=dict(role="sol", instance="daemon-2",
                                                 verified=True,
                                                 model=wrapper.ROLES["sol"]["model"],
                                                 thought=wrapper.ROLES["sol"]["thought"]))
        self.resume_error = None
        self.close_error = None
        mock = patch.object(wrapper, "call", side_effect=self.daemon)
        mock.start()
        self.addCleanup(mock.stop)

    def daemon(self, action, *args, **kwargs):
        self.actions.append((action, args, kwargs))
        if action == "status":
            return self.status_state
        if action == "resume":
            if self.resume_error:
                raise self.resume_error
            return self.resume_state
        if action == "close":
            if self.close_error:
                raise self.close_error
            return lane_state(status="closed")
        raise AssertionError(f"unexpected daemon action: {action}")

    def action_names(self):
        return [action for action, _, _ in self.actions]

    def test_closed_session_resumes_and_verifies(self):
        out = wrapper.resume_session("task", timeout=60)
        self.assertEqual(self.action_names(), ["status", "resume"])
        self.assertEqual(self.actions[1][1], ("task",))
        # Requested 60s is a floor: saved timeout 900 bounds the launcher,
        # so the wrapper waits 900 + grace and never kills its cleanup.
        self.assertEqual(self.actions[1][2], {"timeout": 900 + wrapper.PROCESS_GRACE})
        self.assertTrue(out["ok"])
        self.assertIs(out["already_running"], False)
        self.assertEqual(out["job"], "develop")
        self.assertEqual(out["role"], "sol")
        self.assertIs(out["lane_verified"], True)
        self.assertEqual(out["approval_mode"], "plan")
        serialized = json.dumps(out)
        for private in ("pending_permissions", '"token"', "permission-marker", "raw-marker"):
            self.assertNotIn(private, serialized)

    def test_already_live_session_is_verified_not_resumed(self):
        self.status_state = lane_state(status="idle")
        out = wrapper.resume_session("task", role="sol")
        self.assertEqual(self.action_names(), ["status"])
        self.assertIs(out["already_running"], True)
        self.assertIs(out["lane_verified"], True)

    def test_already_live_unverified_session_is_not_closed(self):
        self.status_state = lane_state(status="running", model_verified=False)
        with self.assertRaises(wrapper.CallError) as caught:
            wrapper.resume_session("task")
        self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
        self.assertEqual(self.action_names(), ["status"])  # no resume, no close

    def test_preflight_refusals_never_resume(self):
        preset = wrapper.ROLES["sol"]
        astra = wrapper.ROLES["astra"]
        variants = [
            ("role mismatch", lane_state(), "astra"),
            ("agent not pi", lane_state(agent="other"), None),
            ("bad permission", lane_state(permission="yolo"), None),
            ("model preset changed", lane_state(model_requested="other-model"), None),
            ("thought preset changed", lane_state(thought_level_requested="low"), None),
            ("missing model_requested", lane_state(model_requested=None), None),
            ("missing thought", lane_state(thought_level_requested=None), None),
            ("astra allow", lane_state(role="astra", permission="allow",
                                       model_requested=astra["model"],
                                       thought_level_requested=astra["thought"]), None),
            ("astra ask mutating", lane_state(role="astra", permission="ask",
                                              permission_scope="mutating",
                                              model_requested=astra["model"],
                                              thought_level_requested=astra["thought"]), None),
        ]
        unknown = lane_state()
        unknown["role"] = "other"
        variants.append(("unknown role", unknown, None))
        missing_role = lane_state()
        del missing_role["role"]
        variants.append(("missing role", missing_role, None))
        self.assertEqual(preset["model"], lane_state()["model_requested"])
        for label, state, role in variants:
            with self.subTest(label=label):
                self.actions.clear()
                self.status_state = state
                with self.assertRaises(wrapper.CallError) as caught:
                    wrapper.resume_session("task", role=role)
                self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
                self.assertIn("not resumed", str(caught.exception))
                self.assertEqual(self.action_names(), ["status"])
                serialized = json.dumps(caught.exception.details)
                self.assertNotIn("permission-marker", serialized)
                self.assertNotIn("raw-marker", serialized)

    def test_post_resume_verify_failure_closes_resumed_daemon(self):
        self.resume_state = lane_state(status="idle", daemon_instance="daemon-2",
                                       model_verified=False,
                                       lane=dict(role="sol", instance="daemon-2",
                                                 verified=True,
                                                 model=wrapper.ROLES["sol"]["model"],
                                                 thought=wrapper.ROLES["sol"]["thought"]))
        with self.assertRaises(wrapper.CallError) as caught:
            wrapper.resume_session("task")
        self.assertEqual(self.action_names(), ["status", "resume", "close"])
        self.assertEqual(self.actions[2][1], ("task", "--lane-instance", "daemon-2"))
        self.assertIs(caught.exception.details["closed"], True)

    def test_post_resume_cleanup_failure_is_reported(self):
        self.resume_state = lane_state(status="idle", daemon_instance="daemon-2",
                                       model_verified=False,
                                       lane=dict(role="sol", instance="daemon-2",
                                                 verified=True,
                                                 model=wrapper.ROLES["sol"]["model"],
                                                 thought=wrapper.ROLES["sol"]["thought"]))
        self.close_error = wrapper.CallError(
            "session cleanup was not confirmed",
            cleanup_error="session cleanup was not confirmed",
            cleanup_error_class="adapter_error")
        with self.assertRaises(wrapper.CallError) as caught:
            wrapper.resume_session("task")
        self.assertEqual(caught.exception.details["cleanup_error"],
                         "session cleanup was not confirmed")
        self.assertNotIn("closed", caught.exception.details)

    def test_malformed_checkpoint_refused_before_resume(self):
        for field, value in (("model_audit", ["stale"]), ("lane", "stale"),
                             ("last_usage", ["stale"]),
                             ("last_usage.after", ["stale"])):
            with self.subTest(field=field):
                self.actions.clear()
                state = lane_state()
                if field == "last_usage.after":
                    state["last_usage"] = {"after": value}
                else:
                    state[field] = value
                self.status_state = state
                with self.assertRaises(wrapper.CallError) as caught:
                    wrapper.resume_session("task")
                self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
                self.assertIn(field, str(caught.exception))
                self.assertNotIn("stale", json.dumps(caught.exception.details))
                self.assertEqual(self.action_names(), ["status"])

    def test_invalid_permission_scope_refused_before_resume(self):
        for value in ("unknown", False, "", [], None, 0):
            with self.subTest(value=value):
                self.actions.clear()
                self.status_state = lane_state(permission_scope=value)
                with self.assertRaises(wrapper.CallError) as caught:
                    wrapper.resume_session("task")
                self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
                self.assertEqual(self.action_names(), ["status"])

    def test_legacy_missing_permission_scope_defaults_all(self):
        state = lane_state()
        del state["permission_scope"]
        self.status_state = state
        out = wrapper.resume_session("task")
        self.assertTrue(out["ok"])
        self.assertEqual(self.action_names(), ["status", "resume"])

    def test_post_resume_malformed_checkpoint_closes_daemon(self):
        self.resume_state = lane_state(status="idle", daemon_instance="daemon-2",
                                       last_usage=["stale"])
        with self.assertRaises(wrapper.CallError) as caught:
            wrapper.resume_session("task")
        self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
        self.assertEqual(self.action_names(), ["status", "resume", "close"])
        self.assertEqual(self.actions[2][1], ("task", "--lane-instance", "daemon-2"))
        self.assertIs(caught.exception.details["closed"], True)
        self.assertNotIn("stale", json.dumps(caught.exception.details))

    def test_longer_requested_timeout_is_kept(self):
        wrapper.resume_session("task", timeout=5000)
        self.assertEqual(self.actions[1][2], {"timeout": 5000 + wrapper.PROCESS_GRACE})

    def test_invalid_saved_timeout_refused_before_resume(self):
        for value in (None, 0, -5, "900", True, 1.5):
            with self.subTest(value=value):
                self.actions.clear()
                self.status_state = lane_state(timeout=value)
                with self.assertRaises(wrapper.CallError) as caught:
                    wrapper.resume_session("task")
                self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
                self.assertEqual(self.action_names(), ["status"])

    def test_nonscalar_role_refused_before_resume(self):
        for value in (["sol"], {"role": "sol"}, 7, None, True):
            with self.subTest(value=value):
                self.actions.clear()
                state = lane_state()
                state["role"] = value
                self.status_state = state
                with self.assertRaises(wrapper.CallError) as caught:
                    wrapper.resume_session("task")
                self.assertEqual(caught.exception.details["error_class"], "lane_blocked")
                self.assertEqual(self.action_names(), ["status"])

    def test_post_resume_failure_without_instance_reports_unconfirmed(self):
        self.resume_state = lane_state(status="idle", daemon_instance=None,
                                       model_verified=False,
                                       lane=dict(role="sol", instance=None,
                                                 verified=True,
                                                 model=wrapper.ROLES["sol"]["model"],
                                                 thought=wrapper.ROLES["sol"]["thought"]))
        with self.assertRaises(wrapper.CallError) as caught:
            wrapper.resume_session("task")
        self.assertEqual(self.action_names(), ["status", "resume"])  # no close attempted
        self.assertNotIn("closed", caught.exception.details)
        self.assertIn("cleanup unconfirmed", caught.exception.details["cleanup_error"])

    def test_raw_resume_error_propagates(self):
        self.resume_error = wrapper.CallError(
            "resume unsupported: adapter must advertise loadSession and have a saved sessionId")
        with self.assertRaisesRegex(wrapper.CallError, "resume unsupported"):
            wrapper.resume_session("task")
        self.assertEqual(self.action_names(), ["status", "resume"])

    def test_main_prints_schema_and_passes_role_and_timeout(self):
        self.status_state = lane_state(status="idle")
        with patch.object(sys, "argv",
                          ["pi_subagent.py", "resume", "task",
                           "--role", "sol", "--timeout", "45"]), \
                redirect_stdout(io.StringIO()) as stdout:
            wrapper.main()
        out = json.loads(stdout.getvalue())
        self.assertTrue(out["ok"])
        self.assertEqual(out["schema_version"], 1)
        self.assertEqual(out["error_class"], "none")
        self.assertIs(out["already_running"], True)


if __name__ == "__main__":
    unittest.main()
