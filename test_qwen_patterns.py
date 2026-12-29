"""Qwen Code patterns applied to pi-acp: approval modes + compact buffer."""
import unittest
from unittest.mock import patch

import pi_subagent as m


class ApprovalModeTests(unittest.TestCase):
    def test_mode_mapping(self):
        self.assertEqual(m.resolve_approval("plan", None, None), ("deny", "all"))
        self.assertEqual(m.resolve_approval("default", None, None), ("ask", "all"))
        self.assertEqual(m.resolve_approval("auto-edit", None, None), ("ask", "mutating"))
        self.assertEqual(m.resolve_approval("yolo", None, None), ("allow", "all"))

    def test_no_mode_keeps_legacy_defaults(self):
        self.assertEqual(m.resolve_approval(None, None, None), ("deny", "all"))
        self.assertEqual(m.resolve_approval(None, "allow", None), ("allow", "all"))

    def test_conflicting_flags_fail_closed(self):
        with self.assertRaises(ValueError):
            m.resolve_approval("plan", "allow", None)
        with self.assertRaises(ValueError):
            m.resolve_approval("auto-edit", None, "all")
        # agreeing flags are fine
        self.assertEqual(m.resolve_approval("plan", "deny", "all"), ("deny", "all"))

    def test_astra_yolo_still_blocked_by_lane_rule(self):
        # yolo maps to allow; spawn() rejects allow for the review lane.
        with self.assertRaises(m.CallError):
            m.spawn("astra", "x", "/tmp", *m.resolve_approval("yolo", None, None)[0:1],
                    10, m.resolve_approval("yolo", None, None)[1])


class ContextAdvisoryTests(unittest.TestCase):
    def test_compact_buffer_boundary(self):
        # Effective budget: 272k cap - 16,384 headroom - 13k buffer.
        edge = 272000 - 16384 - 13000
        self.assertEqual(m.context_advisory(edge, 272000),
                         (13000 + 16384, "compact_or_fresh_session"))
        self.assertEqual(m.context_advisory(edge - 1, 272000),
                         (13001 + 16384, "ok"))

    def test_advisory_warns_before_dispatch_block(self):
        # Sol pi-acp17 P2: 256k/272k already blocks sends; advisory must warn.
        self.assertEqual(m.context_advisory(256000, 272000),
                         (16000, "compact_or_fresh_session"))

    def test_invalid_usage_is_none(self):
        for used, size in [(-1, 272000), (float("inf"), 272000),
                           (float("nan"), 272000), (True, 272000), (10.5, 272000)]:
            self.assertEqual(m.context_advisory(used, size), (None, None))

    def test_unknown_usage_is_none_not_ok(self):
        self.assertEqual(m.context_advisory(None, 272000), (None, None))
        self.assertEqual(m.context_advisory(10, 0), (None, None))

    def test_compact_reports_mode_and_advisory(self):
        state = {"permission": "ask", "permission_scope": "mutating",
                 "last_usage": {"after": {"used": 265000, "size": 272000}}}
        info = m.compact(state)
        self.assertEqual(info["approval_mode"], "auto-edit")
        self.assertEqual(info["context_remaining"], 7000)
        self.assertEqual(info["context_advisory"], "compact_or_fresh_session")

    def test_send_once_refreshes_advisory_crossing_buffer(self):
        # Dot pi-acp17 P2: post-turn usage must refresh remaining/advisory,
        # not just used/size, when a turn crosses the 13k boundary.
        info = {"lane_instance": "inst", "context_used": 250000,
                "context_size": 272000, "context_remaining": 22000,
                "context_advisory": "ok"}

        def fake_call(*args, **kwargs):
            return dict(status="idle") if args[0] == "status" else dict(turn_id="t", timeout=60)

        def fake_wait(name, turn_id, limit):
            return dict(stopReason="end_turn", completed_successfully=True,
                        usage={"fresh_this_turn": True,
                               "after": {"used": 265000, "size": 272000}})

        with patch.object(m, "verify_lane", return_value=info), \
                patch.object(m, "call", side_effect=fake_call), \
                patch.object(m, "wait_for_turn", side_effect=fake_wait):
            out = m.send_once("s1", "hi", None, True, 60, None, None)
        session = out["session"]
        self.assertEqual(session["context_used"], 265000)
        self.assertEqual(session["context_remaining"], 7000)
        self.assertEqual(session["context_advisory"], "compact_or_fresh_session")


    def test_no_usage_turn_nulls_advisory(self):
        # Astra pi-acp17 P2: unmeasured latest turn must not retain stale ok.
        state = {"permission": "deny", "permission_scope": "all",
                 "last_usage": {"after": {"used": 1000, "size": 272000}},
                 "last_turn_usage": {"fresh_this_turn": False}}
        info = m.compact(state)
        self.assertIsNone(info["context_remaining"])
        self.assertIsNone(info["context_advisory"])
        self.assertIsNone(info["context_used"])
        # Explicit null (skipped queued turn) also nulls; absent legacy keeps.
        state["last_turn_usage"] = None
        self.assertIsNone(m.compact(state)["context_advisory"])
        del state["last_turn_usage"]
        self.assertEqual(m.compact(state)["context_advisory"], "ok")


if __name__ == "__main__":
    unittest.main()
