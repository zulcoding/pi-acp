"""Qwen Code patterns applied to pi-acp: approval modes + compact buffer."""
import unittest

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
        self.assertEqual(m.context_advisory(272000 - 13000, 272000),
                         (13000, "compact_or_fresh_session"))
        self.assertEqual(m.context_advisory(272000 - 13001, 272000), (13001, "ok"))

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


if __name__ == "__main__":
    unittest.main()
