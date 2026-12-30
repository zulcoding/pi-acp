import unittest
from unittest.mock import patch
import pi_subagent as ps

ROWS=[{"role":"user","turn_id":"t1","text":"one"},{"role":"assistant","turn_id":"t1","text":"a1"},
      {"role":"user","turn_id":"t2","text":"two"},{"role":"assistant","turn_id":"t2","text":"a2"},
      {"role":"user","turn_id":"t3","text":"bad"}]

class UndoTurns(unittest.TestCase):
    def test_drop_last_completed_ignores_pending(self):
        kept,dropped=ps.undo_turns(ROWS,1)
        self.assertEqual([u["turn_id"] for u,_ in kept],["t1"])
        self.assertEqual([u["turn_id"] for u,_ in dropped],["t2"])
    def test_drop_too_many(self):
        with self.assertRaises(ValueError): ps.undo_turns(ROWS,3)
    def test_seed_never_replay(self):
        kept,dropped=ps.undo_turns(ROWS,1)
        seed=ps.undo_seed_prompt(kept,dropped)
        self.assertIn("Do NOT redo tool actions",seed); self.assertIn("[user] one",seed)
        self.assertNotIn("two",seed)
    def test_undo_forks_same_lane(self):
        state={"cwd":"/tmp","role":"sol"}
        info={"role":"sol","permission":"deny","permission_scope":"all"}
        with patch.object(ps,"call",return_value=state), patch.object(ps,"verify_lane",return_value=info), \
             patch.object(ps,"session_dir") as sd, patch.object(ps,"spawn",return_value={"lane_instance":"i1"}) as sp, \
             patch.object(ps,"send",return_value={"result":{"stopReason":"end_turn"}}) as se:
            sd.return_value.__truediv__.return_value.is_file.return_value=True
            sd.return_value.__truediv__.return_value.read_text.return_value="\n".join(
                __import__("json").dumps(r) for r in ROWS)
            out=ps.undo("old","new",1,60)
        sp.assert_called_once_with("sol","new","/tmp","deny",60,"all")
        self.assertEqual(out["dropped_turns"],["t2"]); self.assertTrue(out["rebilled_as_input"])
        self.assertIn("[user] one",se.call_args[0][1])
if __name__=="__main__": unittest.main()
