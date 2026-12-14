
import unittest

from runtime_state_matcher import ThreadStateTracker


class ThreadStateTrackerTests(unittest.TestCase):

    def setUp(self):
        self.tracker = ThreadStateTracker()

    def make_match(self, tid, callback, state):
        return {
            "status": "matched",
            "tid": tid,
            "callback": callback,
            "state_id": state,
        }

    def test_nested_callbacks(self):
        self.tracker.enter(
            self.make_match("1", "A", 22)
        )
        self.tracker.enter(
            self.make_match("1", "B", 30)
        )

        result = self.tracker.exit("1", "B")
        self.assertEqual(result["restored_state_id"], 22)

        self.tracker.exit("1", "A")
        self.assertEqual(self.tracker.stacks, {})

    def test_thread_isolation(self):
        self.tracker.enter(
            self.make_match("1", "A", 22)
        )
        self.tracker.enter(
            self.make_match("2", "B", 30)
        )

        self.tracker.exit("1", "A")
        self.assertIn("2", self.tracker.stacks)

        self.tracker.exit("2", "B")
        self.assertEqual(self.tracker.stacks, {})

    def test_mismatched_exit(self):
        self.tracker.enter(
            self.make_match("1", "A", 22)
        )

        with self.assertRaises(ValueError):
            self.tracker.exit("1", "B")

        self.assertEqual(
            self.tracker.stacks["1"][0]["state_id"],
            22,
        )

    def test_exit_without_entry(self):
        with self.assertRaises(ValueError):
            self.tracker.exit("1", "A")

    
    def test_unmatched_entry(self):
        tracker = ThreadStateTracker()
    
        unmatched = {
            "status": "other_script",
            "tid": "1234",
            "callback": "unmatched_callback",
        }
    
        result = tracker.enter(unmatched)
    
        self.assertEqual(result["event"], "entry")
        self.assertEqual(result["status"], "other_script")
        self.assertIsNone(result["state_id"])
        self.assertEqual(result["depth"], 1)
    
        exit_result = tracker.exit(
            "1234",
            "unmatched_callback",
        )
    
        self.assertEqual(exit_result["event"], "exit")
        self.assertIsNone(exit_result["completed_state_id"])
        self.assertIsNone(exit_result["restored_state_id"])
        self.assertEqual(exit_result["depth"], 0)
    
        self.assertEqual(tracker.stacks, {})



if __name__ == "__main__":
    unittest.main()
