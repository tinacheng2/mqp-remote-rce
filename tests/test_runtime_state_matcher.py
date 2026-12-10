import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from runtime_state_matcher import RuntimeStateMatcher, parse_tsv_event


class RuntimeMatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matcher = RuntimeStateMatcher(ROOT / 'output/toy5_plain/callsites.json', script_alias='toy5.js')
        cls.trace = ROOT / 'node-native-hook-research/v8-hook-investigation/results/resolved.tsv'

    def test_parsed_trace_count_and_matches(self):
        events = [parse_tsv_event(l) for l in self.trace.read_text().splitlines()]
        events = [e for e in events if e]
        self.assertEqual(len(events), 6)
        results = [self.matcher.match(**e) for e in events]
        self.assertEqual([r['status'] for r in results].count('matched'), 6)
        self.assertEqual([r['status'] for r in results].count('no_callsite'), 0)
        self.assertEqual(
            [r['state_id'] for r in results],
            [9, 9, 3, 9, 9, 6]
        )

    def test_other_script_not_misattributed(self):
        r = self.matcher.match(tid=1, callback='x', script='unrelated.js', line=1, column=23)
        self.assertEqual(r['status'], 'other_script')

    def test_no_bitmap_is_not_enforcement_ready(self):
        r = self.matcher.match(tid=1, callback='x', script='toy5.js', line=1, column=23)
        self.assertFalse(r['bitmap_available'])

    def test_malformed_trace_is_ignored(self):
        self.assertIsNone(parse_tsv_event('time_ns\ttid\tcallback\tscript\tline\tcol'))
        self.assertIsNone(parse_tsv_event('bad trace'))


if __name__ == '__main__':
    unittest.main()
