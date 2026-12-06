import unittest
from lite_usage_primitives import interval_delta

class ApprovedRegression(unittest.TestCase):
    def test_approved_behavior(self):
        self.assertEqual(interval_delta({'epoch': 0, 'sequence': 1, 'source_id': 'stream', 'tokens': {'cached_input': 150, 'input': 100, 'output': 10, 'reasoning_output': 3}}, {'epoch': 0, 'sequence': 2, 'source_id': 'stream', 'tokens': {'cached_input': 170, 'input': 200, 'output': 20, 'reasoning_output': 5}}), None)
