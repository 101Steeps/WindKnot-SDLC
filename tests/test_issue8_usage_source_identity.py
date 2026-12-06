import unittest
from lite_usage_primitives import interval_delta

class ApprovedRegression(unittest.TestCase):
    def test_approved_behavior(self):
        self.assertEqual(interval_delta({'epoch': 0, 'sequence': 1, 'source_id': 7, 'tokens': {'input': 10, 'output': 2}}, {'epoch': 0, 'sequence': 2, 'source_id': 7, 'tokens': {'input': 20, 'output': 5}}), None)
