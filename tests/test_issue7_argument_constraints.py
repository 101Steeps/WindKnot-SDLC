import unittest
from lite_opencode import valid_argument

class ApprovedRegression(unittest.TestCase):
    def test_approved_behavior(self):
        self.assertEqual(valid_argument({'enum': ['preview', 'implement'], 'maxLength': 7}, 'implement'), False)
