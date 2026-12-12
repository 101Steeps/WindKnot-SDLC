import unittest
from windknot_benchmark_telemetry import extract_telemetry

class ApprovedRegression(unittest.TestCase):
    def test_approved_behavior(self):
        self.assertEqual(extract_telemetry({'eval_count': 50, 'eval_duration': 2000000000, 'total_duration': 1000000000}), None)
