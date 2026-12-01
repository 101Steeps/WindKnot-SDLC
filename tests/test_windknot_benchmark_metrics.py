import unittest
from windknot_benchmark_metrics import tokens_per_second

class TestWindknotBenchmarkMetrics(unittest.TestCase):
    def test_tokens_per_second(self):
        self.assertEqual(tokens_per_second(100, 2000000000), 50.0)
