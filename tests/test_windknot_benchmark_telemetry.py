import unittest
from windknot_benchmark_telemetry import extract_telemetry

class TestBenchmarkTelemetry(unittest.TestCase):
    def test_telemetry(self):
        self.assertEqual(extract_telemetry({'eval_count': 50, 'eval_duration': 1000000000, 'load_duration': 500000000, 'prompt_eval_count': 120, 'prompt_eval_duration': 2000000000, 'total_duration': 3500000000}), {'eval_count': 50, 'eval_duration': 1000000000, 'generation_tokens_per_second': 50.0, 'load_duration': 500000000, 'load_seconds': 0.5, 'prompt_eval_count': 120, 'prompt_eval_duration': 2000000000, 'prompt_tokens_per_second': 60.0, 'total_duration': 3500000000, 'total_seconds': 3.5})
