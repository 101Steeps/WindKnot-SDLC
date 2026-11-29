"""Trusted evaluator for the V5 synthetic change; use only in offline Docker."""
from pathlib import Path
import sys
import unittest

from original_bounds_check import BoundsContract, check_network, select_values


class MissingMeasurements(unittest.TestCase):
    def test_missing_values_are_omitted(self):
        self.assertEqual(select_values([None, 3, None, 1, 3]), [3, 1, 3])
        self.assertEqual(select_values([None, 3, 2, None, 1, 3], 2, 3), [3, 2, 3])
        self.assertEqual(select_values([None, None], 1, 3), [])


if __name__ == "__main__":
    check_network()
    loader = unittest.defaultTestLoader
    suite = loader.discover(str(Path(__file__).parent / "tests"))
    if not suite.countTestCases():
        sys.exit(2)
    baseline = sys.argv[1] == "missing-red"
    if not baseline:
        suite.addTests(loader.loadTestsFromTestCase(MissingMeasurements))
        for name in ("test_existing_contract", "test_true_compatibility"):
            suite.addTest(BoundsContract(name))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if baseline:
        # Baseline adequacy must be an assertion failure, not an import/runtime error.
        sys.exit(1 if result.failures and not result.errors else 2)
    sys.exit(0 if result.wasSuccessful() else 1)
