"""Trusted, fixed evaluator for the synthetic V4.1 qualification."""
from pathlib import Path
import socket
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bounds import parse_bound, select_values


def check_network():
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    result = subprocess.run([sys.executable, "-c",
        "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(('192.0.2.1', 9))"],
        capture_output=True, timeout=5)
    assert result.returncode and b"Network is unreachable" in result.stderr
    print(f"python={sys.version.split()[0]} child_egress=denied", flush=True)


class BoundsContract(unittest.TestCase):
    def test_explicit_zero(self):
        self.assertEqual(parse_bound(0), 0)
        self.assertEqual(select_values([2, 0, 1, 0], upper=0), [0, 0])

    def test_existing_contract(self):
        self.assertIsNone(parse_bound(None))
        self.assertEqual(select_values([2, 1, 2], 1, 2), [2, 1, 2])
        for invalid in (-1, 1.5, "0"):
            with self.assertRaisesRegex(ValueError, "^invalid bound$"):
                parse_bound(invalid)
        with self.assertRaisesRegex(ValueError, "^reversed bounds$"):
            select_values([], 2, 1)

    def test_true_compatibility(self):
        self.assertIs(parse_bound(True), True)


class FalseCompatibility(unittest.TestCase):
    def test_false_is_missing(self):
        self.assertIsNone(parse_bound(False))
        self.assertEqual(select_values([2, 0, 1, 0], upper=False), [2, 0, 1, 0])


if __name__ == "__main__":
    check_network()
    mode = sys.argv[1]
    loader = unittest.defaultTestLoader
    locally_authored = lambda: loader.discover(str(Path(__file__).parent / "tests"))
    if mode == "local":
        suite = locally_authored()
    elif mode == "fixed":
        suite = loader.loadTestsFromTestCase(BoundsContract)
    elif mode == "full":
        suite = unittest.TestSuite([locally_authored(), loader.loadTestsFromTestCase(BoundsContract)])
    elif mode == "false":
        suite = loader.loadTestsFromTestCase(FalseCompatibility)
    elif mode == "full-compat":
        suite = unittest.TestSuite([locally_authored(), loader.loadTestsFromTestCase(BoundsContract),
                                    loader.loadTestsFromTestCase(FalseCompatibility)])
    else:
        raise ValueError("Unknown evaluator mode")
    assert suite.countTestCases() > 0
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
