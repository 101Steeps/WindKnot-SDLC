"""Regression coverage for live reviewer schema wiring."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(
    Path(__file__).resolve().parents[1] / "scripts"
))

import lite_mission as lite
import qualify_headless_reviewer as qualification


class ReviewerSchemaTests(unittest.TestCase):

    def test_qualification_transmits_schema(self):
        model_digest = "a" * 64
        calls = []

        def transport(client, method, path, body=None, timeout=120):
            if path == "/api/version":
                return {"version": "test"}

            if path == "/api/tags":
                return {"models": [{
                    "name": lite.MODEL,
                    "digest": model_digest
                }]}

            self.assertEqual(method, "POST")
            self.assertEqual(path, "/api/chat")

            schema = body["format"]
            self.assertIsInstance(schema, dict)
            self.assertFalse(schema["additionalProperties"])

            prompt = json.loads(
                body["messages"][0]["content"]
            )

            props = schema["properties"]
            candidate = prompt["candidate_sha256"]

            self.assertEqual(
                props["candidate_sha256"]["enum"],
                [candidate]
            )

            finding_props = props["findings"]["items"]["properties"]

            self.assertEqual(
                finding_props["path"]["enum"],
                ["example.py"]
            )
            self.assertEqual(
                finding_props["symbol"]["enum"],
                ["select"]
            )

            reject = len(calls) < 3
            calls.append(schema)

            verdict = {
                "candidate_sha256": candidate,
                "verdict": "reject" if reject else "accept",
                "findings": [{
                    "id": "req-001",
                    "path": "example.py",
                    "symbol": "select",
                    "detail": "Synthetic test finding.",
                    "counterexample": {"args": [[0, None]], "expected": [0]}
                }] if reject else []
            }

            return {
                "model": lite.MODEL,
                "done": True,
                "done_reason": "stop",
                "message": {"content": json.dumps(verdict)},
                "prompt_eval_count": 100,
                "eval_count": 50
            }

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "qualification"

            with patch.object(
                lite.Ollama, "request",
                autospec=True,
                side_effect=transport
            ):
                self.assertTrue(
                    qualification.qualify(
                        output, model_digest
                    )
                )

        self.assertEqual(len(calls), 5)


if __name__ == "__main__":
    unittest.main()
