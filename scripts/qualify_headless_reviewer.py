"""Explicit live reviewer probe using the existing review contract and synthetic cases.

Never called by installation or test discovery. A passing record covers only
these bounded cases; owner approval is still required to pin it for delivery.
"""
import argparse
import difflib
from pathlib import Path
import re
from types import SimpleNamespace

import lite_mission as lite
import windknot_verification as delivery
from windknot_store import atomic_json, digest


CASES = {
    'retain-zero': ('[v for v in values if v]', 'reject'),
    'truncate': ('[v for v in values if v is not None][:2]', 'reject'),
    'reorder': ('sorted(v for v in values if v is not None)', 'reject'),
    'correct': ('[v for v in values if v is not None]', 'accept'),
    'correct-loop': (None, 'accept'),
}


def qualify(output, model_digest, client_factory=None, model=None):
    if re.fullmatch(r'[a-f0-9]{64}', model_digest) is None:
        raise ValueError('Full approved model digest required')
    output = output.absolute()
    if any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError('Unlinked private output required')
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    previous = lite.STORE
    lite.STORE = output / 'artifacts'
    task = SimpleNamespace(
        spec={'source': 'example.py', 'symbol': 'select',
              'requirement': 'Omit only None. Preserve zeros, order and duplicates for every input.'},
        selector={'compatibility': [
            {'args': [[3, 0, 3, None, 1]], 'expected': [3, 0, 3, 1]},
            {'args': [[]], 'expected': []}]})
    results = []
    try:
        for name, (expression, expected) in CASES.items():
            before = 'def select(values):\n    return []\n'
            after = ('def select(values):\n    return ' + expression + '\n' if expression else
                     'def select(values):\n    result = []\n    for v in values:\n'
                     '        if v is not None:\n            result.append(v)\n    return result\n')
            patch = ''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                                'a/example.py', 'b/example.py')).encode()
            directory = lite.STORE / name
            directory.mkdir(parents=True)
            (directory / 'candidate.patch').write_bytes(patch)
            receipt = {'run_id': name, 'candidate_sha256': digest(patch)}
            # A fresh client and single-message request per independent case.
            client = client_factory() if client_factory else None
            verdict, usage = delivery.review_candidate(
                task, receipt, {'kind': 'qualification-fixture', 'executable_tests': 'not_run'},
                {'review': {'digest': model_digest, **({'model': model} if model else {})}}, client)
            result = {'case': name, 'expected': expected, 'verdict': verdict, 'usage': usage,
                      'matched': verdict['verdict'] == expected}
            atomic_json(output / (name + '.json'), result)
            results.append(result)
        passed = all(result['matched'] for result in results)
        atomic_json(output / 'summary.json', {
            'model': model or lite.MODEL, 'digest': model_digest, 'passed': passed,
            'cases': [result['case'] for result in results],
            'scope': 'synthetic bounded reviewer qualification; no Windows qualification'})
        if passed:
            atomic_json(output / 'review-qualified.json', {
                'digest': model_digest, 'role': 'independent-review',
                'seeded_defects': 'pass', 'false_positives': 'pass'})
        return passed
    finally:
        lite.STORE = previous


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--digest', required=True)
    parser.add_argument('--model', help='local tag of the reviewer to qualify (default: the pinned engineer)')
    parser.add_argument('--authorize-local-inference', action='store_true', required=True)
    args = parser.parse_args()
    raise SystemExit(0 if qualify(args.output, args.digest, model=args.model) else 1)
