"""Summarize completed OpenCode V2 messages from a sanitized session export."""
import argparse
import json
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', required=True, choices=('bootstrap', 'local_qualification', 'local_consumer'))
    parser.add_argument('--session', required=True, help='Exact OpenCode session identifier')
    parser.add_argument('--mission', help='Proposal ID bound to a local consumer session')
    parser.add_argument('--since-ms', type=int, default=0)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if (args.scope == 'local_consumer') != bool(args.mission):
        parser.error('--mission is required only for local_consumer usage')
    session = json.load(sys.stdin)
    if session['info']['id'] != args.session:
        parser.error('session identifier mismatch')

    rows = []
    pending = 0
    for message in session['messages']:
        if message['type'] != 'assistant' or message['time']['created'] < args.since_ms:
            continue
        if message['time'].get('completed') is None:
            pending += 1
            continue
        model = message.get('model') or {}
        tokens = message.get('tokens') or {}
        cache = tokens.get('cache') or {}
        rows.append({'message_id': message['id'], 'agent': message.get('agent'),
                     'model': model.get('id'), 'provider': model.get('providerID'),
                     'input': tokens.get('input'), 'output': tokens.get('output'),
                     'reasoning': tokens.get('reasoning'), 'cache_read': cache.get('read'),
                     'cache_write': cache.get('write')})

    totals = {}
    for column in ('input', 'output', 'reasoning', 'cache_read', 'cache_write'):
        observed = [row[column] for row in rows if type(row[column]) is int]
        totals[column] = {'observed_sum': sum(observed) if observed else None, 'observed_rows': len(observed)}
    receipt = {'scope': args.scope, 'session_id': args.session, 'since_ms': args.since_ms,
               'source': 'OpenCode V2 sanitized session export; token fields as reported',
               'pending_assistant_rows': pending, 'totals': totals, 'messages': rows}
    if args.mission:
        receipt['mission_id'] = args.mission
    with args.output.open('x', encoding='utf-8') as handle:
        json.dump(receipt, handle, indent=2)
        handle.write('\n')
    print(json.dumps({**receipt, 'messages': len(rows)}))


if __name__ == '__main__':
    main()
