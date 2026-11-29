import json

from lite_mission import main

if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Raw exceptions can contain private source, filesystem paths or responses.
        safe_reasons = {
            'scope_denied', 'stale_base', 'source_changed', 'unattributed_edit',
            'invalid_execution_evidence', 'stale_execution_evidence', 'unbound_repair_evidence',
            'interrupted_requires_reconciliation_no_automatic_replay',
        }
        reason = str(error) if str(error) in safe_reasons else 'mission_admission_or_validation_failed'
        print(json.dumps({'status': 'blocked', 'reason': reason}, separators=(',', ':')))
        raise SystemExit(1)
