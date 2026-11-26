#!/usr/bin/env python3
"""Fail closed when an OS scan lacks coverage or violates the chosen policy."""
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone


def parse_db_timestamp(raw):
    match = re.fullmatch(
        r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.([0-9]{1,9}))?(Z|[+-]\d{2}:\d{2})',
        raw,
    )
    if match is None:
        raise ValueError('Invalid database timestamp')
    stamp, fraction, zone = match.groups()
    # Trivy uses Go's RFC3339Nano. Python 3.9 accepts six fractional digits.
    if fraction:
        stamp += '.' + fraction[:6].ljust(6, '0')
    return datetime.fromisoformat(stamp + ('+00:00' if zone == 'Z' else zone))


def evaluate(report, db, family, major, max_age_hours, blocked, now=None):
    now = now or datetime.now(timezone.utc)
    errors = []
    os_info = report.get('Metadata', {}).get('OS', {})
    if os_info.get('Family') != family:
        errors.append('OS family missing or mismatched')
    if str(os_info.get('Name', '')).split('.')[0] != str(major):
        errors.append('OS release missing or mismatched')
    if os_info.get('EOSL') is True:
        errors.append('OS is reported as end of support')
    try:
        updated = parse_db_timestamp(db['UpdatedAt'])
        age = (now - updated).total_seconds() / 3600
        if age < -0.1 or age > max_age_hours:
            errors.append('Database timestamp is stale or in the future')
    except (KeyError, TypeError, ValueError):
        errors.append('Database update time is unavailable')

    results = report.get('Results') or []
    os_results = [r for r in results if r.get('Class') == 'os-pkgs']
    package_count = sum(len(r.get('Packages') or []) for r in os_results)
    if package_count == 0:
        errors.append('No OS packages were inventoried')
    findings = [v for r in os_results for v in (r.get('Vulnerabilities') or [])]
    counts = Counter(v.get('Severity', 'UNKNOWN') for v in findings)
    blockers = sum(counts[s] for s in blocked)
    if blockers:
        errors.append(f'{blockers} findings violate severity policy')
    return {'passed': not errors, 'errors': errors, 'packages': package_count,
            'findings_by_severity': dict(counts), 'blocked_severities': sorted(blocked)}


def main():
    if len(sys.argv) != 7:
        raise SystemExit('Usage: check_cve.py report.json db.json family major max_age_hours HIGH,CRITICAL')
    report_path, db_path, family, major, age, severities = sys.argv[1:]
    try:
        with open(report_path, encoding='utf-8') as f:
            report = json.load(f)
        with open(db_path, encoding='utf-8') as f:
            db = json.load(f)
        blocked = set(severities.split(','))
        if not blocked or not blocked <= {'UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'}:
            raise ValueError('Invalid severity policy')
        max_age = float(age)
        if max_age <= 0:
            raise ValueError('Maximum database age must be positive')
        result = evaluate(report, db, family, major, max_age, blocked)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        result = {'passed': False, 'errors': [f'Invalid scan evidence: {exc}']}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
