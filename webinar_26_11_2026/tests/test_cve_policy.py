import copy
import importlib.util
import unittest
from datetime import datetime, timezone
from pathlib import Path

module = Path(__file__).resolve().parents[1] / 'roles/os_cve/files/check_cve.py'
spec = importlib.util.spec_from_file_location('policy', module)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 20, 12, tzinfo=timezone.utc)
        self.report = {'Metadata': {'OS': {'Family': 'rocky', 'Name': '9.6'}},
                       'Results': [{'Class': 'os-pkgs', 'Packages': [{'Name': 'kernel'}]}]}
        self.db = {'UpdatedAt': '2026-11-20T06:00:00Z'}

    def check(self):
        return policy.evaluate(self.report, self.db, 'rocky', '9', 48,
                               {'HIGH', 'CRITICAL'}, self.now)['passed']

    def test_complete_clean_report_passes(self):
        self.assertTrue(self.check())

    def test_trivy_fractional_timestamp_is_accepted(self):
        self.db['UpdatedAt'] = '2026-11-20T06:00:00.47270345Z'
        self.assertTrue(self.check())

    def test_high_severity_blocks(self):
        self.report['Results'][0]['Vulnerabilities'] = [{'Severity': 'HIGH'}]
        self.assertFalse(self.check())

    def test_unfixed_critical_is_not_hidden(self):
        self.report['Results'][0]['Vulnerabilities'] = [{'Severity': 'CRITICAL', 'FixedVersion': ''}]
        self.assertFalse(self.check())

    def test_missing_os_blocks(self):
        self.report['Metadata'] = {}
        self.assertFalse(self.check())

    def test_wrong_release_blocks(self):
        self.report['Metadata']['OS']['Name'] = '8.10'
        self.assertFalse(self.check())

    def test_empty_inventory_blocks(self):
        self.report['Results'][0]['Packages'] = []
        self.assertFalse(self.check())

    def test_stale_db_blocks(self):
        self.db['UpdatedAt'] = '2026-11-01T00:00:00Z'
        self.assertFalse(self.check())

    def test_missing_db_date_blocks(self):
        self.db = {}
        self.assertFalse(self.check())

    def test_future_db_blocks(self):
        self.db['UpdatedAt'] = '2027-01-01T00:00:00Z'
        self.assertFalse(self.check())

    def test_eol_blocks(self):
        self.report['Metadata']['OS']['EOSL'] = True
        self.assertFalse(self.check())


if __name__ == '__main__':
    unittest.main()
