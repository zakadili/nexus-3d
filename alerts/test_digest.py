"""No network access or production profile is required for these tests."""

from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import digest as d


NOW = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
PAIRS = [['Example', 'Suite']]
ITEM = {'id': 'CVE-2026-1111', 'vendor': 'Example', 'product': 'Suite', 'added': '2026-12-10',
        'ransomware': 'Known', 'epss': .25, 'score': 50}
DATA = {'schema': 1, 'generated_at': NOW.isoformat(), 'epss_date': '2026-12-11', 'records': [ITEM]}
OPT_IN = {'target': 'test@example.invalid', 'consent_at': '2026-12-08T10:00:00Z', 'modes': ['weekly', 'alert']}


class DigestTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'test.json'
        self.profile = {'products': PAIRS, 'channels': {'email': OPT_IN, 'telegram': {**OPT_IN, 'target': '123'}}}
        self.save()
        mock = patch.object(d, 'deliver')
        self.deliver = mock.start()
        self.addCleanup(mock.stop)

    def save(self):
        self.path.write_text(json.dumps(self.profile))
        self.path.chmod(0o600)

    def send(self, channel='email', mode='weekly', data=DATA):
        return d.send_profile(self.path, channel, mode, data, NOW, None)

    def test_selection_and_lookback(self):
        old = {**ITEM, 'id': 'CVE-2026-1112', 'added': '2026-12-05', 'score': 85}
        other = {**ITEM, 'id': 'CVE-2026-1113', 'vendor': 'Someone'}
        data = {**DATA, 'records': [ITEM, old, other]}
        products = d.validate_products(PAIRS)
        self.assertEqual(d.select_records(data, products, 'weekly', NOW, True), ([old, ITEM], True))
        self.assertEqual(d.select_records(data, products, 'alert', NOW, True), ([ITEM], True))
        with self.assertRaises(d.Invalid):
            d.select_records(data, {('example', 'Suite')}, 'weekly', NOW, True)

    def test_no_consent_or_unknown_mode(self):
        for consent in [{}, {**OPT_IN, 'modes': ['alert']}, {**OPT_IN, 'consent_at': '2026-12-12T10:00:00Z'},
                        {**OPT_IN, 'target': 'hello@example.invalid\nBcc: extra@example.invalid'}]:
            self.profile['channels']['email'] = consent
            self.save()
            with self.assertRaises(d.Invalid):
                self.send()
        self.deliver.assert_not_called()

    def test_dedup_by_recipient_channel_and_mode(self):
        self.assertTrue(self.send())
        self.assertFalse(self.send())
        self.assertTrue(self.send('telegram'))
        self.assertTrue(self.send(mode='alert'))
        self.assertFalse(self.send(mode='alert'))
        self.profile['channels']['email'] = {**OPT_IN, 'target': 'new@example.invalid'}
        self.save()
        self.assertTrue(self.send())
        self.assertEqual(self.deliver.call_count, 4)
        for file in self.path.parent.glob('*.sent'):
            self.assertNotIn('example.invalid', file.read_text())
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_failed_transport_never_suppresses_retry(self):
        self.deliver.side_effect = OSError()
        with self.assertRaises(OSError):
            self.send()
        self.deliver.side_effect = None
        self.assertTrue(self.send())

    def test_stale_data(self):
        for data in [{**DATA, 'generated_at': (NOW - timedelta(hours=13)).isoformat()},
                     {**DATA, 'epss_date': '2026-11-20'}]:
            with self.assertRaises(d.Invalid):
                self.send(data=data)
        self.deliver.assert_not_called()

    def test_safety_and_bounded_state(self):
        self.path.chmod(0o644)
        with self.assertRaises(d.Invalid):
            self.send()
        self.deliver.assert_not_called()
        p = self.path.with_suffix('.sent')
        d.persist(p, ['1' * 64] * 500)
        self.assertEqual(len(d.read_private(p)), d.STATE_LIMIT)

    def test_alert_backlog(self):
        records = [{**ITEM, 'id': f'CVE-2026-{n}'} for n in range(2000, 2007)]
        data = {**DATA, 'records': records}
        self.assertTrue(self.send(mode='alert', data=data))
        self.assertTrue(self.send(mode='alert', data=data))
        self.assertFalse(self.send(mode='alert', data=data))
        first, second = [call.args[2] for call in self.deliver.call_args_list]
        self.assertNotIn(records[-1]['id'], first)
        self.assertIn(records[-1]['id'], second)

    @patch.object(d, 'HTTPConnection')
    def test_model_gets_aggregates_only_and_cannot_inject_text(self, mock):
        response = mock.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"response":"injected claim"}'
        report = d.brief([ITEM], DATA, 'weekly', True, 'offline')
        self.assertNotIn('injected', report)
        self.assertNotIn('Example', mock.return_value.request.call_args.args[2])
        self.assertNotIn('CVE-', mock.return_value.request.call_args.args[2])
        response.read.return_value = json.dumps({'response': json.dumps({'indices': [2]})})
        self.assertIn('AI-selected', d.brief([ITEM], DATA, 'weekly', True, 'offline'))

    @patch.object(d, 'HTTPSConnection')
    def test_public_request_contains_no_customer_identifiers(self, mock):
        response = mock.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps(DATA).encode()
        self.assertEqual(d.snapshot(True), DATA)
        mock.return_value.request.assert_called_once_with(
            'GET', '/nexus-3d/data/nexus-priority.json', headers={'Accept': 'application/json'})
        response.status = 302
        with self.assertRaises(d.Invalid):
            d.snapshot(True)

    def test_preview_default_offline(self):
        with patch.object(d, 'HTTPConnection') as http:
            message = d.brief([ITEM], DATA, 'weekly', True)
            self.assertIn(ITEM['id'], message)
            http.assert_not_called()
        self.deliver.assert_not_called()


if __name__ == '__main__':
    unittest.main()
