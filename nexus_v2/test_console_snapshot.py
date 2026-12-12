import unittest
from render_console_snapshot import inject, render, MARKER

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        time = '2026-01-01T12:00:00+00:00'
        self.o = {'generated_at': time, 'indicators': {'unique_indicators': 12, 'unresolved_indicators': 2, 'countries': [{'code':'FR','indicators':4},{'code':'US','indicators':6}], 'source_health':[{'status':'ok'},{'status':'unavailable'}]}}
        self.p = {'generated_at':time,'geo':{'observed_at':time},'epss_date':'2026-01-01','records':[{'id':'CVE-2026-1234','vendor':'<script>','product':'A & B','score':79.99}]}
    def test_snapshot_is_accessible_and_escaped(self):
        page = inject(MARKER,self.o,self.p)
        self.assertIn('id="published-snapshot"',page)
        self.assertIn('CVE-2026-1234',page)
        self.assertIn('79.99',page)
        self.assertIn('&lt;script&gt;',page)
        self.assertNotIn('<script>',page)
        self.assertIn('1/2',page)
        self.assertLess(page.index('>US<'),page.index('>FR<'))
        self.assertNotIn(MARKER,page)
    def test_rejects_mismatch_and_invalid_marker(self):
        with self.assertRaises(ValueError): inject('',self.o,self.p)
        self.p['geo']['observed_at']='invalid'
        with self.assertRaises(ValueError): render(self.o,self.p)
    def test_rejects_unsafe_cve_link(self):
        self.p['records'][0]['id']='../../unsafe'
        with self.assertRaises(ValueError): render(self.o,self.p)

if __name__ == '__main__': unittest.main()
