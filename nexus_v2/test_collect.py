import unittest,datetime as dt,json,gzip
from collect import parse
class TestCollector(unittest.TestCase):
    def setUp(self):
        self.now=dt.datetime(2026,12,2,tzinfo=dt.timezone.utc)
        self.k={'count':2,'catalogVersion':'test','dateReleased':'2026-12-01','vulnerabilities':[{'cveID':f'CVE-2000-000{i}','vendorProject':'Fixture','product':'Test','vulnerabilityName':'Synthetic fixture only','dateAdded':'2026-12-02','knownRansomwareCampaignUse':'Known'} for i in (1,2)]}
        self.e=gzip.compress(b'#model_version:test,score_date:2026-12-01T00:00:00Z\ncve,epss,percentile\nCVE-2000-0001,0.8,0.9\n')
        self.o={'schema':2,'generated_at':self.now.isoformat(),'indicators':{'countries':[],'source_health':[]}}
    def test_score(self):
        r=parse(json.dumps(self.k).encode(),self.e,self.o,self.now)['records']; self.assertEqual(r[0]['score'],83); self.assertIsNone(r[1]['score']); self.assertEqual(r[0]['components']['vendor'],0)
    def test_future(self):
        with self.assertRaises(ValueError):parse(json.dumps(self.k).encode(),self.e,self.o,self.now-dt.timedelta(days=5))
    def test_no_matches(self):
        with self.assertRaises(ValueError):parse(json.dumps(self.k).encode(),gzip.compress(b'#score_date:2026-12-01\ncve,epss,percentile\n'),self.o,self.now)
if __name__=='__main__':unittest.main()
