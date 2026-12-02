"""Exercise static rendering in a temp directory; synthetic data never enters publication."""
import unittest,tempfile,pathlib,datetime as dt,json,shutil,gzip
from collect import parse
import build
class TestBuild(unittest.TestCase):
    def test_static_site(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d); (root/'data').mkdir(); now=dt.datetime.now(dt.timezone.utc); day=now.date().isoformat()
            kev={'count':1,'catalogVersion':'fixture','dateReleased':now.isoformat(),'vulnerabilities':[{'cveID':'CVE-2000-0001','vendorProject':'<script>fixture</script>','product':'test','vulnerabilityName':'Synthetic test only','dateAdded':day,'knownRansomwareCampaignUse':'Unknown'}]}
            epss=gzip.compress(f'#model_version:fixture,score_date:{day}T00:00:00Z\ncve,epss,percentile\nCVE-2000-0001,0.8,0.9\n'.encode())
            data=parse(json.dumps(kev).encode(),epss,{'schema':2,'generated_at':now.isoformat(),'indicators':{'countries':[],'source_health':[]}},now)
            (root/'data/nexus-priority.json').write_text(json.dumps(data)); old=(build.ROOT,build.OUT); build.ROOT=root;build.OUT=root/'public-v2'
            try:
                build.main(); html=(build.OUT/'index.html').read_text(); self.assertIn('CVE-2000-0001',html);self.assertIn('&lt;script&gt;fixture',html);self.assertNotIn('<script>fixture',html);self.assertTrue((build.OUT/'feed.xml').exists());self.assertTrue((build.OUT/'cve/CVE-2000-0001/index.html').exists());self.assertTrue((build.OUT/'.well-known/security.txt').exists());self.assertIn('CVE-2000-0001',(build.OUT/'sitemap.xml').read_text());
            finally:build.ROOT,build.OUT=old
if __name__=='__main__':unittest.main()
