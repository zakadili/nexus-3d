"""Fetch complete KEV and daily EPSS; never overwrite last good output on failure."""
import csv,gzip,io,json,re,urllib.request,datetime as dt,hashlib,os
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
KEV='https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
EPSS='https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
ID=re.compile(r'CVE-\d{4}-\d{4,}')
def fetch(url,cap):
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'NEXUS-Intelligence/2.0'}),timeout=90) as r:
        data=r.read(cap+1)
    if len(data)>cap: raise ValueError('Download exceeds limit')
    return data

def parse(kev_raw,epss_raw,overview,now):
    k=json.loads(kev_raw); rows=k['vulnerabilities']; assert len(rows)==k['count'] and rows
    with gzip.GzipFile(fileobj=io.BytesIO(epss_raw)) as gz: raw=gz.read(100_000_001)
    if len(raw)>100_000_000: raise ValueError('EPSS uncompressed size exceeded')
    stream=io.StringIO(raw.decode('utf-8-sig')); meta=stream.readline().strip()
    m=re.search(r'score_date:(\d{4}-\d{2}-\d{2})',meta)
    if not m: raise ValueError('No EPSS publication date')
    day=dt.date.fromisoformat(m.group(1)); today=now.date()
    if not 0<=(today-day).days<=3: raise ValueError('EPSS date is stale or future')
    model=re.search(r'model_version:([^,]+)',meta)
    ids={v['cveID'] for v in rows}; assert len(ids)==len(rows) and all(ID.fullmatch(x) for x in ids)
    scores={}; reader=csv.DictReader(stream); assert {'cve','epss','percentile'}<=set(reader.fieldnames or [])
    for row in reader:
        if row['cve'] in ids:
            x,p=float(row['epss']),float(row['percentile']); assert 0<=x<=1 and 0<=p<=1
            scores[row['cve']]=(x,p)
    if not scores: raise ValueError('No KEV/EPSS matches')
    out=[]
    for v in rows:
        added=dt.date.fromisoformat(v['dateAdded']); age=(today-added).days
        if age<0: raise ValueError('Future KEV addition')
        e,p=scores.get(v['cveID'],(None,None)); ransom=v.get('knownRansomwareCampaignUse','Unknown')
        parts={'epss':None if e is None else round(60*e,4),'ransomware':20 if ransom=='Known' else 0,'recency':round(15*max(0,1-age/90),4),'vendor':0}
        priority=None if e is None else round(sum(parts.values()),2)
        out.append({'id':v['cveID'],'vendor':v['vendorProject'],'product':v['product'],'name':v['vulnerabilityName'],'description':v.get('shortDescription',''),'action':v.get('requiredAction',''),'added':v['dateAdded'],'due':v.get('dueDate'),'ransomware':ransom,'epss':e,'percentile':p,'age_days':age,'components':parts,'score':priority})
    out.sort(key=lambda r:(r['score'] is None,-(r['score'] or 0),r['id']))
    ind=overview.get('indicators',{}); assert overview.get('schema')==2
    countries=[{'code':r['code'],'count':r['indicators']} for r in ind.get('countries',[]) if re.fullmatch('[A-Z]{2}',r['code']) and isinstance(r['indicators'],int) and r['indicators']>=0]
    # Keep the actual observation time separate from this vulnerability collection time.
    health=[{k:r.get(k) for k in ('id','name','status','records','meaning','url')} for r in ind.get('source_health',[])+overview.get('extra_health',[])]
    return {'schema':1,'scoring_version':'1.0','generated_at':now.isoformat(),'score_as_of':today.isoformat(),'kev_version':k['catalogVersion'],'kev_released':k['dateReleased'],'epss_date':day.isoformat(),'epss_model':model.group(1) if model else None,'hashes':{'kev_sha256':hashlib.sha256(kev_raw).hexdigest(),'epss_sha256':hashlib.sha256(epss_raw).hexdigest()},'records':out,'geo':{'observed_at':overview.get('generated_at'),'method':ind.get('geo_method'),'total':ind.get('unique_indicators'),'unresolved':ind.get('unresolved_indicators'),'countries':countries,'health':health,'failures':overview.get('failures',[])}}

def main():
    overview=json.loads((ROOT/'data/overview.json').read_text()); snapshot=parse(fetch(KEV,20_000_000),fetch(EPSS,30_000_000),overview,dt.datetime.now(dt.timezone.utc))
    target=ROOT/'data/nexus-priority.json'; tmp=target.with_suffix('.tmp'); tmp.write_text(json.dumps(snapshot,ensure_ascii=False,separators=(',',':'))+'\n'); os.replace(tmp,target)
if __name__=='__main__': main()
