// Reuse repository's audited vendored geometry and D3 / topojson code.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {d3,topo} from '../assets/map-vendor.js';
const read=async p=>JSON.parse(await readFile(p,'utf8'));
const [world,codes,snap]=await Promise.all([read('assets/countries-110m.json'),read('assets/country-codes.json'),read('data/nexus-priority.json')]);
const map=new Map(codes.map(c=>[String(Number(c['country-code'])),c['alpha-2']]));
const counts=new Map(snap.geo.countries.map(c=>[c.code,c.count]));
const fs=topo.feature(world,world.objects.countries).features;
const points=fs.flatMap(f=>{const code=map.get(String(Number(f.id))); const count=counts.get(code); const [lon,lat]=d3.geoCentroid(f);return count>0&&Number.isFinite(lon)&&Number.isFinite(lat)?[{code,count,lon,lat}]:[];});
const proj=d3.geoOrthographic().scale(146).translate([180,160]).rotate([-10,-15]).clipAngle(90);
const path=d3.geoPath(proj); const max=Math.max(1,...points.map(p=>p.count));
const paths=fs.map(f=>{const n=counts.get(map.get(String(Number(f.id))))||0;const p=path(f);return p?`<path d="${p}" fill="${n?d3.interpolateRgb('#203448','#7FB7D7')(Math.sqrt(n/max)):'#172533'}" stroke="#45586a" stroke-width=".35"/>`:''}).join('');
await mkdir('public-v2/nexus-assets',{recursive:true});
await writeFile('public-v2/nexus-assets/globe.svg',`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 320" role="img" aria-label="Country allocations of listed public IP indicators"><circle cx="180" cy="160" r="146" fill="#0d1926" stroke="#48647a"/>${paths}</svg>`);
await writeFile('public-v2/nexus-assets/geo.json',JSON.stringify({points,features:fs.map(f=>f.geometry).filter(Boolean),observed_at:snap.geo.observed_at}));
