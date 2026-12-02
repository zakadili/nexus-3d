// Load only on deliberate activation; no automatic spin, no simulated attacks.
for(const b of document.querySelectorAll("[data-globe],[data-rotate]"))b.hidden=false;
const button=document.querySelector('[data-globe]');
if(button) button.addEventListener('click',async()=>{
 button.disabled=true; const status=document.querySelector('#globe-status');
 try{
  const base=document.documentElement.dataset.base;
  const [T,res]=await Promise.all([import('./three.module.js'),fetch(base+'nexus-assets/geo.json')]);
  if(!res.ok)throw Error('Geometry unavailable');const geo=await res.json();
  const host=document.querySelector('.globe');const renderer=new T.WebGLRenderer({antialias:true,alpha:true,powerPreference:'low-power'});
  renderer.setPixelRatio(Math.min(devicePixelRatio,1.5));const scene=new T.Scene(), camera=new T.PerspectiveCamera(38,1,.1,20);camera.position.z=3.5;
  const group=new T.Group();scene.add(group);group.rotation.y=-.35;group.rotation.x=.18;
  group.add(new T.Mesh(new T.SphereGeometry(1,48,32),new T.MeshBasicMaterial({color:0x172b3c})));
  const xyz=(lon,lat,r=1.004)=>{const a=lon*Math.PI/180,b=lat*Math.PI/180;return new T.Vector3(r*Math.cos(b)*Math.sin(a),r*Math.sin(b),r*Math.cos(b)*Math.cos(a));};
  const material=new T.LineBasicMaterial({color:0x56788f,transparent:true,opacity:.65});
  for(const shape of geo.features){const polys=shape.type==='Polygon'?[shape.coordinates]:shape.type==='MultiPolygon'?shape.coordinates:[];for(const poly of polys)for(const ring of poly){if(ring.length<2)continue;group.add(new T.Line(new T.BufferGeometry().setFromPoints(ring.map(p=>xyz(p[0],p[1]))),material));}}
  const max=Math.max(1,...geo.points.map(p=>p.count));const marker=new T.SphereGeometry(1,10,8);const mat=new T.MeshBasicMaterial({color:0x7fb7d7});
  for(const p of geo.points){const dot=new T.Mesh(marker,mat);dot.position.copy(xyz(p.lon,p.lat,1.015));dot.scale.setScalar(.009+.045*Math.sqrt(p.count/max));group.add(dot);}
  const canvas=renderer.domElement;canvas.setAttribute('aria-hidden','true');host.append(canvas);const fallback=host.querySelector('img');
  function render(){const w=host.clientWidth,h=host.clientHeight;if(!w||!h)return;renderer.setSize(w,h,false);camera.aspect=w/h;camera.updateProjectionMatrix();renderer.render(scene,camera);}
  const observer=new ResizeObserver(render);observer.observe(host);render();fallback.hidden=true;
  canvas.addEventListener('webglcontextlost',e=>{e.preventDefault();observer.disconnect();canvas.remove();fallback.hidden=false;status.textContent='WebGL unavailable; static map restored.';});
  document.querySelectorAll('[data-rotate]').forEach(b=>{b.disabled=false;b.addEventListener('click',()=>{group.rotation.y+=Number(b.dataset.rotate);render();});});
  status.textContent='3D view enabled. Markers use country centroids, not individual IP coordinates.';
 }catch(e){status.textContent='3D unavailable; static map remains available.';button.disabled=false;}
});
