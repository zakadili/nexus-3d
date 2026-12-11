const rad=Math.PI/180, tau=2*Math.PI;
const clamp=(x,a,b)=>Math.max(a,Math.min(x,b));
function circle(ctx,x,y,r,color,width=0){
  ctx.beginPath();ctx.arc(x,y,r,0,tau);
  if(width){ctx.lineWidth=width;ctx.strokeStyle=color;ctx.stroke()}
  else{ctx.fillStyle=color;ctx.fill()}
}
function wash(ctx,r,stops){
  const g=ctx.createRadialGradient(0,0,0,0,0,r);
  for(const [offset,color] of stops)g.addColorStop(offset,color);
  circle(ctx,0,0,r,g);
}
function surface(canvas){
  const scale=Math.min(2,window.devicePixelRatio||1);
  const {width:w,height:h}=canvas.getBoundingClientRect();
  canvas.width=w*scale;canvas.height=h*scale;
  const c=canvas.getContext('2d');
  c.setTransform(scale,0,0,scale,0,0);
  return {c,w,h};
}
export function stars(canvas){
  const {c,w,h}=surface(canvas);
  // Tiny background stars are decorative and never used as observations.
  let seed=997;
  const random=()=>((seed=seed*16807%2147483647)/2147483647);
  for(let n=0;n<w*h/650;n++){
    const x=random()*w,y=random()*h,s=random();
    c.globalAlpha=s*s*.65;
    circle(c,x,y,random()*.86,'#aad4ff');
    if(s>.98)circle(c,x,y,2,'#519aff40');
  }
}

export function unwrap(ring){
  let previous=ring[0][0];
  return ring.map(([x,y])=>{
    previous=x+360*Math.round((previous-x)/360);
    return [previous,y];
  });
}

// Rasterize Natural Earth once, then sample a spherical grid of land points.
// Their 3D positions stay fixed relative to the coastlines during rotation.
function landGrid(features){
  const mask=document.createElement('canvas'),res=6;
  mask.width=360*res;mask.height=180*res;
  const c=mask.getContext('2d');
  c.setTransform(res,0,0,-res,180*res,90*res);
  // Unwrap each split ring at the date line before drawing in lon/lat space.
  for(const {id,geometry:g} of features){
    const polygons=g.type==='Polygon'?[g.coordinates]:g.coordinates;
    for(const polygon of polygons){
      // The Antarctic ring closes around the pole, so it spans all longitudes.
      const rings=Number(id)===10?polygon:polygon.map(unwrap);
      for(const offset of [-360,0,360]){
        c.beginPath();
        for(const ring of rings){
          ring.forEach(([x,y],i)=>{
            if(i)c.lineTo(x+offset,y);else c.moveTo(x+offset,y);
          });
          c.closePath();
        }
        c.fill('evenodd');
      }
    }
  }
  const data=c.getImageData(0,0,mask.width,mask.height).data;
  const points=[];
  for(let lat=-89;lat<90;lat+=.62){
    const y=Math.sin(lat*rad),r=Math.cos(lat*rad),step=360/Math.round(360*r/.62);
    for(let lon=-180;lon<180;lon+=step){
      const offset=Math.floor((180+lon)*res)+mask.width*Math.floor((90-lat)*res);
      if(data[4*offset+3]>100)points.push(Math.sin(lon*rad)*r,y,Math.cos(lon*rad)*r);
    }
  }
  return new Float32Array(points);
}
export function createEarth(canvas,world,codes,{d3,topo,hover,select,spinState}){
  const iso=new Map(codes.map(row=>[+row['country-code'],row['alpha-2']]));
  const features=topo.feature(world,world.objects.countries).features;
  const terrain=landGrid(features),grid=d3.geoGraticule10();
  const centers=new Map(features.map(f=>[iso.get(+f.id),d3.geoCentroid(f)]));
  const projection=d3.geoOrthographic().clipAngle(90).precision(.4).translate([0,0]);
  const start=[16,24,1];
  let [lon,lat,zoom]=start;
  let c,w,h,r,rows=[],hits=[],frame,drag,spin=false,prev,flight,highlight;
  const inks=Array.from({length:64},(_,i)=>'rgb('+Math.round(24+i*1.6)+','+Math.round(88+i*1.99)+','+Math.round(165+i*1.42)+')');
  function paint(){
    if(!w||!h)return;
    c.clearRect(0,0,w,h);
    c.save();c.translate(w/2,h/2);
    r=Math.min(w*.443,h*.439)*zoom;
    projection.rotate([-lon,-lat,0]).scale(r);
    const path=d3.geoPath(projection,c);
    wash(c,r*1.34,[[0,'#0061ff00'],[.72,'#137eff77'],[.78,'#136aec36'],[.87,'#0e58c711'],[1,'#0b5ac000']]);
    // Fixed reference ring and small bearing ticks outside the atmosphere.
    c.save();
    circle(c,0,0,r*1.068,'#69bfff2e',.7);
    for(let i=0;i<180;i++){
      c.rotate(tau/180);
      c.fillStyle=i%15?'#76aeeb52':'#95dfffcc';
      c.fillRect(-.44,r*1.068,i%15?.8:1.35,i%15?2:6);
    }
    c.restore();
    c.save();c.beginPath();c.arc(0,0,r,0,tau);c.clip();
    const ocean=c.createRadialGradient(-r*.34,-r*.52,0,0,0,r*1.05);
    ocean.addColorStop(0,'#103a70');ocean.addColorStop(.58,'#091f47');ocean.addColorStop(1,'#030e25');
    circle(c,0,0,r,ocean);
    c.beginPath();path(grid);c.strokeStyle='#4b9dfe47';c.lineWidth=.55;c.stroke();
    c.beginPath();
    for(const f of features)path(f);
    c.fillStyle='#1763b14d';c.fill();
    c.lineWidth=.58;c.strokeStyle='#66bfff99';c.stroke();
    const a=lon*rad,b=lat*rad,sa=Math.sin(a),ca=Math.cos(a),sb=Math.sin(b),cb=Math.cos(b);
    const size=Math.max(.56,r*.0055);
    for(let i=0;i<terrain.length;i+=3){
      const u=terrain[i],v=terrain[i+1],t=terrain[i+2];
      const z0=t*ca+u*sa,z=z0*cb+v*sb;
      if(z<=0)continue;
      const x=u*ca-t*sa,y=v*cb-z0*sb;
      const light=clamp(.27+.5*y-.24*x+.27*z,0,1);
      const s=size*(.35+.65*Math.sqrt(z));
      c.fillStyle=inks[Math.floor(63*light)];
      c.fillRect(x*r-s/2,-y*r-s/2,s,s);
    }
    wash(c,r,[[0,'#01091a00'],[.75,'#0069ee00'],[.92,'#167aff38'],[.975,'#3bafff73'],[1,'#9bfcffdd']]);
    c.restore();
    circle(c,0,0,r,'#9de2ffbb',1.2);
    hits=[];
    for(const row of rows){
      const center=centers.get(row.code);
      if(!center||d3.geoDistance(center,[lon,lat])>Math.PI/2)continue;
      const [x,y]=projection(center);
      const large=row.count>=1000,mid=row.count>=100,color=large?'#ff604d':mid?'#ffac40':'#45eeff';
      const size=(large?4.7:mid?3.5:2)*clamp(r/280,.76,1.3);
      c.save();c.translate(x,y);
      wash(c,size*5,[[0,color+'ee'],[.38,color+'50'],[1,color+'00']]);
      if(mid)circle(c,0,0,size*2.35,color+'c4',.9);
      if(large)circle(c,0,0,size*3.25,color+'6e',.85);
      circle(c,0,0,size,color);
      circle(c,0,0,size*.47,'#fff9e6');
      if(highlight===row.code)circle(c,0,0,size+12,'white',1.5);
      c.restore();
      hits.push({row,x:x+w/2,y:y+h/2});
    }
    c.restore();
  }
  function tick(now){
    frame=null;
    if(flight){
      const t=clamp((now-flight.start)/650,0,1),k=1-(1-t)**3;
      [lon,lat,zoom]=flight.from.map((v,i)=>v+(flight.to[i]-v)*k);
      if(t===1)flight=null;
    }else if(spin&&prev)lon+=Math.min(50,now-prev)*.006;
    prev=now;paint();
    if((spin||flight)&&w&&h)request();
  }
  function request(){if(!frame)frame=requestAnimationFrame(tick)}
  function stop(){if(spin)spinState(false);spin=false;flight=null;hover(null)}
  function move(x,y,z){
    stop();
    lon=((lon%360)+360)%360;
    const dest=[lon+((x-lon+540)%360)-180,y,z];
    if(matchMedia('(prefers-reduced-motion: reduce)').matches)[lon,lat,zoom]=dest;
    else flight={start:performance.now(),from:[lon,lat,zoom],to:dest};
    request();
  }
  function control(key){
    if(key==='spin'){spin=!spin;flight=null;prev=null;spinState(spin);hover(null)}
    else if(key==='reset'){highlight=null;move(...start)}
    else{stop();zoom=clamp(zoom*(key==='in'?1.2:1/1.2),.65,3)}
    request();
  }
  function closest(e){
    let best,d=14;
    for(const hit of hits){
      const delta=Math.hypot(hit.x-e.offsetX,hit.y-e.offsetY);
      if(delta<d){best=hit;d=delta}
    }
    return best;
  }
  canvas.onpointerdown=e=>{
    if(e.button!==0)return;
    stop();canvas.setPointerCapture(e.pointerId);
    drag={id:e.pointerId,x:e.clientX,y:e.clientY,lon,lat};
  };
  canvas.onpointermove=e=>{
    if(drag&&drag.id===e.pointerId){
      const dx=e.clientX-drag.x,dy=e.clientY-drag.y;
      if(Math.hypot(dx,dy)>4)drag.moved=true;
      lon=drag.lon-dx/r*65;lat=clamp(drag.lat+dy/r*65,-89,89);request();
    }else if(!drag&&!spin){
      const hit=closest(e);canvas.style.cursor=hit?'pointer':'grab';hover(hit);
    }
  };
  canvas.onpointerup=e=>{
    if(!drag||drag.id!==e.pointerId)return;
    const hit=closest(e);
    if(!drag.moved&&hit)select(hit.row.code);
    drag=null;
  };
  canvas.onpointercancel=()=>{drag=null};
  canvas.onpointerleave=()=>hover(null);
  canvas.onkeydown=e=>{
    const keys={ArrowUp:[0,12],ArrowDown:[0,-12],ArrowLeft:[-15,0],ArrowRight:[15,0]};
    if(keys[e.key]){
      stop();const [x,y]=keys[e.key];lon+=x;lat=clamp(lat+y,-89,89);request();
    }else if(['+','=','-'].includes(e.key))control(e.key==='-'?'out':'in');
    else return;
    e.preventDefault();
  };
  new ResizeObserver(()=>{
    ({c,w,h}=surface(canvas));request();
  }).observe(canvas);
  return {
    control,
    update(values){rows=values.slice().reverse();highlight=null;hover(null);request()},
    focus(code){const p=centers.get(code);highlight=code;if(p)move(...p,1);return !!p},
    stop
  };
}
