const states={
 8:[2,'Five of six tasks meet both limits. Try nine hours to prioritize patient registration.'],
 9:[3,'Patient registration gains coverage. Tracking updates and order confirmation now wait. Four of six tasks meet both limits.'],
 12:[3,'All six tasks meet both limits in the model. The provider still needs to test the proposed routes.']
};
document.querySelectorAll('[data-hours]').forEach(btn=>btn.onclick=()=>{
 const [v,text]=states[btn.dataset.hours];
 document.querySelectorAll('[data-hours]').forEach(b=>b.setAttribute('aria-pressed',String(b===btn)));
 document.getElementById('score').textContent=v+' / 3';
 document.getElementById('arc').setAttribute('stroke-dasharray',(v/3*100)+' 100');
 document.getElementById('change').textContent=text;
 const label=document.querySelectorAll('[data-status]')[1];
 label.className='state '+(v===3?'ok':'gap');
 label.textContent=v===3?'In target':'Deferred';
});
