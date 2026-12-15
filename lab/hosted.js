;(()=>{
for(const member of document.querySelectorAll('a[href]'))member.addEventListener('click',ev=>{
 if((window.nexusUnsaved?.()||log.length)&&!confirm('Leave the lab? Unsaved portfolio edits and simulator entries will be lost. Save the portfolio under Files first if needed.'))ev.preventDefault();
});
window.addEventListener('pageshow',ev=>{if(ev.persisted)window.location.reload()});
})();
