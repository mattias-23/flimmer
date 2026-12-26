// Installing Flimmer on a phone: the browser's own dialog where there is one (Android), clear steps where there is not (iPhone).
'use strict';
window.Install=(()=>{let ev=null,done=false;const ios='standalone'in navigator,$=i=>document.getElementById(i);
const on=()=>done||matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
addEventListener('beforeinstallprompt',e=>{e.preventDefault();ev=e});addEventListener('appinstalled',()=>{done=true;ev=null;const b=$('ins');if(b)b.hidden=true});
const steps=()=>(ios?[_('Open this page in Safari.'),_("Tap Share. If you don't see it, tap the three dots first."),_('Choose Add to Home Screen, then Add.'),_('Open Flimmer from your Home Screen and log in there.')]:[_('Open this page in Chrome.'),_('Tap the three dots, then Add to Home screen or Install app.')]);
return{show:()=>!on(),
 run:async()=>{if(ev){const e=ev;ev=null;e.prompt();if((await e.userChoice).outcome==='accepted')done=true;return null}return'<ol class="steps">'+steps().map(s=>`<li>${s}</li>`).join('')+'</ol>'}}})();
