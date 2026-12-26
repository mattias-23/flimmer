// Flimmer client for the Flimmer server. Encrypts before upload, decrypts after download. Exposes Net.
'use strict';
const Net=(()=>{
const b64=u=>{let s='';for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode(...u.subarray(i,i+32768));return btoa(s)};
const un64=s=>Uint8Array.from(atob(String(s)),c=>c.charCodeAt(0)),te=new TextEncoder(),sub=crypto.subtle,rand=n=>crypto.getRandomValues(new Uint8Array(n));
const enc=o=>te.encode(JSON.stringify(o)),dec=u=>JSON.parse(new TextDecoder().decode(u));
const N={server:true,state:'wait',cfg:{},me:null,people:new Map,pairs:new Map,msgs:new Map,lights:[],circles:[],views:[],mem:[],blocked:[],here:new Map,text:new Map,prefs:{},used:0,passkeys:[],lang:'en',b64,un64,change(){},notify(){}};
let priv,keys=new Map,seenS=new Set,ws,queued=false,retry=1000,pulling=null,again=false,prefSrc='';
const ping=()=>{if(queued)return;queued=true;setTimeout(()=>{queued=false;N.change()},30)};
const api=N.api=async(m,p,d,raw)=>{let r;try{r=await fetch('/api/'+p,{method:m,headers:raw?{'Content-Type':'application/octet-stream'}:d?{'Content-Type':'application/json'}:{},body:raw||(d?JSON.stringify(d):undefined)})}catch(e){throw{code:'offline'}}const j=await r.json().catch(()=>({}));if(!r.ok){if(j.error==='signed_out'&&N.state==='live')await signedOut();throw{code:j.error||'server'}}return j};
/* key store in this browser: the private key is kept non-extractable */
const idb=(f,mode='readonly')=>new Promise((ok,no)=>{const r=indexedDB.open('flimmer-keys',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onerror=no;r.onsuccess=()=>{const t=r.result.transaction('k',mode),q=f(t.objectStore('k'));t.oncomplete=()=>{r.result.close();ok(q?.result)};t.onerror=no}});
const EC={name:'ECDH',namedCurve:'P-256'},pairId=N.pairId=o=>[N.me,o].sort().join('~'),other=m=>m.a===N.me?m.b:m.a;
const aes=(raw,ex=false)=>sub.importKey('raw',raw,'AES-GCM',ex,['encrypt','decrypt']);
async function keyFor(o){const p=N.people.get(o);if(!p?.pub)throw{code:'gone'};const t=o+p.pub.x;if(!keys.has(t))keys.set(t,(async()=>sub.deriveKey({name:'ECDH',public:await sub.importKey('jwk',p.pub,EC,false,[])},priv,{name:'AES-GCM',length:256},false,['encrypt','decrypt']))());return keys.get(t)}
const seal=async(k,u)=>{const iv=rand(12);return{iv:b64(iv),ct:b64(new Uint8Array(await sub.encrypt({name:'AES-GCM',iv},k,u)))}},open=async(k,s)=>new Uint8Array(await sub.decrypt({name:'AES-GCM',iv:un64(s.iv)},k,un64(s.ct)));
const upload=async bytes=>{const mk=rand(32),iv=rand(12),ct=new Uint8Array(await sub.encrypt({name:'AES-GCM',iv},await aes(mk),bytes)),u=new Uint8Array(12+ct.length);u.set(iv);u.set(ct,12);return{mk,blob:(await api('POST','blob',null,u)).blob}};
const media=async(kind,id,mk)=>{const r=await fetch(`/api/blob/${kind}/${id}`).catch(()=>{throw{code:'offline'}});if(!r.ok)throw{code:'gone'};const u=new Uint8Array(await r.arrayBuffer());return new Uint8Array(await sub.decrypt({name:'AES-GCM',iv:u.subarray(0,12)},await aes(mk),u.subarray(12)))};

/* ---- accounts ---- */
const derive=async(pw,salt)=>{const b=new Uint8Array(await sub.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:un64(salt),iterations:600000},await sub.importKey('raw',te.encode(pw.normalize('NFKC')),'PBKDF2',false,['deriveBits']),512));return{auth:b64(b.subarray(0,32)),wrap:await aes(b.subarray(32))}};
const fromCode=async c=>{const s=c.toUpperCase().replace(/[^A-Z0-9]/g,''),h=async t=>new Uint8Array(await sub.digest('SHA-256',te.encode(t+s)));return{auth:b64(await h('flimmer-auth:')),wrap:await aes(await h('flimmer-wrap:'))}};
const adopt=async jwk=>{priv=await sub.importKey('jwk',jwk,EC,false,['deriveKey']);await idb(s=>s.put(priv,'priv'),'readwrite')};
const fresh=async pw=>{const g=await sub.generateKey(EC,true,['deriveKey']),pj=await sub.exportKey('jwk',g.privateKey),pub=await sub.exportKey('jwk',g.publicKey),salt=b64(rand(16)),A='ABCDEFGHJKMNPQRSTVWXYZ23456789',code=[...rand(24)].map(x=>A[x%A.length]).join('').match(/.{4}/g).join('-'),p=await derive(pw,salt),c=await fromCode(code);
 return{pj,code,body:{pub,salt,auth:p.auth,wrapped:await seal(p.wrap,enc(pj)),rauth:c.auth,rwrapped:await seal(c.wrap,enc(pj))}}};
N.signup=async d=>{const f=await fresh(d.password);await api('POST','signup',{username:d.username,nick:d.nick,birthday:d.birthday,terms:d.terms,invite:d.invite,lang:N.lang,...f.body});await adopt(f.pj);N.joined=d.username;return f.code};
N.reset=u=>api('POST','reset',{username:u});N.resetFinish=async(u,mail,pw)=>{const f=await fresh(pw);await api('POST','reset/finish',{username:u,code:mail,...f.body});await adopt(f.pj);return f.code};
N.setEmail=async(email,pw)=>{const u=N.people.get(N.me)?.username||N.joined,p=await derive(pw,(await api('POST','pre',{username:u})).salt);await api('POST','email',{email,auth:p.auth})};N.confirmEmail=async c=>{await api('POST','email/confirm',{code:c});if(N.state==='live')await pull()};N.email=()=>String(N.people.get(N.me)?.email||'');N.keyed=u=>+N.people.get(u)?.keyed||0;
N.login=async(u,pw)=>{const p=await derive(pw,(await api('POST','pre',{username:u})).salt),r=await api('POST','login',{username:u,auth:p.auth});await adopt(dec(await open(p.wrap,r.wrapped)));await N.start()};
N.recover=async(u,code,pw)=>{const c=await fromCode(code),r=await api('POST','recover',{username:u,rauth:c.auth}),pj=dec(await open(c.wrap,r.rwrapped)),salt=b64(rand(16)),p=await derive(pw,salt);await api('POST','recover',{username:u,rauth:c.auth,salt,auth:p.auth,wrapped:await seal(p.wrap,enc(pj))});await adopt(pj);await N.start()};
const k8=s=>un64(s.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((s.length+3)%4));
/* passkeys: PRF gives a secret that only this passkey can produce; it wraps the private key */
const u64=u=>b64(new Uint8Array(u)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''),PRF=async()=>({prf:{eval:{first:new Uint8Array(await sub.digest('SHA-256',te.encode('flimmer-wrap-v1')))}}});
const prfOf=c=>{const f=c.getClientExtensionResults().prf?.results?.first;return f?aes(new Uint8Array(f)):null},asJson=(c,r)=>({id:c.id,rawId:u64(c.rawId),type:c.type,authenticatorAttachment:c.authenticatorAttachment||undefined,clientExtensionResults:{},response:r});
const askKey=async(o,ids)=>navigator.credentials.get({publicKey:{challenge:k8(o.challenge),rpId:o.rpId,userVerification:'required',timeout:120000,allowCredentials:(ids||[]).map(i=>({type:'public-key',id:k8(i)})),extensions:await PRF()}});
N.addPasskey=async pw=>{const u=N.people.get(N.me)?.username||N.joined,o=await derive(pw,(await api('POST','pre',{username:u})).salt),r=await api('POST','login',{username:u,auth:o.auth}),pj=await open(o.wrap,r.wrapped),{options:p}=await api('POST','passkey/new',{auth:o.auth});
 const c=await navigator.credentials.create({publicKey:{challenge:k8(p.challenge),rp:p.rp,user:{id:k8(p.user.id),name:p.user.name,displayName:p.user.displayName},pubKeyCredParams:p.pubKeyCredParams,timeout:120000,attestation:'none',excludeCredentials:p.excludeCredentials.map(k=>({type:'public-key',id:k8(k.id)})),authenticatorSelection:p.authenticatorSelection,extensions:await PRF()}});
 let k=await prfOf(c);if(!k){if(!c.getClientExtensionResults().prf?.enabled)throw{code:'no_prf'};k=await prfOf(await askKey({challenge:u64(rand(32)),rpId:p.rp.id},[c.id]))}if(!k)throw{code:'no_prf'};
 await api('POST','passkey',{wrapped:await seal(k,pj),resp:asJson(c,{clientDataJSON:u64(c.response.clientDataJSON),attestationObject:u64(c.response.attestationObject),transports:c.response.getTransports?.()||[]})});if(N.state==='live')await pull()};
N.passkeyLogin=async()=>{const{key,options:o}=await api('POST','passkey/start',{}),c=await askKey(o),k=await prfOf(c);if(!k)throw{code:'no_prf'};const s=c.response,r=await api('POST','passkey/login',{key,resp:asJson(c,{clientDataJSON:u64(s.clientDataJSON),authenticatorData:u64(s.authenticatorData),signature:u64(s.signature),userHandle:s.userHandle?u64(s.userHandle):undefined})});await adopt(dec(await open(k,r.wrapped)));await N.start()};
N.dropPasskey=async i=>{await api('DELETE','passkey',{id:i});await pull()};
N.password=async(old,pw)=>{const u=N.people.get(N.me).username,o=await derive(old,(await api('POST','pre',{username:u})).salt),r=await api('POST','login',{username:u,auth:o.auth}),pj=await open(o.wrap,r.wrapped),salt=b64(rand(16)),p=await derive(pw,salt);await api('POST','password',{old:o.auth,salt,auth:p.auth,wrapped:await seal(p.wrap,pj)})};
const signedOut=async()=>{N.state='new';ws?.close();ws=null;priv=null;N.me=null;for(const k of['people','pairs','msgs','here','text'])N[k].clear();N.mem=[];N.lights=[];N.circles=[];N.prefs={};prefSrc='';keys.clear();await idb(s=>s.clear(),'readwrite').catch(()=>{});ping()};
N.logout=async()=>{await pushOff();await api('POST','logout',{}).catch(()=>{});await signedOut()};
N.destroy=async pw=>{const p=await derive(pw,(await api('POST','pre',{username:N.people.get(N.me).username})).salt);await api('DELETE','me',{auth:p.auth});await signedOut()};

/* ---- sync ---- */
N.start=async()=>{try{N.cfg=await api('GET','config');priv||=await idb(s=>s.get('priv')).catch(()=>null);if(!priv){N.state='new';ping();return}await pull();N.state='live';ping();connect()}catch(e){if(e.code==='signed_out')await signedOut();else{N.state='err';ping();setTimeout(()=>N.state==='err'&&N.start(),4000)}}};
const pull=()=>{if(pulling){again=true;return pulling}return pulling=(async()=>{do{again=false;const s=await api('GET','sync');N.me=s.me.id;N.lang=s.me.lang;N.used=s.used;N.passkeys=s.me.passkeys||[];N.people=new Map([[N.me,s.me],...s.people.map(p=>[p.id,p])]);N.pairs=new Map(s.pairs.map(p=>[[...p.m].sort().join('~'),p]));N.msgs=new Map(s.messages.map(m=>[m.id,m]));N.circles=s.circles;N.lights=s.lights;seenS=new Set(s.seen);N.views=s.views;N.blocked=s.blocked;const old=new Map(N.mem.map(m=>[m.id,m]));N.mem=s.memories.map(m=>old.get(m.id)||m);
 if(s.me.prefs&&s.me.prefs.ct!==prefSrc){prefSrc=s.me.prefs.ct;try{N.prefs=dec(await open(await keyFor(N.me),s.me.prefs))}catch(e){}}
 for(const m of N.msgs.values())if(!N.text.has(m.id)){N.text.set(m.id,null);keyFor(other(m)).then(k=>open(k,m)).then(u=>{N.text.set(m.id,dec(u));ping()}).catch(()=>N.text.delete(m.id))}
 for(const i of N.text.keys())if(!N.msgs.has(i))N.text.delete(i);ping()}while(again)})().finally(()=>pulling=null)};
let at={};const say=o=>ws?.readyState===1&&ws.send(JSON.stringify(o));
const connect=()=>{if(ws&&ws.readyState<2)return;ws=new WebSocket(location.origin.replace(/^http/,'ws')+'/ws');ws.onopen=()=>{retry=1000;say({t:'vis',v:!document.hidden});say({t:'at',...at});pull().catch(()=>{})};ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.t==='sync')pull().catch(()=>{});if(m.t==='all'){N.here=new Map(Object.entries(m.here).map(([k,v])=>[k,fix(k,v)]));ping()}if(m.t==='here'){m.p?N.here.set(m.id,fix(m.id,m.p)):N.here.delete(m.id);ping()}if(m.t==='new')pull().then(()=>N.notify(m.from,m.k,m.name))};ws.onclose=()=>{N.here.clear();ping();if(N.state==='live')setTimeout(connect,retry=Math.min(retry*2,30000))}};
const fix=(o,p)=>p.in===N.me?{in:pairId(o),typing:p.typing}:{};
addEventListener('visibilitychange',()=>{if(N.state!=='live')return;say({t:'vis',v:!document.hidden});if(!document.hidden){connect();pull().catch(()=>{})}});addEventListener('online',()=>N.state==='live'&&connect());
N.where=p=>{at={in:p.in?p.in.split('~').find(x=>x!==N.me)||null:null,typing:!!p.typing};say({t:'at',...at})};

/* ---- people ---- */
N.names=()=>{};N.prof={};N.name=u=>u===N.me?_('Me'):String(N.prefs.alias?.[u]||N.people.get(u)?.nick||_('Someone')).slice(0,40);N.myNick=()=>String(N.people.get(N.me)?.nick||'');N.username=u=>N.people.get(u)?.username||'';N.mood=u=>String(N.people.get(u)?.mood||'');
N.pic=u=>{const p=N.people.get(u)?.pic;return/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(p)?p:''};
N.setMe=async d=>{await api('PATCH','me',d);await pull()};N.setPrefs=async p=>{N.prefs=p;const s=await seal(await keyFor(N.me),enc(p));prefSrc=s.ct;await api('PATCH','me',{prefs:s})};
N.pair=o=>N.pairs.get(pairId(o));N.isFriend=o=>o===N.me||!!(N.pair(o)?.f?.[N.me]&&N.pair(o)?.f?.[o]);
const others=()=>[...N.people.keys()].filter(u=>u!==N.me);N.friends=()=>others().filter(N.isFriend);N.asks=()=>others().filter(o=>N.pair(o)?.f[o]&&!N.pair(o)?.f[N.me]);N.sent=()=>others().filter(o=>!N.pair(o)?.f[o]&&N.pair(o)?.f[N.me]);
const act=v=>async o=>{await api('POST','friend',{id:o,do:v});await pull()};N.add=act('add');N.remove=act('remove');N.block=act('block');N.unblock=act('unblock');N.find=async n=>(await api('POST','find',{username:n})).user;
const day=o=>new Date(Date.now()-o*864e5).toISOString().slice(0,10);N.streak=o=>{const p=N.pair(o);return p?.n&&(p.c===day(0)||p.c===day(1))?p.n:0};
N.safety=async o=>{const h=new Uint8Array(await sub.digest('SHA-256',te.encode([N.me,o].map(u=>N.people.get(u).pub.x+N.people.get(u).pub.y).sort().join('|'))));return[...h.subarray(0,20)].reduce((s,b,i)=>i%2?s:s+' '+String((b<<8|h[i+1])%1e5).padStart(5,'0'),'').trim()};

/* ---- messages, stories, memories ---- */
N.thread=o=>[...N.msgs.values()].filter(m=>other(m)===o&&(o!==N.me||m.a===m.b)).sort((a,b)=>a.ts-b.ts);
const tz=()=>Intl.DateTimeFormat().resolvedOptions().timeZone||'Europe/Rome';
N.sendMany=async(us,k,meta,bytes,night=false)=>{const f=bytes?await upload(bytes):null,to=[];for(const u of us)to.push({id:u,...await seal(await keyFor(u),enc(f?{...meta,mk:b64(f.mk)}:meta))});await api('POST','messages',{k,blob:f?.blob,to,night,tz:tz()});await pull()};
N.send=(u,k,meta,bytes)=>N.sendMany([u],k,meta,bytes);
N.body=m=>{const t=N.text.get(m.id);if(!t?.mk)throw{code:'gone'};return media('m',m.id,un64(t.mk))};
N.opened=async m=>{if(m.b!==N.me||m.st)return;m.st=1;await api('POST','message',{id:m.id,do:'open'})};N.keep=m=>api('POST','message',{id:m.id,do:'save',saved:!m.saved});N.drop=m=>{N.msgs.delete(m.id);return api('POST','message',{id:m.id,do:'drop'}).catch(()=>{})};
N.circle=async d=>{const r=await api('POST','circle',{tz:tz(),...d});await pull();return r};N.crew=c=>c.members.filter(m=>m.st&&N.people.has(m.u)).map(m=>m.u);
N.light=async(cs,k,bytes)=>{const f=await upload(bytes),to=[];for(const c of cs){const keys={};for(const u of N.crew(c))keys[u]=await seal(await keyFor(u),f.mk);to.push({id:c.id,keys})}await api('POST','lights',{k,blob:f.blob,to});await pull()};
N.lightsOf=c=>N.lights.filter(s=>s.circle===c&&s.till>Date.now()&&N.people.has(s.a)).sort((a,b)=>a.ts-b.ts);N.lightBody=async s=>media('s',s.id,await open(await keyFor(s.a),s.key));
N.hasSeen=s=>seenS.has(s.id);N.markSeen=s=>{if(s.a!==N.me&&!seenS.has(s.id)){seenS.add(s.id);api('POST','story',{id:s.id,do:'seen'}).catch(()=>{})}};N.viewers=s=>N.views.filter(v=>v.s===s.id).map(v=>v.v);N.dropLight=async i=>{await api('POST','story',{id:i,do:'drop'});await pull()};
N.saveMem=async(bytes,k='glim')=>{const f=await upload(bytes);await api('POST','memories',{blob:f.blob,...await seal(await keyFor(N.me),enc({mk:b64(f.mk),k}))});await pull()};
N.memBody=async m=>{m.x||=dec(await open(await keyFor(N.me),m));return{k:m.x.k,bytes:await media('y',m.id,un64(m.x.mk))}};N.dropMem=async i=>{await api('DELETE','memories',{id:i});await pull()};
N.report=(u,reason,note,evidence)=>api('POST','report',{id:u,reason,note,evidence});N.reports=async()=>(await api('GET','reports')).reports;

/* ---- push ---- */
N.pushState=async()=>!N.cfg.push||!('PushManager'in window)?'no':Notification.permission==='denied'?'denied':(await(await navigator.serviceWorker.ready).pushManager.getSubscription())?'on':'off';
N.pushOn=async()=>{if(await Notification.requestPermission()!=='granted')return false;const s=await(await navigator.serviceWorker.ready).pushManager.subscribe({userVisibleOnly:true,applicationServerKey:k8(N.cfg.push)});await api('POST','push',{sub:s.toJSON()});return true};
const pushOff=N.pushOff=async()=>{try{const s=await(await navigator.serviceWorker?.getRegistration())?.pushManager?.getSubscription();if(s){await api('POST','push',{sub:s.toJSON(),off:true});await s.unsubscribe()}}catch(e){}};
return N})();
