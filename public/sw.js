// Offline shell and push notifications. Never caches /api.
const V='flimmer-6',SHELL=['/','/app.js','/net.js','/auth.js','/install.js','/i18n.js','/lenses.js','/qrcode.js','/manifest.webmanifest','/icon-192.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(V).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin||u.pathname.startsWith('/api/')||u.pathname==='/healthz')return;
 e.respondWith(fetch(e.request).then(r=>{if(r.ok&&!u.search){const c=r.clone();e.waitUntil(caches.open(V).then(x=>x.put(e.request,c)))}return r}).catch(async()=>await caches.match(e.request)||(e.request.mode==='navigate'?caches.match('/'):Response.error())))});
self.addEventListener('push',e=>{const d=e.data?.json()||{};e.waitUntil(Promise.all([self.registration.showNotification(d.title||'Flimmer',{body:d.body,tag:d.tag,icon:'/icon-192.png',badge:'/badge.png'}),self.navigator.setAppBadge?.()].filter(Boolean)))});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(self.clients.matchAll({type:'window'}).then(c=>c[0]?c[0].focus():self.clients.openWindow('/')))});
