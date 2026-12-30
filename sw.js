/* AppSouq shell worker.
   GitHub Pages caches a page for about ten minutes, which showed people an old
   copy of the store. This asks the network every time for the page itself
   (bypassing that cache) and only falls back to the last copy when the network
   is gone, so a visitor never sees a stale store while online. */
const CACHE = 'appsouq-shell-v1';
const KEY = new URL(self.registration.scope).pathname;

self.addEventListener('install', function(){ self.skipWaiting(); });

self.addEventListener('activate', function(event){
  event.waitUntil((async function(){
    const names = await caches.keys();
    await Promise.all(names.filter(n => n !== CACHE).map(n => caches.delete(n)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', function(event){
  const req = event.request;
  if (req.mode !== 'navigate') return;      // pages only; assets keep the normal cache
  event.respondWith((async function(){
    try{
      const fresh = await Promise.race([
        fetch(req, {cache: 'no-store'}),
        new Promise(function(_, reject){ setTimeout(function(){ reject(new Error('slow')); }, 10000); })
      ]);
      if(fresh && fresh.ok){
        const c = await caches.open(CACHE);
        c.put(KEY, fresh.clone());
        return fresh;
      }
      throw new Error('bad response');
    }catch(e){
      const c = await caches.open(CACHE);
      const saved = await c.match(KEY);
      if(saved) return saved;
      return fetch(req);
    }
  })());
});
