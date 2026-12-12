// Minimal offline shell: cache the index and its assets, network-first for
// everything else so counters and object listings stay live.
const CACHE = 'edge-static-v1';
const SHELL = ['/', '/404.html', '/assets/main.1b8d33.css', '/assets/app.7f3a91.js', '/assets/img/logo.2a9c14.svg'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  e.respondWith(
    fetch(req).catch(() => caches.match(req).then((hit) => hit || caches.match('/404.html')))
  );
});
