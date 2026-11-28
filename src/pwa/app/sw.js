/* Log & Data Privacy Sanitizer — service worker
 *
 * Strategy: NETWORK-FIRST for same-origin GET requests, with a cache fallback.
 *  - Online  -> always fetches the newest files (this is the "auto-update":
 *               push a new version and users get it on their next launch).
 *  - Offline -> serves the last cached copy so the app keeps working.
 *
 * There is no server-side processing anywhere: the host only serves static
 * files. All sanitization happens in the page, in the user's browser.
 */
const CACHE = 'sanitizer-cache-v1';
const ASSETS = [
  './',
  './index.html',
  './engine.js',            // the engine, its own file since 1.14.5 (R8): needed offline as much as the page
  './manifest.webmanifest',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png'
];

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(ASSETS)).catch(() => {})
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // never intercept cross-origin (there is none)
  // The update check (1.14.2) always goes to the network and is never cached: offline it must find nothing.
  if (url.pathname.endsWith('/version.json')) return;

  event.respondWith((async () => {
    try {
      const fresh = await fetch(req);
      // keep the cache warm for offline use
      const cache = await caches.open(CACHE);
      cache.put(req, fresh.clone());
      return fresh;
    } catch (err) {
      const cached = await caches.match(req);
      if (cached) return cached;
      // Only a page load falls back to the app's page (1.14.5): a script, an icon or the manifest that is neither online
      // nor cached fails as a network error, so a missing engine.js is never answered with HTML.
      return req.mode === 'navigate' ? caches.match('./index.html') : Response.error();
    }
  })());
});
