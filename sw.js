/* MohamedAdel service worker — network first, shell cached from the root.
 * Bump VERSION on every update: the installed copy takes the new one and the
 * old cache is deleted on activate. */

const VERSION = 'v5';
const CACHE = 'mohamedadel-' + VERSION;

const SHELL = [
  './',
  './index.html',
  './style.css',
  './app.js',
  './manifest.webmanifest',
  './data.enc.json',
  './icons/icon-32.png',
  './icons/icon-48.png',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-512-maskable.png',
  './icons/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  const isData = url.pathname.endsWith('data.enc.json');

  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put(req, copy)).catch(() => {});
        }
        return res;
      })
      .catch(() => {
        return caches.match(req, { ignoreSearch: true }).then((hit) => {
          if (hit) {
            // mark the copy so the page can say the data is old, with its date
            return hit.blob().then((body) => new Response(body, {
              status: 200,
              headers: {
                'Content-Type': isData ? 'application/json' : (hit.headers.get('Content-Type') || 'text/html'),
                'x-data-cache': '1'
              }
            }));
          }
          if (req.mode === 'navigate') {
            return caches.match('./index.html').then((page) => page || new Response('offline', { status: 503 }));
          }
          return new Response('offline', { status: 503 });
        });
      })
  );
});
