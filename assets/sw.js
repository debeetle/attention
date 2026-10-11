const CACHE_NAME = 'attention-v2';
const FONT_CACHE = 'attention-fonts-fexp';
// Small versioned shell: refetched on every SW update (fast).
const PRECACHE = [
    '/',
    '/index.html',
    '/read',
    '/manifest.webmanifest',
    '/figure/Git_icon.svg',
    '/figure/Wikipedia-logo-v2.svg',
    '/figure/sspai.svg',
    '/figure/IThome_logo.png'
];
const isFontRequest = (url) => /\.(ttf|otf|woff2?)$/i.test(url.pathname);

self.addEventListener('install', (event) => {
    self.skipWaiting();
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE))
    );
});

self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys().then((cacheNames) => {
            return Promise.all(
                cacheNames.map((cacheName) => {
                    if (cacheName !== CACHE_NAME && cacheName !== FONT_CACHE) {
                        return caches.delete(cacheName);
                    }
                })
            );
        }).then(() => clients.claim())
    );
});

self.addEventListener('fetch', (event) => {
    if (event.request.method === 'GET') {
        const url = new URL(event.request.url);
        if (url.pathname === '/read.html') {
            // Legacy notification payloads navigate to /read.html, which the
            // asset server 307-redirects to /read; WebKit rejects redirects
            // handed back by a service worker, so serve the /read entry.
            const canonical = new URL('/read', event.request.url);
            event.respondWith(
                caches.match(canonical).then((hit) => hit || fetch(canonical))
            );
            return;
        }
        if (isFontRequest(url)) {
            // Immutable multi-MB fonts: cache on first use, never
            // re-downloaded on SW updates.
            event.respondWith(
                caches.open(FONT_CACHE).then((cache) =>
                    cache.match(event.request).then((hit) => {
                        if (hit) return hit;
                        return fetch(event.request).then((res) => {
                            if (res.ok) cache.put(event.request, res.clone());
                            return res;
                        });
                    })
                )
            );
            return;
        }
    }
    event.respondWith(
        caches.match(event.request, { ignoreSearch: true }).then((cachedResponse) => {
            return cachedResponse || fetch(event.request);
        })
    );
});

