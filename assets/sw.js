const CACHE_NAME = 'noti-v5';
const PRECACHE = [
    '/',
    '/index.html',
    '/notification',
    '/manifest.webmanifest',
    '/font/STZHONGS.TTF',
    '/font/latinmodern-math.otf',
    '/figure/Git_icon.svg',
    '/figure/Wikipedia-logo-v2.svg',
    '/figure/sspai.svg',
    '/figure/IThome_logo.png',
    '/figure/qweather.svg'
];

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
                    if (cacheName !== CACHE_NAME) {
                        return caches.delete(cacheName);
                    }
                })
            );
        }).then(() => clients.claim())
    );
});

self.addEventListener('fetch', (event) => {
    if (event.request.method === 'GET') {
        event.respondWith(
            caches.match(event.request, { ignoreSearch: true }).then((cachedResponse) => {
                return cachedResponse || fetch(event.request);
            })
        );
    }
});
