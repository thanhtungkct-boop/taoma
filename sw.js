// Giữ sẵn trang trong máy để chạy khi không có mạng. Đổi số bản khi sửa trang.
const BAN = 'taoma-2', TEP = ['./', 'index.html', 'app.js', 'kieu.css', 'manifest.webmanifest', 'icon.png'];
self.addEventListener('install', e => e.waitUntil(caches.open(BAN).then(c => c.addAll(TEP.map(t => new Request(t, { cache: 'reload' })))).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x.startsWith('taoma-') && x !== BAN).map(x => caches.delete(x)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => { if (e.request.method === 'GET') e.respondWith(caches.match(e.request, { ignoreSearch: true }).then(r => r || fetch(e.request))); });
