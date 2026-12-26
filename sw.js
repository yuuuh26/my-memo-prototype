/* My Memo 空アプリ試験 Prototype Service Worker
 * 静的資産のみを版別キャッシュに事前格納する。
 * 全資産が揃わない更新はキャッシュを破棄してインストールを失敗させ、現行版を維持する。
 * 利用者データ（IndexedDB等）は一切扱わない。
 */

const APP_VERSION = '0.1.0';
const CACHE_PREFIX = 'my-memo-proto-static-';
const CACHE_NAME = CACHE_PREFIX + 'v' + APP_VERSION;

const PRECACHE_ASSETS = [
  './',
  './index.html',
  './app.js',
  './argon2-worker.js',
  './manifest.webmanifest',
  './vendor/hash-wasm-argon2.umd.min.js',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png'
];

function resolveAssetUrl(relPath) {
  return new URL(relPath, self.registration.scope).href;
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    try {
      const fetchedEntries = [];
      for (const relPath of PRECACHE_ASSETS) {
        const targetUrl = resolveAssetUrl(relPath);
        const req = new Request(targetUrl, { cache: 'reload', credentials: 'same-origin' });
        const res = await fetch(req);
        if (!res || !res.ok || res.type !== 'basic') {
          throw new Error('Precache fetch failed for ' + relPath + ' (status=' + (res ? res.status : 'none') + ')');
        }
        fetchedEntries.push([new Request(targetUrl), res]);
      }
      for (const [req, res] of fetchedEntries) {
        await cache.put(req, res);
      }
    } catch (err) {
      // 全資産が揃わない更新は破棄し、不完全なキャッシュを残さない
      await caches.delete(CACHE_NAME);
      throw err;
    }
    // 編集・試験中の強制切替を避けるため skipWaiting() は自動実行しない
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(
      keys
        .filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME)
        .map((oldKey) => caches.delete(oldKey))
    );
  })());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // スコープ外の通信は制御しない（P1: 範囲外の制御なし）
  const scopeUrl = new URL(self.registration.scope);
  if (!url.href.startsWith(scopeUrl.href)) return;

  const allowSet = new Set(PRECACHE_ASSETS.map(resolveAssetUrl));

  if (req.mode === 'navigate') {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cachedIndex = await cache.match(resolveAssetUrl('./index.html'));
      if (cachedIndex) return cachedIndex;
      const cachedRoot = await cache.match(resolveAssetUrl('./'));
      if (cachedRoot) return cachedRoot;
      return fetch(req);
    })());
    return;
  }

  // クエリなしの同一URLが許可リストにある静的資産のみキャッシュから返す（動的キャッシュはしない）
  const normalizedHref = url.origin + url.pathname;
  if (allowSet.has(normalizedHref)) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(normalizedHref);
      if (cached) return cached;
      return fetch(req);
    })());
  }
});

self.addEventListener('message', (event) => {
  const data = event.data;
  if (!data || typeof data !== 'object') return;
  if (data.type === 'GET_VERSION' && event.ports && event.ports[0]) {
    event.ports[0].postMessage({
      version: APP_VERSION,
      cacheName: CACHE_NAME,
      assetCount: PRECACHE_ASSETS.length
    });
  }
});
