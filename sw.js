// Keeps a copy of Signal's own page and scripts, so it opens without internet.
// Online, the network always wins. Logs never pass through here.
const CACHE = 'signal-offline', PAGE = new URL('./', self.location).href;

// The exact versions a page loads, read from the page itself.
const assets = html => [...new Set(html.match(/(?:css|js)\/[\w-]+\.(?:css|js)\?v=\d+/g))].map(path => new URL(path, PAGE).href);

// The page is swapped in last, so a dropped connection leaves the old copy whole.
async function keep(page) {
  const cache = await caches.open(CACHE), needed = assets(await page.clone().text());
  const have = new Set((await cache.keys()).map(request => request.url));
  await cache.addAll(needed.filter(url => !have.has(url)));
  await cache.put(PAGE, page);
  await Promise.all([...have].filter(url => url !== PAGE && !needed.includes(url)).map(url => cache.delete(url)));
}

async function saved(url) {
  return (await (await caches.open(CACHE)).match(url, { ignoreVary: true })) || Response.error();
}

self.addEventListener('install', event => {
  self.skipWaiting();
  event.waitUntil(fetch(PAGE).then(page => { if (!page.ok) throw new Error('No page'); return keep(page); }));
});
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

self.addEventListener('fetch', event => {
  const { request } = event, url = new URL(request.url), home = url.origin + url.pathname;
  if (request.method !== 'GET') return;
  if (request.mode === 'navigate' && (home === PAGE || home === PAGE + 'index.html')) {
    event.respondWith(fetch(request).then(page => {
      if (page.ok && !page.redirected) event.waitUntil(keep(page.clone()).catch(() => {}));
      return page;
    }, () => saved(PAGE)));
  } else if (url.href.startsWith(PAGE) && /\/(css|js)\/[^/]+$/.test(url.pathname) && url.search.startsWith('?v=')) {
    event.respondWith(fetch(request).catch(() => saved(url.href)));
  }
});
