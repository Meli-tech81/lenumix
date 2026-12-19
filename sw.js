/* Lenumix - service worker per l'uso offline (salva solo i file del sito) - (c) 2026 Mameli Traversi - SPDX-License-Identifier: AGPL-3.0-only */
const CACHE = 'lenumix-4.15';
const FILES = [
  './',
  'index.html',
  'guida.html',
  'sicurezza.html',
  'progetto.html',
  'donazioni.html',
  'contatti.html',
  'site.css',
  'share.js',
  'favicon.svg',
  'aspetto.js',
  'accessibilita.html',
  'lenumix.js',
  'lenumix.css',
  'aspetto.css',
  'logo-lnm-chiaro.svg',
  'logo-lnm-scuro.svg',
  'en/',
  'en/index.html',
  'en/guide.html',
  'en/security.html',
  'en/project.html',
  'en/donate.html',
  'en/contact.html',
  'en/accessibility.html'
];

self.addEventListener('install', e => {
  e.waitUntil(
    caches
      .open(CACHE)
      .then(c => c.addAll(FILES.map(f => new Request(f, { cache: 'reload' }))))
      .then(() => self.skipWaiting())
  );
});
self.addEventListener('activate', e => {
  e.waitUntil(
    caches
      .keys()
      .then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
// offline, una pagina mancante porta alla home nella sua lingua
const home = url => (new URL(url).pathname.includes('/en/') ? 'en/index.html' : 'index.html');
// prima la rete, la cache solo se offline
self.addEventListener('fetch', e => {
  const r = e.request;
  if (r.method !== 'GET') return;
  if (new URL(r.url).origin !== location.origin) return;
  e.respondWith(
    fetch(r, { cache: 'no-cache' })
      .then(res => {
        if (res.ok && res.status === 200) {
          const copy = res.clone();
          caches
            .open(CACHE)
            .then(c => c.put(r, copy))
            .catch(() => {});
        }
        return res;
      })
      .catch(() =>
        caches
          .match(r, { ignoreSearch: true })
          .then(m => m || (r.mode === 'navigate' ? caches.match(home(r.url)) : Response.error()))
      )
  );
});
