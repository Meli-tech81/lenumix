/* Lenumix - service worker per l'uso offline (salva solo i file del sito) - (c) 2026 Mameli Traversi - SPDX-License-Identifier: AGPL-3.0-only */
const CACHE = 'lenumix-4.16';
// file arrivati dal menu Condividi di Android, finché la pagina non li prende
const SHARE = 'lenumix-condivisi';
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
  'en/accessibility.html',
  'lib/qrcode.js',
  'lib/jsQR.js',
  'lib/parole-it.js',
  'lib/parole-en.js'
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
      .then(ks => Promise.all(ks.filter(k => k !== CACHE && k !== SHARE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
// offline, una pagina mancante porta alla home nella sua lingua
const home = url => (new URL(url).pathname.includes('/en/') ? 'en/index.html' : 'index.html');
// Condividi di Android (share_target nel manifest): i file restano sul telefono, in una cache
// che la pagina svuota appena li apre
const condivisi = async (r, url) => {
  try {
    const fd = await r.formData();
    const c = await caches.open(SHARE);
    for (const k of await c.keys()) await c.delete(k);
    const files = fd.getAll('file').filter(f => f && typeof f !== 'string' && (f.size || f.name));
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      const headers = {
        'Content-Type': f.type || 'application/octet-stream',
        'X-Nome': encodeURIComponent(f.name || '')
      };
      await c.put(new URL('condiviso/file' + i, location), new Response(f, { headers }));
    }
    const text = fd.get('text') || '',
      link = fd.get('url') || '';
    const testo = [text, link && !text.includes(link) ? link : ''].filter(Boolean).join('\n');
    if (testo) await c.put(new URL('condiviso/testo', location), new Response(testo));
  } catch (e) {}
  return Response.redirect(url.pathname + '?condiviso', 303);
};
// prima la rete, la cache solo se offline
self.addEventListener('fetch', e => {
  const r = e.request;
  const url = new URL(r.url);
  if (r.method === 'POST' && url.origin === location.origin && url.searchParams.has('condividi')) {
    e.respondWith(condivisi(r, url));
    return;
  }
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
