/* Lenumix - registra il service worker - (c) 2026 Mameli Traversi - SPDX-License-Identifier: AGPL-3.0-only */
// sw.js sta nella cartella principale, accanto a questo file: vale anche per le pagine in /en/
if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
  const sw = new URL('sw.js', document.currentScript.src);
  window.addEventListener('load', () => navigator.serviceWorker.register(sw).catch(() => {}));
}
