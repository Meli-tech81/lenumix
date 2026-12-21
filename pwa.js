/* Lenumix - registra il service worker e invita a installare l’app - (c) 2026 Mameli Traversi - SPDX-License-Identifier: AGPL-3.0-only */
// sw.js sta nella cartella principale, accanto a questo file: vale anche per le pagine in /en/
if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
  const sw = new URL('sw.js', document.currentScript.src);
  window.addEventListener('load', () => navigator.serviceWorker.register(sw).catch(() => {}));
}

// invito discreto a installare l'app: solo nella home, solo a chi torna (dalla seconda visita),
// mai se è già installata. Nel browser restano solo il numero di visite (fino a 9) e il «Non ora»
(() => {
  const VIS = 'lenumix-visite',
    NO = 'lenumix-installa',
    GIORNI = 30;
  let visite = 0,
    rifiutato = false;
  try {
    visite = Number(localStorage.getItem(VIS)) || 0;
    if (!sessionStorage.getItem(VIS)) {
      sessionStorage.setItem(VIS, '1');
      visite = Math.min(visite + 1, 9);
      localStorage.setItem(VIS, String(visite));
    }
    const no = localStorage.getItem(NO);
    rifiutato = no == 'installata' || (no && Date.now() - Number(no) < GIORNI * 864e5);
  } catch (e) {
    return; // senza memoria locale non si sa chi torna: niente invito
  }
  const box = document.getElementById('installa');
  const app = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  if (!box || app || rifiutato || visite < 2) return;
  const ios =
    /iPhone|iPad|iPod/.test(navigator.userAgent) ||
    (navigator.platform == 'MacIntel' && navigator.maxTouchPoints > 1);
  const chiudi = val => {
    box.hidden = true;
    try {
      localStorage.setItem(NO, val);
    } catch (e) {}
  };
  document.getElementById('installno').addEventListener('click', () => chiudi(String(Date.now())));
  window.addEventListener('appinstalled', () => chiudi('installata'));
  if (ios) {
    document.getElementById('installios').hidden = false;
    box.hidden = false;
    return;
  }
  // Chrome, Edge, Samsung Internet: il browser offre l'installazione, il pulsante la avvia
  window.addEventListener('beforeinstallprompt', e => {
    e.preventDefault();
    const si = document.getElementById('installsi');
    si.hidden = false;
    box.hidden = false;
    si.onclick = async () => {
      e.prompt();
      const r = await e.userChoice.catch(() => null);
      chiudi(r && r.outcome == 'accepted' ? 'installata' : String(Date.now()));
    };
  });
})();
