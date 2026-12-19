/* Lenumix - blocco "Fai conoscere" in donazioni.html - (c) 2026 Mameli Traversi - SPDX-License-Identifier: AGPL-3.0-only */
// se cambi SITO, aggiorna anche i meta og:* di index.html e en/index.html
(() => {
  const EN = typeof document !== 'undefined' && document.documentElement.lang == 'en';
  const tr = (it, en) => (EN ? en : it);
  const SITO = {
    url: tr('https://www.lenumix.com/', 'https://www.lenumix.com/en/'),
    titolo: 'Lenumix',
    testo: tr(
      'Cifra testi e file direttamente sul tuo dispositivo con standard pubblici (AES-256-GCM). Gratuito, senza pubblicità e senza tracciamento.',
      'Encrypt texts and files right on your device with public standards (AES-256-GCM). Free, no ads and no tracking.'
    )
  };
  const e = encodeURIComponent;
  // utm_source per vedere nelle statistiche da quale canale arrivano
  const tag = (url, canale) => `${url}?utm_source=${canale}`;

  function buildLinks(s) {
    const msg = `${s.titolo}: ${s.testo}`;
    return [
      ['WhatsApp', 'https://wa.me/?text=' + e(msg + ' ' + tag(s.url, 'whatsapp'))],
      ['Telegram', 'https://t.me/share/url?url=' + e(tag(s.url, 'telegram')) + '&text=' + e(msg)],
      ['Facebook', 'https://www.facebook.com/sharer/sharer.php?u=' + e(tag(s.url, 'facebook'))],
      ['X', 'https://x.com/intent/tweet?text=' + e(msg) + '&url=' + e(tag(s.url, 'x'))],
      ['LinkedIn', 'https://www.linkedin.com/sharing/share-offsite/?url=' + e(tag(s.url, 'linkedin'))],
      ['Email', 'mailto:?subject=' + e(s.titolo) + '&body=' + e(msg + '\n\n' + tag(s.url, 'email'))]
    ];
  }
  if (typeof module !== 'undefined') module.exports = { buildLinks, SITO };
  const box = document.getElementById('share');
  if (!box) return;

  const el = (tagName, cls, txt) => {
    const n = document.createElement(tagName);
    if (cls) n.className = cls;
    if (txt) n.textContent = txt;
    return n;
  };
  const wrap = el('div', 'share');
  wrap.appendChild(el('h2', 0, tr('Fai conoscere Lenumix', 'Tell people about Lenumix')));
  wrap.appendChild(
    el(
      'p',
      0,
      tr(
        'Se ti è utile, condividilo con chi potrebbe averne bisogno. Cliccando su un social lasci questo sito: nulla viene caricato finché non tocchi un pulsante.',
        'If you find it useful, share it with people who might need it. Clicking a social network takes you off this site: nothing is loaded until you tap a button.'
      )
    )
  );
  const prev = el('div', 'prev');
  prev.appendChild(el('strong', 0, SITO.titolo));
  prev.appendChild(document.createTextNode(' - ' + SITO.testo));
  prev.appendChild(el('small', 0, SITO.url));
  wrap.appendChild(prev);
  const btns = el('div', 'btns');
  const st = el('p', 'st');
  st.setAttribute('role', 'status');
  st.setAttribute('aria-live', 'polite');

  if (navigator.share) {
    const nb = el('button', 'pri', tr('Condividi', 'Share'));
    nb.type = 'button';
    nb.onclick = () => {
      navigator.share({ title: SITO.titolo, text: SITO.testo, url: tag(SITO.url, 'condividi') }).catch(x => {
        if (x && x.name === 'AbortError') return;
        st.textContent = tr(
          'Condivisione non riuscita su questo dispositivo: usa Copia o uno dei social.',
          'Sharing did not work on this device: use Copy or one of the social networks.'
        );
      });
    };
    btns.appendChild(nb);
  }

  const cb = el('button', 0, tr('Copia testo e link', 'Copy text and link'));
  cb.type = 'button';
  cb.onclick = () => {
    const t = `${SITO.titolo}: ${SITO.testo}\n${tag(SITO.url, 'copia')}`;
    const ok = () => (st.textContent = tr('Copiato negli appunti.', 'Copied to the clipboard.'));
    const fallito = () =>
      (st.textContent = tr(
        'Copia non riuscita: seleziona e copia il testo a mano.',
        'Copy failed: select and copy the text by hand.'
      ));
    // vecchi browser senza navigator.clipboard
    const copiaAMano = () => {
      const ta = document.createElement('textarea');
      ta.value = t;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy') ? ok() : fallito();
      } catch (x) {
        fallito();
      }
      ta.remove();
    };
    if (navigator.clipboard && navigator.clipboard.writeText)
      navigator.clipboard.writeText(t).then(ok, copiaAMano);
    else copiaAMano();
  };
  btns.appendChild(cb);

  for (const [nome, href] of buildLinks(SITO)) {
    const a = el('a', 0, nome);
    a.href = href;
    if (!href.startsWith('mailto:')) {
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
    }
    btns.appendChild(a);
  }
  wrap.appendChild(btns);
  wrap.appendChild(st);
  box.appendChild(wrap);
})();
