/* Lenumix - pulsante Aa: tema e dimensione del testo - (c) 2026 Mameli Traversi - SPDX-License-Identifier: AGPL-3.0-only */
// salvato in localStorage solo se diverso da auto/100%
(() => {
  const KEY = 'lenumix-aspetto';
  const SIZES = [100, 115, 130, 150];
  const EN = document.documentElement.lang == 'en';
  const T = EN
    ? {
        temi: ['Automatic', 'Light', 'Dark', 'High contrast'],
        btn: 'Aa, appearance: theme and text size',
        tit: 'Appearance: theme and text size',
        h: 'Appearance',
        tema: 'Theme',
        dim: 'Text size',
        meno: 'A− smaller text',
        piu: 'A+ larger text',
        norm: 'Normal',
        nota: 'Your choice is kept only in this browser.',
        acc: ['accessibility.html', 'Accessibility']
      }
    : {
        temi: ['Automatico', 'Chiaro', 'Scuro', 'Alto contrasto'],
        btn: 'Aa, aspetto: tema e dimensione del testo',
        tit: 'Aspetto: tema e dimensione del testo',
        h: 'Aspetto',
        tema: 'Tema',
        dim: 'Dimensione del testo',
        meno: 'A− testo più piccolo',
        piu: 'A+ testo più grande',
        norm: 'Normale',
        nota: 'La scelta resta solo in questo browser.',
        acc: ['accessibilita.html', 'Accessibilità']
      };
  const TEMI = ['auto', 'light', 'dark', 'hc'].map((v, i) => [v, T.temi[i]]);
  const root = document.documentElement;
  const st = { t: 'auto', s: 100 };
  try {
    const v = JSON.parse(localStorage.getItem(KEY) || '{}');
    if (v && /^(auto|light|dark|hc)$/.test(v.t)) st.t = v.t;
    if (v && SIZES.includes(v.s)) st.s = v.s;
  } catch (e) {}
  const hcMq = window.matchMedia ? matchMedia('(prefers-contrast: more)') : null;

  function apply() {
    const t = st.t == 'auto' ? (hcMq && hcMq.matches ? 'hc' : '') : st.t;
    if (t) root.setAttribute('data-theme', t);
    else root.removeAttribute('data-theme');
    root.style.fontSize = st.s == 100 ? '' : st.s + '%';
  }
  function save() {
    try {
      if (st.t == 'auto' && st.s == 100) localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, JSON.stringify(st));
    } catch (e) {}
    apply();
  }
  apply();
  if (hcMq && hcMq.addEventListener) hcMq.addEventListener('change', apply);

  function ui() {
    // accanto al selettore lingua, se c'è
    const bar =
      document.querySelector('.strumenti') ||
      document.querySelector('.sitenav') ||
      document.querySelector('header');
    if (!bar || document.getElementById('asp-btn')) return;

    const w = document.createElement('div');
    w.className = 'asp';
    const radios = TEMI.map(
      ([val, nome]) =>
        `<label><input type="radio" name="asp-t" value="${val}"${st.t == val ? ' checked' : ''}> ${nome}</label>`
    ).join('');
    w.innerHTML = [
      `<button type="button" class="asp-btn" id="asp-btn" aria-expanded="false" aria-controls="asp-panel" aria-label="${T.btn}" title="${T.tit}">Aa</button>`,
      '<div class="asp-panel" id="asp-panel" role="dialog" aria-labelledby="asp-h" hidden>',
      `<h2 id="asp-h">${T.h}</h2>`,
      `<fieldset><legend>${T.tema}</legend>${radios}</fieldset>`,
      `<fieldset><legend>${T.dim}</legend><div class="asp-row">`,
      `<button type="button" id="asp-meno" aria-label="${T.meno}">A−</button>`,
      '<output id="asp-val" aria-live="polite"></output>',
      `<button type="button" id="asp-piu" aria-label="${T.piu}">A+</button>`,
      `<button type="button" id="asp-norm">${T.norm}</button></div></fieldset>`,
      `<p>${T.nota} <a href="${T.acc[0]}">${T.acc[1]}</a></p></div>`
    ].join('');
    bar.appendChild(w);
    const q = sel => w.querySelector(sel);
    const btn = q('#asp-btn'),
      pan = q('#asp-panel'),
      val = q('#asp-val'),
      meno = q('#asp-meno'),
      piu = q('#asp-piu'),
      norm = q('#asp-norm');

    const showSize = () => {
      const i = SIZES.indexOf(st.s);
      val.textContent = st.s + '%';
      meno.disabled = i <= 0;
      piu.disabled = i >= SIZES.length - 1;
      norm.disabled = st.s == 100;
      fitNav();
    };
    const setSize = s => {
      st.s = s;
      save();
      showSize();
    };
    const open = o => {
      pan.hidden = !o;
      btn.setAttribute('aria-expanded', o ? 'true' : 'false');
      if (o) pan.querySelector('input:checked')?.focus();
    };
    showSize();

    btn.addEventListener('click', () => open(pan.hidden));
    pan.addEventListener('change', e => {
      if (e.target.name == 'asp-t') {
        st.t = e.target.value;
        save();
      }
    });
    meno.addEventListener('click', () => {
      const i = SIZES.indexOf(st.s);
      if (i > 0) setSize(SIZES[i - 1]);
    });
    piu.addEventListener('click', () => {
      const i = SIZES.indexOf(st.s);
      if (i < SIZES.length - 1) setSize(SIZES[i + 1]);
    });
    norm.addEventListener('click', () => {
      setSize(100);
      piu.focus();
    });
    document.addEventListener('keydown', e => {
      if (e.key == 'Escape' && !pan.hidden) {
        open(false);
        btn.focus();
      }
    });
    const chiudiFuori = e => {
      if (!pan.hidden && !w.contains(e.target)) open(false);
    };
    document.addEventListener('click', chiudiFuori);
    document.addEventListener('focusin', chiudiFuori);
  }

  // col testo grande il menu del telefono va a capo invece di sparire
  function fitNav() {
    const n = document.querySelector('.sitenav .links') || document.querySelector('header nav');
    if (!n) return;
    n.classList.remove('a-capo');
    if (n.scrollWidth > n.clientWidth + 1) n.classList.add('a-capo');
  }

  const start = () => {
    ui();
    fitNav();
  };
  if (document.readyState == 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
  window.addEventListener('resize', fitNav);
})();
