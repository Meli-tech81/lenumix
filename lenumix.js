/* Lenumix 4.16 - cifratura e interfaccia della pagina principale - (c) 2026 Mameli Traversi - SPDX-License-Identifier: AGPL-3.0-only */
// pagine inglesi: <html lang="en">; tr(it, en) sceglie il testo
const EN = document.documentElement.lang == 'en',
  tr = (it, en) => (EN ? en : it);
const $ = id => document.getElementById(id),
  te = new TextEncoder(),
  td = new TextDecoder();
const ITER = 600000,
  MAXB = 150 * 1024 * 1024,
  S = { out: null, name: '', file: null, dfile: null, res: null };
const msg = (t, bad) => {
  $('msg').textContent = t;
  $('msg').className = bad ? 'bad' : '';
};
const b64 = u => {
  let s = '';
  for (let i = 0; i < u.length; i += 32768) s += String.fromCharCode.apply(null, u.subarray(i, i + 32768));
  return btoa(s);
};
const unb64 = s => Uint8Array.from(atob(s.replace(/\s+/g, '')), c => c.charCodeAt(0));
// librerie in lib/, caricate solo quando servono (QR, elenco di parole)
const loadJs = (() => {
  const base = document.currentScript.src,
    loaded = {};
  return f =>
    loaded[f] ||
    (loaded[f] = new Promise((ok, ko) => {
      const el = document.createElement('script');
      el.src = new URL('lib/' + f, base);
      el.onload = ok;
      el.onerror = () => {
        delete loaded[f];
        ko(new Error(tr('file mancante ', 'missing file ') + f));
      };
      document.head.appendChild(el);
    }));
})();
const hex = n =>
  Array.from(crypto.getRandomValues(new Uint8Array(n)), b => b.toString(16).padStart(2, '0')).join('');
// nome del .crp che non dice niente del contenuto: il nome vero resta dentro, cifrato
const anonName = () => 'lenumix-' + hex(3);
const isCrp = u => u.length > 4 && u[0] == 67 && u[1] == 82 && u[2] == 80 && u[3] == 52;

// link: il cifrato va dopo il #, che il browser non manda al server
const SITE = 'https://www.lenumix.com/',
  LINKMAX = 4000,
  TXTLINKMAX = 32000;
const appUrl = () =>
  location.protocol != 'https:' || /(^|\.)lenumix\.com$/.test(location.hostname)
    ? SITE + (EN ? 'en/' : '')
    : location.origin + location.pathname.replace(/index\.html$/, '');
const b64url = u => b64(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const CRPTXT = tr(
  'File cifrato con Lenumix. Aprilo su lenumix.com con la password che ti ho dato.',
  'File encrypted with Lenumix. Open it at lenumix.com/en with the password I gave you.'
);
// riga di istruzioni + link, oppure + base64 se il link viene troppo lungo
function packMsg(u, isFile, max) {
  const l = appUrl() + '#' + b64url(u);
  if (l.length <= max)
    return (
      (isFile
        ? tr(
            '🔒 File cifrato con Lenumix. Per aprirlo apri il link e inserisci la password che ti ho dato:',
            '🔒 File encrypted with Lenumix. To open it, open the link and enter the password I gave you:'
          )
        : tr(
            '🔒 Messaggio cifrato con Lenumix. Per leggerlo apri il link e inserisci la password che ti ho dato:',
            '🔒 Message encrypted with Lenumix. To read it, open the link and enter the password I gave you:'
          )) +
      '\n' +
      l
    );
  return (
    (isFile
      ? tr(
          `🔒 File cifrato con Lenumix. Per aprirlo vai su ${appUrl()}, scheda Decifra: scegli questo file .txt e inserisci la password che ti ho dato.`,
          `🔒 File encrypted with Lenumix. To open it, go to ${appUrl()}, Decrypt tab: choose this .txt file and enter the password I gave you.`
        )
      : tr(
          `🔒 Messaggio cifrato con Lenumix. Per leggerlo vai su ${appUrl()}, scheda Decifra: incolla tutto questo messaggio e inserisci la password che ti ho dato.`,
          `🔒 Message encrypted with Lenumix. To read it, go to ${appUrl()}, Decrypt tab: paste this whole message and enter the password I gave you.`
        )) +
    '\n\n' +
    b64(u)
  );
}
// accetta base64 puro (fino alla 4.8), messaggio intero o link.
// "Q1JQN" è "CRP4" in base64: da lì parte il contenuto
function extract(s) {
  s = String(s);
  const i = s.indexOf('Q1JQN');
  if (i < 0) return unb64(s);
  let t = s.slice(i);
  if (s[i - 1] == '#')
    t = t.match(/^[A-Za-z0-9+\/=_\-%]+/)[0]; // link
  else t = t.match(/^[A-Za-z0-9+\/=_\-\s]+/)[0]; // base64, anche su più righe
  if (t.includes('%'))
    try {
      t = decodeURIComponent(t);
    } catch (e) {}
  t = t.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  return unb64(t + '='.repeat((4 - (t.length % 4)) % 4));
}

// .crp: "CRP4"(4) versione(1) iterazioni(4) salt(16) iv(12) | cifrato+tag
// intestazione autenticata come AAD; in chiaro: lungMeta(4) + meta JSON + dati
async function deriveKey(pw, salt, iter) {
  const m = await crypto.subtle.importKey('raw', te.encode(pw.normalize('NFC')), 'PBKDF2', false, [
    'deriveKey'
  ]);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
    m,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function encryptCrp(data, meta, pw) {
  const mj = te.encode(JSON.stringify(meta)),
    pl = new Uint8Array(4 + mj.length + data.length);
  new DataView(pl.buffer).setUint32(0, mj.length);
  pl.set(mj, 4);
  pl.set(data, 4 + mj.length);
  const h = new Uint8Array(37);
  h.set([67, 82, 80, 52, 1]);
  new DataView(h.buffer).setUint32(5, ITER);
  crypto.getRandomValues(h.subarray(9));
  const k = await deriveKey(pw, h.slice(9, 25), ITER);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: h.slice(25, 37), additionalData: h }, k, pl)
  );
  const out = new Uint8Array(37 + ct.length);
  out.set(h);
  out.set(ct, 37);
  return out;
}
async function decryptCrp(u, pw) {
  if (!isCrp(u) || u.length < 53)
    throw new Error(
      tr(
        'Formato non riconosciuto: non è un contenuto Lenumix v4.',
        'Unknown format: this is not Lenumix v4 content.'
      )
    );
  const it = new DataView(u.buffer, u.byteOffset).getUint32(5);
  if (it < 100000 || it > 5000000)
    throw new Error(tr('Parametri non validi nel file.', 'Invalid parameters in the file.'));
  const h = u.slice(0, 37),
    k = await deriveKey(pw, h.slice(9, 25), it);
  let pl;
  try {
    pl = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: h.slice(25, 37), additionalData: h },
        k,
        u.subarray(37)
      )
    );
  } catch (e) {
    throw new Error(
      tr(
        'Password errata, oppure il messaggio non è arrivato completo. Controlla la password (maiuscole e spazi contano) e riprova; se ancora non va, chiedi di rimandarti il messaggio.',
        'Wrong password, or the message did not arrive complete. Check the password (capitals and spaces matter) and try again; if it still fails, ask for the message to be sent again.'
      )
    );
  }
  const ml = new DataView(pl.buffer).getUint32(0);
  return { meta: JSON.parse(td.decode(pl.subarray(4, 4 + ml))), data: pl.subarray(4 + ml) };
}
function save(bytes, name, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([bytes], { type: type || 'application/octet-stream' }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
async function copy(ta, ok) {
  try {
    await navigator.clipboard.writeText(ta.value);
    msg(ok);
  } catch (e) {
    ta.select();
    msg(
      tr(
        'Copia non disponibile: il testo è selezionato, copialo a mano.',
        'Copy not available: the text is selected, copy it by hand.'
      ),
      true
    );
  }
}
// condivisione (disattivata se il browser non la supporta)
function canShare(isFile) {
  if (!navigator.share) return false;
  if (!isFile) return true;
  try {
    return !!(
      navigator.canShare &&
      navigator.canShare({
        files: [new File([new Uint8Array(1)], 'x.crp', { type: 'application/octet-stream' })]
      })
    );
  } catch (e) {
    return false;
  }
}
function setShareState() {
  const ok = canShare(!!S.isFile),
    b = $('eshare');
  b.setAttribute('aria-disabled', ok ? 'false' : 'true');
  b.title = ok ? '' : tr('Non supportato da questo browser', 'Not supported by this browser');
}
function info(text, detail, txt) {
  $('dtxt').hidden = !txt;
  $('dlgp').textContent = text;
  $('dlgd').textContent = detail ? tr('Dettaglio tecnico: ', 'Technical detail: ') + detail : '';
  $('dlgd').hidden = !detail;
  const d = $('dlg');
  if (d.showModal) d.showModal();
  else alert(text);
}
$('dok').onclick = () => $('dlg').close();
const canTxt = () => {
  try {
    return !!(
      navigator.canShare && navigator.canShare({ files: [new File(['x'], 'x.txt', { type: 'text/plain' })] })
    );
  } catch (e) {
    return false;
  }
};
const errTxt = e => (e && e.name ? e.name + (e.message ? ' - ' + e.message : '') : '');
const FILEMSG = t =>
  tr(
    'La condivisione del file .crp non è disponibile o non è riuscita su questo dispositivo. ',
    'Sharing the .crp file is not available or did not work on this device. '
  ) +
  (t
    ? tr(
        'Puoi provare «Condividi come file .txt» (lo stesso contenuto in forma di testo, che molte app accettano), oppure usare «Salva .crp» e allegare il file dall’app che preferisci.',
        'You can try “Share as .txt file” (the same content as text, which many apps accept), or use “Save .crp” and attach the file from the app you prefer.'
      )
    : tr(
        'Usa «Salva .crp» e allega il file dall’app che preferisci.',
        'Use “Save .crp” and attach the file from the app you prefer.'
      ));
$('dtxt').onclick = async () => {
  $('dlg').close();
  try {
    const f = new File([packMsg(S.out, true, TXTLINKMAX) + '\n'], S.name + '.txt', { type: 'text/plain' });
    if (!(navigator.canShare && navigator.canShare({ files: [f] }))) throw 0;
    await shareFile(f);
  } catch (e) {
    if (e && e.name == 'AbortError') return;
    info(
      tr(
        'Neanche la condivisione come file di testo è riuscita. Usa «Salva .crp» e allega il file dall’app che preferisci.',
        'Sharing as a text file did not work either. Use “Save .crp” and attach the file from the app you prefer.'
      ),
      errTxt(e)
    );
  }
};
// file + testo, se l'app lo accetta
function shareFile(f) {
  const d = { files: [f], text: CRPTXT };
  try {
    if (navigator.canShare && navigator.canShare(d)) return navigator.share(d);
  } catch (e) {}
  return navigator.share({ files: [f] });
}
function busy(btn, on, label) {
  btn.disabled = on;
  btn.textContent = on ? tr('Derivo la chiave…', 'Deriving the key…') : label;
}

// schede
const tabs = { enc: 'p-enc', dec: 'p-dec' };
for (const t in tabs)
  $('t-' + t).onclick = () => {
    for (const x in tabs) {
      $('t-' + x).setAttribute('aria-selected', x == t);
      $('t-' + x).tabIndex = x == t ? 0 : -1;
      $(tabs[x]).hidden = x != t;
    }
    if (t == 'enc') document.body.classList.remove('ricevuto');
    hidePws();
    msg('');
  };
// frecce sinistra/destra tra le schede
$('t-enc').parentNode.addEventListener('keydown', e => {
  const k = e.key,
    ids = ['t-enc', 't-dec'];
  let i = ids.indexOf(document.activeElement.id);
  if (i < 0) return;
  if (k == 'ArrowRight' || k == 'ArrowDown') i = (i + 1) % 2;
  else if (k == 'ArrowLeft' || k == 'ArrowUp') i = (i + 1) % 2;
  else if (k == 'Home') i = 0;
  else if (k == 'End') i = 1;
  else return;
  e.preventDefault();
  $(ids[i]).click();
  $(ids[i]).focus();
});
// testo già cifrato incollato in Cifra
const looksEnc = v => {
  if (!v.includes('Q1JQN')) return false;
  try {
    return isCrp(extract(v));
  } catch (e) {
    return false;
  }
};
$('etext').addEventListener('input', () => {
  $('ealready').hidden = !looksEnc($('etext').value);
  S.warned = false;
});
$('etodec').onclick = () => {
  const v = $('etext').value;
  $('etext').value = '';
  $('ealready').hidden = true;
  $('t-dec').click();
  if (S.dfile) $('dclear').click();
  $('dtext').value = v;
  $('dout').hidden = true;
  msg(
    tr(
      'Messaggio spostato in Decifra: inserisci la password e premi Decifra.',
      'Message moved to Decrypt: enter the password and press Decrypt.'
    )
  );
  $('dpw').focus();
};
// password: nascosta di base, visibile solo quando serve (Mostra, Genera)
function showPw(p, on) {
  $(p + 'pw').type = on ? 'text' : 'password';
  $(p + 'show').textContent = on ? tr('Nascondi', 'Hide') : tr('Mostra', 'Show');
}
const hidePws = () => ['e', 'd'].forEach(p => showPw(p, false));
for (const p of ['e', 'd']) $(p + 'show').onclick = () => showPw(p, $(p + 'pw').type == 'password');
// uscendo dall'app o cambiando scheda del browser, chi riprende il telefono non la vede
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hidePws();
});
$('epw').oninput = () => {
  const n = $('epw').value.length;
  $('estr').textContent =
    n < 12
      ? tr(
          `Password corta (${n}/12): servono almeno 12 caratteri. Meglio una frase lunga e non riutilizzata.`,
          `Password too short (${n}/12): at least 12 characters are needed. Better a long phrase you don’t use elsewhere.`
        )
      : tr(
          'Minimo raggiunto. Meglio ancora una frase lunga e non riutilizzata. Senza password il contenuto non si recupera.',
          'Minimum reached. Even better, a long phrase you don’t use elsewhere. Without the password the content cannot be recovered.'
        );
};

// cifra
$('epick').onclick = () => $('efile').click();
function setEncFile(f) {
  if (f.size > MAXB) {
    msg(
      tr(
        'File troppo grande per il browser (max 150 MB). Per file più grandi serve la versione desktop.',
        'File too large for the browser (max 150 MB). Larger files need the desktop version.'
      ),
      true
    );
    return false;
  }
  S.file = f;
  $('ename').textContent = `${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
  $('echip').hidden = false;
  $('etext').disabled = true;
  return true;
}
$('efile').onchange = e => {
  const f = e.target.files[0];
  if (f) setEncFile(f);
};
$('eclear').onclick = () => {
  S.file = null;
  $('efile').value = '';
  $('echip').hidden = true;
  $('etext').disabled = false;
};
// cifra; true se è andata. btn/label: il pulsante premuto
async function encrypt(btn, label) {
  const pw = $('epw').value;
  if (!pw) {
    msg(tr('Inserisci una password.', 'Enter a password.'), true);
    return false;
  }
  if (pw.length < 12) {
    msg(
      tr(
        'La password deve avere almeno 12 caratteri. Meglio una frase lunga e non riutilizzata.',
        'The password must be at least 12 characters long. Better a long phrase you don’t use elsewhere.'
      ),
      true
    );
    return false;
  }
  if (!S.file && !S.warned && looksEnc($('etext').value)) {
    S.warned = true;
    $('ealready').hidden = false;
    msg(
      tr(
        'Questo testo sembra già cifrato: per leggerlo premi «Passa a Decifra». Se vuoi davvero cifrarlo di nuovo, premi ancora Cifra.',
        'This text looks already encrypted: to read it press “Go to Decrypt”. If you really want to encrypt it again, press Encrypt once more.'
      ),
      true
    );
    return false;
  }
  let data, meta;
  try {
    if (S.file) {
      data = new Uint8Array(await S.file.arrayBuffer());
      meta = { t: 'f', n: S.file.name, m: S.file.type };
    } else {
      const t = $('etext').value;
      if (!t) {
        msg(tr('Scrivi un testo o scegli un file.', 'Write some text or choose a file.'), true);
        return false;
      }
      data = te.encode(t);
      meta = { t: 't' };
    }
    busy(btn, true, label);
    await new Promise(r => setTimeout(r, 30));
    S.out = await encryptCrp(data, meta, pw);
    S.name = anonName();
    S.isFile = !!S.file;
    setShareState();
    $('eout').hidden = false;
    $('etxtout').hidden = !!S.file;
    $('eres').value = S.file ? '' : packMsg(S.out, false, LINKMAX);
    $('ehint').textContent = S.file
      ? tr(
          'Il file cifrato è pronto: «Salva .crp» per conservarlo, «Condividi» per mandarlo. Si apre solo con Lenumix e la password; il file originale non è stato toccato.',
          'The encrypted file is ready: “Save .crp” to keep it, “Share” to send it. It opens only with Lenumix and the password; the original file has not been touched.'
        )
      : $('eres').value.indexOf('#Q1JQN') > 0
        ? tr(
            'Questo è il messaggio cifrato da mandare: «Copia» o «Condividi» per inviarlo, «Salva .crp» per tenerlo in un file. Il link contiene il messaggio già cifrato: non viene caricato sui server di Lenumix e si legge solo con la password, che qui non c’è.',
            'This is the encrypted message to send: “Copy” or “Share” to send it, “Save .crp” to keep it in a file. The link contains the message already encrypted: it is not uploaded to Lenumix servers and can only be read with the password, which is not in it.'
          )
        : tr(
            'Questo è il messaggio cifrato da mandare: «Copia» o «Condividi» per inviarlo, «Salva .crp» per tenerlo in un file. È troppo lungo per un link: chi lo riceve dovrà incollarlo tutto nella scheda Decifra. Per testi lunghi conviene «Salva .crp».',
            'This is the encrypted message to send: “Copy” or “Share” to send it, “Save .crp” to keep it in a file. It is too long for a link: whoever receives it will have to paste all of it into the Decrypt tab. For long texts “Save .crp” is better.'
          );
    msg(
      S.file
        ? tr('File cifrato. Salvalo come .crp.', 'File encrypted. Save it as .crp.')
        : tr('Testo cifrato. Copialo o condividilo.', 'Text encrypted. Copy or share it.')
    );
    showPw('e', false);
    return true;
  } catch (e) {
    msg(tr('Errore durante la cifratura: ', 'Error while encrypting: ') + e.message, true);
    return false;
  } finally {
    busy(btn, false, label);
  }
}
$('ego').onclick = () => encrypt($('ego'), tr('Cifra', 'Encrypt'));
// Cifra e invia: cifra e apre subito il menu di condivisione
$('esend').onclick = async () => {
  if (await encrypt($('esend'), tr('Cifra e invia', 'Encrypt and send'))) send(true);
};
$('ecopy').onclick = () =>
  S.isFile
    ? msg(
        tr('I file si salvano o si condividono, non si copiano.', 'Files are saved or shared, not copied.'),
        true
      )
    : copy($('eres'), tr('Testo cifrato copiato.', 'Encrypted text copied.'));
$('esave').onclick = () => {
  if (S.out) {
    save(S.out, S.name + '.crp');
    msg(tr('Salvato ', 'Saved ') + S.name + '.crp');
  }
};
// auto: chiamato da Cifra e invia. Se il browser vuole un altro tocco (la cifratura ha
// richiesto troppo tempo), il messaggio è pronto e basta premere Condividi
async function send(auto) {
  if (!S.out) return;
  if (!canShare(S.isFile)) {
    info(
      S.isFile
        ? FILEMSG(canTxt())
        : tr(
            'Questo browser non supporta la condivisione diretta del testo. Usa «Copia» e incollalo nell’app che preferisci.',
            'This browser does not support sharing text directly. Use “Copy” and paste it into the app you prefer.'
          ),
      null,
      S.isFile && canTxt()
    );
    return;
  }
  try {
    if (S.isFile) await shareFile(new File([S.out], S.name + '.crp', { type: 'application/octet-stream' }));
    else await navigator.share({ text: $('eres').value });
    if (auto)
      msg(
        tr(
          'Inviato. Ora manda la password a parte, non nella stessa chat.',
          'Sent. Now send the password separately, not in the same chat.'
        )
      );
  } catch (e) {
    if (e && e.name == 'AbortError') return;
    if (auto && e && e.name == 'NotAllowedError' && !S.isFile) {
      msg(
        tr('Messaggio pronto: premi «Condividi» per inviarlo.', 'Message ready: press “Share” to send it.')
      );
      $('eshare').focus();
      return;
    }
    info(
      S.isFile
        ? FILEMSG(canTxt())
        : tr(
            'La condivisione non è andata a buon fine su questo dispositivo. Usa «Copia» e incollalo nell’app che preferisci.',
            'Sharing did not work on this device. Use “Copy” and paste it into the app you prefer.'
          ),
      errTxt(e),
      S.isFile && canTxt()
    );
  }
}
$('eshare').onclick = () => send(false);
// con la condivisione il pulsante principale è Cifra e invia, Cifra resta accanto
if (navigator.share) {
  $('esend').hidden = false;
  $('ego').classList.remove('pri');
}

// password generata: 6 parole a caso da un elenco di 2048 (66 bit), sul dispositivo
async function genPw() {
  await loadJs(tr('parole-it.js', 'parole-en.js'));
  const w = self.LENUMIX_PAROLE;
  if (!w || w.length != 2048) throw new Error(tr('elenco di parole non valido', 'invalid word list'));
  return Array.from(crypto.getRandomValues(new Uint16Array(6)), x => w[x & 2047]).join(' ');
}
$('egen').onclick = async () => {
  try {
    $('epw').value = await genPw();
  } catch (e) {
    msg(tr('Impossibile generare la password: ', 'Could not generate the password: ') + e.message, true);
    return;
  }
  showPw('e', true);
  $('estr').textContent = tr(
    'Password generata qui, sul tuo dispositivo: 6 parole a caso. Annotala o tienila sotto mano, perché va mandata a parte a chi riceve.',
    'Password generated here, on your device: 6 random words. Write it down or keep it at hand, because it has to be sent separately to the recipient.'
  );
  msg('');
};

// password come QR, da far inquadrare di persona
async function showQr(text) {
  await loadJs('qrcode.js');
  qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
  const q = qrcode(0, 'M');
  q.addData(text, 'Byte');
  q.make();
  const n = q.getModuleCount(),
    m = 4,
    sc = Math.max(4, Math.floor(264 / (n + 2 * m))),
    cv = $('qrcv'),
    cx = cv.getContext('2d');
  cv.width = cv.height = (n + 2 * m) * sc;
  cx.fillStyle = '#fff';
  cx.fillRect(0, 0, cv.width, cv.height);
  cx.fillStyle = '#000';
  for (let r = 0; r < n; r++)
    for (let c = 0; c < n; c++) if (q.isDark(r, c)) cx.fillRect((c + m) * sc, (r + m) * sc, sc, sc);
  $('qrdlg').showModal();
}
$('eqr').onclick = async () => {
  const pw = $('epw').value;
  if (!pw) {
    msg(tr('Prima scegli una password.', 'Choose a password first.'), true);
    return;
  }
  try {
    await showQr(pw);
  } catch (e) {
    msg(tr('Impossibile mostrare il QR: ', 'Could not show the QR code: ') + e.message, true);
  }
};
$('qrok').onclick = () => $('qrdlg').close();
// chiudendo, il QR si cancella
$('qrdlg').addEventListener('close', () => {
  const cv = $('qrcv');
  cv.getContext('2d').clearRect(0, 0, cv.width, cv.height);
});

// inquadra il QR della password con la fotocamera
let stopScan = null;
async function scanQr() {
  let stream,
    det = null;
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment' },
      audio: false
    });
  } catch (e) {
    msg(
      tr(
        'Fotocamera non disponibile o permesso negato. Puoi sempre scrivere la password a mano.',
        'Camera not available or permission denied. You can always type the password by hand.'
      ),
      true
    );
    return;
  }
  try {
    if ('BarcodeDetector' in window && (await BarcodeDetector.getSupportedFormats()).includes('qr_code'))
      det = new BarcodeDetector({ formats: ['qr_code'] });
  } catch (e) {}
  const v = $('scanv'),
    d = $('scandlg');
  let on = true;
  stopScan = () => {
    on = false;
    stream.getTracks().forEach(t => t.stop());
    v.srcObject = null;
    if (d.open) d.close();
  };
  try {
    if (!det) await loadJs('jsQR.js');
  } catch (e) {
    stopScan();
    msg(tr('Lettore QR non disponibile: ', 'QR reader not available: ') + e.message, true);
    return;
  }
  v.srcObject = stream;
  d.showModal();
  v.play().catch(() => {});
  const cv = document.createElement('canvas'),
    cx = cv.getContext('2d', { willReadFrequently: true });
  const found = t => {
    stopScan();
    showPw('d', false);
    $('dpw').value = t;
    msg(
      tr('Password letta dal QR. Ora premi Decifra.', 'Password read from the QR code. Now press Decrypt.')
    );
    $('dgo').focus();
  };
  const tick = async () => {
    if (!on) return;
    if (v.readyState >= 2 && v.videoWidth) {
      try {
        if (det) {
          const r = await det.detect(v);
          if (r.length && r[0].rawValue) return found(r[0].rawValue);
        } else {
          const w = Math.min(640, v.videoWidth),
            h = Math.round((v.videoHeight * w) / v.videoWidth);
          cv.width = w;
          cv.height = h;
          cx.drawImage(v, 0, 0, w, h);
          const r = jsQR(cx.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: 'attemptBoth' });
          if (r && r.data) return found(r.data);
        }
      } catch (e) {}
    }
    setTimeout(tick, 150);
  };
  tick();
}
if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
  $('dscan').hidden = false;
  $('dscan').onclick = scanQr;
}
$('scanno').onclick = () => stopScan && stopScan();
$('scandlg').addEventListener('close', () => stopScan && stopScan());

// decifra
$('dpick').onclick = () => $('dfile').click();
function openDec(f) {
  if (f.size > MAXB + 1024) {
    msg(
      tr('File troppo grande per il browser (max 150 MB).', 'File too large for the browser (max 150 MB).'),
      true
    );
    $('dfile').value = '';
    return false;
  }
  S.dfile = f;
  $('dname').textContent = f.name;
  $('dchip').hidden = false;
  $('dtext').disabled = true;
  $('dout').hidden = true;
  return true;
}
$('dfile').onchange = e => {
  const f = e.target.files[0];
  if (f) openDec(f);
};
$('dclear').onclick = () => {
  S.dfile = null;
  $('dfile').value = '';
  $('dchip').hidden = true;
  $('dtext').disabled = false;
};
$('dgo').onclick = async () => {
  const pw = $('dpw').value;
  if (!pw) {
    msg(tr('Inserisci la password.', 'Enter the password.'), true);
    return;
  }
  try {
    let u;
    if (S.dfile) {
      u = new Uint8Array(await S.dfile.arrayBuffer());
      if (!isCrp(u)) u = extract(td.decode(u));
    } else {
      if (!$('dtext').value.trim()) {
        msg(
          tr('Incolla il testo cifrato o scegli un file.', 'Paste the encrypted text or choose a file.'),
          true
        );
        return;
      }
      try {
        u = extract($('dtext').value);
      } catch (e) {
        throw new Error(
          tr(
            'Il testo incollato non è valido (copiato per intero?).',
            'The pasted text is not valid (was it copied in full?).'
          )
        );
      }
    }
    busy($('dgo'), true, tr('Decifra', 'Decrypt'));
    await new Promise(r => setTimeout(r, 30));
    const r = await decryptCrp(u, pw);
    S.res = r;
    $('dout').hidden = false;
    if (r.meta.t == 't') {
      $('dtxtout').hidden = false;
      $('dfileout').hidden = true;
      $('dres').value = td.decode(r.data);
    } else {
      $('dtxtout').hidden = true;
      $('dfileout').hidden = false;
      $('dfname').textContent = `${r.meta.n} (${(r.data.length / 1024).toFixed(1)} KB)`;
    }
    msg(tr('Decifrato correttamente.', 'Decrypted successfully.'));
    showPw('d', false);
  } catch (e) {
    $('dout').hidden = true;
    msg(e.message, true);
  } finally {
    busy($('dgo'), false, tr('Decifra', 'Decrypt'));
  }
};
$('dcopy').onclick = () => copy($('dres'), tr('Testo decifrato copiato.', 'Decrypted text copied.'));
$('dsave').onclick = () => {
  if (S.res) {
    save(S.res.data, S.res.meta.n || tr('file_decifrato', 'decrypted_file'), S.res.meta.m);
    msg(tr('File salvato.', 'File saved.'));
  }
};

// aperto da un link #...: si va subito in Decifra
function fromHash() {
  if (!/^#Q1JQN/.test(location.hash)) return;
  let u;
  try {
    u = extract(location.hash);
  } catch (e) {
    u = null;
  }
  history.replaceState(null, '', location.pathname + location.search); // via il cifrato dalla barra degli indirizzi
  $('t-dec').click();
  if (S.dfile) $('dclear').click();
  $('dout').hidden = true;
  if (!u || !isCrp(u)) {
    document.body.classList.remove('ricevuto');
    msg(
      tr(
        'Il link sembra incompleto: chiedi a chi te l’ha mandato di rinviarlo, oppure di mandarti il file.',
        'The link looks incomplete: ask whoever sent it to send it again, or to send you the file.'
      ),
      true
    );
    return;
  }
  $('dtext').value = b64(u);
  $('dpw').value = '';
  document.body.classList.add('ricevuto');
  msg('');
  window.scrollTo(0, 0);
  $('dpw').focus({ preventScroll: true });
}
fromHash();
window.addEventListener('hashchange', fromHash);
// app installata (Chrome/Edge desktop): apertura dei .crp
if ('launchQueue' in window)
  launchQueue.setConsumer(async p => {
    if (!p.files || !p.files.length) return;
    try {
      const f = await p.files[0].getFile();
      $('t-dec').click();
      if (openDec(f)) {
        msg(
          tr(
            `File ${f.name} aperto. Inserisci la password e premi Decifra.`,
            `File ${f.name} opened. Enter the password and press Decrypt.`
          )
        );
        $('dpw').focus();
      }
    } catch (e) {
      msg(tr('Impossibile aprire il file: ', 'Could not open the file: ') + e.message, true);
    }
  });

// arrivato dal menu Condividi di Android (share_target): sw.js ha messo file o testo in una cache
async function fromShare() {
  if (!/[?&]condiviso\b/.test(location.search)) return;
  history.replaceState(null, '', location.pathname + location.hash);
  const files = [];
  let testo = '';
  try {
    const c = await caches.open('lenumix-condivisi');
    const keys = (await c.keys()).sort((a, b) => (a.url < b.url ? -1 : 1));
    for (const k of keys) {
      const r = await c.match(k);
      if (/\/condiviso\/testo$/.test(k.url)) testo = await r.text();
      else {
        const b = await r.blob();
        files.push(
          new File([b], decodeURIComponent(r.headers.get('X-Nome') || '') || 'file', {
            type: r.headers.get('Content-Type') || ''
          })
        );
      }
      await c.delete(k);
    }
  } catch (e) {}
  if (files.length) {
    const f = files[0];
    let enc = /\.crp$/i.test(f.name) || isCrp(new Uint8Array(await f.slice(0, 5).arrayBuffer()));
    if (!enc && f.size < 1024 * 1024 && /^text\/|\.txt$/i.test(f.type + '|' + f.name))
      enc = looksEnc(await f.text());
    const altri =
      files.length > 1
        ? tr(
            ` Ne sono arrivati ${files.length}: Lenumix ne apre uno alla volta.`,
            ` ${files.length} arrived: Lenumix opens one at a time.`
          )
        : '';
    if (enc) {
      $('t-dec').click();
      if (openDec(f)) {
        msg(
          tr(
            `File ${f.name} arrivato. Inserisci la password e premi Decifra.`,
            `File ${f.name} received. Enter the password and press Decrypt.`
          ) + altri
        );
        $('dpw').focus();
      }
    } else {
      $('t-enc').click();
      if (setEncFile(f)) {
        msg(
          tr(
            `File ${f.name} pronto da cifrare. Scegli la password e premi ${navigator.share ? 'Cifra e invia' : 'Cifra'}.`,
            `File ${f.name} ready to encrypt. Choose the password and press ${navigator.share ? 'Encrypt and send' : 'Encrypt'}.`
          ) + altri
        );
        $('epw').focus();
      }
    }
  } else if (testo) {
    if (looksEnc(testo)) {
      $('t-dec').click();
      if (S.dfile) $('dclear').click();
      $('dtext').value = testo;
      $('dout').hidden = true;
      document.body.classList.add('ricevuto');
      msg('');
      $('dpw').focus();
    } else {
      $('t-enc').click();
      if (S.file) $('eclear').click();
      $('etext').value = testo;
      $('ealready').hidden = true;
      msg(
        tr(
          'Testo arrivato. Scegli la password e cifralo.',
          'Text received. Choose the password and encrypt it.'
        )
      );
      $('epw').focus();
    }
  } else
    msg(
      tr(
        'Non è arrivato nessun file. Riprova, oppure apri il file con «Oppure scegli un file».',
        'No file arrived. Try again, or open the file with “Or choose a file”.'
      ),
      true
    );
}
fromShare();

setShareState();
if (!(window.crypto && crypto.subtle))
  msg(
    tr(
      'Questo browser non offre la crittografia (serve una pagina sicura, https o file locale).',
      'This browser does not offer cryptography (a secure page is needed, https or a local file).'
    ),
    true
  );
