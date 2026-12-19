# Lenumix

**🇮🇹 Italiano** · [🇬🇧 English](#english)

Lenumix cifra testi e file direttamente nel browser, con una password. Tutto avviene sul tuo dispositivo: niente viene inviato a un server, niente pubblicità, niente tracciamento, niente cookie.

- Cifratura AES-256-GCM, chiave derivata dalla password con PBKDF2-SHA256 (600.000 iterazioni), tramite la Web Crypto API del browser.
- I file cifrati hanno estensione `.crp`; i testi cifrati si possono condividere come link (il messaggio sta dopo il `#` e non arriva al server).
- Funziona anche come app installabile (PWA) e senza connessione.

Usalo su **https://www.lenumix.com/** · Come funziona la sicurezza: [sicurezza.html](https://www.lenumix.com/sicurezza.html)

Questo repository contiene il sito così com'è pubblicato: pagine HTML, CSS e JavaScript, senza passaggi di compilazione. Per provarlo in locale basta servire la cartella con un qualsiasi server web statico.

### Licenza

Software libero sotto licenza [GNU AGPL-3.0-only](LICENSE). © 2026 Mameli Traversi.

---

<a id="english"></a>
## English

Lenumix encrypts text and files right in your browser, with a password. Everything happens on your device: nothing is sent to a server, no ads, no tracking, no cookies.

- AES-256-GCM encryption, key derived from the password with PBKDF2-SHA256 (600,000 iterations), using the browser's Web Crypto API.
- Encrypted files use the `.crp` extension; encrypted text can be shared as a link (the message sits after the `#` and never reaches the server).
- Also works as an installable app (PWA) and offline.

Use it at **https://www.lenumix.com/en/** · How security works: [security.html](https://www.lenumix.com/en/security.html)

This repository holds the website exactly as published: HTML pages, CSS and JavaScript, with no build step. To try it locally, serve the folder with any static web server.

### License

Free software under the [GNU AGPL-3.0-only](LICENSE) license. © 2026 Mameli Traversi.
