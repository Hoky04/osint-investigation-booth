/* Dossiers OSINT : moteur commun du stand.
   Validation des réponses côté navigateur. Ce n'est PAS un secret :
   un joueur qui lit le code source peut retrouver les réponses par force brute.
   Les empreintes évitent seulement de lire la réponse en clair dans la page. */
(function () {
  "use strict";

  var STORE_DONE = "osint-booth-done";
  var STORE_LAST = "osint-booth-last-dossier";

  /* SHA-256 en JavaScript pur (marche aussi en file:// où crypto.subtle manque). */
  function sha256(ascii) {
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var maxWord = Math.pow(2, 32), result = "", words = [], bitLen = ascii.length * 8;
    var hash = [], k = [], primeCounter = 0, isComposite = {}, i, j;
    for (var c = 2; primeCounter < 64; c++) {
      if (!isComposite[c]) {
        for (i = 0; i < 313; i += c) { isComposite[i] = c; }
        hash[primeCounter] = (Math.pow(c, 0.5) * maxWord) | 0;
        k[primeCounter++] = (Math.pow(c, 1 / 3) * maxWord) | 0;
      }
    }
    hash = hash.slice(0, 8);
    ascii += "\x80";
    while (ascii.length % 64 - 56) { ascii += "\x00"; }
    for (i = 0; i < ascii.length; i++) {
      j = ascii.charCodeAt(i);
      if (j >> 8) { return ""; }
      words[i >> 2] |= j << ((3 - i) % 4) * 8;
    }
    words[words.length] = ((bitLen / maxWord) | 0);
    words[words.length] = bitLen;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16), old = hash;
      hash = hash.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2], a = hash[0], e = hash[4];
        var t1 = hash[7] + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & hash[5]) ^ ((~e) & hash[6])) + k[i] +
          (w[i] = (i < 16) ? w[i] : (w[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] +
            (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0);
        var t2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(t1 + t2) | 0].concat(hash);
        hash[4] = (hash[4] + t1) | 0;
      }
      for (i = 0; i < 8; i++) { hash[i] = (hash[i] + old[i]) | 0; }
    }
    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += ((b < 16) ? 0 : "") + b.toString(16);
      }
    }
    return result;
  }

  /* Mots ignorés : le joueur peut écrire « aux Bassins à Flot » ou « bassins a flot ». */
  var STOP = ["le", "la", "les", "l", "au", "aux", "a", "du", "des", "de", "d", "un", "une", "en",
    "et", "il", "elle", "etait", "devant", "dans", "vers", "pres", "sur", "quartier", "c", "est", "the"];

  function normalize(raw) {
    var s = String(raw || "");
    if (s.normalize) { s = s.normalize("NFD").replace(/[̀-ͯ]/g, ""); }
    s = s.toLowerCase().trim();
    s = s.replace(/^flag\s*\{/, "").replace(/\}\s*$/, "");
    s = s.replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
    var parts = s.split("_").filter(function (t) { return t && STOP.indexOf(t) === -1; });
    return parts.join("_");
  }

  function fingerprint(scenario, value) {
    return sha256("osint-booth|" + scenario + "|" + normalize(value));
  }

  /* La solution est chiffrée : seule une réponse acceptée donne la clé.
     Clé de la réponse = SHA-256("key|scenario|réponse normalisée"), différente de l'empreinte publiée.
     Flux de chiffrement = SHA-256(clé maître + "|" + numéro de bloc), combiné par OU exclusif. */
  function hexToBytes(h) {
    var a = new Uint8Array(h.length / 2);
    for (var i = 0; i < a.length; i++) { a[i] = parseInt(h.substr(i * 2, 2), 16); }
    return a;
  }
  function bytesToHex(a) {
    var s = "";
    for (var i = 0; i < a.length; i++) { s += (a[i] < 16 ? "0" : "") + a[i].toString(16); }
    return s;
  }
  function xorStream(keyHex, bytes) {
    var out = new Uint8Array(bytes.length);
    for (var i = 0; i < bytes.length; i += 32) {
      var ks = hexToBytes(sha256(keyHex + "|" + (i / 32)));
      for (var j = 0; j < 32 && i + j < bytes.length; j++) { out[i + j] = bytes[i + j] ^ ks[j]; }
    }
    return out;
  }
  function unwrap(wrappedHex, scenario, value) {
    var w = hexToBytes(wrappedHex), k = hexToBytes(sha256("key|" + scenario + "|" + normalize(value)));
    for (var i = 0; i < w.length; i++) { w[i] ^= k[i]; }
    return bytesToHex(w);
  }
  function decrypt(masterHex, b64) {
    try {
      var bin = atob(b64), bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) { bytes[i] = bin.charCodeAt(i); }
      var plain = new TextDecoder("utf-8", { fatal: true }).decode(xorStream(masterHex, bytes));
      return plain.indexOf("<!--ok-->") === 0 ? plain.slice(9) : "";
    } catch (e) { return ""; }
  }

  function getDone() {
    try { return JSON.parse(localStorage.getItem(STORE_DONE) || "[]"); } catch (e) { return []; }
  }
  function setDone(id) {
    try {
      var d = getDone();
      if (d.indexOf(id) === -1) { d.push(id); }
      localStorage.setItem(STORE_DONE, JSON.stringify(d));
    } catch (e) { /* stockage indisponible : le jeu marche quand même */ }
  }

  /* Écran de chargement : un tampon, une fois par session, coupé si mouvement réduit. */
  function loader() {
    var el = document.getElementById("loader");
    if (!el) { return; }
    var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var seen = false;
    try { seen = sessionStorage.getItem("osint-booth-loader") === "1"; } catch (e) {}
    if (reduce || seen) { el.remove(); return; }
    try { sessionStorage.setItem("osint-booth-loader", "1"); } catch (e) {}
    el.classList.add("is-on");
    setTimeout(function () {
      el.classList.add("is-off");
      setTimeout(function () { el.remove(); }, 260);
    }, 750);
  }

  /* Page d'accueil : tampons « Résolu » et remise à zéro. */
  function home() {
    var done = getDone();
    document.querySelectorAll("[data-dossier]").forEach(function (card) {
      if (done.indexOf(card.getAttribute("data-dossier")) !== -1) { card.classList.add("is-solved"); }
    });
    var reset = document.getElementById("reset-progress");
    if (reset) {
      reset.addEventListener("click", function () {
        if (!window.confirm("Effacer la progression enregistrée sur cet appareil ?")) { return; }
        try {
          localStorage.removeItem(STORE_DONE);
          localStorage.removeItem(STORE_LAST);
          Object.keys(localStorage).forEach(function (k) {
            if (k.indexOf("osint-booth-") === 0) { localStorage.removeItem(k); }
          });
          sessionStorage.clear();
        } catch (e) {}
        window.location.reload();
      });
    }
  }

  /* Page de mission : indices, saisie, validation, solution. */
  function mission(cfg) {
    try { localStorage.setItem(STORE_LAST, cfg.url); } catch (e) {}

    document.querySelectorAll(".hint").forEach(function (h, n) {
      var btn = h.querySelector("button");
      btn.addEventListener("click", function () {
        var body = h.querySelector(".hint-body");
        if (body && !body.textContent.trim() && cfg.hints && cfg.hints[n]) {
          var p = document.createElement("p");
          p.textContent = cfg.hints[n];
          body.appendChild(p);
        }
        var open = h.classList.toggle("is-open");
        btn.setAttribute("aria-expanded", open ? "true" : "false");
      });
    });

    var form = document.getElementById("answer-form");
    var input = document.getElementById("answer");
    var fb = document.getElementById("feedback");
    var sol = document.getElementById("solution");
    var draftKey = "osint-booth-draft-" + cfg.id;

    try { input.value = localStorage.getItem(draftKey) || ""; } catch (e) {}
    input.addEventListener("input", function () {
      try { localStorage.setItem(draftKey, input.value); } catch (e) {}
      input.removeAttribute("aria-invalid");
    });

    var keyStore = "osint-booth-key-" + cfg.id;

    function showSolution(masterHex, scroll) {
      var html = decrypt(masterHex, cfg.cipher);
      if (html) { sol.innerHTML = html; sol.hidden = false; }
      form.classList.add("is-solved");
      input.readOnly = true;
      var dock = document.querySelector(".dock");
      if (dock) { dock.hidden = true; }
      if (scroll && html) { sol.scrollIntoView({ behavior: "smooth", block: "start" }); }
    }

    var savedKey = null;
    try { savedKey = localStorage.getItem(keyStore); } catch (e) {}
    if (getDone().indexOf(cfg.id) !== -1 && savedKey) {
      showSolution(savedKey, false);
      fb.textContent = "Dossier déjà résolu sur cet appareil.";
      fb.className = "feedback ok";
    }

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var value = input.value;
      if (!normalize(value)) {
        fb.textContent = cfg.emptyMessage;
        fb.className = "feedback err";
        input.setAttribute("aria-invalid", "true");
        input.focus();
        return;
      }
      var fp = fingerprint(cfg.id, value);
      if (cfg.accept[fp]) {
        var master = unwrap(cfg.accept[fp], cfg.id, value);
        setDone(cfg.id);
        try { localStorage.setItem(keyStore, master); } catch (e) {}
        fb.textContent = "Réponse correcte. Dossier résolu.";
        fb.className = "feedback ok";
        showSolution(master, true);
        return;
      }
      fb.textContent = cfg.near[fp] || cfg.wrongMessage;
      fb.className = "feedback err";
      input.setAttribute("aria-invalid", "true");
    });
  }

  /* Pages des faux services : le bouton « Retour au dossier » revient à la dernière mission ouverte. */
  function sim() {
    var last = null;
    try { last = localStorage.getItem(STORE_LAST); } catch (e) {}
    document.querySelectorAll("[data-back]").forEach(function (a) {
      if (last) { a.setAttribute("href", a.getAttribute("data-root") + last); }
    });
  }

  window.Booth = { sha256: sha256, normalize: normalize, fingerprint: fingerprint, mission: mission,
    hexToBytes: hexToBytes, bytesToHex: bytesToHex, xorStream: xorStream, decrypt: decrypt };

  document.addEventListener("DOMContentLoaded", function () {
    loader();
    var page = document.body.getAttribute("data-page");
    if (page === "home") { home(); }
    if (page === "sim") { sim(); }
  });
})();
