/* Recherche locale des faux services : aucun appel réseau, l'index est dans la page. */
(function () {
  "use strict";
  function norm(s) {
    s = String(s || "");
    if (s.normalize) { s = s.normalize("NFD").replace(/[̀-ͯ]/g, ""); }
    return s.toLowerCase().replace(/^@/, "").trim();
  }
  window.SimSearch = function (opts) {
    var form = document.getElementById(opts.form);
    var input = document.getElementById(opts.input);
    var out = document.getElementById(opts.output);
    function run() {
      var q = norm(input.value);
      out.innerHTML = "";
      if (q.length < 2) {
        out.innerHTML = "<li>" + opts.tooShort + "</li>";
        return;
      }
      var words = q.split(/[\s.]+/).filter(Boolean);
      var hits = opts.index.filter(function (p) {
        var hay = p.keys.map(norm).join(" ");
        if (hay.indexOf(q) !== -1) { return true; }
        var named = words.filter(function (w) { return !/^\d+$/.test(w); });
        return words.length > 1 && named.length > 0 && named.every(function (w) { return hay.indexOf(w) !== -1; });
      });
      if (!hits.length) {
        out.innerHTML = "<li>" + opts.none + "</li>";
        return;
      }
      hits.forEach(function (p) {
        var li = document.createElement("li");
        var title = document.createElement(p.url ? "a" : "strong");
        if (p.url) { title.href = p.url; }
        title.textContent = p.title;
        li.appendChild(title);
        var sub = document.createElement("div");
        sub.className = p.url ? "" : "k-private";
        sub.textContent = p.sub;
        li.appendChild(sub);
        out.appendChild(li);
      });
    }
    form.addEventListener("submit", function (e) { e.preventDefault(); run(); });
  };
})();
