// Copyright (c) 2026-2027 Aaron Murray
// SPDX-License-Identifier: GPL-3.0-only

(function () {
  // Dark unless the visitor picked light here before
  document.getElementById("theme").addEventListener("click", function () {
    var root = document.documentElement;
    var next = root.dataset.theme === "dark" ? "light" : "dark";
    root.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch (e) {}
  });

  document.querySelectorAll(".copy").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.dataset.copy;
      var done = function () {
        btn.textContent = "Copied";
        btn.classList.add("done");
        setTimeout(function () { btn.textContent = "Copy"; btn.classList.remove("done"); }, 1600);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done);
      } else {
        var ta = document.createElement("textarea");
        ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand("copy"); done(); } catch (e) {}
        ta.remove();
      }
    });
  });

  function esc(s) {
    return s.replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  // The newest version and its notes, read from the repository beside this
  // page, so the page never needs editing for a release. Left out quietly
  // when they can't be read (opened from disk, say).
  function text(url) {
    return fetch(url, { cache: "no-cache" }).then(function (r) {
      if (!r.ok) throw new Error(url);
      return r.text();
    });
  }
  text("dists/testing/main/binary-amd64/Packages").then(function (pkgs) {
    var stanza = pkgs.split(/\n\n/).filter(function (s) { return /^Package: thothnas$/m.test(s); })[0];
    var m = stanza && stanza.match(/^Version: (.+)$/m);
    if (!m) return;
    var version = m[1];
    document.getElementById("version-text").textContent = "Latest version " + version;
    document.getElementById("version").hidden = false;
    var path = "changelogs/main/t/thothnas/thothnas_" + version.replace(/^\d+:/, "") + "_changelog";
    return text(path).then(function (log) {
      // A Debian changelog: the first entry runs to the first blank line
      // after its " -- name <mail>  date" line
      var lines = log.split("\n");
      var head = lines[0].match(/^\S+ \((.+?)\)/);
      var items = [], cur = null, date = "";
      for (var i = 1; i < lines.length; i++) {
        var l = lines[i];
        var sig = l.match(/^ -- .*?>\s+(.*)$/);
        if (sig) { date = sig[1]; break; }
        if (/^\s+\*\s/.test(l)) { cur = l.replace(/^\s+\*\s+/, ""); items.push(cur); }
        else if (cur !== null && l.trim()) { items[items.length - 1] += " " + l.trim(); }
      }
      if (!head || !items.length) return;
      var when = date ? new Date(date) : null;
      var html = "<h3>" + esc(head[1]) + (when && !isNaN(when) ?
        " <small>" + esc(when.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" })) + "</small>" : "") + "</h3><ul>";
      items.forEach(function (it) { html += "<li>" + esc(it) + "</li>"; });
      html += "</ul>";
      document.getElementById("news-body").innerHTML = html;
      document.getElementById("news").hidden = false;
      document.getElementById("nav-news").hidden = false;
    });
  }).catch(function () {});
})();
