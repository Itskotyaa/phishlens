(function () {
  var card = document.getElementById("jobCard"), log = document.getElementById("jLog"), st = document.getElementById("jState");
  var buttons = ["bSync", "bTrain", "bBack"].map(function (id) { return document.getElementById(id); }).filter(Boolean);
  var timer = null, wasRunning = false;

  function busy(on) { buttons.forEach(function (b) { b.disabled = on; }); }
  function mmss(s) { s = s || 0; return Math.floor(s / 60) + ":" + ("0" + (s % 60)).slice(-2); }

  function poll() {
    fetch("/api/model/status").then(function (r) { return r.json(); }).then(function (s) {
      if (s.log !== undefined) { log.textContent = s.log; log.parentNode.scrollTop = log.parentNode.scrollHeight; }
      if (s.running) {
        wasRunning = true; busy(true); card.hidden = false;
        st.textContent = _("running · {t}", { t: mmss(s.elapsed) });
        timer = setTimeout(poll, 3000);
      } else {
        busy(false);
        if (s.kind) st.textContent = s.returncode === 0 ? _("finished") : _("stopped with an error");
        if (wasRunning) setTimeout(function () { location.reload(); }, 1200);
      }
    }).catch(function () { timer = setTimeout(poll, 5000); });
  }

  function start(kind, confirmText) {
    if (confirmText && !window.confirm(confirmText)) return;
    busy(true);
    fetch("/api/model/" + kind, { method: "POST" }).then(function (r) { return r.json().then(function (j) { return [r.ok, j]; }); })
      .then(function (x) {
        if (!x[0]) { busy(false); st.textContent = x[1].error || _("Request failed"); card.hidden = false; return; }
        if (kind === "rollback") { location.reload(); return; }
        card.hidden = false; log.textContent = ""; wasRunning = true; poll();
      }).catch(function () { busy(false); });
  }

  var s = document.getElementById("bSync"), t = document.getElementById("bTrain"), b = document.getElementById("bBack");
  if (s) s.addEventListener("click", function () { start("sync"); });
  if (t) t.addEventListener("click", function () { start("train", _("model.confirm")); });
  if (b) b.addEventListener("click", function () { start("rollback"); });
  poll();
})();
