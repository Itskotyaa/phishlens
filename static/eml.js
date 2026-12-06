(function () {
  const $ = (id) => document.getElementById(id);
  const L = window.EML_L;
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const fmt = (s, v) => s.replace(/\{(\w+)\}/g, (_m, k) => (v[k] !== undefined ? v[k] : ""));
  const pct = (p) => (p * 100).toFixed(1) + "%";

  // ------------------------------------------------------------------ tabs
  function mode(eml) {
    $("modeEml").hidden = !eml;
    $("modeText").hidden = eml;
    $("tabEml").classList.toggle("on", eml);
    $("tabText").classList.toggle("on", !eml);
    $("tabEml").setAttribute("aria-selected", eml);
    $("tabText").setAttribute("aria-selected", !eml);
    try { localStorage.setItem("pl-msg-mode", eml ? "eml" : "text"); } catch (e) { /* private mode */ }
  }
  $("tabText").onclick = () => mode(false);
  $("tabEml").onclick = () => mode(true);
  try { if (localStorage.getItem("pl-msg-mode") === "eml" || location.hash === "#eml") mode(true); } catch (e) { /* none */ }

  // ------------------------------------------------------------------ input
  async function send(file, name) {
    $("emlStatus").textContent = L.reading;
    const fd = new FormData();
    fd.append("file", file, name || "message.eml");
    try {
      const r = await fetch("/api/eml", { method: "POST", body: fd });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || "error");
      $("emlStatus").textContent = "";
      render(d);
    } catch (e) {
      $("emlStatus").textContent = e.message;
    }
  }
  $("emlFile").onchange = (e) => { if (e.target.files[0]) send(e.target.files[0]); e.target.value = ""; };
  const drop = $("emlDrop");
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => { const f = (e.dataTransfer.files || [])[0]; if (f) send(f); });
  document.querySelectorAll("[data-eml]").forEach((b) => b.onclick = async () => {
    const r = await fetch("/static/samples/" + b.dataset.eml + ".eml");
    send(await r.blob(), b.dataset.eml + ".eml");
  });

  // ------------------------------------------------------------------ output
  function authPill(name, v) {
    const cls = v === "pass" ? "minimal" : ["fail", "softfail", "permerror"].includes(v) ? "high" : "low";
    return `<span class="pill ${cls}">${esc(name)}: ${esc(v)}</span>`;
  }

  function render(d) {
    $("emlOut").hidden = false;
    const s = $("emlSummary");
    s.className = "qr-summary " + (d.overall === "dangerous" ? "bad" : d.overall === "suspicious" ? "warn" : "ok");
    s.innerHTML = `<b>${esc(L[d.overall])}</b> <span class="muted small">${esc(fmt(L.stats, {
      l: d.links.length, a: d.attachments.length, q: d.qr.length, ms: d.total_ms }))}</span>`;

    const h = d.headers, a = h.auth;
    const row = (k, v) => `<dt>${esc(k)}</dt><dd>${v}</dd>`;
    let sender = esc(h.from_name ? `${h.from_name} <${h.from_address}>` : h.from_address || L.none);
    if (d.sender) sender += ` <span class="pill ${d.sender.risk.key}">${esc(d.sender.risk.label_t || d.sender.risk.label)}</span>`;
    $("emlHead").innerHTML =
      row(L.from, sender) +
      (h.reply_to.length ? row(L.replyTo, esc(h.reply_to.join(", "))) : "") +
      (h.return_path ? row(L.returnPath, esc(h.return_path)) : "") +
      row(L.subject, esc(h.subject || L.none)) +
      (h.date ? row(L.date, esc(h.date)) : "") +
      row(L.auth, a.present ? authPill("SPF", a.spf) + " " + authPill("DKIM", a.dkim) + " " + authPill("DMARC", a.dmarc)
                            : `<span class="muted">${esc(L.none)}</span>`) +
      row(L.hops, String(h.received_hops));

    const ul = $("emlFindings");
    ul.innerHTML = "";
    d.findings.forEach((f) => {
      const li = document.createElement("li");
      li.className = f.level;
      const params = {};
      for (const [k, v] of Object.entries(f.params)) params[k] = "<b>" + esc(v === "inline image" ? L.inline : v) + "</b>";
      li.innerHTML = `<span class="t">${esc(L["t." + f.key] || f.key)}</span><span>${fmt(L["f." + f.key] || "", params)}</span>`;
      ul.append(li);
    });

    $("emlCnt").textContent = "(" + d.links.length + ")";
    $("emlLinks").innerHTML = `<tr><th>${esc(L.where)}</th><th>${esc(L.shown)}</th><th>${esc(L.real)}</th><th>${esc(L.verdict)}</th><th class="num">${esc(L.prob)}</th><th></th></tr>` +
      d.links.map((l) => `<tr class="${l.mismatch ? "mismatch" : ""}">
        <td class="muted small">${esc(L["src." + l.source] || l.source)}</td>
        <td class="small">${l.text ? esc(l.text) : "<span class='muted'>-</span>"}${l.mismatch ? " <span class='pill high'>≠</span>" : ""}</td>
        <td class="url-cell">${esc(l.url)}</td>
        <td><span class="pill ${l.risk.key}">${esc(l.risk.label_t || l.risk.label)}</span></td>
        <td class="num">${pct(l.probability)}</td>
        <td><a href="/?u=${encodeURIComponent(l.url)}">${esc(L.explain)}</a></td></tr>`).join("");

    $("emlAtt").innerHTML = d.attachments.length
      ? d.attachments.map((t) => `<div class="eml-att"><span class="mono">${esc(t.name)}</span>
          <span class="muted small">${esc(t.type)} · ${(t.size / 1024).toFixed(1)} KB</span>
          ${t.flags.map((f) => `<span class="pill ${f === "archive" ? "low" : "high"}">${esc(L["t.att_" + f] || f)}</span>`).join(" ")}</div>`).join("")
      : `<p class="muted">${esc(L.noAtt)}</p>`;
    $("emlOut").scrollIntoView({ behavior: "smooth", block: "start" });
  }
})();
