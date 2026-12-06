(function () {
  const $ = (id) => document.getElementById(id);
  const form = $("form"), input = $("url"), btn = $("go");
  let current = null, currentTab = null;

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  const pct = (p) => (p * 100).toFixed(p >= 0.995 || p <= 0.005 ? 1 : 1) + "%";
  const probColor = (p) => (p >= 0.85 ? "#dc2626" : p >= 0.5 ? "#ea580c" : p >= 0.2 ? "#d97706" : "#16a34a");

  async function analyze(url) {
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>';
    const old = document.querySelector(".error");
    if (old) old.remove();
    try {
      const r = await fetch("/api/analyze", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || _("Request failed"));
      render(data);
      history.replaceState(null, "", "/?u=" + encodeURIComponent(url));
    } catch (err) {
      const e = el("div", "error", err.message);
      form.after(e);
    } finally {
      btn.disabled = false;
      btn.textContent = _("Analyze");
    }
  }

  function render(d) {
    current = d;
    $("fbNote").hidden = true;
    $("result").hidden = false;
    if ($("intro")) $("intro").hidden = true;
    const risk = d.risk.key;
    const card = $("verdictCard");
    card.className = "card verdict " + risk;
    const circ = 314.16;
    $("gArc").style.strokeDashoffset = circ * (1 - d.probability);
    // a trusted domain overrides the model: the score stays visible, but greyed, so it does not read as an alarm
    $("gArc").style.stroke = d.risk.override ? "#94a3b8" : probColor(d.probability);
    $("gPct").style.color = d.risk.override ? "#64748b" : "";
    $("gPct").textContent = pct(d.probability);
    const vl = $("vLabel");
    vl.textContent = d.risk.verdict_t || d.risk.verdict;
    vl.className = "v-label " + (d.risk.verdict === "Phishing" ? "bad" : d.risk.verdict === "Uncertain" ? "warn" : "good");
    const vr = $("vRisk");
    vr.textContent = d.risk.label_t || d.risk.label;
    vr.className = "v-risk " + risk;
    $("vUrl").textContent = d.url;
    $("bStruct").style.width = (d.struct_prob * 100).toFixed(1) + "%";
    $("bStruct").style.background = probColor(d.struct_prob);
    $("tStruct").textContent = pct(d.struct_prob);
    $("bNgram").style.width = (d.ngram_prob * 100).toFixed(1) + "%";
    $("bNgram").style.background = probColor(d.ngram_prob);
    $("tNgram").textContent = pct(d.ngram_prob);
    $("latency").textContent = _("Analysed in {ms} ms", { ms: d.latency_ms }) + " · " +
      _("meta-learner weights: structural {s}, lexical {l}", { s: d.meta.w_struct.toFixed(2), l: d.meta.w_ngram.toFixed(2) }) +
      (d.risk.override ? " · " + (d.risk.user_trusted
        ? _('ML verdict "phishing" ({p}) overridden by your "not phishing" mark', { p: pct(d.probability) })
        : _('ML verdict "phishing" ({p}) overridden by the optional reputation layer', { p: pct(d.probability) })) : "");

    // the user's correction: "this is not phishing" / undo
    const np = $("notPhishBtn"), un = $("untrustBtn");
    np.hidden = !(d.risk.verdict === "Phishing" || d.risk.verdict === "Uncertain");
    un.hidden = !d.risk.user_trusted;
    if (d.risk.user_trusted && d.reputation) un.textContent = _("Stop trusting {d}", { d: d.reputation.domain });

    // findings (server escapes user-controlled text; only <b> is used)
    const ul = $("findings");
    ul.innerHTML = "";
    d.findings.forEach((f) => {
      const li = el("li", f.level);
      const t = el("span", "t", f.title);
      const s = el("span");
      s.innerHTML = f.detail;
      li.append(t, s);
      ul.append(li);
    });

    // anatomy
    const an = $("anatomy");
    an.innerHTML = "";
    d.anatomy.forEach((p) => {
      const w = el("span", "p seg-" + p.seg);
      w.append(el("span", "tx", p.text));
      w.append(el("span", "nm", p.name || " "));
      if (p.seg === "sep") w.querySelector(".tx").style.borderBottomColor = "transparent";
      an.append(w);
    });
    const st = $("segTable");
    st.innerHTML = "";
    const s = d.segments;
    const rows = [
      [_("Registered domain"), s.registered_domain || "—"], [_("Subdomain"), s.subdomain || "—"],
      [_("Public suffix"), (s.suffix || "—") + (s.suffix_private ? "  " + _("(shared platform)") : "")],
      [_("Path"), s.path || "—"], [_("Query"), s.query || "—"], [_("Scheme"), s.scheme || "—"],
    ];
    if (s.idn_unicode) rows.splice(1, 0, [_("Unicode (IDN) form"), s.idn_unicode]);
    if (s.is_ip) rows.unshift([_("Host"), _("IP address")]);
    rows.forEach(([k, v]) => {
      const c = el("div");
      c.append(el("span", "", k), el("code", "", v));
      st.append(c);
    });

    // heat map
    const hm = $("heat");
    hm.innerHTML = "";
    d.heat.forEach((h) => {
      const sp = el("span", "", h.c);
      const a = Math.min(1, Math.abs(h.v)) * 0.8;
      sp.style.background = h.v > 0 ? `rgba(220,38,38,${a})` : `rgba(22,163,74,${a})`;
      if (a > 0.45) sp.style.color = "#fff";
      sp.title = (h.v > 0 ? "+" : "") + h.v.toFixed(2);
      hm.append(sp);
    });
    if (!hm.nextElementSibling || !hm.nextElementSibling.classList.contains("legend")) {
      const lg = el("div", "legend");
      lg.append(el("span", "", _("legitimate evidence")), el("i"), el("span", "", _("phishing evidence")));
      hm.after(lg);
    }

    // contributions
    const cb = $("contrib");
    cb.innerHTML = "";
    const maxc = Math.max(...d.contributions.map((c) => Math.abs(c.contribution)), 0.01);
    d.contributions.forEach((c) => {
      const row = el("div", "row");
      const nm = el("div", "nm", c.label);
      nm.append(el("small", "", `${c.feature} = ${fmt(c.value)}`));
      const tr = el("div", "track");
      const bar = el("i", c.contribution > 0 ? "pos" : "neg");
      bar.style.width = (Math.abs(c.contribution) / maxc) * 50 + "%";
      tr.append(bar);
      row.append(nm, tr, el("div", "v", (c.contribution > 0 ? "+" : "") + c.contribution.toFixed(2)));
      cb.append(row);
    });
    const ax = el("div", "axis");
    ax.append(el("span", "", _("← towards legitimate")), el("span", "", _("towards phishing →")));
    cb.append(ax);

    // feature tabs
    const tabs = $("tabs");
    tabs.innerHTML = "";
    const names = { G1_global: _("Global"), G2_segments: _("Segments"), G3_bpi: _("Brand position (BPI)"), G4_naturalness: _("Naturalness") };
    Object.keys(GROUPS).forEach((g, i) => {
      const b = el("button", "", names[g] || g);
      b.type = "button";
      b.onclick = () => showGroup(g);
      b.dataset.g = g;
      tabs.append(b);
    });
    showGroup(currentTab || "G3_bpi");
    $("robustLink").href = "/robustness?u=" + encodeURIComponent(d.url);
    $("result").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function fmt(v) {
    if (Number.isInteger(v)) return String(v);
    return Math.abs(v) >= 100 ? v.toFixed(0) : v.toFixed(3);
  }

  function showGroup(g) {
    currentTab = g;
    document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.g === g));
    const box = $("featTable");
    box.innerHTML = "";
    const t = el("table");
    const hr = el("tr");
    hr.append(el("th", "", _("Feature")), el("th", "num", _("Value")));
    t.append(hr);
    GROUPS[g].forEach((f) => {
      const tr = el("tr");
      const td = el("td", "", LABELS[f] || f);
      td.append(el("div", "muted small mono", f));
      tr.append(td, el("td", "num mono", fmt(current.features[f])));
      t.append(tr);
    });
    box.append(t);
  }

  async function feedbackCall(method, path, body) {
    const r = await fetch(path, {
      method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || _("Request failed"));
    return data;
  }
  function note(text, ok) {
    const n = $("fbNote");
    n.hidden = false;
    n.textContent = text;
    n.className = "small fb-note " + (ok ? "ok" : "bad");
  }
  $("notPhishBtn").addEventListener("click", async () => {
    if (!current) return;
    try {
      const r = await feedbackCall("POST", "/api/v1/feedback", { url: current.url, label: "legitimate", source: "web" });
      if (r.trusted) note(_("{d} is now trusted: its links will not be flagged.", { d: r.domain }), true);
      else note(_("Saved as a report, but this address cannot be trusted as a whole: {why}", { why: r.note || "" }), false);
      const keep = $("fbNote").textContent, cls = $("fbNote").className;
      await analyze(current.url);
      $("fbNote").hidden = false; $("fbNote").textContent = keep; $("fbNote").className = cls;
    } catch (e) { note(e.message, false); }
  });
  $("untrustBtn").addEventListener("click", async () => {
    if (!current || !current.reputation) return;
    try {
      await feedbackCall("DELETE", "/api/v1/trusted/" + encodeURIComponent(current.reputation.domain));
      await analyze(current.url);
      note(_("The mark was removed."), true);
    } catch (e) { note(e.message, false); }
  });

  $("pdfBtn").addEventListener("click", async () => {
    if (!current) return;
    const r = await fetch("/api/report.pdf", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: current.url })
    });
    if (!r.ok) return;
    const b = await r.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(b);
    a.download = "phishlens_report.pdf";
    a.click();
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const u = input.value.trim();
    if (u) analyze(u);
  });
  document.querySelectorAll(".chip, .rc-row").forEach((c) =>
    c.addEventListener("click", () => { input.value = c.dataset.u; analyze(c.dataset.u); }));
  const q = new URLSearchParams(location.search).get("u");
  if (q) { input.value = q; analyze(q); }
})();
