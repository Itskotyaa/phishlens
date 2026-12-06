/*
 * Charts of the History page: plain SVG, no library (the application works offline).
 * Colors: phishing and legitimate form a validated two-slot categorical pair
 * (red #e34948 / blue #2a78d6: CVD separation dE 21.6, normal-vision dE 32.3, both >= 3:1
 * on the surface); legends are always shown and every chart has a table or tooltip view.
 */
(function () {
  const L = window.HIST_L;
  const C = { ph: "#e34948", lg: "#2a78d6", grid: "#e2e8f0", axis: "#64748b", surface: "#ffffff" };
  const NS = "http://www.w3.org/2000/svg";
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const fmt = (s, v) => s.replace(/\{(\w+)\}/g, (_m, k) => v[k]);
  const nf = new Intl.NumberFormat(window.HIST_LANG === "kk" ? "kk-KZ" : window.HIST_LANG === "ru" ? "ru-RU" : "en-US");
  const tip = document.getElementById("vizTip");
  let data = null, days = 30;

  function el(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function svg(box, h) {
    box.innerHTML = "";
    const w = box.clientWidth || 600;
    const s = el("svg", { width: w, height: h, viewBox: `0 0 ${w} ${h}`, role: "img" }, box);
    return [s, w];
  }
  // clean axis: a 1-2-5 step and a maximum that is a whole number of steps
  function niceScale(v) {
    const raw = Math.max(1, v) / 4;
    const p = Math.pow(10, Math.floor(Math.log10(raw)));
    const step = [1, 2, 5, 10].map((k) => k * p).find((k) => k >= raw);
    const st = Math.max(1, step);
    return { step: st, max: Math.max(st, Math.ceil(v / st) * st) };
  }
  // a bar segment with a 4px rounded data end (top for columns, right for bars), square at the base
  function roundedRect(x, y, w, h, r, side) {
    r = Math.max(0, Math.min(r, side === "top" ? w / 2 : h / 2, side === "top" ? h : w));
    if (side === "top")
      return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
    return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
  }
  function showTip(evt, html) {
    tip.innerHTML = html;
    tip.hidden = false;
    const pad = 14, r = tip.getBoundingClientRect();
    let x = evt.clientX + pad, y = evt.clientY + pad;
    if (x + r.width > innerWidth - 8) x = evt.clientX - r.width - pad;
    if (y + r.height > innerHeight - 8) y = evt.clientY - r.height - pad;
    tip.style.left = x + "px"; tip.style.top = y + "px";
  }
  const hideTip = () => { tip.hidden = true; };
  const row = (color, label, v) => `<div class="tip-row"><i style="background:${color}"></i>${esc(label)}<b>${nf.format(v)}</b></div>`;
  const dayLabel = (iso) => {
    const [y, m, d] = iso.split("-");
    return `${d}.${m}`;
  };

  // ------------------------------------------------------------------ checks per day (stacked columns)
  function daily() {
    const box = document.getElementById("chDaily");
    const H = 230, m = { l: 40, r: 8, t: 12, b: 26 };
    const [s, W] = svg(box, H);
    const rows = data.daily, n = rows.length;
    const sc = niceScale(Math.max(1, ...rows.map((r) => r.phishing + r.legitimate))), max = sc.max;
    const pw = W - m.l - m.r, ph = H - m.t - m.b, band = pw / n;
    const bw = Math.max(2, Math.min(24, band * 0.68));
    const y = (v) => m.t + ph - (v / max) * ph;
    for (let v = 0; v <= max; v += sc.step) {
      const yy = Math.round(y(v)) + 0.5;
      el("line", { x1: m.l, x2: W - m.r, y1: yy, y2: yy, stroke: C.grid, "stroke-width": 1 }, s);
      const t = el("text", { x: m.l - 8, y: yy + 4, "text-anchor": "end", class: "ax" }, s);
      t.textContent = nf.format(Math.round(v));
    }
    const step = Math.ceil(n / Math.max(2, Math.floor(pw / 56)));
    rows.forEach((r, i) => {
      const x = m.l + i * band + (band - bw) / 2, base = y(0);
      const hp = base - y(r.phishing), hl = base - y(r.legitimate);
      if (r.phishing) el("path", { d: roundedRect(x, base - hp, bw, hp, r.legitimate ? 0 : 4, "top"), fill: C.ph }, s);
      if (r.legitimate) {
        const gap = r.phishing ? 2 : 0;
        const hh = Math.max(0, hl - gap);
        if (hh > 0) el("path", { d: roundedRect(x, base - hp - gap - hh, bw, hh, 4, "top"), fill: C.lg }, s);
      }
      const lastOk = i === n - 1 && (n - 1) % step >= step * 0.6;   // the last day, unless it would collide
      if (i % step === 0 || lastOk) {
        const cx = m.l + i * band + band / 2;
        const t = el("text", { x: i === n - 1 ? Math.min(cx, W - m.r) : cx, y: H - 8,
          "text-anchor": i === n - 1 && cx + 16 > W - m.r ? "end" : "middle", class: "ax" }, s);
        t.textContent = dayLabel(r.date);
      }
      const hit = el("rect", { x: m.l + i * band, y: m.t, width: band, height: ph, fill: "transparent" }, s);
      hit.addEventListener("mousemove", (e) => showTip(e, `<div class="tip-h">${esc(dayLabel(r.date))}</div>` +
        row(C.ph, L.ph, r.phishing) + row(C.lg, L.lg, r.legitimate)));
      hit.addEventListener("mouseleave", hideTip);
    });
    el("line", { x1: m.l, x2: W - m.r, y1: y(0) + 0.5, y2: y(0) + 0.5, stroke: "#cbd5e1", "stroke-width": 1 }, s);
    document.getElementById("vPeriod").textContent = fmt(L.period, { n: data.days });
    if (!rows.some((r) => r.phishing + r.legitimate)) {
      const t = el("text", { x: W / 2, y: H / 2, "text-anchor": "middle", class: "empty" }, s);
      t.textContent = L.empty;
    }
    document.getElementById("tDaily").innerHTML =
      `<tr><th>${esc(L.day)}</th><th class="num">${esc(L.ph)}</th><th class="num">${esc(L.lg)}</th></tr>` +
      rows.filter((r) => r.phishing + r.legitimate).reverse()
        .map((r) => `<tr><td>${esc(r.date)}</td><td class="num">${nf.format(r.phishing)}</td><td class="num">${nf.format(r.legitimate)}</td></tr>`).join("");
  }

  // ------------------------------------------------------------------ horizontal bars
  function hbars(boxId, items, stacked, emptyText) {
    const box = document.getElementById(boxId);
    const rowH = 30, bh = 18, top = 4;
    const H = Math.max(60, items.length * rowH + top * 2);
    const [s, W] = svg(box, H);
    if (!items.length) {
      const t = el("text", { x: W / 2, y: H / 2 + 4, "text-anchor": "middle", class: "empty" }, s);
      t.textContent = emptyText;
      return;
    }
    const labelW = Math.min(150, W * 0.36), valW = 52, pw = W - labelW - valW;
    const max = Math.max(...items.map((i) => i.total));
    items.forEach((it, k) => {
      const y0 = top + k * rowH + (rowH - bh) / 2;
      const lab = el("text", { x: labelW - 10, y: y0 + bh / 2 + 4, "text-anchor": "end", class: "lab" }, s);
      const maxChars = Math.max(6, Math.floor((labelW - 12) / 6.8));
      lab.textContent = it.label.length > maxChars ? it.label.slice(0, maxChars - 1) + "…" : it.label;
      let x = labelW;
      const parts = stacked ? [[it.ph, C.ph], [it.lg, C.lg]] : [[it.total, C.ph]];
      const nonzero = parts.filter((p) => p[0] > 0);
      nonzero.forEach(([v, color], j) => {
        let w = (v / max) * pw;
        const last = j === nonzero.length - 1;
        if (!last) w = Math.max(0, w - 2);                         // 2px surface gap between segments
        if (w > 0) el("path", { d: roundedRect(x, y0, w, bh, last ? 4 : 0, "right"), fill: color }, s);
        x += w + (last ? 0 : 2);
      });
      const v = el("text", { x: x + 6, y: y0 + bh / 2 + 4, class: "val" }, s);
      v.textContent = nf.format(it.total);
      const hit = el("rect", { x: 0, y: top + k * rowH, width: W, height: rowH, fill: "transparent" }, s);
      hit.addEventListener("mousemove", (e) => showTip(e, `<div class="tip-h">${esc(it.label)}</div>` +
        (stacked ? row(C.ph, L.ph, it.ph) + row(C.lg, L.lg, it.lg) : row(C.ph, L.ph, it.total))));
      hit.addEventListener("mouseleave", hideTip);
    });
  }

  function domains() {
    const t = document.getElementById("tDomains");
    t.innerHTML = data.domains.length
      ? `<tr><th>${esc(L.domain)}</th><th class="num">${esc(L.count)}</th><th>${esc(L.last)}</th></tr>` +
        data.domains.map((d) => `<tr><td class="mono">${esc(d.domain)}</td><td class="num">${nf.format(d.count)}</td>
          <td class="muted small">${esc((d.last || "").replace("T", " "))}</td></tr>`).join("")
      : `<tr><td class="muted">${esc(L.noPh)}</td></tr>`;
  }

  function draw() {
    if (!data) return;
    daily();
    hbars("chMode", data.by_mode.map((r) => ({ label: r.label, ph: r.phishing, lg: r.legitimate, total: r.phishing + r.legitimate })), true, L.empty);
    hbars("chBrands", data.brands.map((b) => ({ label: b.brand, total: b.count })), false, L.noBrands);
    domains();
  }

  async function load() {
    const r = await fetch("/api/history/stats?days=" + days);
    data = await r.json();
    draw();
  }
  document.querySelectorAll("[data-days]").forEach((b) => b.onclick = () => {
    days = +b.dataset.days;
    document.querySelectorAll("[data-days]").forEach((x) => x.classList.toggle("on", x === b));
    load();
  });
  let t = null;
  addEventListener("resize", () => { clearTimeout(t); t = setTimeout(draw, 150); });
  load();
})();
