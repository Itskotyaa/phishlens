(function () {
  const $ = (id) => document.getElementById(id);
  const L = window.QR_L;
  const fmt = (s, v) => s.replace(/\{(\w+)\}/g, (_m, k) => (v[k] !== undefined ? v[k] : ""));
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  let lastImage = null;          // the bitmap the result refers to (for drawing the boxes)
  let busy = false;

  // ------------------------------------------------------------------ input
  async function send(blob) {
    busy = true;
    $("status").textContent = L.reading;
    const fd = new FormData();
    fd.append("image", blob, "image.png");
    try {
      const r = await fetch("/api/qr", { method: "POST", body: fd });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || "error");
      $("status").textContent = "";
      return d;
    } catch (e) {
      $("status").textContent = e.message;
      return null;
    } finally {
      busy = false;
    }
  }

  async function fromBlob(blob) {
    stopCamera();
    lastImage = await createImageBitmap(blob);
    const d = await send(blob);
    if (d) render(d);
  }

  $("file").onchange = (e) => { if (e.target.files[0]) fromBlob(e.target.files[0]); e.target.value = ""; };
  const drop = $("drop");
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => {
    const f = [...(e.dataTransfer.files || [])].find((x) => x.type.startsWith("image/"));
    if (f) fromBlob(f);
  });
  document.addEventListener("paste", (e) => {
    const item = [...(e.clipboardData.items || [])].find((x) => x.type.startsWith("image/"));
    if (item) { e.preventDefault(); fromBlob(item.getAsFile()); }
  });
  document.querySelectorAll("[data-s]").forEach((b) => b.onclick = async () => {
    const r = await fetch("/static/qr/" + b.dataset.s + ".png");
    fromBlob(await r.blob());
  });

  // ------------------------------------------------------------------ camera
  let stream = null, timer = null;
  const frame = document.createElement("canvas");

  async function startCamera() {
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment", width: { ideal: 1280 } } });
    } catch (e) {
      $("status").textContent = fmt(L.camErr, { e: e.message || e.name });
      return;
    }
    $("camBox").hidden = false;
    const v = $("video");
    v.srcObject = stream;
    await v.play();
    timer = setInterval(async () => {
      if (busy || !v.videoWidth) return;
      frame.width = v.videoWidth; frame.height = v.videoHeight;
      frame.getContext("2d").drawImage(v, 0, 0);
      const blob = await new Promise((res) => frame.toBlob(res, "image/jpeg", 0.9));
      const d = await send(blob);
      if (d && d.codes.length) {
        lastImage = await createImageBitmap(frame);
        stopCamera();
        render(d);
      }
    }, 700);
  }
  function stopCamera() {
    clearInterval(timer); timer = null;
    if (stream) stream.getTracks().forEach((t) => t.stop());
    stream = null;
    $("camBox").hidden = true;
  }
  $("camBtn").onclick = startCamera;
  $("camStop").onclick = stopCamera;

  // ------------------------------------------------------------------ output
  const pct = (p) => (p * 100).toFixed(1) + "%";

  function draw(d) {
    const c = $("canvas");
    if (!lastImage) return;
    const scale = lastImage.width / d.width;          // the server may have downscaled
    c.width = lastImage.width; c.height = lastImage.height;
    const g = c.getContext("2d");
    g.drawImage(lastImage, 0, 0);
    const lw = Math.max(3, c.width / 180);
    d.codes.forEach((code, i) => {
      const col = code.dangerous ? "#dc2626" : "#16a34a";
      g.lineWidth = lw; g.strokeStyle = col; g.fillStyle = col + "22";
      g.beginPath();
      code.corners.forEach(([x, y], k) => (k ? g.lineTo(x * scale, y * scale) : g.moveTo(x * scale, y * scale)));
      g.closePath(); g.fill(); g.stroke();
      const [x, y] = code.corners[0];
      const r = Math.max(14, c.width / 40);
      g.fillStyle = col;
      g.beginPath(); g.arc(x * scale, y * scale, r, 0, 7); g.fill();
      g.fillStyle = "#fff"; g.font = `700 ${Math.round(r * 1.2)}px system-ui, sans-serif`;
      g.textAlign = "center"; g.textBaseline = "middle";
      g.fillText(String(i + 1), x * scale, y * scale + 1);
    });
  }

  function render(d) {
    $("out").hidden = false;
    const n = d.codes.length, bad = d.codes.filter((c) => c.dangerous).length;
    const s = $("summary");
    s.className = "qr-summary " + (!n ? "none" : bad ? "bad" : "ok");
    s.innerHTML = "";
    s.append(el("b", "", !n ? L.none : bad ? L.danger : L.allClear));
    if (n) s.append(el("span", "muted small", " " + fmt(L.summary, { n, d: bad, ms: d.total_ms })));
    draw(d);
    const box = $("codes");
    box.innerHTML = "";
    d.codes.forEach((c, i) => {
      const card = el("div", "card qr-code " + (c.dangerous ? "bad" : "ok"));
      const h = el("h3");
      h.append(el("span", "qr-num " + (c.dangerous ? "bad" : "ok"), String(i + 1)), el("span", "", L["kind." + c.kind] || c.kind));
      card.append(h);
      card.append(el("div", "muted small", L.contents));
      card.append(el("div", "mono qr-text", c.text));
      if (c.kind === "wifi") {
        card.append(el("div", "small", L.ssid + ": " + c.fields.ssid + " · " + L.security + ": " + c.fields.security));
      }
      const notes = [...c.notes];
      c.checks.forEach((v) => v.notes.forEach((x) => { if (!notes.includes(x)) notes.push(x); }));
      if (notes.length) {
        const ul = el("ul", "findings");
        notes.forEach((k) => {
          const li = el("li", ["otpauth", "crypto", "shortener", "wifi_open"].includes(k) ? "bad" : "warn");
          li.append(el("span", "", L["note." + k] || k));
          ul.append(li);
        });
        card.append(ul);
      }
      if (c.checks.length) {
        c.checks.forEach((v) => {
          const row = el("div", "qr-check");
          const pill = el("span", "pill " + v.risk.key, v.risk.label_t || v.risk.label);
          const link = el("a", "", L.explain);
          link.href = "/?u=" + encodeURIComponent(v.url);
          row.append(pill, el("b", "", pct(v.probability)), el("span", "mono url-cell", v.url), link);
          card.append(row);
        });
      } else if (c.kind !== "url") {
        card.append(el("div", "muted small", L.noLinks));
      }
      box.append(card);
    });
    $("out").scrollIntoView({ behavior: "smooth", block: "start" });
  }
})();
