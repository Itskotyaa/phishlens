/*
 * PhishLens browser extension - content script.
 *
 * Collects the links of the page, asks the local detector about them and marks the
 * dangerous ones in an overlay layer above the page. Runs once on load and again when the page adds links.
 *
 * What is checked, and why:
 *   - only links that lead to ANOTHER site. A link inside the site the user is already
 *     on is as trustworthy as the page itself, so judging it adds noise, not safety;
 *   - except when such a link is a redirector (steamcommunity.com/linkfilter/?u=…,
 *     google.com/url?q=…): then the site it forwards to is checked instead;
 *   - never pages or links on the user's own machine or local network (the PhishLens
 *     application itself runs on 127.0.0.1);
 *   - never on sites the user switched off in the popup.
 */

const SEEN = new Map();          // url -> result row
const MAX_PER_PASS = 400;
const MARK = 'data-phishlens';
const M = (k, subs) => { try { return chrome.i18n.getMessage(k, subs) || k; } catch (e) { return k; } };

// When the extension is reloaded or updated, the copies of this script already running in
// open tabs lose their connection to it and every chrome.* call throws ("Extension context
// invalidated"). Such an orphaned copy stops quietly instead of filling the error log.
let orphaned = false;
function alive() {
  try { if (chrome.runtime && chrome.runtime.id) return true; } catch (e) { /* invalidated */ }
  orphaned = true;
  return false;
}
function send(msg) {
  if (orphaned || !alive()) return Promise.resolve(null);
  try { return chrome.runtime.sendMessage(msg).catch(() => null); }
  catch (e) { orphaned = true; return Promise.resolve(null); }
}
const RISK = { 'High risk': 'riskHigh', 'Elevated risk': 'riskElevated', 'Caution: shared hosting': 'riskCaution' };
// site(), isLocalHost() and redirectTarget() come from site.js (loaded first)

const HERE = site(location.hostname);

// the URL that should be judged for a link, or null when the link needs no check
function toCheck(href) {
  let u;
  try { u = new URL(href); } catch (e) { return null; }
  if (!/^https?:$/.test(u.protocol) || isLocalHost(u.hostname)) return null;
  if (site(u.hostname) !== HERE) return u.href;
  const t = redirectTarget(u);
  if (t && !isLocalHost(t.hostname) && site(t.hostname) !== HERE) return t.href;
  return null;
}

function candidates() {
  const out = new Map();
  for (const a of document.querySelectorAll('a[href]')) {
    if (a.hasAttribute(MARK)) continue;
    const target = toCheck(a.href);
    if (!target) { a.setAttribute(MARK, 'skip'); continue; }
    if (!out.has(target)) out.set(target, []);
    out.get(target).push(a);
    if (out.size >= MAX_PER_PASS) break;
  }
  return out;
}

// ---- marking -------------------------------------------------------------------
// Marks are drawn in a separate overlay layer (inside a closed shadow root) placed over the
// page, not inside the links themselves. Page styles therefore cannot distort them (fonts,
// transforms, layout of complex links such as search results), and the page layout is
// never changed. The overlay ignores the mouse, so the links stay clickable.
const FLAGGED = new Map();                     // anchor -> row
let layer = null, frame = 0;

function overlay() {
  if (layer) return layer;
  const host = document.createElement('phishlens-overlay');
  host.style.cssText = 'all:initial!important;position:absolute!important;left:0!important;top:0!important;' +
    'width:0!important;height:0!important;z-index:2147483647!important;pointer-events:none!important;display:block!important';
  const root = host.attachShadow({ mode: 'closed' });
  root.innerHTML = `<style>
    :host { all: initial; }
    .box { position: absolute; box-sizing: border-box; border-radius: 5px; pointer-events: none; }
    .box.high { border: 2px solid #dc2626; background: rgba(220, 38, 38, .07); }
    .box.elevated { border: 1.5px dashed #d97706; }
    .box.caution { border: 1.5px dotted #64748b; }
    .tag { position: absolute; pointer-events: auto; cursor: pointer; white-space: nowrap; box-sizing: border-box;
           user-select: none;
           font: 700 10.5px/15px "Segoe UI", Roboto, Arial, sans-serif; letter-spacing: .2px;
           text-transform: none; font-style: normal; font-variant: normal; font-feature-settings: normal;
           color: #fff; background: #dc2626; padding: 1px 7px 1px 6px; border-radius: 8px;
           box-shadow: 0 1px 3px rgba(0, 0, 0, .35); direction: ltr; }
    .tag:hover { background: #b91c1c; }
    .menu, .toast { position: absolute; pointer-events: auto; box-sizing: border-box; direction: ltr; text-align: left;
           font: 400 13px/1.45 "Segoe UI", Roboto, Arial, sans-serif; text-transform: none; letter-spacing: normal;
           color: #14213d; background: #fff; border: 1px solid #cbd3e1; border-radius: 10px;
           box-shadow: 0 8px 28px rgba(15, 23, 42, .28); }
    .menu { width: 290px; padding: 12px 14px; }
    .menu b { font-weight: 700; }
    .menu .t { font-weight: 700; color: #b91c1c; margin: 0 22px 2px 0; }
    .menu .d { color: #4a5568; word-break: break-all; margin-bottom: 10px; font-size: 12px; }
    .menu .x { position: absolute; right: 8px; top: 6px; border: 0; background: none; font: 18px/1 Arial, sans-serif;
               color: #6b7488; cursor: pointer; padding: 2px 4px; }
    .menu button.a { display: block; width: 100%; margin-top: 6px; padding: 7px 10px; border-radius: 7px; cursor: pointer;
               font: 600 13px/1.3 "Segoe UI", Roboto, Arial, sans-serif; text-align: left; }
    .menu .ok { color: #166534; background: #f0fdf4; border: 1px solid #86efac; }
    .menu .ok:hover { background: #dcfce7; }
    .menu .more { color: #3730a3; background: #fff; border: 1px solid #cbd3e1; }
    .menu .more:hover { background: #eef0fe; }
    .menu .h { color: #6b7488; font-size: 11.5px; margin-top: 3px; }
    .menu .err { color: #b91c1c; font-size: 12px; margin-top: 8px; }
    .toast { white-space: nowrap; padding: 8px 12px; color: #166534; background: #f0fdf4; border-color: #86efac; font-weight: 600; }
    @media (prefers-color-scheme: dark) {
      .menu { color: #e9edf5; background: #1b2130; border-color: #2c3650; }
      .menu .d, .menu .h { color: #98a2b8; }
      .menu .more { color: #c7d2fe; background: #1b2130; border-color: #2c3650; }
      .menu .ok { color: #86efac; background: #12261b; border-color: #166534; }
    }
  </style><div id="l"></div>`;
  (document.body || document.documentElement).appendChild(host);
  layer = root.getElementById('l');
  return layer;
}

// the area a link actually occupies: some sites (search results) put a heading inside the
// link that overflows the link's own box, so the visible children are included too
function areaOf(a) {
  const b = a.getBoundingClientRect();
  let L = b.left, T = b.top, R = b.right, B = b.bottom, n = 0;
  if (b.width === 0 && b.height === 0) { L = T = Infinity; R = B = -Infinity; }
  for (const k of a.querySelectorAll('*')) {
    if (++n > 40) break;
    const r = k.getBoundingClientRect();
    if (!r.width || !r.height) continue;
    if (isFinite(T) && (r.top > B + 40 || r.bottom < T - 40)) continue;   // stray, far away
    L = Math.min(L, r.left); T = Math.min(T, r.top); R = Math.max(R, r.right); B = Math.max(B, r.bottom);
  }
  if (!isFinite(L)) return b;
  return { left: L, top: T, right: R, bottom: B, width: R - L, height: B - T };
}

function place() {
  frame = 0;
  const L = overlay();
  const sx = window.scrollX, sy = window.scrollY, vw = document.documentElement.clientWidth;
  // the host is positioned against the document; compensate if the page shifted it
  const hostRect = L.getRootNode().host.getBoundingClientRect();
  const ox = -hostRect.left - sx, oy = -hostRect.top - sy;
  for (const [a, row] of FLAGGED) {
    let el = a.__phishlens;
    if (!a.isConnected) { if (el) { el.box.remove(); el.tag && el.tag.remove(); } FLAGGED.delete(a); continue; }
    if (!el) {
      el = { box: document.createElement('div'), tag: null };
      el.box.className = 'box ' + row.risk_key;
      L.appendChild(el.box);
      if (row.risk_key === 'high') {
        el.tag = document.createElement('div');
        el.tag.className = 'tag';
        el.tag.textContent = '⚠ ' + M('badgePhishing') + ' ' + Math.round(row.probability * 100) + '% ▾';
        el.tag.title = M('menuOpen');
        swallow(el.tag);
        el.tag.addEventListener('click', () => openMenu(a, row, el.tag));
        L.appendChild(el.tag);
      }
      a.__phishlens = el;
    }
    const r = areaOf(a);
    let visible = r.width > 0 && r.height > 0 && getComputedStyle(a).visibility !== 'hidden';
    if (visible && r.bottom > 0 && r.top < innerHeight) {            // on screen: is it covered?
      const hit = document.elementFromPoint(Math.min(Math.max(r.left + r.width / 2, 0), vw - 1),
                                            Math.min(Math.max(r.top + r.height / 2, 0), innerHeight - 1));
      if (hit && !a.contains(hit) && !hit.contains(a)) visible = false;
    }
    el.box.style.display = visible ? 'block' : 'none';
    if (el.tag) el.tag.style.display = visible ? 'block' : 'none';
    if (!visible) continue;
    const pad = 2;
    // a sticky header or toolbar sliding over the top of the link: cut the frame there
    let top = r.top - pad;
    if (r.top < innerHeight && r.bottom > 0) {
      const hit = document.elementFromPoint(Math.min(Math.max(r.left + Math.min(r.width / 2, 40), 0), vw - 1),
                                            Math.min(Math.max(r.top + 1, 0), innerHeight - 1));
      if (hit && !a.contains(hit) && !hit.contains(a)) {
        let cover = hit;
        for (let i = 0, n = hit; n && n !== document.body && i < 12; i++, n = n.parentElement) {
          const pos = getComputedStyle(n).position;
          if (pos === 'fixed' || pos === 'sticky') { cover = n; break; }
        }
        const cb = cover.getBoundingClientRect().bottom;
        if (cb > top && cb < r.bottom) top = cb;
      }
    }
    const clipped = top > r.top - pad;
    Object.assign(el.box.style, {
      left: (r.left + sx + ox - pad) + 'px', top: (top + sy + oy) + 'px',
      width: (r.width + 2 * pad) + 'px', height: (r.bottom + pad - top) + 'px',
    });
    if (el.tag) {
      // a tab sitting on the top-right corner of the frame: it never covers the text that
      // follows an inline link, and on block links (search results) it reads as a label
      const tw = el.tag.offsetWidth || 90, th = el.tag.offsetHeight || 18;
      let x = Math.min(r.right + pad - tw + 6, vw - tw - 4), y = top - th + 5;
      if (x < 4) x = 4;
      if (clipped) y = top + 3;                        // keep the tag out of the header
      if (y < 2) { x = Math.min(r.right + pad + 4, vw - tw - 4); y = r.top + (Math.min(r.height, 24) - th) / 2; }
      el.tag.style.left = (x + sx + ox) + 'px';
      el.tag.style.top = (y + sy + oy) + 'px';
    }
  }
}

function schedule() { if (!frame) frame = requestAnimationFrame(place); }

// ---- "this is not phishing" -----------------------------------------------------------
let menu = null;

function swallow(node) {           // keep the page from reacting to clicks on our controls
  for (const t of ['click', 'mousedown', 'mouseup', 'pointerdown', 'pointerup', 'touchstart'])
    node.addEventListener(t, e => { e.stopPropagation(); if (t === 'click') e.preventDefault(); });
}

function closeMenu() { if (menu) { menu.remove(); menu = null; } }

function hostOf(u) { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; } }

function openMenu(anchor, row, tag) {
  closeMenu();
  const L = overlay();
  menu = document.createElement('div');
  menu.className = 'menu';
  const host = hostOf(row.url);
  const pct = (row.probability * 100).toFixed(1);
  menu.innerHTML = `<button class="x" aria-label="close">×</button><div class="t"></div><div class="d"></div>
    <button class="a ok"></button><div class="h"></div><button class="a more"></button><div class="err" hidden></div>`;
  menu.querySelector('.t').textContent = 'PhishLens: ' + M(RISK[row.risk_level] || 'riskHigh') + ' · ' + pct + '%';
  menu.querySelector('.d').textContent = row.url;
  menu.querySelector('.ok').textContent = '✓ ' + M('menuNotPhishing');
  menu.querySelector('.h').textContent = M('menuNotPhishingHint', [site(host)]);
  menu.querySelector('.more').textContent = M('menuDetails');
  swallow(menu);
  menu.querySelector('.x').addEventListener('click', closeMenu);
  menu.querySelector('.more').addEventListener('click', () => {
    send({ type: 'open', url: row.url });
    closeMenu();
  });
  menu.querySelector('.ok').addEventListener('click', async () => {
    const err = menu.querySelector('.err');
    let reply = null;
    reply = await send({ type: 'feedback', url: row.url, label: 'legitimate' });
    if (!reply || !reply.ok) { err.hidden = false; err.textContent = M('unreachable'); return; }
    if (!reply.data.trusted) { err.hidden = false; err.textContent = M('menuCannotTrust', [reply.data.note || '']); return; }
    const box = menu.getBoundingClientRect();
    closeMenu();
    unflagDomain(reply.data.domain);
    toast(M('menuTrusted', [reply.data.domain]), box);
  });
  L.appendChild(menu);
  // under the tag, kept inside the viewport
  const t = tag.getBoundingClientRect(), mw = 290, vw = document.documentElement.clientWidth;
  const hostRect = L.getRootNode().host.getBoundingClientRect();
  let x = Math.min(Math.max(4, t.right - mw), vw - mw - 4), y = t.bottom + 6;
  if (y + menu.offsetHeight > innerHeight - 4) y = Math.max(4, t.top - menu.offsetHeight - 6);
  menu.style.left = (x - hostRect.left) + 'px';
  menu.style.top = (y - hostRect.top) + 'px';
}

document.addEventListener('mousedown', e => {
  if (menu && !e.composedPath().some(n => n && n.nodeName === 'PHISHLENS-OVERLAY')) closeMenu();
}, true);
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeMenu(); }, true);

function unflagDomain(domain) {
  const own = h => h === domain || h.endsWith('.' + domain);
  for (const [a, row] of [...FLAGGED]) {
    if (!own(hostOf(row.url))) continue;
    const el = a.__phishlens;
    if (el) { el.box.remove(); el.tag && el.tag.remove(); a.__phishlens = null; }
    FLAGGED.delete(a);
    a.setAttribute(MARK, 'trusted');
    a.removeAttribute('title');
  }
  for (const [u, row] of SEEN) if (own(hostOf(u))) SEEN.set(u, { ...row, risk_key: 'minimal', trusted_by_user: true });
  const high = [...SEEN.values()].filter(r => r.risk_key === 'high').length;
  send({ type: 'badge', count: high });
}

function toast(text, near) {
  const L = overlay();
  const n = document.createElement('div');
  n.className = 'toast';
  n.textContent = '✓ ' + text;
  L.appendChild(n);
  const hostRect = L.getRootNode().host.getBoundingClientRect();
  n.style.left = (Math.max(4, near.left) - hostRect.left) + 'px';
  n.style.top = (Math.max(4, near.top) - hostRect.top) + 'px';
  setTimeout(() => n.remove(), 3500);
}

function decorate(anchor, row) {
  anchor.setAttribute(MARK, row.risk_key);
  // 'caution': a medium score on a shared hosting platform without brand evidence (see the application)
  if (row.risk_key !== 'high' && row.risk_key !== 'elevated' && row.risk_key !== 'caution') return;
  const pct = (row.probability * 100).toFixed(1);
  anchor.title = M('tooltip', [M(RISK[row.risk_level] || row.risk_level), pct]) + '\n' + row.url;
  FLAGGED.set(anchor, row);
  schedule();
}

async function pass() {
  if (orphaned || !alive()) return;
  const map = candidates();
  const fresh = [...map.keys()].filter(u => !SEEN.has(u));
  for (const [url, anchors] of map) {            // already judged: mark the new anchors too
    const row = SEEN.get(url);
    if (row) anchors.forEach(a => decorate(a, row));
  }
  if (fresh.length) {
    const reply = await send({ type: 'scan', urls: fresh });
    if (!reply || !reply.ok) return;            // server not running, or extension reloaded            // server not running: stay silent
    for (const row of reply.data.results) {
      SEEN.set(row.url, row);
      (map.get(row.url) || []).forEach(a => decorate(a, row));
    }
  }
  const high = [...SEEN.values()].filter(r => r.risk_key === 'high').length;
  send({ type: 'badge', count: high });
}

async function start() {
  if (isLocalHost(location.hostname)) return;   // the user's own machine, PhishLens included
  let off = [];
  try { off = (await chrome.storage.local.get('disabledSites')).disabledSites || []; } catch (e) { /* none */ }
  if (off.includes(HERE)) return;
  pass();
  let timer = null;
  new MutationObserver(muts => {
    if (muts.every(m => m.target.nodeName === 'PHISHLENS-OVERLAY')) return;
    if (FLAGGED.size) schedule();
    clearTimeout(timer);
    timer = setTimeout(pass, 900);
  }).observe(document.documentElement, { childList: true, subtree: true });
  window.addEventListener('scroll', () => { if (FLAGGED.size) schedule(); }, { passive: true, capture: true });
  window.addEventListener('resize', () => { if (FLAGGED.size) schedule(); }, { passive: true });
}

start();
