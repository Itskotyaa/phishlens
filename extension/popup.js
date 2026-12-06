const $ = id => document.getElementById(id);
const M = (k, subs) => chrome.i18n.getMessage(k, subs) || k;
const RISK = { 'High risk': 'riskHigh', 'Elevated risk': 'riskElevated', 'Caution: shared hosting': 'riskCaution' };
const DEFAULT_ENDPOINT = 'http://127.0.0.1:5000';
const LOCAL_SERVER = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?\/?$/i;
const esc = s => String(s).replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));

document.documentElement.lang = chrome.i18n.getUILanguage();
document.querySelectorAll('[data-i18n]').forEach(e => { e.textContent = M(e.dataset.i18n); });
document.querySelectorAll('[data-i18n-ph]').forEach(e => { e.placeholder = M(e.dataset.i18nPh); });

let serverBase = DEFAULT_ENDPOINT;
let currentSite = null;

async function init() {
  const { endpoint } = await chrome.storage.local.get('endpoint');
  $('endpoint').value = endpoint && LOCAL_SERVER.test(endpoint) ? endpoint : DEFAULT_ENDPOINT;
  const reply = await chrome.runtime.sendMessage({ type: 'health' }).catch(() => null);
  if (reply && reply.ok) {
    serverBase = reply.data.endpoint || DEFAULT_ENDPOINT;
    $('dot').className = 'dot up';
    const m = reply.data.model || {};
    $('status').textContent = M('connected', [String(m.features || 80), reply.data.method]);
  } else {
    $('dot').className = 'dot down';
    $('status').textContent = M('notRunning');
  }
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  try {
    const u = tab?.url ? new URL(tab.url) : null;
    currentSite = u && /^https?:$/.test(u.protocol) && !isLocalHost(u.hostname) ? site(u.hostname) : null;
  } catch (e) { currentSite = null; }
  await drawSiteToggle();
}

async function drawSiteToggle() {
  const b = $('toggleSite');
  if (!currentSite) { b.hidden = true; return; }
  const { disabledSites = [] } = await chrome.storage.local.get('disabledSites');
  const off = disabledSites.includes(currentSite);
  b.hidden = false;
  b.textContent = off ? M('enableSite', [currentSite]) : M('disableSite', [currentSite]);
  b.onclick = async () => {
    const list = new Set(disabledSites);
    off ? list.delete(currentSite) : list.add(currentSite);
    await chrome.storage.local.set({ disabledSites: [...list] });
    await drawSiteToggle();
    $('list').innerHTML = '<li class="none">' + esc(M('reloadToApply')) + '</li>';
  };
}

// ---- check one link typed by the user
async function checkOne() {
  let u = $('checkUrl').value.trim();
  if (!u) return;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = 'http://' + u;
  $('checkOut').textContent = '…';
  const reply = await chrome.runtime.sendMessage({ type: 'scan', urls: [u] }).catch(() => null);
  if (!reply || !reply.ok) { $('checkOut').innerHTML = '<span class="err">' + esc(M('unreachable')) + '</span>'; return; }
  const r = reply.data.results[0];
  const cls = r.risk_key === 'high' ? 'high' : r.risk_key === 'elevated' ? 'elevated' : r.risk_key === 'caution' ? 'caution' : 'safe';
  const label = r.trusted_by_user ? M('trustedByYou')
    : r.verdict === 'Phishing' || r.verdict === 'Uncertain' ? M(RISK[r.risk_level] || 'riskHigh') : M('verdictSafe');
  const more = serverBase + '/?u=' + encodeURIComponent(u);
  $('checkOut').innerHTML = `<b class="${cls}">${esc(label)}</b> · ${esc(M('probability', [(r.probability * 100).toFixed(1)]))}
    · <a href="#" id="more">${esc(M('explainMore'))}</a>
    ${r.verdict === 'Phishing' ? `<div><button class="mini ok" id="checkNot">✓ ${esc(M('menuNotPhishing'))}</button></div>` : ''}`;
  $('more').onclick = e => { e.preventDefault(); chrome.tabs.create({ url: more }); };
  if ($('checkNot')) $('checkNot').onclick = async () => {
    const res = await notPhishing(u);
    if (res) { $('checkOut').innerHTML = `<b class="safe">✓ ${esc(res)}</b>`; loadTrusted(); }
  };
}

// returns a confirmation text, or null after showing the problem
async function notPhishing(url) {
  const reply = await chrome.runtime.sendMessage({ type: 'feedback', url, label: 'legitimate' }).catch(() => null);
  if (!reply || !reply.ok) { $('status').textContent = M('unreachable'); return null; }
  if (!reply.data.trusted) { $('status').textContent = M('menuCannotTrust', [reply.data.note || '']); return null; }
  return M('menuTrusted', [reply.data.domain]);
}

$('checkBtn').addEventListener('click', checkOne);
$('checkUrl').addEventListener('keydown', e => { if (e.key === 'Enter') checkOne(); });

// ---- scan the open page (same rules as the content script: other sites only)
$('rescan').addEventListener('click', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;
  const here = currentSite;
  const [{ result: urls } = {}] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: () => [...new Set([...document.querySelectorAll('a[href]')]
      .map(a => a.href).filter(h => /^https?:/i.test(h)))].slice(0, 600),
  }).catch(() => [{}]);
  const external = (urls || []).filter(h => {
    try {
      const host = new URL(h).hostname;
      return !isLocalHost(host) && site(host) !== here;
    } catch (e) { return false; }
  }).slice(0, 400);
  if (!external.length) { $('list').innerHTML = '<li class="none">' + esc(M('noLinks')) + '</li>'; return; }
  const reply = await chrome.runtime.sendMessage({ type: 'scan', urls: external }).catch(() => null);
  if (!reply || !reply.ok) { $('status').textContent = M('unreachable'); return; }
  const risky = reply.data.results
    .filter(r => r.risk_key === 'high' || r.risk_key === 'elevated' || r.risk_key === 'caution')
    .sort((a, b) => b.probability - a.probability);
  $('status').textContent = M('checked', [String(reply.data.count), reply.data.total_ms.toFixed(0)]);
  $('list').innerHTML = risky.length
    ? risky.map((r, i) => `<li><span class="tag ${r.risk_key}">${esc(M(RISK[r.risk_level] || r.risk_level))}</span>
        <button class="mini ok" data-i="${i}">✓ ${esc(M('notPhishingShort'))}</button>
        <span class="u">${esc(r.url)}</span></li>`).join('')
    : '<li class="none">' + esc(M('noneSuspicious')) + '</li>';
  $('list').querySelectorAll('button[data-i]').forEach(b => b.onclick = async () => {
    const res = await notPhishing(risky[+b.dataset.i].url);
    if (res) { b.closest('li').innerHTML = `<span class="u">✓ ${esc(res)}</span>`; loadTrusted(); }
  });
});

// ---- QR codes visible on the screen
$('qrScan').addEventListener('click', async () => {
  let shot;
  try { shot = await chrome.tabs.captureVisibleTab(null, { format: 'png' }); }
  catch (e) { $('list').innerHTML = '<li class="none">' + esc(M('qrNoCapture')) + '</li>'; return; }
  $('list').innerHTML = '<li class="none">…</li>';
  const reply = await chrome.runtime.sendMessage({ type: 'qr', image: shot }).catch(() => null);
  if (!reply || !reply.ok) { $('list').innerHTML = '<li class="none">' + esc(M('unreachable')) + '</li>'; return; }
  const codes = reply.data.codes;
  if (!codes.length) { $('list').innerHTML = '<li class="none">' + esc(M('qrNone')) + '</li>'; return; }
  $('list').innerHTML = codes.map((c, i) => {
    const worst = c.checks.reduce((a, b) => (!a || b.probability > a.probability ? b : a), null);
    const tag = c.dangerous ? `<span class="tag high">${esc(M('qrDanger'))}</span>` : `<span class="tag ok">${esc(M('qrOk'))}</span>`;
    const p = worst ? ` · ${(worst.probability * 100).toFixed(1)}%` : '';
    const btn = worst && worst.risk.verdict === 'Phishing'
      ? ` <button class="mini ok" data-q="${i}">✓ ${esc(M('notPhishingShort'))}</button>` : '';
    return `<li>${tag}${esc(p)}${btn}<span class="u">${esc(c.text)}</span></li>`;
  }).join('');
  $('list').querySelectorAll('button[data-q]').forEach(b => b.onclick = async () => {
    const c = codes[+b.dataset.q];
    const res = await notPhishing(c.checks[0].url);
    if (res) { b.closest('li').innerHTML = `<span class="u">✓ ${esc(res)}</span>`; loadTrusted(); }
  });
});

// ---- the user's allow-list (settings)
async function loadTrusted() {
  const reply = await chrome.runtime.sendMessage({ type: 'trusted' }).catch(() => null);
  const box = $('trusted');
  if (!reply || !reply.ok) { box.innerHTML = ''; return; }
  const list = reply.data.trusted;
  box.innerHTML = list.length
    ? list.map((t, i) => `<li><b>${esc(t.domain)}</b> <button class="mini" data-d="${i}">${esc(M('remove'))}</button></li>`).join('')
    : '<li class="none">' + esc(M('trustedEmpty')) + '</li>';
  box.querySelectorAll('button[data-d]').forEach(b => b.onclick = async () => {
    await chrome.runtime.sendMessage({ type: 'untrust', domain: list[+b.dataset.d].domain }).catch(() => null);
    loadTrusted();
  });
}

// ---- server address (settings)
$('save').addEventListener('click', async () => {
  const v = $('endpoint').value.trim();
  if (!LOCAL_SERVER.test(v)) {
    $('endpointErr').hidden = false;
    $('endpointErr').textContent = M('endpointInvalid');
    return;
  }
  $('endpointErr').hidden = true;
  await chrome.storage.local.set({ endpoint: v });
  init();
});

init();
loadTrusted();
