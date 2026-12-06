/*
 * PhishLens browser extension - service worker.
 *
 * The only component that talks to the network, and it talks to one address: the
 * PhishLens server on this computer. Nothing is sent to any third party.
 */

const DEFAULT_ENDPOINT = 'http://127.0.0.1:5000';
const LOCAL_SERVER = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?\/?$/i;

async function endpoint() {
  const { endpoint } = await chrome.storage.local.get('endpoint');
  // the setting is the address of the local PhishLens server; anything else (for example
  // a site the user meant to check) would break the extension, so fall back to the default
  if (!endpoint || !LOCAL_SERVER.test(endpoint.trim())) {
    if (endpoint) await chrome.storage.local.set({ endpoint: DEFAULT_ENDPOINT });
    return DEFAULT_ENDPOINT;
  }
  return endpoint.trim().replace(/\/+$/, '');
}

async function scan(urls) {
  const base = await endpoint();
  const res = await fetch(`${base}/api/v1/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ urls }),
  });
  if (!res.ok) throw new Error(`PhishLens server answered ${res.status}`);
  return res.json();
}

async function call(method, path, body) {
  const base = await endpoint();
  const res = await fetch(`${base}${path}`, {
    method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`PhishLens server answered ${res.status}`);
  return res.json();
}

async function health() {
  const base = await endpoint();
  const res = await fetch(`${base}/api/v1/health`);
  if (!res.ok) throw new Error(`PhishLens server answered ${res.status}`);
  return { ...(await res.json()), endpoint: base };
}


chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const done = p => p.then(data => sendResponse({ ok: true, data }))
                     .catch(err => sendResponse({ ok: false, error: String(err.message || err) }));
  if (msg.type === 'scan') done(scan(msg.urls));
  else if (msg.type === 'health') done(health());
  else if (msg.type === 'feedback')
    done(call('POST', '/api/v1/feedback', { url: msg.url, label: msg.label || 'legitimate', source: 'extension' }));
  else if (msg.type === 'trusted') done(call('GET', '/api/v1/trusted'));
  else if (msg.type === 'qr') done(call('POST', '/api/v1/qr', { image: msg.image }));
  else if (msg.type === 'untrust') done(call('DELETE', '/api/v1/trusted/' + encodeURIComponent(msg.domain)));
  else if (msg.type === 'open') done(endpoint().then(base => chrome.tabs.create({ url: base + '/?u=' + encodeURIComponent(msg.url) })));
  else if (msg.type === 'badge') {
    const n = msg.count | 0;
    chrome.action.setBadgeText({ tabId: sender.tab?.id, text: n ? String(n) : '' });
    chrome.action.setBadgeBackgroundColor({ tabId: sender.tab?.id, color: '#dc2626' });
    sendResponse({ ok: true });
  } else return false;
  return true;    // keep the message channel open for the async answer
});
