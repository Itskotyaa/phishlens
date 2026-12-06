/*
 * PhishLens browser extension - which links belong to which site.
 * Shared by the content script and the popup, so both apply the same rules.
 */

// suffixes under which two registered domains are different owners even though they
// share the last two labels (a compact subset of the Public Suffix List)
const MULTI_SUFFIX = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz',
  'com.kz', 'org.kz', 'edu.kz', 'gov.kz', 'net.kz', 'com.ru', 'org.ru', 'com.ua', 'org.ua', 'com.tr',
  'com.br', 'co.jp', 'co.kr', 'co.in', 'com.cn', 'com.pl', 'com.mx', 'co.za', 'com.sg', 'com.hk']);
// shared platforms where every subdomain belongs to a different person
const SHARED = ['web.app', 'firebaseapp.com', 'github.io', 'blogspot.com', 'netlify.app', 'vercel.app',
  'pages.dev', 'workers.dev', 'herokuapp.com', 'glitch.me', 'wixsite.com', 'weebly.com', '000webhostapp.com',
  'azurewebsites.net', 'appspot.com', 'ngrok-free.app', 'ngrok.io', 'repl.co', 'onrender.com',
  'godaddysites.com', 'webflow.io', 'framer.app', 'sharepoint.com', 'myshopify.com'];

function isLocalHost(h) {
  return h === 'localhost' || h.endsWith('.localhost') || h === '0.0.0.0' || h === '[::1]' ||
    /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h);
}

function site(host) {
  host = host.toLowerCase().replace(/\.$/, '');
  if (/^[\d.]+$/.test(host) || host.startsWith('[')) return host;
  for (const s of SHARED) if (host === s || host.endsWith('.' + s)) return host;
  const p = host.split('.');
  if (p.length <= 2) return host;
  const two = p.slice(-2).join('.');
  return MULTI_SUFFIX.has(two) ? p.slice(-3).join('.') : two;
}

function redirectTarget(u) {
  for (const v of u.searchParams.values()) {
    if (/^https?:\/\//i.test(v)) {
      try { return new URL(v); } catch (e) { /* not a URL */ }
    }
  }
  return null;
}

