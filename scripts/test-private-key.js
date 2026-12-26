'use strict';
// Private-key (mTLS) login tests: temp data dirs, real HTTP, plus unit
// checks of server/private-key-auth.js. Never touches real data/tokens.
// Usage: node scripts/test-private-key.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const pk = require('../server/private-key-auth');

let failures = 0;
const check = (n, c, x = '') => { console.log((c ? 'PASS ' : 'FAIL ') + n + (x ? ' ' + x : '')); if (!c) failures++; };

const SECRET = 'test-proxy-secret-0123456789abcdef0123456789';
const FP = { ryan: 'aa'.repeat(32), ai: 'bb'.repeat(32), wanqing: 'cc'.repeat(32), nobody: 'dd'.repeat(32) };
const certHeaders = (cn, fp, extra = {}) => ({
  'X-Private-Key-Login': '1',
  'X-Private-Key-Verified': '1',
  'X-Private-Key-Subject': `CN=${cn},O=Ryan Philbert`,
  'X-Private-Key-Fingerprint': fp,
  'X-Private-Key-Proxy-Secret': SECRET,
  ...extra,
});

async function boot(port, env) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tendril-pk-test-'));
  process.env.TENDRIL_DATA = dataDir;
  delete require.cache[require.resolve('../server/store')];
  const store = require('../server/store');
  store.load();
  for (const b of store.db.bots) if (['emroy', 'ai', 'wanqing'].includes(b.id)) b.token_hash = store.hashToken('test-' + b.id);
  store.save();
  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server', 'index.js')], {
    env: { ...process.env, TENDRIL_DATA: dataDir, PORT: String(port), HOST: '127.0.0.1', TENDRIL_NO_BACKUP: '1', ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 50; i++) {
    try { const r = await fetch(base + '/api/health'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 200));
  }
  const api = async (method, p, { token, headers = {}, body } = {}) => {
    const r = await fetch(base + p, {
      method,
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}), ...headers },
      body: body ? JSON.stringify(body) : undefined,
    });
    let json = null; try { json = await r.json(); } catch {}
    return { status: r.status, json };
  };
  return { server, dataDir, base, api, cleanup: () => { server.kill(); fs.rmSync(dataDir, { recursive: true, force: true }); } };
}

function unitTests() {
  const cfg = pk.loadConfig({
    TENDRIL_PRIVATE_KEY_LOGIN: '1', TENDRIL_PRIVATE_KEY_PROXY_SECRET: SECRET,
    TENDRIL_PRIVATE_KEY_ALLOWLIST: JSON.stringify([
      { bot: 'emroy', cn: 'ryan', fingerprint: FP.ryan },
      { bot: 'ai', cn: 'ai-bot', fingerprint: FP.ai },
    ]),
  });
  check('unit: config enabled', cfg.enabled === true, cfg.reason || '');
  const h = {
    'x-private-key-verified': '1', 'x-private-key-subject': 'CN=ryan,O=Ryan Philbert',
    'x-private-key-fingerprint': FP.ryan, 'x-private-key-proxy-secret': SECRET,
  };
  check('unit: loopback peer resolves', pk.resolveIdentity(h, '127.0.0.1', cfg)?.bot === 'emroy');
  check('unit: spoofed headers from public peer rejected', pk.resolveIdentity(h, '203.0.113.9', cfg) === null);
  check('unit: spoofed headers from LAN peer rejected', pk.resolveIdentity(h, '192.168.0.50', cfg) === null);
  check('unit: wrong proxy secret rejected', pk.resolveIdentity({ ...h, 'x-private-key-proxy-secret': 'x'.repeat(40) }, '127.0.0.1', cfg) === null);
  check('unit: verified!=1 rejected', pk.resolveIdentity({ ...h, 'x-private-key-verified': 'true' }, '127.0.0.1', cfg) === null);
  check('unit: empty subject rejected', pk.resolveIdentity({ ...h, 'x-private-key-subject': '' }, '127.0.0.1', cfg) === null);
  check('unit: dummy e3b0 fingerprint rejected', pk.resolveIdentity({ ...h, 'x-private-key-fingerprint': pk.DUMMY_FINGERPRINT }, '127.0.0.1', cfg) === null);
  check('unit: unmapped cert rejected', pk.resolveIdentity({ ...h, 'x-private-key-subject': 'CN=mallory', 'x-private-key-fingerprint': FP.nobody }, '127.0.0.1', cfg) === null);
  check('unit: colon fingerprint accepted', pk.resolveIdentity({ ...h, 'x-private-key-fingerprint': FP.ryan.match(/../g).join(':').toUpperCase() }, '::1', cfg)?.bot === 'emroy');
  const trusted = pk.loadConfig({
    TENDRIL_PRIVATE_KEY_LOGIN: '1', TENDRIL_PRIVATE_KEY_PROXY_SECRET: SECRET,
    TENDRIL_PRIVATE_KEY_TRUSTED_PROXIES: '10.0.0.0/8',
    TENDRIL_PRIVATE_KEY_ALLOWLIST: JSON.stringify([{ bot: 'emroy', cn: 'ryan', fingerprint: FP.ryan }]),
  });
  check('unit: configured trusted proxy CIDR resolves', pk.resolveIdentity(h, '10.1.2.3', trusted)?.bot === 'emroy');
  check('unit: disabled without LOGIN=1', pk.loadConfig({ TENDRIL_PRIVATE_KEY_PROXY_SECRET: SECRET, TENDRIL_PRIVATE_KEY_ALLOWLIST: '[{"bot":"emroy","cn":"ryan"}]' }).enabled === false);
  check('unit: disabled with short secret', pk.loadConfig({ TENDRIL_PRIVATE_KEY_LOGIN: '1', TENDRIL_PRIVATE_KEY_PROXY_SECRET: 'short', TENDRIL_PRIVATE_KEY_ALLOWLIST: '[{"bot":"emroy","cn":"ryan"}]' }).enabled === false);
  check('unit: disabled with no allowlist', pk.loadConfig({ TENDRIL_PRIVATE_KEY_LOGIN: '1', TENDRIL_PRIVATE_KEY_PROXY_SECRET: SECRET }).enabled === false);
  let threw = false;
  try { pk.parseAllowlist([{ bot: 'emroy', cn: 'ai-bot', fingerprint: FP.ai }]); } catch { threw = true; }
  check('unit: ai-bot can never map to emroy', threw);
  threw = false;
  try { pk.parseAllowlist([{ bot: 'emroy', cn: 'ryan', fingerprint: pk.DUMMY_FINGERPRINT }]); } catch { threw = true; }
  check('unit: dummy fingerprint cannot be allowlisted', threw);
  const loginHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  check('ui: private-key button carries fingerprint emote', loginHtml.includes('<button id="pkenter">🫆 Sign in with private key</button>'));
}

async function disabledTests() {
  const { api, cleanup } = await boot(18744, {});
  try {
    let r = await api('GET', '/api/auth/private-key/status', { headers: certHeaders('ryan', FP.ryan) });
    check('disabled by default: status', r.status === 200 && r.json.data.enabled === false && r.json.data.available === false);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', FP.ryan) });
    check('disabled by default: login 401 even with perfect headers', r.status === 401, r.status);
    r = await api('GET', '/api/me', { token: 'test-ai' });
    check('disabled: bearer token still works', r.status === 200 && r.json.data.id === 'ai');
    r = await api('POST', '/api/ui-session');
    check('disabled: ui auto-login fallback still works', r.status === 200 && r.json.data.bot === 'emroy');
  } finally { cleanup(); }
}

async function enabledTests() {
  const allowFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'tendril-pk-allow-')), 'allowlist.json');
  const entries = [
    { bot: 'emroy', cn: 'ryan', fingerprint: FP.ryan },
    { bot: 'ai', cn: 'ai-bot', fingerprint: FP.ai },
    { bot: 'wanqing', cn: 'wanqing' }, // CN-only fallback entry
  ];
  fs.writeFileSync(allowFile, JSON.stringify(entries), { mode: 0o600 });
  const { api, cleanup } = await boot(18745, {
    TENDRIL_PRIVATE_KEY_LOGIN: '1',
    TENDRIL_PRIVATE_KEY_PROXY_SECRET: SECRET,
    TENDRIL_PRIVATE_KEY_ALLOWLIST_FILE: allowFile,
  });
  try {
    // No certificate / dummy / unmapped / spoof attempts all fail closed.
    let r = await api('POST', '/api/auth/private-key', { headers: { 'X-Private-Key-Login': '1' } });
    check('no cert 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', FP.ryan, { 'X-Private-Key-Verified': '0' }) });
    check('verified=0 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('', pk.DUMMY_FINGERPRINT, { 'X-Private-Key-Subject': '' }) });
    check('empty subject + dummy fingerprint 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', pk.DUMMY_FINGERPRINT) });
    check('dummy fingerprint with subject 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('mallory', FP.nobody) });
    check('unmapped cert 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', FP.ai) });
    check('fingerprint pin mismatch 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ai-bot', FP.ryan) });
    check('ai-bot cert cannot become emroy 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', FP.ryan, { 'X-Private-Key-Proxy-Secret': 'spoofed-secret-0123456789abcdef0123' }) });
    check('wrong proxy secret (spoof) 401', r.status === 401, r.status);
    const noLoginHeader = certHeaders('ryan', FP.ryan); delete noLoginHeader['X-Private-Key-Login'];
    r = await api('POST', '/api/auth/private-key', { headers: noLoginHeader });
    check('missing X-Private-Key-Login header 401 (login CSRF)', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', FP.ryan, { 'Sec-Fetch-Site': 'cross-site' }) });
    check('cross-site fetch 401', r.status === 401, r.status);
    r = await api('GET', '/api/auth/private-key/status');
    check('status without cert: enabled, not available', r.json.data.enabled === true && r.json.data.available === false && r.json.data.bot === null);
    r = await api('GET', '/api/auth/private-key/status', { headers: certHeaders('ai-bot', FP.ai) });
    check('status with ai cert: ai/agent', r.json.data.available === true && r.json.data.bot === 'ai' && r.json.data.role === 'agent');

    // Owner: Ryan -> emroy.
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', FP.ryan) });
    check('ryan private-key login 200', r.status === 200 && r.json.data.bot === 'emroy' && r.json.data.role === 'owner' && !!r.json.data.token, r.status);
    const emroyTok = r.json.data.token;
    r = await api('GET', '/api/me', { token: emroyTok });
    check('emroy session /api/me owner', r.status === 200 && r.json.data.id === 'emroy' && r.json.data.role === 'owner');
    r = await api('GET', '/api/archive/bots', { token: emroyTok });
    check('emroy session owner archive listing 200', r.status === 200);
    r = await api('GET', '/api/bot-tokens', { token: emroyTok });
    check('emroy session bot-tokens 200', r.status === 200);

    // Bot: ai-bot -> ai, not owner; archive scoped to ai.
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ai-bot', FP.ai) });
    check('ai-bot private-key login 200 as ai/agent', r.status === 200 && r.json.data.bot === 'ai' && r.json.data.role === 'agent', r.status);
    const aiTok = r.json.data.token;
    r = await api('GET', '/api/me', { token: aiTok });
    check('ai session /api/me agent', r.json.data.id === 'ai' && r.json.data.role === 'agent');
    r = await api('GET', '/api/archive/bots', { token: aiTok });
    check('ai session owner archive listing 404', r.status === 404, r.status);
    r = await api('GET', '/api/bot-tokens', { token: aiTok });
    check('ai session bot-tokens 403', r.status === 403, r.status);
    r = await api('POST', '/api/archive/categories', { token: aiTok, body: { name: 'pk-test' } });
    check('ai session creates own archive category', r.status === 201, r.status);
    const catId = r.json.data.id;
    r = await api('POST', `/api/archive/categories/${catId}/items`, { token: aiTok, body: { kind: 'note', title: 'pk note', body: 'secret' } });
    const itemId = r.json.data.id;
    check('ai session creates own archive item', r.status === 201, r.status);

    // CN-only fallback mapping: wanqing, archive-isolated from ai.
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('wanqing', FP.wanqing) });
    check('wanqing CN-only login 200', r.status === 200 && r.json.data.bot === 'wanqing', r.status);
    const wanTok = r.json.data.token;
    r = await api('GET', `/api/archive/categories/${catId}`, { token: wanTok });
    check('wanqing session cannot read ai archive category 404', r.status === 404, r.status);
    r = await api('GET', `/api/archive/items/${itemId}`, { token: wanTok });
    check('wanqing session cannot read ai archive item 404', r.status === 404, r.status);
    r = await api('GET', '/api/archive', { token: wanTok });
    check('wanqing session own archive empty', r.status === 200 && r.json.data.bot === 'wanqing' && r.json.data.item_count === 0);
    // Owner session reads ai archive through the owner route.
    r = await api('GET', `/api/archive/bots/ai/categories/${catId}`, { token: emroyTok });
    check('emroy session reads ai archive via owner route', r.status === 200 && r.json.data.items.length === 1);

    // Fallbacks unchanged.
    r = await api('GET', '/api/me', { token: 'test-ai' });
    check('bearer token still works', r.status === 200 && r.json.data.id === 'ai');
    r = await api('POST', '/api/ui-session');
    check('ui auto-login fallback still works', r.status === 200 && r.json.data.bot === 'emroy');
    r = await api('GET', '/api/me', { token: 'nonsense' });
    check('bad token still 401', r.status === 401, r.status);

    // Logout revokes the session.
    r = await api('POST', '/api/auth/logout', { token: wanTok, body: {} });
    check('logout 200', r.status === 200);
    r = await api('GET', '/api/me', { token: wanTok });
    check('logged-out session 401', r.status === 401, r.status);

    // Revocation: removing ai from the allowlist kills its live session.
    fs.writeFileSync(allowFile, JSON.stringify(entries.filter(e => e.bot !== 'ai')), { mode: 0o600 });
    const future = new Date(Date.now() + 5000);
    fs.utimesSync(allowFile, future, future);
    r = await api('GET', '/api/me', { token: aiTok });
    check('allowlist removal revokes ai session 401', r.status === 401, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ai-bot', FP.ai) });
    check('allowlist removal blocks new ai login 401', r.status === 401, r.status);
    r = await api('GET', '/api/me', { token: emroyTok });
    check('emroy session unaffected by ai revocation', r.status === 200);
  } finally { cleanup(); fs.rmSync(path.dirname(allowFile), { recursive: true, force: true }); }
}

async function publicTests() {
  const { api, cleanup } = await boot(18746, {
    TENDRIL_PUBLIC: '1',
    TENDRIL_PRIVATE_KEY_LOGIN: '1',
    TENDRIL_PRIVATE_KEY_PROXY_SECRET: SECRET,
    TENDRIL_PRIVATE_KEY_ALLOWLIST: JSON.stringify([{ bot: 'emroy', cn: 'ryan', fingerprint: FP.ryan }]),
  });
  try {
    let r = await api('POST', '/api/ui-session');
    check('public mode: ui auto-login 403', r.status === 403, r.status);
    r = await api('POST', '/api/auth/private-key', { headers: certHeaders('ryan', FP.ryan) });
    check('public mode: private-key login still 200', r.status === 200 && r.json.data.bot === 'emroy', r.status);
    r = await api('GET', '/api/me', { token: 'test-ai' });
    check('public mode: bearer still works', r.status === 200);
  } finally { cleanup(); }
}

(async () => {
  unitTests();
  await disabledTests();
  await enabledTests();
  await publicTests();
  console.log(failures ? `\n${failures} FAILURE(S)` : '\nALL PASS');
  process.exit(failures ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
