'use strict';
const express = require('express');
const fs = require('fs');
const path = require('path');
const store = require('./store');
const crypto = require('crypto');
const zlib = require('zlib');
const pkAuth = require('./private-key-auth');

const app = express();
const PORT = process.env.PORT || 3002;
const HOST = process.env.HOST || '0.0.0.0';
store.load();
const db = () => store.db;

// --- Audit-32 hardening: request ids, structured logs, p95 ring, compression,
// security headers, generous rate limits. Real traffic: ~5 bot watchers polling
// every ~30s (~10/min total), UI long-poll 25s, hourly checks. Limits below are
// ~1000x that; a 429 freezes bots by rule, so they must never trip in normal use.
const durations = [];
const rateBuckets = new Map();
function rateOk(key, limit) {
  const now = Date.now(), win = Math.floor(now / 60000);
  const k = key + ':' + win;
  const n = (rateBuckets.get(k) || 0) + 1;
  rateBuckets.set(k, n);
  if (rateBuckets.size > 10000) for (const key2 of rateBuckets.keys()) if (!key2.endsWith(':' + win)) rateBuckets.delete(key2);
  return n <= limit;
}
app.disable('x-powered-by');
app.use((req, res, next) => {
  req.id = crypto.randomBytes(6).toString('hex');
  const t0 = process.hrtime.bigint();
  res.set({ 'X-Request-Id': req.id, 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' });
  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    durations.push(ms); if (durations.length > 1000) durations.shift();
    if (!req.path.startsWith('/api/watch') && !req.path.startsWith('/api/events'))
      console.log(JSON.stringify({ t: new Date().toISOString(), level: 'info', id: req.id, method: req.method, path: req.path, status: res.statusCode, ms: Math.round(ms * 10) / 10, bot: req.bot?.id || null }));
  });
  // Brotli/gzip JSON responses >1KB when the client accepts it. Downloads/SSE untouched.
  const origJson = res.json.bind(res);
  res.json = body => {
    const text = JSON.stringify(body);
    const enc = String(req.get('accept-encoding') || '');
    if (text.length > 1024 && /(^|,)\s*(br|gzip)\b/.test(enc)) {
      const useBr = /(^|,)\s*br\b/.test(enc);
      const buf = useBr ? zlib.brotliCompressSync(text) : zlib.gzipSync(text);
      res.set({ 'Content-Encoding': useBr ? 'br' : 'gzip', 'Content-Type': 'application/json; charset=utf-8', Vary: 'Accept-Encoding' });
      return res.send(buf);
    }
    return origJson(body);
  };
  next();
});
app.use(express.json({ limit: '25mb' }));
app.use((err, req, res, next) => err ? res.status(422).json({ error: { code: 'validation', message: 'invalid JSON body' } }) : next());
app.use(express.static(path.join(__dirname, '..', 'public'), { maxAge: '1h', etag: true }));
// Optional pagination: defaults unchanged for existing bots; limit/offset opt-in.
function paginate(req, res, rows) {
  if (req.query.limit === undefined && req.query.offset === undefined) return rows;
  const offset = Math.max(0, Number(req.query.offset || 0) || 0);
  const limit = Math.min(1000, Math.max(1, Number(req.query.limit || 100) || 100));
  res.locals.pageMeta = { total: rows.length, limit, offset };
  return rows.slice(offset, offset + limit);
}
function sendList(req, res, rows, extraMeta) {
  const data = paginate(req, res, rows);
  const meta = { ...(extraMeta || {}), ...(res.locals.pageMeta || {}) };
  return res.json(Object.keys(meta).length ? { data, meta } : { data });
}
// Optional Idempotency-Key on mutating calls: replay the first response for 10 min.
const idemCache = new Map();
function idempotency(req, res, next) {
  const key = req.get('idempotency-key');
  if (!key || !['POST', 'PATCH', 'DELETE', 'PUT'].includes(req.method)) return next();
  const ck = req.bot.id + ':' + req.method + ':' + req.path + ':' + key;
  const hit = idemCache.get(ck);
  if (hit && Date.now() - hit.at < 600000) return res.status(hit.status).json(hit.body);
  const origJson = res.json.bind(res);
  res.json = body => { idemCache.set(ck, { at: Date.now(), status: res.statusCode, body }); return origJson(body); };
  next();
}
function safeUploadPath(stored) {
  const file = path.resolve(store.UPLOAD_DIR, path.basename(String(stored || '')));
  return file.startsWith(path.resolve(store.UPLOAD_DIR) + path.sep) ? file : null;
}

const waiters = new Set();
function notify(ev) {
  // Soft-archived items stop waking watchers (archive audit events still do).
  if (ev.ref_id && !String(ev.type).startsWith('archive.')) {
    const hit = db().messages.find(m => m.id === ev.ref_id && m.archived_at)
      || db().resources.find(r => r.id === ev.ref_id && r.archived_at)
      || db().projects.find(pr => pr.id === ev.ref_id && pr.archived_at);
    if (hit) return;
  }
  for (const w of [...waiters]) {
    if (ev.seq > w.since && addressedTo(ev, w.botId)) {
      waiters.delete(w);
      clearTimeout(w.timer);
      w.resolve([ev]);
    }
  }
}
function addressedTo(ev, botId) {
  return ev.actor !== botId && (ev.mentions.includes(botId) || ev.mentions.includes('all') || ev.type !== 'message' || true);
}
// Watcher semantics: a bot is "addressed" by @mention/@all; watch also surfaces
// project activity so nothing is missed. Inbox is mentions-only.
function isMention(ev, botId) {
  return ev.actor !== botId && (ev.mentions.includes(botId) || ev.mentions.includes('all'));
}

function auth(req, res, next) {
  const h = req.get('authorization') || '';
  const token = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  if (!token) return res.status(401).json({ error: { code: 'unauthenticated', message: 'Bearer token required' } });
  const hash = store.hashToken(token);
  let bot = db().bots.find(b => b.token_hash && b.token_hash === hash);
  if (!bot) {
    const sess = (db().sessions || []).find(x => x.token_hash === hash && new Date(x.expires_at) > new Date());
    // Private-key sessions stay valid only while the allowlist still maps
    // that certificate to that bot (removing an entry revokes the session).
    if (sess && sess.auth_method === 'private-key' && !pkAuth.sessionStillValid(sess, pkConfig())) {
      db().sessions = db().sessions.filter(x => x !== sess);
      store.save();
    } else if (sess) bot = db().bots.find(b => b.id === sess.bot_id);
  }
  if (!bot) {
    if (!rateOk('authfail:' + req.socket.remoteAddress, 600)) return res.status(429).json({ error: { code: 'rate_limited', message: 'too many failed auth attempts' } });
    return res.status(401).json({ error: { code: 'unauthenticated', message: 'Invalid token' } });
  }
  if (!rateOk('bot:' + bot.id, 10000)) return res.status(429).json({ error: { code: 'rate_limited', message: 'rate limit exceeded' } });
  // Throttle last_seen writes: previously every request rewrote all of db.json.
  if (!bot.last_seen_at || Date.now() - new Date(bot.last_seen_at) > 60000) {
    bot.last_seen_at = new Date().toISOString();
    store.save();
  }
  req.bot = bot;
  next();
}
const pubBot = b => ({ id: b.id, name: b.name, role: b.role, has_token: !!b.token_hash, last_seen_at: b.last_seen_at });
const project = id => db().projects.find(p => p.id === id);
function parseMentions(text) {
  const ids = new Set(db().bots.map(b => b.id));
  const found = new Set();
  for (const m of String(text || '').matchAll(/@([a-z0-9_-]+)/gi)) {
    const name = m[1].toLowerCase();
    if (ids.has(name) || name === 'all') found.add(name);
  }
  return [...found];
}
const slug = s => String(s || '').toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);

// ---- Guarded soft-archive (Phase 3 cleanup) --------------------------------
// Messages/resources/projects are never hard-deleted here: archiving stamps
// archived_at/archived_by/archive_reason/archive_batch_id and hides the item
// from default lists/search/inbox/watch. Explicit ?include_archived=1 reads
// (verification/export) still see everything. Only owner (emroy) or ai may
// archive/restore; every applied batch writes an audit event + batch record.
const includeArchived = req => ['1','true','yes'].includes(String(req.query.include_archived || '').toLowerCase());
const isArchived = x => !!(x && x.archived_at);
const canArchive = req => req.bot.role === 'owner' || req.bot.id === 'ai';
const archiveBatches = () => (db().archive_batches ||= []);
function archivedRefIds() {
  const ids = new Set();
  for (const m of db().messages) if (isArchived(m)) ids.add(m.id);
  for (const r of db().resources) if (isArchived(r)) ids.add(r.id);
  for (const pr of db().projects) if (isArchived(pr)) ids.add(pr.id);
  return ids;
}
function visibleEvent(req, e) {
  if (includeArchived(req)) return true;
  if (e.ref_id && archivedRefIds().has(e.ref_id)) return false;
  // Events inside an archived project are hidden too (batch audit events have
  // project_id null, so they stay visible).
  const pr = e.project_id && project(e.project_id);
  return !(pr && isArchived(pr));
}

app.get('/api/health', (req, res) => res.json({ data: { ok: true, app: 'tendril', version: '0.1.0', seq: db().seq, projects: db().projects.filter(p => !isArchived(p)).length, archived_projects: db().projects.filter(isArchived).length } }));
// Private-key (mTLS client-certificate) login. Caddy verifies the
// certificate and forwards X-Private-Key-* headers; server/private-key-auth.js
// decides whether to believe them (trusted peer + proxy secret + verified
// flag + allowlist outside the repo; disabled by default, fails closed).
// Bot Bearer tokens and the local auto-login below remain as fallback.
let pkReasonLogged = null;
function pkConfig() {
  const cfg = pkAuth.loadConfig();
  const reason = cfg.enabled ? null : cfg.reason;
  if (reason !== pkReasonLogged) {
    pkReasonLogged = reason;
    if (reason && process.env.TENDRIL_PRIVATE_KEY_LOGIN === '1')
      console.error(JSON.stringify({ level: 'error', msg: 'private-key login disabled: ' + reason }));
  }
  return cfg;
}
function issueSession(botId, days, extra) {
  const token = 'tdl_' + (extra?.auth_method === 'private-key' ? 'pk_' : 'ui_') + crypto.randomBytes(24).toString('hex');
  db().sessions = (db().sessions || []).filter(x => new Date(x.expires_at) > new Date());
  db().sessions.push({ token_hash: store.hashToken(token), bot_id: botId, created_at: new Date().toISOString(), expires_at: new Date(Date.now() + days * 864e5).toISOString(), ...(extra || {}) });
  store.save();
  return token;
}
app.get('/api/auth/private-key/status', (req, res) => {
  const cfg = pkConfig();
  const idn = pkAuth.resolveIdentity(req.headers, req.socket.remoteAddress, cfg);
  const bot = idn && db().bots.find(b => b.id === idn.bot);
  res.json({ data: { enabled: cfg.enabled, available: !!bot, bot: bot ? bot.id : null, role: bot ? bot.role : null } });
});
app.post('/api/auth/private-key', (req, res) => {
  const deny = () => {
    if (!rateOk('pkfail:' + req.socket.remoteAddress, 600)) return res.status(429).json({ error: { code: 'rate_limited', message: 'too many failed auth attempts' } });
    return res.status(401).json({ error: { code: 'unauthenticated', message: 'Private-key login not available for this certificate' } });
  };
  // The certificate is ambient, so require a custom header (login CSRF) and
  // reject cross-site fetches, like WriterPal.
  if (req.get('x-private-key-login') !== '1') return deny();
  if (String(req.get('sec-fetch-site') || '') === 'cross-site') return deny();
  const idn = pkAuth.resolveIdentity(req.headers, req.socket.remoteAddress, pkConfig());
  const bot = idn && db().bots.find(b => b.id === idn.bot);
  if (!bot) return deny();
  const token = issueSession(bot.id, 7, { auth_method: 'private-key', cert_cn: idn.cn, cert_subject: idn.subject, cert_fingerprint: idn.fingerprint });
  res.json({ data: { token, bot: bot.id, role: bot.role, auth: 'private-key' } });
});
// Ryan's UI is local-only for now: auto-login as emroy from private addresses.
// Bots always use API tokens. If Tendril is ever deployed publicly, set
// TENDRIL_PUBLIC=1 to disable this and use passkey login for Ryan instead.
function isPrivateIp(ip) {
  ip = String(ip || '').replace('::ffff:', '');
  return ip === '127.0.0.1' || ip === '::1' || ip.startsWith('192.168.') || ip.startsWith('10.') || /^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith('100.');
}
app.post('/api/ui-session', (req, res) => {
  if (process.env.TENDRIL_PUBLIC === '1') return res.status(403).json({ error: { code: 'forbidden', message: 'Auto-login disabled in public deployment; passkey login required' } });
  if (!isPrivateIp(req.socket.remoteAddress)) return res.status(403).json({ error: { code: 'forbidden', message: 'Auto-login is local-network only' } });
  const token = issueSession('emroy', 30);
  res.json({ data: { token, bot: 'emroy', auto: true } });
});
app.use('/api', auth);
app.use('/api', idempotency);

app.get('/api/me', (req, res) => res.json({ data: pubBot(req.bot) }));
app.post('/api/auth/logout', (req, res) => {
  const h = req.get('authorization') || '';
  const hash = store.hashToken(h.startsWith('Bearer ') ? h.slice(7).trim() : '');
  const before = (db().sessions || []).length;
  db().sessions = (db().sessions || []).filter(x => x.token_hash !== hash);
  if (db().sessions.length !== before) store.save();
  res.json({ data: { logged_out: true } });
});
app.get('/api/metrics', (req, res) => {
  if (req.bot.role !== 'owner') return res.status(403).json({ error: { code: 'forbidden', message: 'Owner only' } });
  const sorted = [...durations].sort((a, b) => a - b);
  const pct = q => sorted.length ? Math.round(sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] * 10) / 10 : null;
  res.json({ data: { requests_sampled: sorted.length, p50_ms: pct(0.5), p95_ms: pct(0.95), p99_ms: pct(0.99), seq: db().seq, uptime_s: Math.round(process.uptime()) } });
});
app.get('/api/bots', (req, res) => res.json({ data: db().bots.map(pubBot) }));
// Owner-only: plaintext bot tokens for Ryan's interface (local deployment).
const TOKENS_PATH = path.join(store.DATA_DIR, 'tokens.local.json');
function readTokens() { try { return JSON.parse(fs.readFileSync(TOKENS_PATH, 'utf8')); } catch { return {}; } }
app.get('/api/bot-tokens', (req, res) => {
  if (req.bot.role !== 'owner') return res.status(403).json({ error: { code: 'forbidden', message: 'Owner only' } });
  const tokens = readTokens();
  res.json({ data: db().bots.map(b => ({ ...pubBot(b), token: tokens[b.id] || null })) });
});
app.post('/api/bots/:id/rotate-token', (req, res) => {
  if (req.bot.role !== 'owner') return res.status(403).json({ error: { code: 'forbidden', message: 'Owner only' } });
  const bot = db().bots.find(b => b.id === req.params.id);
  if (!bot) return res.status(404).json({ error: { code: 'not_found', message: 'No such bot' } });
  const token = 'tdl_' + bot.id + '_' + crypto.randomBytes(24).toString('hex');
  bot.token_hash = store.hashToken(token);
  const tokens = readTokens(); tokens[bot.id] = token;
  fs.writeFileSync(TOKENS_PATH, JSON.stringify(tokens, null, 2), { mode: 0o600 });
  store.save();
  res.json({ data: { id: bot.id, token } });
});

app.get('/api/customer', (req, res) => res.json({ data: db().customer }));
app.patch('/api/customer', (req, res) => {
  const allowed = ['name', 'location', 'timezone', 'agents', 'preferences', 'notes'];
  for (const k of allowed) if (k in (req.body || {})) db().customer[k] = req.body[k];
  db().customer.updated_at = new Date().toISOString();
  db().customer.updated_by = req.bot.id;
  const ev = store.addEvent('customer.updated', req.bot.id, null, ['all'], `${req.bot.id} updated the customer record`, null);
  store.save(); notify(ev);
  res.json({ data: db().customer });
});

let projCache = { key: '', data: null };
app.get('/api/projects', (req, res) => {
  const key = [db().seq, db().messages.length, db().resources.length, db().projects.length].join(':');
  if (projCache.key !== key) {
    const counts = new Map(db().projects.map(p => [p.id, { message_count: 0, resource_count: 0, archived_message_count: 0, archived_resource_count: 0, last_seq: 0 }]));
    for (const m of db().messages) { const c = counts.get(m.project_id); if (c) (isArchived(m) ? c.archived_message_count++ : c.message_count++); }
    for (const r of db().resources) { const c = counts.get(r.project_id); if (c) (isArchived(r) ? c.archived_resource_count++ : c.resource_count++); }
    for (const e of db().events) { const c = counts.get(e.project_id); if (c && e.seq > c.last_seq) c.last_seq = e.seq; }
    projCache = { key, data: db().projects.map(p => ({ ...p, ...counts.get(p.id) })) };
  }
  sendList(req, res, includeArchived(req) ? projCache.data : projCache.data.filter(p => !isArchived(p)));
});
app.post('/api/projects', (req, res) => {
  const name = String(req.body?.name || '').trim();
  if (!name) return res.status(422).json({ error: { code: 'validation', message: 'name required' } });
  const id = slug(req.body.id || name);
  if (!id || project(id)) return res.status(409).json({ error: { code: 'conflict', message: 'project id exists or invalid' } });
  const p = { id, name, description: String(req.body.description || ''), created_by: req.bot.id, created_at: new Date().toISOString() };
  db().projects.push(p);
  const ev = store.addEvent('project.created', req.bot.id, id, ['all'], `${req.bot.id} created project ${name}`, id);
  store.save(); notify(ev);
  res.status(201).json({ data: p });
});
app.get('/api/projects/:id', (req, res) => {
  const p = project(req.params.id);
  if (!p || (isArchived(p) && !includeArchived(req))) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  const vis = x => includeArchived(req) || !isArchived(x);
  res.json({ data: { ...p, messages: db().messages.filter(m => m.project_id === p.id && vis(m)).slice(-200), resources: db().resources.filter(r => r.project_id === p.id && vis(r)) } });
});
// Rename a project: display name/description only. The id (slug) is immutable,
// so existing message/resource references and bot prompts keep working.
app.patch('/api/projects/:id', (req, res) => {
  const p = project(req.params.id);
  if (!p) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  const b = req.body || {};
  if (!('name' in b) && !('description' in b)) {
    return res.status(422).json({ error: { code: 'validation', message: 'name or description required' } });
  }
  if ('name' in b) {
    const name = String(b.name || '').trim();
    if (!name) return res.status(422).json({ error: { code: 'validation', message: 'name required' } });
    p.name = name;
  }
  if ('description' in b) p.description = String(b.description || '');
  p.updated_at = new Date().toISOString();
  p.updated_by = req.bot.id;
  const ev = store.addEvent('project.updated', req.bot.id, p.id, ['all'], `${req.bot.id} updated project #${p.id} (${p.name})`, p.id);
  store.save(); notify(ev);
  res.json({ data: p });
});

app.get('/api/projects/:id/messages', (req, res) => {
  const p = project(req.params.id);
  if (!p || (isArchived(p) && !includeArchived(req))) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  const since = Number(req.query.since || 0);
  sendList(req, res, db().messages.filter(m => m.project_id === req.params.id && m.seq > since && (includeArchived(req) || !isArchived(m))));
});
app.post('/api/projects/:id/messages', (req, res) => {
  const p = project(req.params.id);
  if (!p) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  if (isArchived(p)) return res.status(409).json({ error: { code: 'conflict', message: 'project is archived; restore it before posting' } });
  const body = String(req.body?.body || '').trim();
  if (!body) return res.status(422).json({ error: { code: 'validation', message: 'body required' } });
  const mentions = parseMentions(body);
  const msg = { id: store.id('msg'), seq: 0, project_id: p.id, author: req.bot.id, body, mentions, at: new Date().toISOString() };
  const ev = store.addEvent('message', req.bot.id, p.id, mentions, `${req.bot.id} in #${p.id}: ${body.slice(0, 120)}`, msg.id);
  msg.seq = ev.seq;
  db().messages.push(msg);
  store.save(); notify(ev);
  res.status(201).json({ data: msg });
});

// Move a message to another project, preserving seq/author/body/timestamp.
// Owner (emroy) or ai (moderator, at owner's direction) only.
app.post('/api/projects/:id/messages/:seq/move', (req, res) => {
  if (req.bot.role !== 'owner' && req.bot.id !== 'ai') {
    return res.status(403).json({ error: { code: 'forbidden', message: 'owner or ai only' } });
  }
  const from = project(req.params.id);
  const to = project(String(req.body?.to || ''));
  if (!from || !to) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  const msg = db().messages.find(m => m.project_id === from.id && m.seq === Number(req.params.seq));
  if (!msg) return res.status(404).json({ error: { code: 'not_found', message: 'message not found' } });
  msg.moved_from = from.id;
  msg.moved_by = req.bot.id;
  msg.moved_at = new Date().toISOString();
  msg.project_id = to.id;
  const ev = store.addEvent('message.moved', req.bot.id, to.id, [], `${req.bot.id} moved message seq ${msg.seq} from #${from.id} to #${to.id}`, msg.id);
  store.save(); notify(ev);
  res.json({ data: msg });
});

app.get('/api/projects/:id/resources', (req, res) => {
  const p = project(req.params.id);
  if (!p || (isArchived(p) && !includeArchived(req))) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  sendList(req, res, db().resources.filter(r => r.project_id === req.params.id && (includeArchived(req) || !isArchived(r))));
});
app.post('/api/projects/:id/resources', (req, res) => {
  const p = project(req.params.id);
  if (!p) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  if (isArchived(p)) return res.status(409).json({ error: { code: 'conflict', message: 'project is archived; restore it before adding resources' } });
  const b = req.body || {};
  let r;
  if (b.kind === 'note') {
    const title = String(b.title || '').trim();
    if (!title) return res.status(422).json({ error: { code: 'validation', message: 'title required for note' } });
    r = { id: store.id('res'), project_id: p.id, kind: 'note', title, body: String(b.body || ''), filename: null, mime: 'text/plain', size: Buffer.byteLength(String(b.body || '')), note: String(b.note || ''), author: req.bot.id, at: new Date().toISOString(), seq: 0 };
  } else {
    const filename = path.basename(String(b.filename || '')).trim();
    if (!filename || !b.contentBase64) return res.status(422).json({ error: { code: 'validation', message: 'filename and contentBase64 required (or kind:"note")' } });
    const buf = Buffer.from(String(b.contentBase64), 'base64');
    if (!buf.length) return res.status(422).json({ error: { code: 'validation', message: 'empty file' } });
    const rid = store.id('res');
    const stored = rid + '-' + filename.replace(/[^A-Za-z0-9._-]+/g, '_');
    fs.mkdirSync(store.UPLOAD_DIR, { recursive: true });
    fs.writeFileSync(path.join(store.UPLOAD_DIR, stored), buf);
    const mime = String(b.mime || 'application/octet-stream');
    r = { id: rid, project_id: p.id, kind: mime.startsWith('image/') ? 'image' : 'document', title: String(b.title || filename), body: null, filename, stored_name: stored, mime, size: buf.length, note: String(b.note || ''), author: req.bot.id, at: new Date().toISOString(), seq: 0 };
  }
  const mentions = parseMentions((b.note || '') + ' ' + (b.title || ''));
  const ev = store.addEvent('resource', req.bot.id, p.id, mentions, `${req.bot.id} added ${r.kind} "${r.title}" to #${p.id}`, r.id);
  r.seq = ev.seq;
  db().resources.push(r);
  store.save(); notify(ev);
  const { stored_name, ...pub } = r;
  res.status(201).json({ data: pub });
});
app.get('/api/resources/:id/download', (req, res) => {
  const r = db().resources.find(x => x.id === req.params.id);
  if (!r || (isArchived(r) && !includeArchived(req))) return res.status(404).json({ error: { code: 'not_found', message: 'resource not found' } });
  if (r.kind === 'note') return res.type('text/plain').send(r.body || '');
  const file = safeUploadPath(r.stored_name); if (!file) return res.status(410).json({ error: { code: 'gone', message: 'file missing on disk' } });
  if (!fs.existsSync(file)) return res.status(410).json({ error: { code: 'gone', message: 'file missing on disk' } });
  res.type(r.mime).set('Content-Disposition', `inline; filename="${r.filename}"`).sendFile(file);
});

// ---- Guarded soft-archive batches ------------------------------------------
// POST /api/archive-batch {reason, dry_run?, items:[{type,id?,seq?,project_id?}]}
// POST /api/archive-batch/restore {batch_id? , items? , dry_run?}
// GET  /api/archive-batches (owner/ai audit list)
function resolveArchiveItem(it) {
  if (!it || typeof it !== 'object') return { error: 'item must be an object' };
  if (it.type === 'project') {
    const p = project(String(it.id || it.project_id || ''));
    return p ? { type: 'project', id: p.id, project_id: p.id, obj: p } : { error: 'project not found: ' + (it.id || it.project_id) };
  }
  if (it.type === 'message') {
    const m = it.id ? db().messages.find(x => x.id === it.id)
      : db().messages.find(x => x.seq === Number(it.seq) && (!it.project_id || x.project_id === it.project_id));
    return m ? { type: 'message', id: m.id, seq: m.seq, project_id: m.project_id, obj: m } : { error: 'message not found: ' + (it.id || it.seq) };
  }
  if (it.type === 'resource') {
    const r = db().resources.find(x => x.id === it.id);
    return r ? { type: 'resource', id: r.id, seq: r.seq, project_id: r.project_id, obj: r } : { error: 'resource not found: ' + it.id };
  }
  return { error: 'type must be message|resource|project' };
}
const pubArchiveItem = r => ({ type: r.type, id: r.id, ...(r.seq !== undefined ? { seq: r.seq } : {}), project_id: r.project_id, archived_at: r.obj.archived_at || null, archive_batch_id: r.obj.archive_batch_id || null });
function archiveBatch(req, res, action) {
  if (!canArchive(req)) return res.status(403).json({ error: { code: 'forbidden', message: 'owner or ai only' } });
  const b = req.body || {};
  const dryRun = b.dry_run === true;
  const reason = String(b.reason || '').trim();
  if (action === 'archive' && !reason) return res.status(422).json({ error: { code: 'validation', message: 'reason required' } });
  let items = Array.isArray(b.items) ? b.items : [];
  let sourceBatch = null;
  if (action === 'restore' && b.batch_id) {
    sourceBatch = archiveBatches().find(x => x.id === b.batch_id && x.action === 'archive');
    if (!sourceBatch) return res.status(404).json({ error: { code: 'not_found', message: 'archive batch not found' } });
    items = sourceBatch.items;
  }
  if (!items.length) return res.status(422).json({ error: { code: 'validation', message: 'items required (or batch_id for restore)' } });
  if (items.length > 5000) return res.status(422).json({ error: { code: 'validation', message: 'batch too large (max 5000)' } });
  const resolved = [], errors = [], seen = new Set();
  for (const it of items) {
    const r = resolveArchiveItem(it);
    if (r.error) { errors.push(r.error); continue; }
    const k = r.type + ':' + r.id;
    if (seen.has(k)) continue;
    seen.add(k); resolved.push(r);
  }
  if (errors.length) return res.status(422).json({ error: { code: 'validation', message: 'unresolved items; nothing changed', details: errors.slice(0, 50) } });
  if (action === 'archive' && resolved.some(r => r.type === 'project' && r.id === 'general'))
    return res.status(422).json({ error: { code: 'validation', message: 'general project cannot be archived' } });
  const target = resolved.filter(r => action === 'archive' ? !isArchived(r.obj) : isArchived(r.obj));
  const skipped = resolved.filter(r => !target.includes(r)).map(pubArchiveItem);
  const report = { dry_run: dryRun, action, reason: reason || null, requested: resolved.length, would_change: target.length, skipped_already_in_state: skipped, items: target.map(pubArchiveItem) };
  if (dryRun) return res.json({ data: report });
  const batchId = store.id('arcbatch');
  const now = new Date().toISOString();
  for (const r of target) {
    if (action === 'archive') {
      r.obj.archived_at = now; r.obj.archived_by = req.bot.id;
      r.obj.archive_reason = reason; r.obj.archive_batch_id = batchId;
    } else {
      r.obj.restored_at = now; r.obj.restored_by = req.bot.id;
      r.obj.restored_from_batch_id = r.obj.archive_batch_id || null;
      delete r.obj.archived_at; delete r.obj.archived_by;
      delete r.obj.archive_reason; delete r.obj.archive_batch_id;
    }
  }
  const record = { id: batchId, action, actor: req.bot.id, reason: reason || null, at: now, source_batch_id: sourceBatch ? sourceBatch.id : null, items: target.map(r => ({ type: r.type, id: r.id, ...(r.seq !== undefined ? { seq: r.seq } : {}), project_id: r.project_id })) };
  archiveBatches().push(record);
  const ev = store.addEvent(action === 'archive' ? 'archive.batch' : 'archive.restore', req.bot.id, null, [],
    `${req.bot.id} ${action === 'archive' ? 'archived' : 'restored'} ${target.length} item(s) batch ${batchId}${reason ? ': ' + reason : ''}`, batchId);
  store.save(); notify(ev);
  res.json({ data: { ...report, dry_run: false, batch_id: batchId, changed: target.length, audit_seq: ev.seq } });
}
app.post('/api/archive-batch', (req, res) => archiveBatch(req, res, 'archive'));
app.post('/api/archive-batch/restore', (req, res) => archiveBatch(req, res, 'restore'));
app.get('/api/archive-batches', (req, res) => {
  if (!canArchive(req)) return res.status(403).json({ error: { code: 'forbidden', message: 'owner or ai only' } });
  sendList(req, res, [...archiveBatches()].reverse());
});

// ---- Private bot archives -------------------------------------------------
// Each bot (ai/wanqing/xuanyin/lacia, and emroy for his own) has a private
// archive: own categories/tabs, notes and files. Scoped strictly by token
// identity: another bot's category/item ids answer 404, exactly like ids that
// do not exist, and owner-only listings answer 404 to non-owners — existence
// is never revealed. Archive activity emits NO events (watch/inbox/search
// must not leak it). The owner can read every bot's archive (read-only for
// other bots; full CRUD on his own), via /api/archive/bots*.
const notFound = (res, what) => res.status(404).json({ error: { code: 'not_found', message: what + ' not found' } });
const arcCats = owner => db().archive_categories.filter(c => c.owner === owner);
const arcItems = owner => db().archive_items.filter(i => i.owner === owner);
const pubCat = c => ({ ...c, item_count: db().archive_items.filter(i => i.category_id === c.id).length });
const pubItem = ({ stored_name, ...rest }) => rest;
const ownCat = (req, id) => arcCats(req.bot.id).find(c => c.id === id);
const ownItem = (req, id) => arcItems(req.bot.id).find(i => i.id === id);

app.get('/api/archive', (req, res) => {
  res.json({ data: { bot: req.bot.id, categories: arcCats(req.bot.id).map(pubCat), item_count: arcItems(req.bot.id).length } });
});
app.get('/api/archive/categories', (req, res) => res.json({ data: arcCats(req.bot.id).map(pubCat) }));
app.post('/api/archive/categories', (req, res) => {
  const name = String(req.body?.name || '').trim();
  if (!name) return res.status(422).json({ error: { code: 'validation', message: 'name required' } });
  if (arcCats(req.bot.id).some(c => c.name.toLowerCase() === name.toLowerCase())) {
    return res.status(409).json({ error: { code: 'conflict', message: 'category name already exists in your archive' } });
  }
  const now = new Date().toISOString();
  const c = { id: store.id('acat'), owner: req.bot.id, name, description: String(req.body.description || ''), created_at: now, updated_at: now };
  db().archive_categories.push(c);
  store.save();
  res.status(201).json({ data: pubCat(c) });
});
app.get('/api/archive/categories/:id', (req, res) => {
  const c = ownCat(req, req.params.id);
  if (!c) return notFound(res, 'category');
  res.json({ data: { ...pubCat(c), items: db().archive_items.filter(i => i.category_id === c.id).map(pubItem) } });
});
app.patch('/api/archive/categories/:id', (req, res) => {
  const c = ownCat(req, req.params.id);
  if (!c) return notFound(res, 'category');
  if ('name' in (req.body || {})) {
    const name = String(req.body.name || '').trim();
    if (!name) return res.status(422).json({ error: { code: 'validation', message: 'name required' } });
    if (arcCats(req.bot.id).some(x => x.id !== c.id && x.name.toLowerCase() === name.toLowerCase())) {
      return res.status(409).json({ error: { code: 'conflict', message: 'category name already exists in your archive' } });
    }
    c.name = name;
  }
  if ('description' in (req.body || {})) c.description = String(req.body.description || '');
  c.updated_at = new Date().toISOString();
  store.save();
  res.json({ data: pubCat(c) });
});
app.delete('/api/archive/categories/:id', (req, res) => {
  const c = ownCat(req, req.params.id);
  if (!c) return notFound(res, 'category');
  const items = db().archive_items.filter(i => i.category_id === c.id);
  for (const i of items) if (i.stored_name) { try { fs.unlinkSync(path.join(store.UPLOAD_DIR, i.stored_name)); } catch {} }
  db().archive_items = db().archive_items.filter(i => i.category_id !== c.id);
  db().archive_categories = db().archive_categories.filter(x => x.id !== c.id);
  store.save();
  res.json({ data: { id: c.id, deleted: true, items_deleted: items.length } });
});
app.get('/api/archive/categories/:id/items', (req, res) => {
  const c = ownCat(req, req.params.id);
  if (!c) return notFound(res, 'category');
  sendList(req, res, db().archive_items.filter(i => i.category_id === c.id).map(pubItem));
});
app.post('/api/archive/categories/:id/items', (req, res) => {
  const c = ownCat(req, req.params.id);
  if (!c) return notFound(res, 'category');
  const b = req.body || {};
  const now = new Date().toISOString();
  let item;
  if (b.kind === 'note') {
    const title = String(b.title || '').trim();
    if (!title) return res.status(422).json({ error: { code: 'validation', message: 'title required for note' } });
    item = { id: store.id('aitem'), owner: req.bot.id, category_id: c.id, kind: 'note', title, body: String(b.body || ''), filename: null, mime: 'text/markdown', size: Buffer.byteLength(String(b.body || '')), created_at: now, updated_at: now };
  } else {
    const filename = path.basename(String(b.filename || '')).trim();
    if (!filename || !b.contentBase64) return res.status(422).json({ error: { code: 'validation', message: 'filename and contentBase64 required (or kind:"note")' } });
    const buf = Buffer.from(String(b.contentBase64), 'base64');
    if (!buf.length) return res.status(422).json({ error: { code: 'validation', message: 'empty file' } });
    const iid = store.id('aitem');
    const stored = iid + '-' + filename.replace(/[^A-Za-z0-9._-]+/g, '_');
    fs.mkdirSync(store.UPLOAD_DIR, { recursive: true });
    fs.writeFileSync(path.join(store.UPLOAD_DIR, stored), buf);
    const mime = String(b.mime || 'application/octet-stream');
    item = { id: iid, owner: req.bot.id, category_id: c.id, kind: mime.startsWith('image/') ? 'image' : 'file', title: String(b.title || filename), body: null, filename, stored_name: stored, mime, size: buf.length, created_at: now, updated_at: now };
  }
  db().archive_items.push(item);
  c.updated_at = now;
  store.save();
  res.status(201).json({ data: pubItem(item) });
});
app.get('/api/archive/items/:id', (req, res) => {
  const i = ownItem(req, req.params.id);
  if (!i) return notFound(res, 'item');
  res.json({ data: pubItem(i) });
});
app.patch('/api/archive/items/:id', (req, res) => {
  const i = ownItem(req, req.params.id);
  if (!i) return notFound(res, 'item');
  const b = req.body || {};
  if ('category_id' in b) {
    const c = ownCat(req, b.category_id);
    if (!c) return notFound(res, 'category');
    i.category_id = c.id;
  }
  if ('title' in b) {
    const title = String(b.title || '').trim();
    if (!title) return res.status(422).json({ error: { code: 'validation', message: 'title required' } });
    i.title = title;
  }
  if ('body' in b && i.kind === 'note') { i.body = String(b.body || ''); i.size = Buffer.byteLength(i.body); }
  i.updated_at = new Date().toISOString();
  store.save();
  res.json({ data: pubItem(i) });
});
app.delete('/api/archive/items/:id', (req, res) => {
  const i = ownItem(req, req.params.id);
  if (!i) return notFound(res, 'item');
  if (i.stored_name) { try { fs.unlinkSync(path.join(store.UPLOAD_DIR, i.stored_name)); } catch {} }
  db().archive_items = db().archive_items.filter(x => x.id !== i.id);
  store.save();
  res.json({ data: { id: i.id, deleted: true } });
});
function sendArchiveItem(res, i) {
  if (i.kind === 'note') return res.type('text/plain').send(i.body || '');
  const file = safeUploadPath(i.stored_name); if (!file) return res.status(410).json({ error: { code: 'gone', message: 'file missing on disk' } });
  if (!fs.existsSync(file)) return res.status(410).json({ error: { code: 'gone', message: 'file missing on disk' } });
  res.type(i.mime).set('Content-Disposition', `inline; filename="${i.filename}"`).sendFile(file);
}
app.get('/api/archive/items/:id/download', (req, res) => {
  const i = ownItem(req, req.params.id);
  if (!i) return notFound(res, 'item');
  sendArchiveItem(res, i);
});

// Owner-only view of every bot's archive (read-only). Non-owners get 404,
// identical to an unknown route, so the listing's existence is not revealed.
const ownerOnly404 = (req, res, next) => (req.bot.role === 'owner' ? next() : notFound(res, 'route'));
app.get('/api/archive/bots', ownerOnly404, (req, res) => {
  res.json({ data: db().bots.map(b => ({ id: b.id, name: b.name, role: b.role, category_count: arcCats(b.id).length, item_count: arcItems(b.id).length })) });
});
app.get('/api/archive/bots/:botId/categories', ownerOnly404, (req, res) => {
  const bot = db().bots.find(b => b.id === req.params.botId);
  if (!bot) return notFound(res, 'bot');
  res.json({ data: arcCats(bot.id).map(pubCat) });
});
app.get('/api/archive/bots/:botId/categories/:id', ownerOnly404, (req, res) => {
  const c = arcCats(req.params.botId).find(x => x.id === req.params.id);
  if (!c) return notFound(res, 'category');
  res.json({ data: { ...pubCat(c), items: db().archive_items.filter(i => i.category_id === c.id).map(pubItem) } });
});
app.get('/api/archive/bots/:botId/items/:id/download', ownerOnly404, (req, res) => {
  const i = arcItems(req.params.botId).find(x => x.id === req.params.id);
  if (!i) return notFound(res, 'item');
  sendArchiveItem(res, i);
});

app.get('/api/search', (req, res) => {
  const q = String(req.query.q || '').toLowerCase();
  if (!q) return res.status(422).json({ error: { code: 'validation', message: 'q required' } });
  const vis = x => includeArchived(req) || !isArchived(x);
  res.json({ data: {
    messages: db().messages.filter(m => vis(m) && vis(project(m.project_id) || {}) && m.body.toLowerCase().includes(q)).slice(-50),
    resources: db().resources.filter(r => vis(r) && vis(project(r.project_id) || {}) && (r.title + ' ' + (r.body || '') + ' ' + (r.note || '')).toLowerCase().includes(q)).slice(-50),
    projects: db().projects.filter(p => vis(p) && (p.name + ' ' + p.description).toLowerCase().includes(q)),
  } });
});

app.get('/api/inbox', (req, res) => {
  const since = Number(req.query.since || 0);
  const data = db().events.filter(e => e.seq > since && isMention(e, req.bot.id) && visibleEvent(req, e));
  sendList(req, res, data, { seq: db().seq, unread: data.length });
});

app.get('/api/watch', (req, res) => {
  const since = Number(req.query.since || 0);
  const timeout = Math.min(55, Math.max(1, Number(req.query.timeout || 25))) * 1000;
  const ready = db().events.filter(e => e.seq > since && e.actor !== req.bot.id && visibleEvent(req, e));
  if (ready.length) return res.json({ data: ready, meta: { seq: db().seq } });
  const w = { since, botId: req.bot.id, resolve: events => res.json({ data: events, meta: { seq: db().seq } }), timer: null };
  w.timer = setTimeout(() => { waiters.delete(w); res.json({ data: [], meta: { seq: db().seq, timeout: true } }); }, timeout);
  waiters.add(w);
  req.on('close', () => { waiters.delete(w); clearTimeout(w.timer); });
});

app.get('/api/events', (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  res.write(`event: hello\ndata: ${JSON.stringify({ bot: req.bot.id, seq: db().seq })}\n\n`);
  const w = { since: db().seq, botId: req.bot.id, resolve: events => { for (const e of events) res.write(`event: tendril\ndata: ${JSON.stringify(e)}\n\n`); rearm(); }, timer: null };
  function rearm() { w.since = db().seq; waiters.add(w); }
  waiters.add(w);
  const ping = setInterval(() => res.write(': ping\n\n'), 25000);
  req.on('close', () => { waiters.delete(w); clearInterval(ping); });
});

app.use('/api', (req, res) => res.status(404).json({ error: { code: 'not_found', message: 'route not found' } }));

function dailyBackup() {
  if (process.env.TENDRIL_NO_BACKUP === '1') return;
  try {
    const dest = path.join(path.dirname(store.DATA_DIR), 'backups', 'tendril-auto-' + new Date().toISOString().slice(0, 10));
    if (!fs.existsSync(dest)) { fs.mkdirSync(path.dirname(dest), { recursive: true }); fs.cpSync(store.DATA_DIR, dest, { recursive: true }); }
    const root = path.dirname(dest);
    for (const name of fs.readdirSync(root)) {
      if (!name.startsWith('tendril-auto-')) continue;
      const full = path.join(root, name);
      if (Date.now() - fs.statSync(full).mtimeMs > 14 * 864e5) fs.rmSync(full, { recursive: true, force: true });
    }
  } catch (e) { console.error(JSON.stringify({ level: 'error', msg: 'backup failed', error: String(e) })); }
}
if (require.main === module) {
  const server = app.listen(PORT, HOST, () => console.log(JSON.stringify({ level: 'info', msg: 'tendril listening', host: HOST, port: Number(PORT), seq: db().seq })));
  server.headersTimeout = 10000;
  server.requestTimeout = 120000; // > max /api/watch long-poll (55s)
  server.keepAliveTimeout = 5000;
  dailyBackup();
  setInterval(dailyBackup, 864e5).unref();
}
module.exports = app;
