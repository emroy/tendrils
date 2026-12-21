'use strict';
const express = require('express');
const fs = require('fs');
const path = require('path');
const store = require('./store');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3002;
const HOST = process.env.HOST || '0.0.0.0';
store.load();
const db = () => store.db;

app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));

const waiters = new Set();
function notify(ev) {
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
    if (sess) bot = db().bots.find(b => b.id === sess.bot_id);
  }
  if (!bot) return res.status(401).json({ error: { code: 'unauthenticated', message: 'Invalid token' } });
  bot.last_seen_at = new Date().toISOString();
  store.save();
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

app.get('/api/health', (req, res) => res.json({ data: { ok: true, app: 'tendril', version: '0.1.0', seq: db().seq, projects: db().projects.length } }));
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
  const token = 'tdl_ui_' + crypto.randomBytes(24).toString('hex');
  db().sessions = (db().sessions || []).filter(x => new Date(x.expires_at) > new Date());
  db().sessions.push({ token_hash: store.hashToken(token), bot_id: 'emroy', created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 30 * 864e5).toISOString() });
  store.save();
  res.json({ data: { token, bot: 'emroy', auto: true } });
});
app.use('/api', auth);

app.get('/api/me', (req, res) => res.json({ data: pubBot(req.bot) }));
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

app.get('/api/projects', (req, res) => {
  const data = db().projects.map(p => ({
    ...p,
    message_count: db().messages.filter(m => m.project_id === p.id).length,
    resource_count: db().resources.filter(r => r.project_id === p.id).length,
    last_seq: Math.max(0, ...db().events.filter(e => e.project_id === p.id).map(e => e.seq)),
  }));
  res.json({ data });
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
  if (!p) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  res.json({ data: { ...p, messages: db().messages.filter(m => m.project_id === p.id).slice(-200), resources: db().resources.filter(r => r.project_id === p.id) } });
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
  if (!project(req.params.id)) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  const since = Number(req.query.since || 0);
  res.json({ data: db().messages.filter(m => m.project_id === req.params.id && m.seq > since) });
});
app.post('/api/projects/:id/messages', (req, res) => {
  const p = project(req.params.id);
  if (!p) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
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
  if (!project(req.params.id)) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
  res.json({ data: db().resources.filter(r => r.project_id === req.params.id) });
});
app.post('/api/projects/:id/resources', (req, res) => {
  const p = project(req.params.id);
  if (!p) return res.status(404).json({ error: { code: 'not_found', message: 'project not found' } });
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
  if (!r) return res.status(404).json({ error: { code: 'not_found', message: 'resource not found' } });
  if (r.kind === 'note') return res.type('text/plain').send(r.body || '');
  const file = path.join(store.UPLOAD_DIR, r.stored_name);
  if (!fs.existsSync(file)) return res.status(410).json({ error: { code: 'gone', message: 'file missing on disk' } });
  res.type(r.mime).set('Content-Disposition', `inline; filename="${r.filename}"`).sendFile(file);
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
  res.json({ data: db().archive_items.filter(i => i.category_id === c.id).map(pubItem) });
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
  const file = path.join(store.UPLOAD_DIR, i.stored_name);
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
  res.json({ data: {
    messages: db().messages.filter(m => m.body.toLowerCase().includes(q)).slice(-50),
    resources: db().resources.filter(r => (r.title + ' ' + (r.body || '') + ' ' + r.note).toLowerCase().includes(q)).slice(-50),
    projects: db().projects.filter(p => (p.name + ' ' + p.description).toLowerCase().includes(q)),
  } });
});

app.get('/api/inbox', (req, res) => {
  const since = Number(req.query.since || 0);
  const data = db().events.filter(e => e.seq > since && isMention(e, req.bot.id));
  res.json({ data, meta: { seq: db().seq, unread: data.length } });
});

app.get('/api/watch', (req, res) => {
  const since = Number(req.query.since || 0);
  const timeout = Math.min(55, Math.max(1, Number(req.query.timeout || 25))) * 1000;
  const ready = db().events.filter(e => e.seq > since && e.actor !== req.bot.id);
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

if (require.main === module) {
  app.listen(PORT, HOST, () => console.log(`Tendril listening on http://${HOST}:${PORT} (seq ${db().seq})`));
}
module.exports = app;
