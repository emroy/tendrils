'use strict';
// Project rename test: PATCH /api/projects/:id changes display name/description
// only; the id (slug) is immutable. Boots the server on a throwaway data dir.
// Usage: node scripts/test-projects.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tendril-projects-test-'));
const PORT = 18742;
const base = `http://127.0.0.1:${PORT}`;
let failures = 0;
function check(name, cond, extra = '') {
  console.log((cond ? 'PASS' : 'FAIL') + ' ' + name + (extra ? ' ' + extra : ''));
  if (!cond) failures++;
}
async function api(method, p, body, bot = 'ai') {
  const r = await fetch(base + p, {
    method,
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer test-' + bot },
    body: body ? JSON.stringify(body) : undefined,
  });
  let json = null; try { json = await r.json(); } catch {}
  return { status: r.status, json };
}

async function main() {
  process.env.TENDRIL_DATA = dataDir;
  const store = require('../server/store');
  store.load();
  for (const bot of store.db.bots) if (bot.id === 'ai' || bot.id === 'wanqing') bot.token_hash = store.hashToken('test-' + bot.id);
  store.save();

  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server', 'index.js')], {
    env: { ...process.env, TENDRIL_DATA: dataDir, PORT: String(PORT), HOST: '127.0.0.1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    for (let i = 0; i < 50; i++) {
      try { const r = await fetch(base + '/api/health'); if (r.ok) break; } catch {}
      await new Promise(r => setTimeout(r, 200));
    }

    let r = await api('GET', '/api/projects');
    const seed = Object.fromEntries(r.json.data.map(p => [p.id, p.name]));
    check('seed display names', seed['trade-journal'] === 'Photosphere' && seed['book-writer'] === 'writerpal.io', JSON.stringify(seed));

    r = await api('PATCH', '/api/projects/trade-journal', { name: 'Photosphere', description: 'Photosphere (formerly Trade Journal / Sharon): trade journal and Sharon pattern model.' });
    check('patch rename 200', r.status === 200 && r.json.data.name === 'Photosphere' && r.json.data.id === 'trade-journal' && r.json.data.updated_by === 'ai');
    r = await api('PATCH', '/api/projects/book-writer', { name: 'writerpal.io' });
    check('patch name only keeps description', r.status === 200 && r.json.data.name === 'writerpal.io' && /formerly Book Writer/.test(r.json.data.description));
    r = await api('PATCH', '/api/projects/trade-journal', { id: 'photosphere', name: 'Photosphere' });
    check('patch cannot change id', r.status === 200 && r.json.data.id === 'trade-journal');
    r = await api('GET', '/api/projects/photosphere');
    check('new slug does not exist', r.status === 404, r.status);
    r = await api('PATCH', '/api/projects/nope', { name: 'x' });
    check('patch unknown project 404', r.status === 404, r.status);
    r = await api('PATCH', '/api/projects/general', { name: '  ' });
    check('patch blank name 422', r.status === 422, r.status);
    r = await api('PATCH', '/api/projects/general', {});
    check('patch empty body 422', r.status === 422, r.status);
    r = await api('GET', '/api/projects');
    const after = Object.fromEntries(r.json.data.map(p => [p.id, p.name]));
    check('list reflects renames, ids unchanged', after['trade-journal'] === 'Photosphere' && after['book-writer'] === 'writerpal.io' && after.general === 'General');
    r = await api('GET', '/api/inbox?since=0', null, 'wanqing');
    check('rename emits @all event', r.json.data.some(e => e.type === 'project.updated'));
  } finally {
    server.kill();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
  console.log(failures ? `\n${failures} FAILURE(S)` : '\nALL PASS');
  process.exit(failures ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
