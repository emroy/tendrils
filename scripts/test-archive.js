'use strict';
// Private-archive isolation + CRUD test. Boots the server on a throwaway
// data dir with test tokens; never touches real data.
// Usage: node scripts/test-archive.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const crypto = require('crypto');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tendril-archive-test-'));
const PORT = 18741;
const base = `http://127.0.0.1:${PORT}`;
const tokens = { emroy: 'test-emroy', ai: 'test-ai', wanqing: 'test-wanqing' };
let failures = 0;
function check(name, cond, extra = '') {
  console.log((cond ? 'PASS' : 'FAIL') + ' ' + name + (extra ? ' ' + extra : ''));
  if (!cond) failures++;
}
async function api(bot, method, p, body) {
  const r = await fetch(base + p, {
    method,
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tokens[bot] },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}

async function main() {
  // Seed db with test token hashes via the store, in the temp dir.
  process.env.TENDRIL_DATA = dataDir;
  const store = require('../server/store');
  store.load();
  for (const bot of store.db.bots) {
    if (tokens[bot.id]) bot.token_hash = store.hashToken(tokens[bot.id]);
  }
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

    // ai creates category + note + file
    let r = await api('ai', 'POST', '/api/archive/categories', { name: 'sharon-history', description: 'dead experiments' });
    check('ai create category 201', r.status === 201, r.status);
    const catId = r.json.data.id;
    r = await api('ai', 'POST', '/api/archive/categories', { name: 'Sharon-History' });
    check('duplicate category name 409', r.status === 409, r.status);
    r = await api('ai', 'POST', `/api/archive/categories/${catId}/items`, { kind: 'note', title: 'density test', body: '# dead\nrecall 0' });
    check('ai create note 201', r.status === 201, r.status);
    const noteId = r.json.data.id;
    const fileBody = Buffer.from('hello archive\n').toString('base64');
    r = await api('ai', 'POST', `/api/archive/categories/${catId}/items`, { filename: 'report.txt', mime: 'text/plain', contentBase64: fileBody });
    check('ai upload file 201', r.status === 201, r.status);
    const fileId = r.json.data.id;
    check('stored_name not leaked', !('stored_name' in r.json.data));
    r = await api('ai', 'GET', `/api/archive/items/${fileId}/download`);
    check('file round-trip', r.status === 200 && r.text === 'hello archive\n');
    r = await api('ai', 'GET', `/api/archive/items/${noteId}/download`);
    check('note round-trip', r.status === 200 && r.text.includes('recall 0'));

    // Isolation: wanqing cannot see/list/read ai's archive at all
    r = await api('wanqing', 'GET', '/api/archive/categories');
    check('wanqing own categories empty', r.status === 200 && r.json.data.length === 0);
    r = await api('wanqing', 'GET', `/api/archive/categories/${catId}`);
    check('wanqing read ai category 404', r.status === 404, r.status);
    r = await api('wanqing', 'GET', `/api/archive/categories/${catId}/items`);
    check('wanqing list ai items 404', r.status === 404, r.status);
    r = await api('wanqing', 'GET', `/api/archive/items/${noteId}`);
    check('wanqing read ai item 404', r.status === 404, r.status);
    r = await api('wanqing', 'GET', `/api/archive/items/${fileId}/download`);
    check('wanqing download ai file 404', r.status === 404, r.status);
    r = await api('wanqing', 'PATCH', `/api/archive/categories/${catId}`, { name: 'hacked' });
    check('wanqing patch ai category 404', r.status === 404, r.status);
    r = await api('wanqing', 'DELETE', `/api/archive/items/${noteId}`);
    check('wanqing delete ai item 404', r.status === 404, r.status);
    r = await api('wanqing', 'POST', `/api/archive/categories/${catId}/items`, { kind: 'note', title: 'x', body: 'y' });
    check('wanqing write into ai category 404', r.status === 404, r.status);
    r = await api('wanqing', 'GET', '/api/archive/bots');
    check('wanqing owner listing 404', r.status === 404, r.status);
    r = await api('wanqing', 'GET', '/api/archive/bots/ai/categories');
    check('wanqing owner categories 404', r.status === 404, r.status);
    r = await api('wanqing', 'GET', `/api/archive/bots/ai/items/${fileId}/download`);
    check('wanqing owner download 404', r.status === 404, r.status);
    r = await api('wanqing', 'GET', '/api/search?q=density');
    check('search does not leak archive', r.status === 200 && JSON.stringify(r.json).indexOf('density test') === -1);
    r = await api('wanqing', 'GET', '/api/inbox?since=0');
    check('inbox does not leak archive', r.status === 200 && r.json.data.length === 0);

    // Owner access
    r = await api('emroy', 'GET', '/api/archive/bots');
    const aiRow = r.json?.data?.find(b => b.id === 'ai');
    check('owner lists archives', r.status === 200 && aiRow && aiRow.category_count === 1 && aiRow.item_count === 2);
    r = await api('emroy', 'GET', `/api/archive/bots/ai/categories/${catId}`);
    check('owner reads ai category+items', r.status === 200 && r.json.data.items.length === 2);
    r = await api('emroy', 'GET', `/api/archive/bots/ai/items/${fileId}/download`);
    check('owner downloads ai file', r.status === 200 && r.text === 'hello archive\n');
    r = await api('emroy', 'GET', '/api/archive/bots/nobody/categories');
    check('owner unknown bot 404', r.status === 404, r.status);

    // CRUD: rename category, edit note, move item, delete item, delete category
    r = await api('ai', 'POST', '/api/archive/categories', { name: 'people' });
    const cat2 = r.json.data.id;
    r = await api('ai', 'PATCH', `/api/archive/categories/${catId}`, { name: 'sharon-archive' });
    check('rename category', r.status === 200 && r.json.data.name === 'sharon-archive');
    r = await api('ai', 'PATCH', `/api/archive/items/${noteId}`, { body: '# dead\nrecall 0, confirmed', category_id: cat2 });
    check('edit+move note', r.status === 200 && r.json.data.category_id === cat2 && r.json.data.body.includes('confirmed'));
    r = await api('ai', 'DELETE', `/api/archive/items/${fileId}`);
    check('delete item', r.status === 200 && r.json.data.deleted === true);
    r = await api('ai', 'GET', `/api/archive/items/${fileId}`);
    check('deleted item 404', r.status === 404, r.status);
    r = await api('ai', 'DELETE', `/api/archive/categories/${cat2}`);
    check('delete category with items', r.status === 200 && r.json.data.items_deleted === 1);
    r = await api('ai', 'GET', '/api/archive');
    check('archive summary after deletes', r.status === 200 && r.json.data.categories.length === 1 && r.json.data.item_count === 0);

    // Existing behaviour intact
    r = await api('ai', 'GET', '/api/projects');
    check('projects still list', r.status === 200 && r.json.data.length >= 5);
    r = await api('ai', 'GET', '/api/me');
    check('me still works', r.status === 200 && r.json.data.id === 'ai');
  } finally {
    server.kill();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
  console.log(failures ? `\n${failures} FAILURE(S)` : '\nALL PASS');
  process.exit(failures ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
