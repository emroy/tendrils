'use strict';
// Guarded soft-archive test: dry-run, archive/restore messages+resources+
// projects, default hiding in lists/search/inbox, include_archived reads,
// owner/ai-only guard, audit batches. Throwaway data dir.
// Usage: node scripts/test-soft-archive.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tendril-softarchive-test-'));
const PORT = 18743;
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
  for (const bot of store.db.bots) bot.token_hash = store.hashToken('test-' + bot.id);
  store.save();

  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server', 'index.js')], {
    env: { ...process.env, TENDRIL_DATA: dataDir, PORT: String(PORT), HOST: '127.0.0.1', TENDRIL_NO_BACKUP: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    for (let i = 0; i < 50; i++) {
      try { const r = await fetch(base + '/api/health'); if (r.ok) break; } catch {}
      await new Promise(r => setTimeout(r, 200));
    }
    let r = await api('POST', '/api/projects/coorvai/messages', { body: 'softarchive pilot needle @wanqing hello' });
    check('create message', r.status === 201, r.status);
    const msg = r.json.data;
    r = await api('POST', '/api/projects/coorvai/resources', { kind: 'note', title: 'softarchive pilot note', body: 'needle body' });
    check('create resource', r.status === 201, r.status);
    const res = r.json.data;

    // Guards
    r = await api('POST', '/api/archive-batch', { reason: 'x', items: [{ type: 'message', id: msg.id }] }, 'wanqing');
    check('non-owner/ai archive 403', r.status === 403, r.status);
    r = await api('POST', '/api/archive-batch', { items: [{ type: 'message', id: msg.id }] });
    check('reason required 422', r.status === 422, r.status);
    r = await api('POST', '/api/archive-batch', { reason: 'x', items: [{ type: 'project', id: 'general' }] });
    check('general cannot archive 422', r.status === 422, r.status);
    r = await api('POST', '/api/archive-batch', { reason: 'x', items: [{ type: 'message', id: 'msg_nope' }] });
    check('unresolved item 422 nothing changed', r.status === 422, r.status);

    // Dry run changes nothing
    const items = [{ type: 'message', id: msg.id }, { type: 'resource', id: res.id }];
    r = await api('POST', '/api/archive-batch', { reason: 'pilot', dry_run: true, items });
    check('dry-run report', r.status === 200 && r.json.data.dry_run === true && r.json.data.would_change === 2, JSON.stringify(r.json.data));
    r = await api('GET', '/api/projects/coorvai/messages');
    check('dry-run left message visible', r.json.data.some(m => m.id === msg.id));

    // Apply
    r = await api('POST', '/api/archive-batch', { reason: 'pilot cleanup', items });
    check('archive batch applied', r.status === 200 && r.json.data.changed === 2 && !!r.json.data.batch_id, JSON.stringify(r.json.data));
    const batchId = r.json.data.batch_id;
    r = await api('GET', '/api/projects/coorvai/messages');
    check('archived message hidden by default', !r.json.data.some(m => m.id === msg.id));
    r = await api('GET', '/api/projects/coorvai/messages?include_archived=1');
    const am = r.json.data.find(m => m.id === msg.id);
    check('include_archived shows stamped message', !!am && !!am.archived_at && am.archived_by === 'ai' && am.archive_reason === 'pilot cleanup' && am.archive_batch_id === batchId);
    r = await api('GET', '/api/projects/coorvai/resources');
    check('archived resource hidden by default', !r.json.data.some(x => x.id === res.id));
    r = await api('GET', '/api/search?q=softarchive%20pilot%20needle');
    check('search hides archived', r.json.data.messages.length === 0);
    r = await api('GET', '/api/search?q=softarchive%20pilot%20needle&include_archived=1');
    check('search include_archived finds it', r.json.data.messages.length === 1);
    r = await api('GET', '/api/inbox?since=0', null, 'wanqing');
    check('inbox hides archived mention', !r.json.data.some(e => e.ref_id === msg.id));
    r = await api('GET', '/api/inbox?since=0&include_archived=1', null, 'wanqing');
    check('inbox include_archived shows mention', r.json.data.some(e => e.ref_id === msg.id));
    const dl = await fetch(base + '/api/resources/' + res.id + '/download', { headers: { Authorization: 'Bearer test-ai' } });
    check('archived download 404 by default', dl.status === 404, dl.status);
    const dl2 = await fetch(base + '/api/resources/' + res.id + '/download?include_archived=1', { headers: { Authorization: 'Bearer test-ai' } });
    check('archived download ok with include_archived', dl2.status === 200, dl2.status);
    r = await api('GET', '/api/archive-batches');
    check('audit batch listed', r.json.data.some(b => b.id === batchId && b.action === 'archive' && b.items.length === 2));
    r = await api('GET', '/api/archive-batches', null, 'wanqing');
    check('audit list owner/ai only', r.status === 403, r.status);
    // Re-archive is a no-op skip
    r = await api('POST', '/api/archive-batch', { reason: 'again', items });
    check('re-archive skips already archived', r.status === 200 && r.json.data.changed === 0 && r.json.data.skipped_already_in_state.length === 2);

    // Restore by batch
    r = await api('POST', '/api/archive-batch/restore', { batch_id: batchId });
    check('restore by batch', r.status === 200 && r.json.data.changed === 2, JSON.stringify(r.json.data));
    r = await api('GET', '/api/projects/coorvai/messages');
    const rm = r.json.data.find(m => m.id === msg.id);
    check('restored message visible + stamps cleared', !!rm && !rm.archived_at && !!rm.restored_at && rm.restored_from_batch_id === batchId);

    // Project archive/restore
    r = await api('POST', '/api/archive-batch', { reason: 'finished project', items: [{ type: 'project', id: 'coorvai' }] });
    check('archive project', r.status === 200 && r.json.data.changed === 1);
    const projBatch = r.json.data.batch_id;
    r = await api('GET', '/api/projects');
    check('archived project hidden from list', !r.json.data.some(p => p.id === 'coorvai'));
    r = await api('GET', '/api/projects?include_archived=1');
    check('archived project in include_archived list', r.json.data.some(p => p.id === 'coorvai' && p.archived_at));
    r = await api('GET', '/api/projects/coorvai');
    check('archived project detail 404 by default', r.status === 404, r.status);
    r = await api('POST', '/api/projects/coorvai/messages', { body: 'should fail' });
    check('posting to archived project 409', r.status === 409, r.status);
    r = await api('POST', '/api/archive-batch/restore', { batch_id: projBatch });
    check('restore project', r.status === 200 && r.json.data.changed === 1);
    r = await api('GET', '/api/projects');
    check('restored project visible again', r.json.data.some(p => p.id === 'coorvai' && !p.archived_at));
  } finally {
    server.kill();
  }
  console.log(failures ? failures + ' FAILURES' : 'ALL PASS');
  process.exit(failures ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
