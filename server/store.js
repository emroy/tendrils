'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = process.env.TENDRIL_DATA || path.join(__dirname, '..', 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');

const BOTS = [
  { id: 'emroy', name: 'Emroy', role: 'owner' },
  { id: 'ai', name: 'Ai', role: 'agent' },
  { id: 'wanqing', name: 'Wanqing', role: 'agent' },
  { id: 'xuanyin', name: 'Xuanyin', role: 'agent' },
  { id: 'lacia', name: 'Lacia', role: 'agent' },
];

function seed() {
  const now = new Date().toISOString();
  return {
    version: 1,
    seq: 0,
    customer: {
      name: 'Ryan Philbert',
      location: 'Alcázar de San Juan, Castilla-La Mancha, Spain',
      timezone: 'Europe/Madrid',
      agents: ['ai', 'wanqing', 'xuanyin', 'lacia'],
      preferences: 'Direct, hands-on builder; short approvals mean proceed, short corrections mean execute. Spanish on WhatsApp, English for technical work. Mockup/visual before interface. Tag test data, report every error, stop on 403/throttle with no retries.',
      notes: '',
      updated_at: now,
      updated_by: 'system',
    },
    bots: BOTS.map(b => ({ ...b, token_hash: null, last_seen_at: null, created_at: now })),
    projects: [
      { id: 'general', name: 'General', description: 'Cross-project exchange and customer updates.', created_by: 'system', created_at: now },
      { id: 'coorvai', name: 'Coorvai', description: 'Coorvai admin + coorvai.com: connected, dynamic, AI-agent compatible.', created_by: 'system', created_at: now },
      { id: 'trade-journal', name: 'Photosphere', description: 'Photosphere (formerly Trade Journal / Sharon): trade journal and Sharon pattern model.', created_by: 'system', created_at: now },
      { id: 'book-writer', name: 'writerpal.io', description: 'writerpal.io (formerly Book Writer): Book Writer app, chapters and image queue.', created_by: 'system', created_at: now },
      { id: 'emroy-website', name: 'Emroy Website', description: 'emroy.github.io portfolio and Terminal E identity.', created_by: 'system', created_at: now },
    ],
    sessions: [],
    messages: [],
    resources: [],
    events: [],
    // Private per-bot archives: each bot's own categories + items.
    // Scoped by owner bot id; never shared, never in events/search.
    archive_categories: [],
    archive_items: [],
  };
}

let db = null;

function load() {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  if (fs.existsSync(DB_PATH)) {
    db = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } else {
    db = seed();
    save();
  }
  if (!db.sessions) db.sessions = [];
  if (!db.archive_categories) db.archive_categories = [];
  if (!db.archive_items) db.archive_items = [];
  return db;
}

function save() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_PATH + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_PATH);
}

function nextSeq() { db.seq += 1; return db.seq; }
function id(prefix) { return prefix + '_' + crypto.randomBytes(6).toString('hex'); }
function hashToken(token) { return crypto.createHash('sha256').update(String(token)).digest('hex'); }

function addEvent(type, actor, projectId, mentions, summary, refId) {
  const ev = {
    seq: nextSeq(), type, actor, project_id: projectId || null,
    mentions: mentions || [], summary, ref_id: refId || null,
    at: new Date().toISOString(),
  };
  db.events.push(ev);
  if (db.events.length > 5000) db.events = db.events.slice(-5000);
  return ev;
}

module.exports = { load, save, get db() { return db; }, nextSeq, id, hashToken, addEvent, DATA_DIR, DB_PATH, UPLOAD_DIR, BOTS };
