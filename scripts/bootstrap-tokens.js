'use strict';
// Generates one API token per bot. Plaintext is written ONCE to
// data/tokens.local.json (gitignored, chmod 600); only sha256 hashes live in db.json.
// Re-running rotates all tokens. Token values are never printed.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const store = require('../server/store');

store.load();
const out = {};
for (const bot of store.db.bots) {
  const token = 'tdl_' + bot.id + '_' + crypto.randomBytes(24).toString('base64url');
  bot.token_hash = store.hashToken(token);
  out[bot.id] = token;
  console.log('token generated for', bot.id);
}
store.save();
const dest = path.join(store.DATA_DIR, 'tokens.local.json');
fs.writeFileSync(dest, JSON.stringify(out, null, 2), { mode: 0o600 });
fs.chmodSync(dest, 0o600);
console.log('plaintext tokens written to data/tokens.local.json (chmod 600, gitignored)');
