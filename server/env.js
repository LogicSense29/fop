// Loads fop/.env, and (only when FOP_BORROW_ENV is set) borrows a short allow-list of keys
// from another project's .env file. Nothing else from that file is ever read into the process.
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const BORROWABLE = [
  'DATABASE_URL',
  'R2_ACCOUNT_ID',
  'R2_ACCESS_KEY_ID',
  'R2_SECRET_ACCESS_KEY',
  'R2_BUCKET_NAME',
  'NEXT_PUBLIC_R2_DOMAIN',
];

function parse(text) {
  const out = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    let v = m[2].trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    out[m[1]] = v; // later duplicates win
  }
  return out;
}

const own = path.join(ROOT, '.env');
if (fs.existsSync(own)) {
  const e = parse(fs.readFileSync(own, 'utf8'));
  for (const k of Object.keys(e)) if (process.env[k] === undefined) process.env[k] = e[k];
}

if (process.env.FOP_BORROW_ENV) {
  const p = path.resolve(ROOT, process.env.FOP_BORROW_ENV);
  if (fs.existsSync(p)) {
    const e = parse(fs.readFileSync(p, 'utf8'));
    for (const k of BORROWABLE) if (process.env[k] === undefined && e[k]) process.env[k] = e[k];
  }
}

module.exports = {};
