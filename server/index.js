require('./env');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { query, SCHEMA } = require('./db');
const storage = require('./storage');

const PROD = process.env.NODE_ENV === 'production';
const SECRET = process.env.SESSION_SECRET;
if (!SECRET || SECRET.length < 32) {
  console.error('SESSION_SECRET must be set to a long random string (32+ characters).');
  process.exit(1);
}

const ROOT = path.join(__dirname, '..');
const app = express();
app.set('trust proxy', 1);

const r2 = storage.publicBase();
app.use(helmet({
  crossOriginEmbedderPolicy: false,
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:', ...(r2 ? [r2] : [])],
      mediaSrc: ["'self'", ...(r2 ? [r2] : [])],
      frameSrc: ['https://www.youtube-nocookie.com', 'https://www.youtube.com'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
    },
  },
}));
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());

// Pages on fopvienna.at (hosted elsewhere) may call the PUBLIC routes below. The admin routes are never listed here,
// so they stay same-site only. No cookies are shared: these routes need no login.
const CORS_ORIGINS = ['https://fopvienna.at', 'https://www.fopvienna.at'];
const CORS_PATHS = ['/api/voices', '/api/thanksgivings', '/api/subscribers', '/api/volunteers'];
app.use((req, res, next) => {
  if (!CORS_PATHS.includes(req.path)) return next();
  const o = req.get('origin');
  if (o && CORS_ORIGINS.includes(o)) {
    res.set({
      'Access-Control-Allow-Origin': o,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Max-Age': '600',
      Vary: 'Origin',
    });
    if (req.method === 'OPTIONS') return res.sendStatus(204);
  }
  next();
});

// ---------- helpers ----------
const clean = (v, max) =>
  String(v == null ? '' : v).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, max);

const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 12);

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function requireAdmin(req, res, next) {
  try {
    req.admin = jwt.verify(req.cookies.fop_admin || '', SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Please sign in.' });
  }
}

// State-changing admin calls must be same-origin (blocks cross-site form posts).
function sameOrigin(req, res, next) {
  const o = req.get('origin');
  if (o && new URL(o).host !== req.get('host')) return res.status(403).json({ error: 'Blocked.' });
  next();
}

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 1 } });

// ---------- public API ----------
const submitLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many messages from this device. Please try again later.' } });

app.post('/api/thanksgivings', submitLimiter, wrap(async (req, res) => {
  const b = req.body || {};
  if (b.website) return res.json({ ok: true }); // hidden trap field: bots fill it, people don't
  const message = clean(b.message, 500);
  const name = clean(b.name, 60);
  const city = clean(b.city, 60);
  if (message.length < 10) return res.status(400).json({ error: 'Please write at least a sentence (10 characters).' });
  if (b.consent !== true) return res.status(400).json({ error: 'Please tick the box to say we may share it.' });
  if (/https?:\/\/|www\./i.test(message)) return res.status(400).json({ error: 'Please leave links out of your message.' });
  await query('INSERT INTO fop_thanksgivings (name, city, message) VALUES ($1,$2,$3)', [name || null, city || null, message]);
  res.json({ ok: true });
}));

app.get('/api/thanksgivings', wrap(async (req, res) => {
  const { rows } = await query(
    `SELECT id, name, city, message, created_at FROM fop_thanksgivings
     WHERE status = 'approved' ORDER BY created_at DESC LIMIT 200`);
  res.set('Cache-Control', 'public, max-age=60').json(rows);
}));

// Email sign-up from the "Add to calendar" pop-up. Always answers ok so nobody can probe which emails are on the list.
const subLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many tries. Please try again later.' } });
app.post('/api/subscribers', subLimiter, wrap(async (req, res) => {
  const b = req.body || {};
  if (b.website) return res.json({ ok: true });
  const email = clean(b.email, 200).toLowerCase();
  if (!/^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]{2,}$/.test(email)) return res.status(400).json({ error: 'That email does not look right.' });
  if (b.consent !== true) return res.status(400).json({ error: 'Please tick the box to say we may email you.' });
  await query('INSERT INTO fop_subscribers (email) VALUES ($1) ON CONFLICT (email) DO NOTHING', [email]);
  res.json({ ok: true });
}));

// Volunteer sign-up. Never public to read: only the admin can see these details.
const TEAMS = ['Welcome & ushering', 'Setup & logistics', 'Media & photography', 'Media & Videography', 'Sounding', 'Music & stage', 'Prayer', 'Food & hospitality', 'Anywhere I am needed'];
const volLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many tries from this device. Please try again later.' } });
app.post('/api/volunteers', volLimiter, wrap(async (req, res) => {
  const b = req.body || {};
  if (b.website) return res.json({ ok: true });
  const name = clean(b.name, 100);
  const email = clean(b.email, 200).toLowerCase();
  const phone = clean(b.phone, 40);
  const city = clean(b.city, 60);
  const message = clean(b.message, 600);
  const teams = (Array.isArray(b.teams) ? b.teams : []).filter((t) => TEAMS.includes(t)).slice(0, TEAMS.length);
  if (!name) return res.status(400).json({ error: 'Please tell us your name.' });
  if (!/^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]{2,}$/.test(email)) return res.status(400).json({ error: 'That email does not look right.' });
  if (phone && !/^\+\d[\d\s-]{6,18}$/.test(phone)) return res.status(400).json({ error: 'Please write the phone number with its country code, like +43 660 1234567.' });
  if (b.consent !== true) return res.status(400).json({ error: 'Please tick the box to say we may contact you.' });
  // One entry per email. A repeat is ignored but still answered "ok", so nobody can probe which emails have signed up,
  // and nobody can overwrite someone else's details by typing their email.
  await query(
    `INSERT INTO fop_volunteers (name, email, phone, city, teams, message)
     SELECT $1,$2,$3,$4,$5,$6 WHERE NOT EXISTS (SELECT 1 FROM fop_volunteers WHERE email = $2)`,
    [name, email, phone || null, city || null, teams.join(', ') || null, message || null]);
  res.json({ ok: true });
}));

app.get('/api/voices', wrap(async (req, res) => {
  const { rows } = await query(
    `SELECT id, name, role, kind, photo_url FROM fop_voices
     WHERE visible = true ORDER BY sort ASC, id ASC`);
  res.set('Cache-Control', 'public, max-age=60').json(rows);
}));

// ---------- admin API ----------
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many attempts. Please wait a few minutes.' } });

app.post('/api/admin/login', loginLimiter, sameOrigin, wrap(async (req, res) => {
  const email = clean(req.body && req.body.email, 200).toLowerCase();
  const password = String((req.body && req.body.password) || '');
  const { rows } = await query('SELECT id, email, password_hash FROM fop_admins WHERE email = $1', [email]);
  // Compare even when the email is unknown, so timing does not reveal which emails exist.
  const hash = rows[0] ? rows[0].password_hash : DUMMY_HASH;
  const ok = await bcrypt.compare(password, hash);
  if (!rows[0] || !ok) return res.status(401).json({ error: 'Wrong email or password.' });
  const token = jwt.sign({ id: rows[0].id, email: rows[0].email }, SECRET, { expiresIn: '12h' });
  res.cookie('fop_admin', token, { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: 12 * 60 * 60 * 1000, path: '/' });
  res.json({ ok: true, email: rows[0].email });
}));

app.post('/api/admin/logout', sameOrigin, (req, res) => {
  res.clearCookie('fop_admin', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/admin/me', requireAdmin, (req, res) => res.json({ email: req.admin.email }));

app.get('/api/admin/thanksgivings', requireAdmin, wrap(async (req, res) => {
  const status = ['pending', 'approved', 'rejected'].includes(req.query.status) ? req.query.status : 'pending';
  const { rows } = await query(
    `SELECT id, name, city, message, status, created_at, reviewed_by FROM fop_thanksgivings
     WHERE status = $1 ORDER BY created_at DESC LIMIT 500`, [status]);
  res.json(rows);
}));

app.patch('/api/admin/thanksgivings/:id', requireAdmin, sameOrigin, wrap(async (req, res) => {
  const status = req.body && req.body.status;
  if (!['pending', 'approved', 'rejected'].includes(status)) return res.status(400).json({ error: 'Bad status.' });
  const { rowCount } = await query(
    'UPDATE fop_thanksgivings SET status=$1, reviewed_at=now(), reviewed_by=$2 WHERE id=$3',
    [status, req.admin.email, parseInt(req.params.id, 10)]);
  res.json({ ok: rowCount === 1 });
}));

app.delete('/api/admin/thanksgivings/:id', requireAdmin, sameOrigin, wrap(async (req, res) => {
  await query('DELETE FROM fop_thanksgivings WHERE id=$1', [parseInt(req.params.id, 10)]);
  res.json({ ok: true });
}));

app.get('/api/admin/subscribers', requireAdmin, wrap(async (req, res) => {
  const { rows } = await query('SELECT id, email, source, consent_at FROM fop_subscribers ORDER BY consent_at DESC LIMIT 5000');
  res.json(rows);
}));

// Spreadsheet download. Cells starting with = + - @ are prefixed so a spreadsheet never runs them as formulas.
app.get('/api/admin/subscribers.csv', requireAdmin, wrap(async (req, res) => {
  const { rows } = await query('SELECT email, source, consent_at FROM fop_subscribers ORDER BY consent_at DESC');
  const cell = (v) => { let s = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const csv = ['email,source,agreed_at', ...rows.map((r) => [r.email, r.source, new Date(r.consent_at).toISOString()].map(cell).join(','))].join('\r\n');
  res.set({ 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="fop-subscribers.csv"', 'Cache-Control': 'no-store' }).send(csv);
}));

app.delete('/api/admin/subscribers/:id', requireAdmin, sameOrigin, wrap(async (req, res) => {
  await query('DELETE FROM fop_subscribers WHERE id=$1', [parseInt(req.params.id, 10)]);
  res.json({ ok: true });
}));

app.get('/api/admin/volunteers', requireAdmin, wrap(async (req, res) => {
  const { rows } = await query(
    `SELECT id, name, email, phone, city, teams, message, status, consent_at FROM fop_volunteers
     ORDER BY (status = 'archived'), consent_at DESC LIMIT 2000`);
  res.json(rows);
}));

app.get('/api/admin/volunteers.csv', requireAdmin, wrap(async (req, res) => {
  const { rows } = await query('SELECT name, email, phone, city, teams, message, status, consent_at FROM fop_volunteers ORDER BY consent_at DESC');
  const cell = (v) => { let s = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const csv = ['name,email,phone,city,teams,message,status,signed_up',
    ...rows.map((r) => [r.name, r.email, r.phone, r.city, r.teams, r.message, r.status, new Date(r.consent_at).toISOString()].map(cell).join(','))].join('\r\n');
  res.set({ 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="fop-volunteers.csv"', 'Cache-Control': 'no-store' }).send(csv);
}));

app.patch('/api/admin/volunteers/:id', requireAdmin, sameOrigin, wrap(async (req, res) => {
  const status = req.body && req.body.status;
  if (!['new', 'contacted', 'archived'].includes(status)) return res.status(400).json({ error: 'Bad status.' });
  const { rowCount } = await query('UPDATE fop_volunteers SET status=$1 WHERE id=$2', [status, parseInt(req.params.id, 10)]);
  res.json({ ok: rowCount === 1 });
}));

app.delete('/api/admin/volunteers/:id', requireAdmin, sameOrigin, wrap(async (req, res) => {
  await query('DELETE FROM fop_volunteers WHERE id=$1', [parseInt(req.params.id, 10)]);
  res.json({ ok: true });
}));

app.get('/api/admin/voices', requireAdmin, wrap(async (req, res) => {
  const { rows } = await query('SELECT id, name, role, kind, photo_url, sort, visible FROM fop_voices ORDER BY sort ASC, id ASC');
  res.json(rows);
}));

function voiceFields(req) {
  const kind = ['minister', 'guest', 'artist'].includes(req.body.kind) ? req.body.kind : 'minister';
  return {
    name: clean(req.body.name, 100),
    role: clean(req.body.role, 160),
    kind,
    sort: Math.max(0, Math.min(9999, parseInt(req.body.sort, 10) || 0)),
    visible: req.body.visible !== 'false' && req.body.visible !== '0',
  };
}

app.post('/api/admin/voices', requireAdmin, sameOrigin, upload.single('photo'), wrap(async (req, res) => {
  const f = voiceFields(req);
  if (!f.name) return res.status(400).json({ error: 'A name is needed.' });
  let photo = { url: null, key: null };
  if (req.file) photo = await storage.uploadPhoto(req.file.buffer);
  const { rows } = await query(
    `INSERT INTO fop_voices (name, role, kind, photo_url, photo_key, sort, visible)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
    [f.name, f.role || null, f.kind, photo.url, photo.key, f.sort, f.visible]);
  res.json({ ok: true, id: rows[0].id });
}));

app.put('/api/admin/voices/:id', requireAdmin, sameOrigin, upload.single('photo'), wrap(async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const f = voiceFields(req);
  if (!f.name) return res.status(400).json({ error: 'A name is needed.' });
  const cur = await query('SELECT photo_key FROM fop_voices WHERE id=$1', [id]);
  if (!cur.rows[0]) return res.status(404).json({ error: 'Not found.' });
  let url = null, key = null, replaced = false;
  if (req.file) { const p = await storage.uploadPhoto(req.file.buffer); url = p.url; key = p.key; replaced = true; }
  await query(
    `UPDATE fop_voices SET name=$1, role=$2, kind=$3, sort=$4, visible=$5,
       photo_url = CASE WHEN $6 THEN $7 ELSE photo_url END,
       photo_key = CASE WHEN $6 THEN $8 ELSE photo_key END
     WHERE id=$9`,
    [f.name, f.role || null, f.kind, f.sort, f.visible, replaced, url, key, id]);
  if (replaced) await storage.deletePhoto(cur.rows[0].photo_key);
  res.json({ ok: true });
}));

app.delete('/api/admin/voices/:id', requireAdmin, sameOrigin, wrap(async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const { rows } = await query('DELETE FROM fop_voices WHERE id=$1 RETURNING photo_key', [id]);
  if (rows[0]) await storage.deletePhoto(rows[0].photo_key);
  res.json({ ok: true });
}));

// ---------- pages and files ----------
const PAGES = { '/': 'index.html', '/thanksgiving': 'thanksgiving.html', '/voices': 'voices.html', '/volunteer': 'volunteer.html', '/admin': 'admin.html' };
app.get(Object.keys(PAGES), (req, res) => {
  if (req.path === '/admin') res.set('Cache-Control', 'no-store');
  res.sendFile(path.join(ROOT, PAGES[req.path]));
});

// Only public site files are served, by extension, and only from the top of the fop folder.
// Server code, .env, package files and node_modules are never reachable.
const PUBLIC_EXT = /\.(?:html|css|jpe?g|png|webp|gif|svg|ico|webm|mp4|ics|xml)$|^robots\.txt$/i;
app.get('/:file', (req, res, next) => {
  const f = req.params.file;
  if (!PUBLIC_EXT.test(f) || f.startsWith('.')) return next();
  res.sendFile(path.join(ROOT, f), (err) => err && next());
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));
app.use((req, res) => res.status(404).send('Not found'));

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) return res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'That photo is over 5 MB.' : 'Upload failed.' });
  if (err && /JPG, PNG or WebP|not configured/.test(err.message)) return res.status(400).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});

const port = parseInt(process.env.PORT, 10) || 3000;

// On start, create any missing fop_ tables (the same "create if missing" step as npm run setup).
// It never changes or deletes existing tables or data. If it fails, the error is logged and the site still starts.
(async () => {
  try {
    await query(SCHEMA);
    console.log('fop_ tables checked.');
  } catch (e) {
    console.error('Could not check or create the fop_ tables:', e.message);
  }
  app.listen(port, () => console.log(`FOP Vienna running on port ${port}`));
})();
