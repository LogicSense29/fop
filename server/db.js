require('./env');
const { Pool } = require('pg');

const url = process.env.DATABASE_URL;
if (!url) {
  console.error('DATABASE_URL is not set. Check fop/.env (FOP_BORROW_ENV) or your Railway variables.');
  process.exit(1);
}

const local = /@(localhost|127\.0\.0\.1)/.test(url);
const pool = new Pool({
  connectionString: url,
  ssl: local || process.env.PGSSL === 'off' ? false : { rejectUnauthorized: false },
  max: 5,
});

// Every FOP table starts with fop_ so it can never clash with another project's tables.
const SCHEMA = `
CREATE TABLE IF NOT EXISTS fop_admins (
  id SERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS fop_thanksgivings (
  id SERIAL PRIMARY KEY,
  name TEXT,
  city TEXT,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reviewed_at TIMESTAMPTZ,
  reviewed_by TEXT
);
CREATE INDEX IF NOT EXISTS fop_thanksgivings_status_idx ON fop_thanksgivings (status, created_at DESC);
CREATE TABLE IF NOT EXISTS fop_voices (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  role TEXT,
  kind TEXT NOT NULL DEFAULT 'minister' CHECK (kind IN ('minister','guest','artist')),
  photo_url TEXT,
  photo_key TEXT,
  sort INT NOT NULL DEFAULT 0,
  visible BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS fop_subscribers (
  id SERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  source TEXT NOT NULL DEFAULT 'calendar',
  consent_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS fop_volunteers (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT,
  city TEXT,
  teams TEXT,
  message TEXT,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','contacted','archived')),
  consent_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS fop_volunteers_status_idx ON fop_volunteers (status, consent_at DESC);
`;

module.exports = { pool, SCHEMA, query: (t, p) => pool.query(t, p) };
