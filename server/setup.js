// One-time setup: creates the fop_ tables and the first admin account.
// It never touches any table that does not start with fop_.
require('./env');
const bcrypt = require('bcryptjs');
const { pool, SCHEMA } = require('./db');

(async () => {
  try {
    await pool.query(SCHEMA);
    console.log('Tables ready: fop_admins, fop_thanksgivings, fop_voices, fop_subscribers');

    const email = (process.env.FOP_ADMIN_EMAIL || '').trim().toLowerCase();
    const pass = process.env.FOP_ADMIN_PASSWORD || '';
    if (!email || !pass) {
      console.log('No admin created: set FOP_ADMIN_EMAIL and FOP_ADMIN_PASSWORD in fop/.env, then run this again.');
    } else if (pass.length < 10) {
      console.log('Admin not created: the password must be at least 10 characters.');
    } else {
      const hash = await bcrypt.hash(pass, 12);
      await pool.query(
        `INSERT INTO fop_admins (email, password_hash) VALUES ($1, $2)
         ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash`,
        [email, hash]
      );
      console.log('Admin ready:', email);
      console.log('You can now delete FOP_ADMIN_PASSWORD from fop/.env.');
    }
  } catch (e) {
    console.error('Setup failed:', e.message);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
})();
