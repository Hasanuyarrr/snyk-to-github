const bcrypt = require('bcryptjs');
const { pool } = require('./pool');

const SALT_ROUNDS = 10;

/**
 * Hiç kullanıcı yoksa ve DEFAULT_ADMIN_PASSWORD tanımlıysa varsayılan admin oluşturur.
 * DEFAULT_ADMIN_USERNAME yoksa "admin" kullanılır.
 */
async function ensureDefaultAdmin() {
  if (!pool) return;

  const { rows } = await pool.query('SELECT COUNT(*)::int AS n FROM users');
  if (rows[0].n > 0) return;

  const password = process.env.DEFAULT_ADMIN_PASSWORD;
  if (!password || String(password).length < 8) {
    console.warn(
      '[auth] Veritabanında kullanıcı yok. Varsayılan admin için .env içinde DEFAULT_ADMIN_PASSWORD (min 8 karakter) tanımlayın veya arayüzden bootstrap yapın.'
    );
    return;
  }

  const username = String(process.env.DEFAULT_ADMIN_USERNAME || 'admin')
    .trim()
    .toLowerCase();

  const password_hash = await bcrypt.hash(String(password), SALT_ROUNDS);

  try {
    await pool.query(
      `INSERT INTO users (username, password_hash, role) VALUES ($1, $2, 'admin')`,
      [username, password_hash]
    );
    console.log(`[auth] Varsayılan yönetici oluşturuldu: ${username}`);
  } catch (e) {
    if (e.code === '23505') {
      console.warn('[auth] Varsayılan kullanıcı adı çakıştı, atlanıyor.');
    } else {
      throw e;
    }
  }
}

module.exports = { ensureDefaultAdmin };
