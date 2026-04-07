const fs = require('fs');
const path = require('path');
const { pool } = require('./pool');

async function migrate() {
  if (!pool) {
    throw new Error('DATABASE_URL tanımlı değil');
  }
  const sqlPath = path.join(__dirname, 'schema.sql');
  const sql = fs.readFileSync(sqlPath, 'utf8');
  await pool.query(sql);
  console.log('[db] Şema güncel.');
}

module.exports = { migrate };
