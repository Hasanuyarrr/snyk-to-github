const { Pool } = require('pg');

const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  console.warn('[db] DATABASE_URL tanımlı değil — PostgreSQL özellikleri devre dışı kalır.');
}

const pool = connectionString
  ? new Pool({ connectionString, max: 10 })
  : null;

module.exports = { pool };
