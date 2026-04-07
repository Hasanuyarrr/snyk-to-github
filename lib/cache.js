const crypto = require('crypto');
const { pool } = require('../db/pool');

function isStale(updatedAt, ttlSeconds) {
  if (!updatedAt) return true;
  const t = new Date(updatedAt).getTime();
  return Date.now() - t > ttlSeconds * 1000;
}

async function get(key) {
  if (!pool) return null;
  const r = await pool.query(
    'SELECT payload, updated_at FROM snyk_cache WHERE cache_key = $1',
    [key]
  );
  if (r.rows.length === 0) return null;
  return { payload: r.rows[0].payload, updated_at: r.rows[0].updated_at };
}

async function set(key, payload) {
  if (!pool) return;
  await pool.query(
    `INSERT INTO snyk_cache (cache_key, payload, updated_at)
     VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (cache_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
    [key, JSON.stringify(payload)]
  );
}

/**
 * @param {string[]} severities
 * @param {string} [restListSig] — REST GET /orgs/.../issues seçenekleri (status, ignored, type, tarih); boş ise yok sayılır
 */
function issuesCacheKey(orgId, projectId, severities, restListSig = '') {
  const sorted = [...(severities || [])].sort().join(',');
  const raw = restListSig ? `${sorted}\0${restListSig}` : sorted;
  const h = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
  return `issues:${orgId}:${projectId}:${h}`;
}

module.exports = {
  get,
  set,
  isStale,
  issuesCacheKey,
};
