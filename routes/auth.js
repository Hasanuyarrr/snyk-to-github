const express = require('express');
const bcrypt = require('bcryptjs');
const { pool } = require('../db/pool');
const { signToken, COOKIE_NAME, requireAuth } = require('../middleware/auth');

const router = express.Router();
const SALT_ROUNDS = 10;

const cookieOptions = {
  httpOnly: true,
  sameSite: 'lax',
  maxAge: 7 * 24 * 60 * 60 * 1000,
  path: '/',
};

// Yalnızca HTTPS veya açıkça istendiğinde Secure (http://localhost üzerinde çerez kaybolmasın)
if (process.env.COOKIE_SECURE === 'true') {
  cookieOptions.secure = true;
}

// POST /api/auth/bootstrap — sadece hiç kullanıcı yokken ilk admin oluşturur
router.post('/bootstrap', async (req, res) => {
  try {
    if (!pool) return res.status(503).json({ error: 'Veritabanı yapılandırılmadı' });

    const count = await pool.query('SELECT COUNT(*)::int AS n FROM users');
    if (count.rows[0].n > 0) {
      return res.status(403).json({ error: 'Bootstrap zaten tamamlandı' });
    }

    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: 'username ve password gerekli' });
    }
    if (String(password).length < 8) {
      return res.status(400).json({ error: 'Şifre en az 8 karakter olmalı' });
    }

    const password_hash = await bcrypt.hash(String(password), SALT_ROUNDS);
    const ins = await pool.query(
      `INSERT INTO users (username, password_hash, role)
       VALUES ($1, $2, 'admin') RETURNING id, username, role`,
      [String(username).trim().toLowerCase(), password_hash]
    );

    const u = ins.rows[0];
    const token = signToken(u);
    res.cookie(COOKIE_NAME, token, cookieOptions);
    res.json({
      user: { id: u.id, username: u.username, role: u.role },
      token,
    });
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({ error: 'Bu kullanıcı adı zaten var' });
    }
    console.error(e);
    res.status(500).json({ error: 'Bootstrap başarısız' });
  }
});

router.post('/login', async (req, res) => {
  try {
    if (!pool) return res.status(503).json({ error: 'Veritabanı yapılandırılmadı' });

    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: 'Kullanıcı adı ve şifre gerekli' });
    }

    const r = await pool.query(
      'SELECT id, username, password_hash, role FROM users WHERE username = $1',
      [String(username).trim().toLowerCase()]
    );
    if (r.rows.length === 0) {
      return res.status(401).json({ error: 'Geçersiz kullanıcı adı veya şifre' });
    }

    const u = r.rows[0];
    const ok = await bcrypt.compare(String(password), u.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Geçersiz kullanıcı adı veya şifre' });
    }

    const token = signToken({ id: u.id, username: u.username, role: u.role });
    res.cookie(COOKIE_NAME, token, cookieOptions);
    res.json({
      user: { id: u.id, username: u.username, role: u.role },
      token,
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Giriş başarısız' });
  }
});

router.post('/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME, { path: '/' });
  res.json({ ok: true });
});

router.get('/me', async (req, res) => {
  const { getTokenFromRequest, verifyToken } = require('../middleware/auth');
  const token = getTokenFromRequest(req);
  const payload = token ? verifyToken(token) : null;
  if (!payload || !payload.sub) {
    return res.status(401).json({ error: 'Giriş gerekli' });
  }
  if (!pool) {
    return res.status(503).json({ error: 'Veritabanı yapılandırılmadı' });
  }
  const r = await pool.query(
    'SELECT id, username, role, created_at FROM users WHERE id = $1',
    [payload.sub]
  );
  if (r.rows.length === 0) {
    return res.status(401).json({ error: 'Kullanıcı bulunamadı' });
  }
  const u = r.rows[0];
  res.json({ user: { id: u.id, username: u.username, role: u.role, createdAt: u.created_at } });
});

router.get('/bootstrap-status', async (req, res) => {
  try {
    if (!pool) return res.json({ needsBootstrap: false, db: false });
    const count = await pool.query('SELECT COUNT(*)::int AS n FROM users');
    res.json({ needsBootstrap: count.rows[0].n === 0, db: true });
  } catch {
    res.json({ needsBootstrap: false, db: false });
  }
});

const SETTINGS_STRING_MAX = 20000;
const SETTINGS_REPO_MAX = 512;
const SETTINGS_ID_MAX = 128;

function sanitizeUserAppSettingsPayload(body) {
  const raw = (body && body.settings) || body || {};
  const out = {};
  if (raw.snykToken !== undefined) {
    out.snykToken = String(raw.snykToken || '').slice(0, SETTINGS_STRING_MAX);
  }
  if (raw.githubToken !== undefined) {
    out.githubToken = String(raw.githubToken || '').slice(0, SETTINGS_STRING_MAX);
  }
  if (raw.anthropicKey !== undefined) {
    out.anthropicKey = String(raw.anthropicKey || '').slice(0, SETTINGS_STRING_MAX);
  }
  if (raw.githubRepo !== undefined) {
    out.githubRepo = String(raw.githubRepo || '').trim().slice(0, SETTINGS_REPO_MAX);
  }
  if (raw.selectedOrg !== undefined) {
    out.selectedOrg =
      raw.selectedOrg == null || raw.selectedOrg === ''
        ? null
        : String(raw.selectedOrg).slice(0, SETTINGS_ID_MAX);
  }
  if (raw.selectedProject !== undefined) {
    out.selectedProject =
      raw.selectedProject == null || raw.selectedProject === ''
        ? null
        : String(raw.selectedProject).slice(0, SETTINGS_ID_MAX);
  }
  return out;
}

router.get('/me/settings', requireAuth, async (req, res) => {
  try {
    const r = await pool.query('SELECT settings FROM user_app_settings WHERE user_id = $1', [
      req.user.id,
    ]);
    const settings = r.rows[0]?.settings && typeof r.rows[0].settings === 'object'
      ? r.rows[0].settings
      : {};
    res.json({ settings });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Ayarlar okunamadı' });
  }
});

router.put('/me/settings', requireAuth, async (req, res) => {
  try {
    const patch = sanitizeUserAppSettingsPayload(req.body);
    const prev = await pool.query('SELECT settings FROM user_app_settings WHERE user_id = $1', [
      req.user.id,
    ]);
    const base =
      prev.rows[0]?.settings && typeof prev.rows[0].settings === 'object'
        ? { ...prev.rows[0].settings }
        : {};
    const merged = { ...base, ...patch };
    await pool.query(
      `INSERT INTO user_app_settings (user_id, settings, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (user_id) DO UPDATE SET
         settings = EXCLUDED.settings,
         updated_at = NOW()`,
      [req.user.id, merged]
    );
    res.json({ ok: true, settings: merged });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Ayarlar kaydedilemedi' });
  }
});

module.exports = router;
