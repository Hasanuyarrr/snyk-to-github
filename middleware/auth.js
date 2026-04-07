const jwt = require('jsonwebtoken');
const { pool } = require('../db/pool');

const COOKIE_NAME = 'snyk_auth_token';

function getJwtSecret() {
  const s = process.env.JWT_SECRET;
  if (s) return s;
  if (process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET ortam değişkeni üretimde zorunludur');
  }
  return 'dev-only-insecure-jwt-secret-not-for-production';
}

function signToken(user) {
  return jwt.sign(
    { sub: user.id, username: user.username, role: user.role },
    getJwtSecret(),
    { expiresIn: '7d' }
  );
}

function verifyToken(token) {
  try {
    return jwt.verify(token, getJwtSecret());
  } catch {
    return null;
  }
}

function getTokenFromRequest(req) {
  const c = req.cookies && req.cookies[COOKIE_NAME];
  if (c) return c;
  const h = req.headers.authorization;
  if (h && h.startsWith('Bearer ')) return h.slice(7);
  return null;
}

function requireAuth(req, res, next) {
  if (!pool) {
    return res.status(503).json({ error: 'Veritabanı yapılandırılmadı' });
  }
  const token = getTokenFromRequest(req);
  const payload = token ? verifyToken(token) : null;
  if (!payload || !payload.sub) {
    return res.status(401).json({ error: 'Giriş gerekli' });
  }
  req.user = {
    id: payload.sub,
    username: payload.username,
    role: payload.role || 'user',
  };
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Bu işlem için yönetici yetkisi gerekli' });
  }
  next();
}

module.exports = {
  signToken,
  verifyToken,
  getTokenFromRequest,
  requireAuth,
  requireAdmin,
  COOKIE_NAME,
};
