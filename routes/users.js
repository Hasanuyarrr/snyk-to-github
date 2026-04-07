const express = require('express');
const bcrypt = require('bcryptjs');
const { pool } = require('../db/pool');
const { requireAuth, requireAdmin } = require('../middleware/auth');

const router = express.Router();
const SALT_ROUNDS = 10;

router.use(requireAuth);
router.use(requireAdmin);

router.get('/', async (req, res) => {
  try {
    const r = await pool.query(
      'SELECT id, username, role, created_at FROM users ORDER BY id ASC'
    );
    res.json({ users: r.rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Liste alınamadı' });
  }
});

router.post('/', async (req, res) => {
  try {
    const { username, password, role } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: 'username ve password gerekli' });
    }
    const rrole = role === 'admin' ? 'admin' : 'user';
    if (String(password).length < 8) {
      return res.status(400).json({ error: 'Şifre en az 8 karakter olmalı' });
    }

    const password_hash = await bcrypt.hash(String(password), SALT_ROUNDS);
    const ins = await pool.query(
      `INSERT INTO users (username, password_hash, role)
       VALUES ($1, $2, $3)
       RETURNING id, username, role, created_at`,
      [String(username).trim().toLowerCase(), password_hash, rrole]
    );
    res.status(201).json({ user: ins.rows[0] });
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({ error: 'Bu kullanıcı adı zaten var' });
    }
    console.error(e);
    res.status(500).json({ error: 'Kullanıcı oluşturulamadı' });
  }
});

module.exports = router;
