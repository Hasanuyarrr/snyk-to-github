const express = require('express');
const { pool } = require('../db/pool');
const { requireAuth, requireAdmin } = require('../middleware/auth');

const router = express.Router();
router.use(requireAuth);

function assertSnykId(value, label) {
  if (!value || typeof value !== 'string' || value.length > 200) {
    const err = new Error(`Geçersiz ${label}`);
    err.status = 400;
    throw err;
  }
  if (!/^[a-zA-Z0-9._\-:]+$/.test(value)) {
    const err = new Error(`Geçersiz ${label}`);
    err.status = 400;
    throw err;
  }
}

function queryStringParam(val) {
  if (val == null) return '';
  const s = Array.isArray(val) ? val[0] : val;
  return String(s).trim();
}

const MATCH_SCOPES = new Set(['all', 'path', 'package']);
const MATCH_STYLES = new Set(['contains', 'prefix']);

function normalizePath(p) {
  return (p || '').replace(/\\/g, '/').replace(/^\.\/+/, '').trim();
}

/** scope’a göre karşılaştırılacak metinler */
function haystacksForScope(scope, filePath, packageName, fromChain) {
  const fp = normalizePath(filePath);
  const pkg = String(packageName || '').trim();
  const from0 = Array.isArray(fromChain) && fromChain[0] ? String(fromChain[0]).trim() : '';
  if (scope === 'path') return fp ? [fp] : [];
  if (scope === 'package') {
    const a = [];
    if (pkg) a.push(pkg);
    if (from0) a.push(from0);
    return a;
  }
  const a = [];
  if (fp) a.push(fp);
  if (pkg) a.push(pkg);
  if (from0) a.push(from0);
  return a;
}

/** style: contains = alt dizge; prefix = yol kökü (src/api → src/api/…, src/apix tutmaz) */
function textMatches(style, haystack, needle) {
  if (!needle || !haystack) return false;
  const n = String(needle).trim();
  if (!n) return false;
  if (style === 'prefix') {
    if (haystack === n) return true;
    if (n.endsWith('/')) {
      const base = n.slice(0, -1);
      return haystack === base || haystack.startsWith(n);
    }
    return haystack.startsWith(`${n}/`) || haystack.startsWith(`${n}\\`);
  }
  return haystack.includes(n);
}

function normalizeRuleRow(r) {
  const scope = MATCH_SCOPES.has(r.match_scope) ? r.match_scope : 'all';
  let style = MATCH_STYLES.has(r.match_style) ? r.match_style : 'contains';
  if (scope === 'package') style = 'contains';
  return { ...r, match_scope: scope, match_style: style };
}

/** Uzun desen kazanır (daha spesifik kural) */
function matchRuleForPath(rules, filePath, packageName, fromChain) {
  let best = null;
  let bestLen = -1;
  for (const raw of rules) {
    const r = normalizeRuleRow(raw);
    const p = r.pattern;
    const plen = String(p).length;
    const texts = haystacksForScope(r.match_scope, filePath, packageName, fromChain);
    for (const text of texts) {
      if (!text) continue;
      if (textMatches(r.match_style, text, p)) {
        if (plen > bestLen) {
          bestLen = plen;
          best = {
            ruleId: r.id,
            developerId: r.developer_id,
            pattern: p,
            matchScope: r.match_scope,
            matchStyle: r.match_style,
          };
        }
      }
    }
  }
  return best;
}

// ── Geliştiriciler ─────────────────────────────────────────────────────────
router.get('/developers', async (req, res) => {
  try {
    const r = await pool.query('SELECT id, name, created_at FROM developers ORDER BY name ASC');
    res.json({ developers: r.rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Liste alınamadı' });
  }
});

router.post('/developers', requireAdmin, async (req, res) => {
  try {
    const { name } = req.body || {};
    if (!name || !String(name).trim()) {
      return res.status(400).json({ error: 'name gerekli' });
    }
    const ins = await pool.query(
      `INSERT INTO developers (name) VALUES ($1) RETURNING id, name, created_at`,
      [String(name).trim()]
    );
    res.status(201).json({ developer: ins.rows[0] });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Oluşturulamadı' });
  }
});

router.delete('/developers/:id', requireAdmin, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'Geçersiz id' });
    await pool.query('DELETE FROM developers WHERE id = $1', [id]);
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Silinemedi' });
  }
});

// ── Path / endpoint kuralları ─────────────────────────────────────────────
router.get('/path-rules', async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT r.id, r.pattern, r.match_scope, r.match_style, r.developer_id, r.created_at, d.name AS developer_name
       FROM path_owner_rules r
       JOIN developers d ON d.id = r.developer_id
       ORDER BY r.pattern ASC`
    );
    res.json({ rules: r.rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Kurallar alınamadı' });
  }
});

/** Tarama metni yapıştırıp hangi kuralın tuttuğunu görün (salt okunur) */
router.post('/path-rules/preview', async (req, res) => {
  try {
    const { filePath, packageName, from } = req.body || {};
    const rulesR = await pool.query(
      `SELECT r.id, r.pattern, r.match_scope, r.match_style, r.developer_id, d.name AS developer_name
       FROM path_owner_rules r
       JOIN developers d ON d.id = r.developer_id`
    );
    const m = matchRuleForPath(rulesR.rows, filePath, packageName, from);
    if (!m) {
      return res.json({ match: null });
    }
    const devName =
      rulesR.rows.find((x) => x.id === m.ruleId)?.developer_name || '—';
    res.json({
      match: {
        pattern: m.pattern,
        matchScope: m.matchScope,
        matchStyle: m.matchStyle,
        developerName: devName,
      },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Önizleme başarısız' });
  }
});

router.post('/path-rules', requireAdmin, async (req, res) => {
  try {
    const { pattern, developerId, matchScope, matchStyle } = req.body || {};
    if (!pattern || !String(pattern).trim()) {
      return res.status(400).json({ error: 'pattern gerekli' });
    }
    const pat = String(pattern).trim();
    if (pat.length > 512) {
      return res.status(400).json({ error: 'pattern en fazla 512 karakter' });
    }
    const devId = parseInt(developerId, 10);
    if (Number.isNaN(devId)) {
      return res.status(400).json({ error: 'developerId gerekli' });
    }
    let scope = matchScope === 'path' || matchScope === 'package' ? matchScope : 'all';
    let style = matchStyle === 'prefix' ? 'prefix' : 'contains';
    if (scope === 'package') style = 'contains';

    const ins = await pool.query(
      `INSERT INTO path_owner_rules (pattern, developer_id, match_scope, match_style)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (pattern, match_scope, match_style)
       DO UPDATE SET developer_id = EXCLUDED.developer_id
       RETURNING id, pattern, developer_id, match_scope, match_style`,
      [pat, devId, scope, style]
    );
    res.status(201).json({ rule: ins.rows[0] });
  } catch (e) {
    if (e.code === '23503') {
      return res.status(400).json({ error: 'Geliştirici bulunamadı' });
    }
    if (e.code === '42703') {
      return res.status(500).json({
        error:
          'Veritabanı şeması güncel değil; sunucuyu yeniden başlatıp migrate çalıştırın (match_scope / match_style)',
      });
    }
    console.error(e);
    res.status(500).json({ error: 'Kural kaydedilemedi' });
  }
});

router.delete('/path-rules/:id', requireAdmin, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'Geçersiz id' });
    await pool.query('DELETE FROM path_owner_rules WHERE id = $1', [id]);
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Silinemedi' });
  }
});

// ── Toplu eşleştirme (tarama sonrası) ─────────────────────────────────────
router.post('/assignments/bulk-match', async (req, res) => {
  try {
    const { orgId, projectId, items } = req.body || {};
    assertSnykId(orgId, 'orgId');
    assertSnykId(projectId, 'projectId');
    if (!items || !Array.isArray(items)) {
      return res.status(400).json({ error: 'items dizisi gerekli' });
    }

    const [rulesR, devsR, savedR] = await Promise.all([
      pool.query(
        `SELECT r.id, r.pattern, r.match_scope, r.match_style, r.developer_id, d.name AS developer_name
         FROM path_owner_rules r
         JOIN developers d ON d.id = r.developer_id`
      ),
      pool.query('SELECT id, name FROM developers'),
      pool.query(
        `SELECT va.snyk_issue_id, va.developer_id, va.severity, d.name AS developer_name
         FROM vulnerability_assignments va
         LEFT JOIN developers d ON d.id = va.developer_id
         WHERE va.org_id = $1 AND va.project_id = $2`,
        [orgId, projectId]
      ),
    ]);

    const rules = rulesR.rows;
    const devMap = new Map(devsR.rows.map((d) => [d.id, d.name]));
    const savedByIssue = new Map(savedR.rows.map((s) => [s.snyk_issue_id, s]));

    const assignments = {};

    for (const item of items) {
      const issueId = item.id;
      if (!issueId) continue;

      const saved = savedByIssue.get(issueId);
      if (saved && saved.developer_id) {
        assignments[issueId] = {
          developerId: saved.developer_id,
          developerName: saved.developer_name || devMap.get(saved.developer_id) || '—',
          source: 'saved',
          matchedPattern: null,
        };
        continue;
      }

      const m = matchRuleForPath(rules, item.filePath, item.packageName, item.from);
      if (m) {
        assignments[issueId] = {
          developerId: m.developerId,
          developerName: devMap.get(m.developerId) || '—',
          source: 'rule',
          matchedPattern: m.pattern,
        };
      } else {
        assignments[issueId] = {
          developerId: null,
          developerName: null,
          source: 'none',
          matchedPattern: null,
        };
      }
    }

    res.json({ assignments });
  } catch (e) {
    if (e.status === 400) return res.status(400).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: 'Eşleştirme başarısız' });
  }
});

// ── Tek atama güncelle ───────────────────────────────────────────────────
router.put('/assignments', async (req, res) => {
  try {
    const { orgId, projectId, issueId, developerId, severity } = req.body || {};
    assertSnykId(orgId, 'orgId');
    assertSnykId(projectId, 'projectId');
    if (!issueId) return res.status(400).json({ error: 'issueId gerekli' });

    const devId =
      developerId === null || developerId === '' || developerId === undefined
        ? null
        : parseInt(developerId, 10);
    if (devId !== null && Number.isNaN(devId)) {
      return res.status(400).json({ error: 'Geçersiz developerId' });
    }

    if (devId === null) {
      await pool.query(
        `DELETE FROM vulnerability_assignments WHERE org_id = $1 AND project_id = $2 AND snyk_issue_id = $3`,
        [orgId, projectId, String(issueId)]
      );
      return res.json({ ok: true, cleared: true });
    }

    await pool.query(
      `INSERT INTO vulnerability_assignments (org_id, project_id, snyk_issue_id, developer_id, severity)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (org_id, project_id, snyk_issue_id)
       DO UPDATE SET developer_id = EXCLUDED.developer_id, severity = EXCLUDED.severity, updated_at = NOW()`,
      [orgId, projectId, String(issueId), devId, severity || null]
    );

    const d = await pool.query('SELECT name FROM developers WHERE id = $1', [devId]);
    res.json({
      ok: true,
      developerName: d.rows[0]?.name || null,
      source: 'saved',
    });
  } catch (e) {
    if (e.status === 400) return res.status(400).json({ error: e.message });
    if (e.code === '23503') {
      return res.status(400).json({ error: 'Geliştirici bulunamadı' });
    }
    console.error(e);
    res.status(500).json({ error: 'Atama kaydedilemedi' });
  }
});

// ── İstatistik (mevcut atamalara göre) ─────────────────────────────────────
/** orgId / projectId isteğe bağlı: ikisi yok = tüm DB; yalnız orgId = o org’daki tüm projeler; ikisi = tek proje */
router.get('/stats', async (req, res) => {
  try {
    if (!pool) {
      return res.json({
        rows: [],
        totalAssignedIssues: 0,
        byProject: [],
        scope: 'global',
        dbUnavailable: true,
      });
    }

    const orgId = queryStringParam(req.query.orgId);
    const projectId = queryStringParam(req.query.projectId);

    if (projectId && !orgId) {
      return res.status(400).json({ error: 'projectId için orgId gerekli' });
    }
    if (orgId) assertSnykId(orgId, 'orgId');
    if (projectId) assertSnykId(projectId, 'projectId');

    const vaConds = [];
    const vaParams = [];
    if (orgId) {
      vaConds.push(`va.org_id = $${vaParams.length + 1}`);
      vaParams.push(orgId);
    }
    if (projectId) {
      vaConds.push(`va.project_id = $${vaParams.length + 1}`);
      vaParams.push(projectId);
    }
    const whereVa = vaConds.length ? `WHERE ${vaConds.join(' AND ')}` : '';

    const plainConds = [];
    const plainParams = [];
    if (orgId) {
      plainConds.push(`org_id = $${plainParams.length + 1}`);
      plainParams.push(orgId);
    }
    if (projectId) {
      plainConds.push(`project_id = $${plainParams.length + 1}`);
      plainParams.push(projectId);
    }
    const wherePlain = plainConds.length ? `WHERE ${plainConds.join(' AND ')}` : '';

    const r = await pool.query(
      `SELECT va.developer_id,
              COALESCE(d.name, 'Atanmamış') AS developer_name,
              va.severity,
              COUNT(*)::int AS cnt
       FROM vulnerability_assignments va
       LEFT JOIN developers d ON d.id = va.developer_id
       ${whereVa}
       GROUP BY va.developer_id, d.name, va.severity
       ORDER BY COALESCE(d.name, 'Atanmamış'), va.severity`,
      vaParams
    );

    const byDev = new Map();
    for (const row of r.rows) {
      const key = row.developer_id != null ? row.developer_id : '__unassigned__';
      if (!byDev.has(key)) {
        byDev.set(key, {
          developerId: row.developer_id,
          developerName: row.developer_name,
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
          unknown: 0,
          total: 0,
        });
      }
      const agg = byDev.get(key);
      const sev = (row.severity || 'unknown').toLowerCase();
      const n = row.cnt;
      if (sev === 'critical') agg.critical += n;
      else if (sev === 'high') agg.high += n;
      else if (sev === 'medium') agg.medium += n;
      else if (sev === 'low') agg.low += n;
      else agg.unknown += n;
      agg.total += n;
    }

    const totalAssigned = await pool.query(
      `SELECT COUNT(*)::int AS n FROM vulnerability_assignments ${wherePlain}`,
      plainParams
    );

    let byProject = null;
    if (!projectId) {
      const bpConds = [];
      const bpParams = [];
      if (orgId) {
        bpConds.push(`org_id = $${bpParams.length + 1}`);
        bpParams.push(orgId);
      }
      const bpWhere = bpConds.length ? `WHERE ${bpConds.join(' AND ')}` : '';
      const bp = await pool.query(
        `SELECT org_id, project_id, COUNT(*)::int AS cnt
         FROM vulnerability_assignments
         ${bpWhere}
         GROUP BY org_id, project_id
         ORDER BY cnt DESC`,
        bpParams
      );
      byProject = bp.rows;
    }

    const scope = projectId ? 'project' : orgId ? 'org' : 'global';
    res.json({
      rows: Array.from(byDev.values()),
      totalAssignedIssues: totalAssigned.rows[0]?.n || 0,
      byProject,
      scope,
    });
  } catch (e) {
    if (e.status === 400) return res.status(400).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: 'İstatistik alınamadı' });
  }
});

module.exports = router;
