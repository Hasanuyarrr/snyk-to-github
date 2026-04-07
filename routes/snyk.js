const express = require('express');
const axios = require('axios');
const cache = require('../lib/cache');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();
router.use(requireAuth);

const SNYK_V1_BASE = 'https://api.snyk.io/v1';
const SNYK_REST_BASE = 'https://api.snyk.io/rest';
const REST_VERSION = '2024-10-15';

const TTL_ORGS = parseInt(process.env.CACHE_TTL_ORGS_SECONDS || process.env.CACHE_TTL_SECONDS || '3600', 10);
const TTL_PROJECTS = parseInt(process.env.CACHE_TTL_PROJECTS_SECONDS || process.env.CACHE_TTL_SECONDS || '3600', 10);
const TTL_ISSUES = parseInt(process.env.CACHE_TTL_ISSUES_SECONDS || process.env.CACHE_TTL_SECONDS || '1800', 10);
const TTL_ISSUE_DETAIL = parseInt(process.env.CACHE_TTL_ISSUE_DETAIL_SECONDS || '600', 10);

function getSnykToken(req) {
  const h = req.headers['x-snyk-token'];
  if (h != null && String(h).trim() !== '') return String(h).trim();
  const e = process.env.SNYK_TOKEN;
  return e ? String(e).trim() : '';
}

function v1Headers(token) {
  return {
    Authorization: `token ${token}`,
    'Content-Type': 'application/json',
  };
}

/** Snyk REST (JSON:API): https://docs.snyk.io/snyk-api/about-the-rest-api */
function restHeaders(token) {
  return {
    Authorization: `token ${token}`,
    Accept: 'application/vnd.api+json',
  };
}

function handleSnykError(err, res) {
  const status = err.response?.status;
  const detail =
    err.response?.data?.errors?.[0]?.detail ||
    err.response?.data?.message ||
    err.message;

  if (status === 401) return res.status(401).json({ error: 'Geçersiz Snyk token' });
  if (status === 403) return res.status(403).json({ error: 'Bu kaynağa erişim yetkiniz yok' });
  if (status === 404) return res.status(404).json({ error: 'Kaynak bulunamadı' });
  if (status === 410) {
    return res.status(410).json({ error: `Snyk API endpoint kaldırılmış: ${detail}` });
  }
  return res.status(500).json({ error: detail });
}

function sendSnykRouteError(err, res) {
  if (err.status === 400) return res.status(400).json({ error: err.message });
  handleSnykError(err, res);
}

function wantsRefresh(req) {
  return req.query.refresh === '1' || req.body?.refresh === true;
}

/** Snyk org / proje / issue id — path enjeksiyonunu engelle */
function assertSnykId(value, label) {
  if (!value || typeof value !== 'string' || value.length > 200) {
    const err = new Error(`Geçersiz ${label}`);
    err.status = 400;
    throw err;
  }
  if (!/^[a-zA-Z0-9\-:]+$/.test(value)) {
    const err = new Error(`Geçersiz ${label}`);
    err.status = 400;
    throw err;
  }
}

async function fetchOrgsFromApi(token) {
  const response = await axios.get(`${SNYK_V1_BASE}/orgs`, {
    headers: v1Headers(token),
  });
  const orgs = response.data.orgs.map((org) => ({
    id: org.id,
    name: org.name,
    slug: org.slug,
  }));
  return { orgs };
}

async function fetchProjectsFromApi(token, orgId) {
  const projects = [];
  let url = `${SNYK_REST_BASE}/orgs/${orgId}/projects?version=${REST_VERSION}&limit=100`;

  while (url) {
    const response = await axios.get(url, { headers: restHeaders(token) });
    const data = response.data;

    (data.data || []).forEach((p) => {
      projects.push({
        id: p.id,
        name: p.attributes?.name || p.id,
        type: p.attributes?.type || '',
        origin: p.attributes?.origin || '',
        status: p.attributes?.status || '',
        lastTestedDate: p.attributes?.lastTestedDate || null,
        browseUrl: p.links?.self || null,
      });
    });

    url = data.links?.next ? `${SNYK_REST_BASE}${data.links.next}` : null;
  }

  return { projects };
}

/**
 * Proje sorunları için Snyk REST: GET /orgs/{org_id}/issues
 * @see https://docs.snyk.io/snyk-api/reference/issues
 */
const REST_ISSUE_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const REST_ISSUE_STATUSES = new Set(['open', 'resolved']);
/** OpenAPI TypeDef — tek `type` sorgu parametresi; tüm tipler için parametre gönderilmez */
const REST_ISSUE_TYPES = new Set([
  'package_vulnerability',
  'license',
  'cloud',
  'code',
  'custom',
  'config',
]);

/** v1 aggregated-issues yalnızca bu önem seviyelerini kabul eder */
const V1_ISSUE_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);

function optionalIssuesDateQuery(value) {
  if (value == null || typeof value !== 'string') return null;
  const s = value.trim().slice(0, 48);
  if (!s || /[<>"']/.test(s)) return null;
  return s;
}

/**
 * @param {object} [opts]
 * @param {string[]} [opts.status] — `status` (dizi, explode:false → virgül)
 * @param {boolean} [opts.ignored] — `ignored`; verilmezse sorguda yok
 * @param {string} [opts.type] — tek issue `type` (TypeDef)
 * @param {string} [opts.updatedAfter] updated_after
 * @param {string} [opts.updatedBefore] updated_before
 * @param {string} [opts.createdAfter] created_after
 * @param {string} [opts.createdBefore] created_before
 */
function buildOrgIssuesListUrl(orgId, projectId, severities, opts = {}) {
  const params = new URLSearchParams();
  params.set('version', REST_VERSION);
  params.set('scan_item.id', projectId);
  params.set('scan_item.type', 'project');
  /** Limit: OpenAPI minimum 10, maximum 100, multipleOf 10 */
  params.set('limit', '100');
  const sev = (severities || []).filter((s) => REST_ISSUE_SEVERITIES.has(s));
  if (sev.length) {
    params.set('effective_severity_level', sev.join(','));
  }

  const statusList = Array.isArray(opts.status)
    ? opts.status.filter((s) => REST_ISSUE_STATUSES.has(s))
    : [];
  if (statusList.length) {
    params.set('status', statusList.join(','));
  }

  if (typeof opts.ignored === 'boolean') {
    params.set('ignored', opts.ignored ? 'true' : 'false');
  }

  if (opts.type && REST_ISSUE_TYPES.has(opts.type)) {
    params.set('type', opts.type);
  }

  const ua = optionalIssuesDateQuery(opts.updatedAfter);
  const ub = optionalIssuesDateQuery(opts.updatedBefore);
  const ca = optionalIssuesDateQuery(opts.createdAfter);
  const cb = optionalIssuesDateQuery(opts.createdBefore);
  if (ua) params.set('updated_after', ua);
  if (ub) params.set('updated_before', ub);
  if (ca) params.set('created_after', ca);
  if (cb) params.set('created_before', cb);

  return `${SNYK_REST_BASE}/orgs/${orgId}/issues?${params.toString()}`;
}

/** Önbellek imzası (deterministik JSON) */
function restIssuesListOptsSignature(restOpts) {
  const o = restOpts || {};
  return JSON.stringify({
    status: [...(o.status || [])].filter((s) => REST_ISSUE_STATUSES.has(s)).sort(),
    ignored: o.ignored === true || o.ignored === false ? o.ignored : null,
    type: o.type && REST_ISSUE_TYPES.has(o.type) ? o.type : null,
    updatedAfter: optionalIssuesDateQuery(o.updatedAfter),
    updatedBefore: optionalIssuesDateQuery(o.updatedBefore),
    createdAfter: optionalIssuesDateQuery(o.createdAfter),
    createdBefore: optionalIssuesDateQuery(o.createdBefore),
  });
}

function normalizeRestIssuesListOpts(filters = {}) {
  const rawStatus = filters.restIssueStatus ?? filters.issueStatus;
  let status = Array.isArray(rawStatus)
    ? rawStatus.filter((s) => typeof s === 'string' && REST_ISSUE_STATUSES.has(s))
    : null;
  if (!status || status.length === 0) {
    status = ['open'];
  }

  let ignored;
  if (filters.restIgnored === true || filters.restIgnored === false) {
    ignored = filters.restIgnored;
  } else if (filters.includeIgnored === true) {
    ignored = undefined;
  } else {
    ignored = false;
  }

  const type =
    typeof filters.restIssueType === 'string' && REST_ISSUE_TYPES.has(filters.restIssueType)
      ? filters.restIssueType
      : undefined;

  return {
    status,
    ignored,
    type,
    updatedAfter: optionalIssuesDateQuery(filters.updatedAfter),
    updatedBefore: optionalIssuesDateQuery(filters.updatedBefore),
    createdAfter: optionalIssuesDateQuery(filters.createdAfter),
    createdBefore: optionalIssuesDateQuery(filters.createdBefore),
  };
}

function severitiesForV1Aggregated(severities) {
  const sev = (severities || []).filter((s) => V1_ISSUE_SEVERITIES.has(s));
  return sev.length ? sev : [...V1_ISSUE_SEVERITIES];
}

async function fetchProjectIssuesFromApi(token, orgId, projectId, severities, restListOpts = {}) {
  let restIssues = [];
  try {
    let url = buildOrgIssuesListUrl(orgId, projectId, severities, restListOpts);

    while (url) {
      const response = await axios.get(url, { headers: restHeaders(token) });
      const data = response.data;
      restIssues.push(...(data.data || []));

      if (data.links?.next) {
        url = data.links.next.startsWith('http')
          ? data.links.next
          : `${SNYK_REST_BASE}${data.links.next}`;
      } else {
        url = null;
      }
    }
  } catch (restErr) {
    console.warn(
      'REST issues API başarısız, v1\'e geçiliyor:',
      restErr.response?.status,
      restErr.message
    );
  }

  if (restIssues.length > 0) {
    const { vulnerabilities, licenseIssues } = normalizeRestIssues(restIssues);
    return buildResponse(projectId, vulnerabilities, licenseIssues);
  }

  console.log('REST boş, v1 aggregated-issues deneniyor...');

  let allV1Issues = [];
  const pageSize = 100;
  const v1Sev = severitiesForV1Aggregated(severities);

  const firstV1Res = await axios.post(
    `${SNYK_V1_BASE}/org/${orgId}/project/${projectId}/aggregated-issues`,
    {
      includeDescription: true,
      includeIntroducedThrough: true,
      filters: {
        severities: v1Sev,
        exploitMaturity: ['mature', 'proof-of-concept', 'no-known-exploit', 'no-data'],
        types: ['vuln', 'license'],
        ignored: false,
        patched: false,
      },
      limit: pageSize,
      offset: 0,
    },
    { headers: v1Headers(token) }
  );

  const firstData = firstV1Res.data;
  allV1Issues.push(...(firstData.issues || []));

  const total = firstData.total || 0;
  if (total > pageSize && typeof firstData.issues !== 'undefined') {
    let offset = pageSize;
    while (offset < total) {
      try {
        const pageRes = await axios.post(
          `${SNYK_V1_BASE}/org/${orgId}/project/${projectId}/aggregated-issues`,
          {
            includeDescription: true,
            includeIntroducedThrough: true,
            filters: {
              severities: v1Sev,
              exploitMaturity: ['mature', 'proof-of-concept', 'no-known-exploit', 'no-data'],
              types: ['vuln', 'license'],
              ignored: false,
              patched: false,
            },
            offset,
            limit: pageSize,
          },
          { headers: v1Headers(token) }
        );
        const pageIssues = pageRes.data.issues || [];
        if (pageIssues.length === 0) break;
        allV1Issues.push(...pageIssues);
        offset += pageSize;
      } catch (pageErr) {
        console.warn('v1 sayfa hatası (offset=%d):', offset, pageErr.message);
        break;
      }
    }
  }

  const { vulnerabilities, licenseIssues } = normalizeV1Issues(allV1Issues);
  return buildResponse(projectId, vulnerabilities, licenseIssues);
}

// ── Organizasyonlar ───────────────────────────────────────────────────────
router.get('/orgs', async (req, res) => {
  try {
    const key = 'cache:snyk:orgs';
    const refresh = wantsRefresh(req) && req.user.role === 'admin';
    const cached = await cache.get(key);

    if (!refresh && cached && !cache.isStale(cached.updated_at, TTL_ORGS)) {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: true } });
    }
    if (!refresh && cached && req.user.role === 'user') {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
    }
    if (!refresh && cached && req.user.role === 'admin' && !cache.isStale(cached.updated_at, TTL_ORGS)) {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: true } });
    }

    const token = getSnykToken(req);
    if (!token) {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
      return res.status(400).json({ error: 'SNYK_TOKEN veya Snyk token gerekli (yönetici .env veya ayarlar)' });
    }
    if (req.user.role !== 'admin') {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
      return res.status(503).json({
        error: 'Önbellekte organizasyon verisi yok. Yönetici Snyk senkronizasyonu yapmalı.',
      });
    }

    const payload = await fetchOrgsFromApi(token);
    await cache.set(key, payload);
    res.json({ ...payload, _cache: { updatedAt: new Date().toISOString(), fresh: true } });
  } catch (err) {
    sendSnykRouteError(err, res);
  }
});

// ── Projeler ─────────────────────────────────────────────────────────────
router.get('/orgs/:orgId/projects', async (req, res) => {
  try {
    const { orgId } = req.params;
    assertSnykId(orgId, 'orgId');
    const key = `cache:snyk:projects:${orgId}`;
    const refresh = wantsRefresh(req) && req.user.role === 'admin';
    const cached = await cache.get(key);

    if (!refresh && cached && !cache.isStale(cached.updated_at, TTL_PROJECTS)) {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: true } });
    }
    if (!refresh && cached && req.user.role === 'user') {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
    }
    if (!refresh && cached && req.user.role === 'admin' && !cache.isStale(cached.updated_at, TTL_PROJECTS)) {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: true } });
    }

    const token = getSnykToken(req);
    if (!token) {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
      return res.status(400).json({ error: 'SNYK_TOKEN veya Snyk token gerekli' });
    }
    if (req.user.role !== 'admin') {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
      return res.status(503).json({
        error: 'Önbellekte proje verisi yok. Yönetici senkronizasyon yapmalı.',
      });
    }

    const payload = await fetchProjectsFromApi(token, orgId);
    await cache.set(key, payload);
    res.json({ ...payload, _cache: { updatedAt: new Date().toISOString(), fresh: true } });
  } catch (err) {
    sendSnykRouteError(err, res);
  }
});

// ── Tekil issue detayı ────────────────────────────────────────────────────
router.get('/orgs/:orgId/issues/:issueId', async (req, res) => {
  try {
    const { orgId, issueId } = req.params;
    assertSnykId(orgId, 'orgId');
    assertSnykId(issueId, 'issueId');
    const key = `cache:snyk:issue_detail:${orgId}:${issueId}`;
    const refresh = wantsRefresh(req) && req.user.role === 'admin';
    const cached = await cache.get(key);

    if (!refresh && cached && !cache.isStale(cached.updated_at, TTL_ISSUE_DETAIL)) {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at } });
    }
    if (!refresh && cached && req.user.role === 'user') {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at } });
    }

    const token = getSnykToken(req);
    if (!token) {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at } });
      return res.status(400).json({ error: 'Token gerekli' });
    }
    if (req.user.role !== 'admin') {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at } });
      return res.status(503).json({ error: 'Önbellekte issue detayı yok. Yönetici senkronize etmeli.' });
    }

    const versions = ['2024-10-15', '2023-11-27', '2023-08-31'];
    let attr = null;

    for (const ver of versions) {
      try {
        const url = `${SNYK_REST_BASE}/orgs/${orgId}/issues/${issueId}?version=${ver}`;
        const response = await axios.get(url, { headers: restHeaders(token) });
        attr = response.data.data?.attributes || {};
        if (Object.keys(attr).length > 2) break;
      } catch (e) {
        /* ignore */
      }
    }

    if (!attr) return res.status(404).json({ error: 'Issue bulunamadı' });

    const allReps = (attr.coordinates || []).flatMap((c) => c.representations || []);
    const slots = attr.slots || {};

    const locations = allReps
      .map((rep) => {
        const loc = rep.sourceLocation || rep.source_location || rep.location || rep;
        return {
          filePath: loc.file || loc.filePath || loc.file_path || '',
          startLine: loc.region?.start?.line || loc.startLine || loc.start_line || null,
          endLine: loc.region?.end?.line || loc.endLine || loc.end_line || null,
          startCol: loc.region?.start?.column || null,
          endCol: loc.region?.end?.column || null,
          commitId:
            loc.commit_id ||
            loc.commitId ||
            loc.commit?.id ||
            loc.sha ||
            null,
        };
      })
      .filter((l) => l.filePath);

    let codeSnippet = '';
    const pushSnip = (s) => {
      if (typeof s === 'string' && s.length > codeSnippet.length) codeSnippet = s;
    };
    pushSnip(slots.codeSnippet || slots.code_snippet || slots.code || slots.vulnerable_code || '');
    for (const rep of allReps) {
      pushSnip(rep.snippet || rep.code || rep.codeSnippet || rep.text || rep.body || '');
    }

    const flowRaw = [];
    const addFlow = (arr) => {
      if (!Array.isArray(arr)) return;
      for (const df of arr) {
        if (df && typeof df === 'object') flowRaw.push(df);
      }
    };
    addFlow(slots.dataFlow || slots.data_flow);
    for (const rep of allReps) {
      addFlow(rep.dataFlow || rep.data_flow);
    }
    const dataFlow = flowRaw
      .map((df) => ({
        file: df.filePath || df.file_path || '',
        line: df.startLine || df.start_line || df.line || null,
        content: df.content || df.description || '',
      }))
      .filter((df) => df.file || df.content);

    const payload = {
      id: issueId,
      locations,
      primaryLocation: locations[0] || null,
      codeSnippet,
      dataFlow,
      description: attr.description || '',
    };

    await cache.set(key, payload);
    res.json({ ...payload, _cache: { updatedAt: new Date().toISOString() } });
  } catch (err) {
    if (err.status === 400) return res.status(400).json({ error: err.message });
    res.status(err.response?.status || 500).json({ error: err.message });
  }
});

// ── Proje zafiyetleri (önbellekli) ────────────────────────────────────────
/**
 * Gövde `filters` alanı, REST GET /orgs/{org_id}/issues ile uyumlu seçenekler (bkz. Issues API):
 * - severities, restIssueStatus | issueStatus: ['open'|'resolved'] (varsayılan: açık sorunlar)
 * - restIgnored: boolean veya includeIgnored: true (ignored sorgu parametresi gönderilmez)
 * - restIssueType: package_vulnerability | license | code | … (tek tip; verilmezse tüm tipler)
 * - updatedAfter, updatedBefore, createdAfter, createdBefore (ISO benzeri, kısıtlı uzunluk)
 * @see https://docs.snyk.io/snyk-api/reference/issues
 */
router.post('/orgs/:orgId/projects/:projectId/issues', async (req, res) => {
  try {
    const { orgId, projectId } = req.params;
    assertSnykId(orgId, 'orgId');
    assertSnykId(projectId, 'projectId');
    const filters = req.body.filters || {};
    const severities = filters.severities || ['critical', 'high', 'medium', 'low', 'info'];
    const restListOpts = normalizeRestIssuesListOpts(filters);
    const restListSig = restIssuesListOptsSignature(restListOpts);
    const refresh = (req.body.refresh === true || req.query.refresh === '1') && req.user.role === 'admin';

    const ckey = cache.issuesCacheKey(orgId, projectId, severities, restListSig);
    const key = `cache:snyk:${ckey}`;
    const cached = await cache.get(key);

    if (!refresh && cached && !cache.isStale(cached.updated_at, TTL_ISSUES)) {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: true } });
    }
    if (!refresh && cached && req.user.role === 'user') {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
    }
    if (!refresh && cached && req.user.role === 'admin' && !cache.isStale(cached.updated_at, TTL_ISSUES)) {
      return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: true } });
    }

    const token = getSnykToken(req);
    if (!token) {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
      return res.status(400).json({ error: 'SNYK_TOKEN veya Snyk token gerekli' });
    }
    if (req.user.role !== 'admin') {
      if (cached) return res.json({ ...cached.payload, _cache: { updatedAt: cached.updated_at, fresh: false } });
      return res.status(503).json({
        error: 'Önbellekte tarama yok. Yönetici zafiyet listesini senkronize etmeli.',
      });
    }

    const payload = await fetchProjectIssuesFromApi(token, orgId, projectId, severities, restListOpts);
    await cache.set(key, payload);
    res.json({ ...payload, _cache: { updatedAt: new Date().toISOString(), fresh: true } });
  } catch (err) {
    sendSnykRouteError(err, res);
  }
});

function normalizeRestIssues(issues) {
  const vulnerabilities = [];
  const licenseIssues = [];

  for (const issue of issues) {
    const attr = issue.attributes || {};
    const isCode = attr.type === 'code';

    const allCoords = attr.coordinates || [];
    const coords0 = allCoords[0] || {};
    const reps = coords0.representations || [];

    const dep = reps[0]?.dependency || reps[0]?.package || {};
    const remedies = coords0.remedies || [];
    const fixedIn = remedies.map((r) => r.details?.upgradedPackage || r.details?.fixed_in).filter(Boolean);

    const rep0 = reps[0] || {};

    const slots = attr.slots || {};

    /** Tüm representation’lardan en uzun kod parçasını ve en iyi konumu seç */
    let bestSnippet = '';
    let filePath = '';
    let startLine = null;
    let endLine = null;
    let commitId = null;
    const collectFromRep = (rep) => {
      if (!rep || typeof rep !== 'object') return;
      const sn =
        rep.snippet ||
        rep.code ||
        rep.codeSnippet ||
        rep.text ||
        rep.body ||
        '';
      if (typeof sn === 'string' && sn.length > bestSnippet.length) {
        bestSnippet = sn;
      }
      const srcLoc = rep.sourceLocation || rep.source_location || rep.location || rep;
      const fp = srcLoc.file || srcLoc.filePath || srcLoc.file_path || '';
      if (fp && !filePath) {
        filePath = fp;
        startLine =
          srcLoc.region?.start?.line || srcLoc.startLine || srcLoc.start_line || startLine;
        endLine = srcLoc.region?.end?.line || srcLoc.endLine || srcLoc.end_line || endLine;
        commitId =
          srcLoc.commit_id ||
          srcLoc.commitId ||
          srcLoc.commit?.id ||
          srcLoc.sha ||
          commitId;
      }
    };
    collectFromRep(rep0);
    for (const rep of reps) {
      collectFromRep(rep);
    }
    for (const coord of allCoords) {
      for (const rep of coord.representations || []) {
        collectFromRep(rep);
      }
    }

    if (!filePath) {
      const srcLoc = rep0.sourceLocation || rep0.source_location || rep0.location || rep0;
      filePath = srcLoc.file || srcLoc.filePath || srcLoc.file_path || '';
      startLine =
        srcLoc.region?.start?.line || srcLoc.startLine || srcLoc.start_line || null;
      endLine = srcLoc.region?.end?.line || srcLoc.endLine || srcLoc.end_line || null;
      if (!commitId) {
        commitId =
          srcLoc.commit_id ||
          srcLoc.commitId ||
          srcLoc.commit?.id ||
          srcLoc.sha ||
          null;
      }
    }

    const slotSnippet =
      slots.codeSnippet ||
      slots.code_snippet ||
      slots.code ||
      slots.vulnerable_code ||
      slots.highlight ||
      '';
    if (typeof slotSnippet === 'string' && slotSnippet.length > bestSnippet.length) {
      bestSnippet = slotSnippet;
    }

    const dataFlowRaw = [];
    const pushDf = (arr) => {
      if (!Array.isArray(arr)) return;
      for (const df of arr) {
        if (df && typeof df === 'object') dataFlowRaw.push(df);
      }
    };
    pushDf(rep0.dataFlow || rep0.data_flow);
    pushDf(slots.dataFlow || slots.data_flow);
    for (const rep of reps) {
      pushDf(rep.dataFlow || rep.data_flow);
    }
    const dataFlow = dataFlowRaw
      .map((df) => df.filePath || df.file_path || df.content || df.description || '')
      .filter(Boolean);
    const dataFlowSteps = dataFlowRaw
      .map((df) => ({
        file: df.filePath || df.file_path || '',
        line: df.startLine || df.start_line || df.line || null,
        content: typeof df.content === 'string' ? df.content : df.description || '',
      }))
      .filter((s) => s.file || s.content);

    const codeSnippet = bestSnippet;

    const problems = attr.problems || [];
    const cves = problems.filter((p) => p.type === 'cve').map((p) => p.id);
    const cwes = [
      ...new Set([
        ...problems.filter((p) => p.type === 'cwe').map((p) => p.id),
        ...(attr.classes || []).map((c) => c.id).filter((id) => id?.startsWith('CWE')),
      ]),
    ];

    const exploit =
      attr.slots?.exploit_maturity || attr.exploit_maturity || attr.slots?.exploitMaturity || '';
    const cvssScore = attr.risk?.score?.value || attr.severities?.find((s) => s.score)?.score || null;

    const normalized = {
      id: issue.id,
      title: attr.title || issue.id,
      severity: attr.effective_severity_level || 'low',
      issueType: isCode ? 'code' : 'dependency',
      packageName: dep.package_name || dep.name || '',
      version: dep.package_version || dep.version || '',
      fixedIn,
      isUpgradable: coords0.is_upgradeable || false,
      isPatchable: coords0.is_patchable || false,
      from: reps.map((r) => r.dependency?.package_name || r.package?.name).filter(Boolean),
      filePath,
      startLine,
      endLine,
      commitId,
      dataFlow,
      dataFlowSteps,
      codeSnippet,
      description: attr.description || '',
      cvssScore,
      cves,
      cwes,
      exploit,
      url: problems[0]?.url || attr.slots?.references?.[0]?.url || '',
      type: attr.type === 'license' ? 'license' : 'vulnerability',
    };

    normalized.type === 'license' ? licenseIssues.push(normalized) : vulnerabilities.push(normalized);
  }

  return { vulnerabilities, licenseIssues };
}

function normalizeV1Issues(issues) {
  const vulnerabilities = [];
  const licenseIssues = [];

  for (const issue of issues) {
    const d = issue.issueData || {};
    const fix = issue.fixInfo || {};
    const pkgVersions = issue.pkgVersions || {};
    const firstPkg = Object.keys(pkgVersions)[0] || '';

    const fixedIn = [
      ...(fix.fixedIn || []),
      ...(fix.nearestFixedInVersion ? [fix.nearestFixedInVersion] : []),
      ...(d.nearestFixedInVersion ? [d.nearestFixedInVersion] : []),
    ].filter((v, i, arr) => v && arr.indexOf(v) === i);

    const pkgName = issue.pkgName || '';
    const isLicense = issue.issueType === 'license';
    const filePath =
      d.filePath ||
      d.path ||
      d.file ||
      issue.filePath ||
      (Array.isArray(d.path) && d.path[0]?.filePath) ||
      (Array.isArray(d.path) && d.path[0]?.path) ||
      '';
    const startLine =
      d.lineNumber ??
      d.line ??
      d.startLine ??
      (Array.isArray(d.path) && d.path[0]?.lineNumber) ??
      null;
    const endLine = d.endLineNumber ?? d.endLine ?? null;
    const codeSnippet =
      d.codeSnippet ||
      d.code ||
      d.snippet ||
      (typeof d.evidence === 'string' ? d.evidence : '') ||
      '';
    const isCode =
      issue.issueType === 'code' ||
      d.type === 'code' ||
      (!isLicense && !String(pkgName || '').trim() && !!String(filePath || '').trim());

    const normalized = {
      id: issue.id || d.id,
      title: d.title || issue.id,
      severity: d.severity || issue.severity || 'low',
      issueType: isCode ? 'code' : 'dependency',
      packageName: pkgName,
      version: firstPkg,
      fixedIn,
      filePath,
      startLine,
      endLine,
      codeSnippet,
      description: d.description || '',
      cvssScore: d.cvssScore || null,
      cves: d.identifiers?.CVE || [],
      cwes: d.identifiers?.CWE || [],
      exploit: d.exploitMaturity || d.exploit || '',
      url: d.url || '',
      isUpgradable: fix.isUpgradable || false,
      isPatchable: fix.isPatchable || false,
      from: (issue.introducedThrough || [])
        .map((i) => {
          if (typeof i.package === 'string') return i.package;
          if (i.package?.name) return `${i.package.name}@${i.package.version || ''}`;
          return null;
        })
        .filter(Boolean),
      type: isLicense ? 'license' : 'vulnerability',
    };

    normalized.type === 'license' ? licenseIssues.push(normalized) : vulnerabilities.push(normalized);
  }

  return { vulnerabilities, licenseIssues };
}

function buildResponse(projectId, vulnerabilities, licenseIssues) {
  return {
    projectId,
    total: vulnerabilities.length + licenseIssues.length,
    vulnerabilities,
    licenseIssues,
    summary: {
      critical: vulnerabilities.filter((v) => v.severity === 'critical').length,
      high: vulnerabilities.filter((v) => v.severity === 'high').length,
      medium: vulnerabilities.filter((v) => v.severity === 'medium').length,
      low: vulnerabilities.filter((v) => v.severity === 'low').length,
      info: vulnerabilities.filter((v) => v.severity === 'info').length,
      licenses: licenseIssues.length,
    },
  };
}

module.exports = router;
