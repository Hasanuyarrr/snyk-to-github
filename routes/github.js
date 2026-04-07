const express = require('express');
const axios = require('axios');
const { pool } = require('../db/pool');
const { requireAuth, requireAdmin } = require('../middleware/auth');

const router = express.Router();
router.use(requireAuth);

const GITHUB_API_BASE = 'https://api.github.com';

function normalizeRepoKey(owner, repo) {
  return `${String(owner).trim().toLowerCase()}/${String(repo).trim().toLowerCase()}`;
}

/** Snyk id değişse bile aynı bulgu için: dosya + satır + CWE (GitHub gövdesi / tarama ile ortak) */
function normalizePathForLocationKey(p) {
  return String(p || '')
    .replace(/\\/g, '/')
    .replace(/\/\/+/g, '/')
    .replace(/^\/+/, '')
    .toLowerCase();
}

function buildStableLocationKeyFromParts(filePath, startLine, endLine, cwesArr) {
  const norm = normalizePathForLocationKey(filePath);
  if (!norm) return '';
  const sl = startLine != null && String(startLine).trim() !== '' ? String(startLine).trim() : '';
  const el = endLine != null && String(endLine).trim() !== '' ? String(endLine).trim() : sl;
  const cwes = [...(cwesArr || [])]
    .map((c) => String(c).toUpperCase())
    .sort()
    .filter(Boolean)
    .join(',');
  if (!sl && !cwes) return '';
  return `${norm}:${sl}:${el}:${cwes}`;
}

function extractCwesFromGithubBody(body) {
  if (!body || typeof body !== 'string') return [];
  const raw = [];
  const m1 = body.match(/\*\*CWE\*\*\s*:\s*([^\n\r|]+)/i);
  if (m1) raw.push(m1[1]);
  const m2 = body.match(/\|\s*\*\*CWE\*\*\s*\|\s*([^|\r\n]+)/);
  if (m2) raw.push(m2[1]);
  const seen = new Set();
  const out = [];
  for (const chunk of raw) {
    const cleaned = chunk.replace(/`/g, '').trim();
    for (const s of cleaned.split(/[,;]/)) {
      const t = s.trim();
      if (!t || t === '—' || t === '-' || /^n\/?a$/i.test(t)) continue;
      const u = t.toUpperCase();
      if (!seen.has(u)) {
        seen.add(u);
        out.push(u);
      }
    }
  }
  return out;
}

function parseKonumFromGithubBody(body) {
  const m = body && body.match(/\*\*Konum\*\*\s*:\s*`([^`]+)`/);
  if (!m) return null;
  const raw = m[1].trim();
  const li = raw.lastIndexOf(':');
  if (li <= 0) return { filePath: raw, startLine: '', endLine: '' };
  const tail = raw.slice(li + 1);
  if (/^\d+$/.test(tail)) {
    return { filePath: raw.slice(0, li), startLine: tail, endLine: tail };
  }
  return { filePath: raw, startLine: '', endLine: '' };
}

function parseMarkdownTableLocationFromBody(body) {
  const fileM = body && body.match(/\|\s*\*\*Dosya\*\*\s*\|\s*`([^`]+)`\s*\|/);
  if (!fileM) return null;
  const filePath = fileM[1].trim();
  const lineM = body.match(/\|\s*\*\*Satır\*\*\s*\|\s*([^|\r\n]+?)\s*\|/);
  let startLine = '';
  let endLine = '';
  if (lineM) {
    const cell = lineM[1].replace(/`/g, '').trim();
    const range = cell.match(/^(\d+)(?:[–-](\d+))?$/);
    if (range) {
      startLine = range[1];
      endLine = range[2] || range[1];
    } else if (cell !== '—' && cell !== '-' && /^\d+$/.test(cell)) {
      startLine = cell;
      endLine = cell;
    }
  }
  return { filePath, startLine, endLine };
}

function buildStableLocationKeyFromGithubBody(body) {
  if (!body) return '';
  let loc = parseMarkdownTableLocationFromBody(body);
  if (!loc) loc = parseKonumFromGithubBody(body);
  if (!loc || !loc.filePath) return '';
  const cwes = extractCwesFromGithubBody(body);
  return buildStableLocationKeyFromParts(loc.filePath, loc.startLine, loc.endLine, cwes);
}

function mergeLocationLinkMaps(a, b) {
  const out = { ...a };
  for (const [k, v] of Object.entries(b)) {
    const ex = out[k];
    const vNum = v.issueNumber;
    const exNum = ex && ex.issueNumber;
    if (!ex || (vNum != null && (exNum == null || vNum > exNum))) {
      out[k] = { ...v };
    }
  }
  return out;
}

/**
 * Tam repoya göre path ile repo kökü farklı yazılmış Snyk yollarını eşlemek için:
 * a/b/c.java:1:2:CWE-23 → b/c.java:1:2:CWE-23, c.java:1:2:CWE-23
 */
function alternateLocationKeys(fullKey) {
  if (!fullKey || typeof fullKey !== 'string') return [];
  const m = fullKey.match(/^(.+):(\d+):(\d+):(.+)$/);
  if (!m) return [];
  const normPath = m[1];
  const rest = `${m[2]}:${m[3]}:${m[4]}`;
  const segs = normPath.split('/').filter(Boolean);
  const alts = [];
  for (let n = 2; n <= Math.min(12, segs.length); n += 1) {
    const suf = segs.slice(-n).join('/');
    if (suf && suf !== normPath) alts.push(`${suf}:${rest}`);
  }
  return alts;
}

function expandLocationLinkMapWithAlternates(inMap) {
  const out = { ...inMap };
  for (const [lk, entry] of Object.entries(inMap)) {
    for (const alt of alternateLocationKeys(lk)) {
      const prev = out[alt];
      const vNum = entry.issueNumber;
      const exNum = prev && prev.issueNumber;
      if (!prev || (vNum != null && (exNum == null || vNum > exNum))) {
        out[alt] = { ...entry };
      }
    }
  }
  return out;
}

/** GitHub issue gövdesindeki **Snyk ID** / **Snyk Issue ID** satırlarından bulgu kimliklerini çıkarır */
function extractSnykIdsFromGithubIssueBody(body) {
  if (!body || typeof body !== 'string') return [];
  const ids = new Set();
  const patterns = [
    /\*\*Snyk ID\*\*\s*:\s*`([^`\r\n]+)`/gi,
    /\*\*Snyk Issue ID\*\*\s*:\s*`([^`\r\n]+)`/gi,
    /\*\*Snyk ID\*\*\s*:\s*['"]([^'"\r\n]+)['"]/gi,
    /\*\*Snyk Issue ID\*\*\s*:\s*['"]([^'"\r\n]+)['"]/gi,
    /Snyk ID\s*:\s*`([^`\r\n]+)`/gi,
    /Snyk Issue ID\s*:\s*`([^`\r\n]+)`/gi,
  ];
  for (const re of patterns) {
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(body))) {
      const id = String(m[1]).trim();
      if (id.length >= 4) ids.add(id);
    }
  }
  return [...ids];
}

const MAX_ISSUE_BODY_DB = 400000;

function sanitizeVulnerabilitySnapshot(v) {
  if (!v || typeof v !== 'object') return null;
  try {
    const slim = {
      id: v.id,
      title: v.title,
      severity: v.severity,
      issueType: v.issueType,
      type: v.type,
      filePath: v.filePath,
      startLine: v.startLine,
      endLine: v.endLine,
      startCol: v.startCol,
      endCol: v.endCol,
      cwes: v.cwes,
      cves: v.cves,
      packageName: v.packageName,
      version: v.version,
      description:
        typeof v.description === 'string' ? v.description.slice(0, 16000) : v.description,
      url: v.url,
      cvssScore: v.cvssScore,
      exploit: v.exploit,
      fixedIn: v.fixedIn,
      isUpgradable: v.isUpgradable,
      isPatchable: v.isPatchable,
      from: Array.isArray(v.from) ? v.from.slice(0, 50) : v.from,
      dataFlow: Array.isArray(v.dataFlow) ? v.dataFlow.slice(0, 100) : v.dataFlow,
      summary: v.summary,
      topVulnerabilityIds: v.topVulnerabilityIds,
    };
    let s = JSON.stringify(slim);
    if (s.length > 180000) {
      slim.description = String(slim.description || '').slice(0, 4000);
      slim.dataFlow = Array.isArray(v.dataFlow) ? v.dataFlow.slice(0, 30) : undefined;
      s = JSON.stringify(slim);
    }
    if (s.length > 200000) {
      return {
        id: slim.id,
        title: slim.title,
        severity: slim.severity,
        filePath: slim.filePath,
        startLine: slim.startLine,
        endLine: slim.endLine,
        cwes: slim.cwes,
        cves: slim.cves,
        packageName: slim.packageName,
        version: slim.version,
        issueType: slim.issueType,
        _truncated: true,
      };
    }
    return slim;
  } catch (e) {
    return null;
  }
}

function locationKeyFromVulnerabilityJson(v) {
  if (!v || !v.filePath) return null;
  const isCode = v.issueType === 'code' || (!v.packageName && v.filePath);
  if (!isCode) return null;
  const k = buildStableLocationKeyFromParts(v.filePath, v.startLine, v.endLine, v.cwes || []);
  return k ? String(k).slice(0, 1500) : null;
}

async function upsertGithubSnykLink(
  repoNorm,
  snykIssueId,
  issueNumber,
  issueUrl,
  issueTitle,
  userId,
  issueBody,
  labelsArr,
  vulnerabilitySnapshot
) {
  if (!pool || !repoNorm || !snykIssueId) return;
  const sid = String(snykIssueId).slice(0, 256);
  const locKeyRaw = issueBody ? buildStableLocationKeyFromGithubBody(issueBody) : '';
  let locKey = locKeyRaw ? String(locKeyRaw).slice(0, 1500) : null;
  if (!locKey && vulnerabilitySnapshot) {
    locKey = locationKeyFromVulnerabilityJson(vulnerabilitySnapshot);
  }
  const bodyStore =
    issueBody != null && String(issueBody).length > 0
      ? String(issueBody).slice(0, MAX_ISSUE_BODY_DB)
      : null;
  const labelsVal =
    labelsArr && Array.isArray(labelsArr) && labelsArr.length
      ? labelsArr.map((x) => String(x))
      : null;
  const vulnJson = vulnerabilitySnapshot ? sanitizeVulnerabilitySnapshot(vulnerabilitySnapshot) : null;
  try {
    await pool.query(
      `INSERT INTO github_snyk_issue_links (
         repo_normalized, snyk_issue_id, github_issue_number, github_issue_url, issue_title,
         created_by_user_id, location_key, issue_body, labels, vulnerability_snapshot
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb)
       ON CONFLICT (repo_normalized, snyk_issue_id) DO UPDATE SET
         github_issue_number = EXCLUDED.github_issue_number,
         github_issue_url = EXCLUDED.github_issue_url,
         issue_title = EXCLUDED.issue_title,
         location_key = COALESCE(EXCLUDED.location_key, github_snyk_issue_links.location_key),
         issue_body = COALESCE(EXCLUDED.issue_body, github_snyk_issue_links.issue_body),
         labels = COALESCE(EXCLUDED.labels, github_snyk_issue_links.labels),
         vulnerability_snapshot = COALESCE(EXCLUDED.vulnerability_snapshot, github_snyk_issue_links.vulnerability_snapshot),
         updated_at = NOW()`,
      [
        repoNorm,
        sid,
        issueNumber,
        issueUrl || null,
        issueTitle || null,
        userId != null ? Number(userId) : null,
        locKey,
        bodyStore,
        labelsVal,
        vulnJson,
      ]
    );
  } catch (e) {
    console.warn('[github] github_snyk_issue_links upsert:', e.message);
  }
}

async function insertIssueCreationLog({
  repoNorm,
  userId,
  issueNumber,
  issueUrl,
  issueTitle,
  snykIssueId,
  issueBody,
  labelsArr,
  vulnerabilitySnapshot,
  source,
}) {
  if (!pool || !repoNorm || issueNumber == null) return;
  const bodyStore =
    issueBody != null && String(issueBody).length > 0
      ? String(issueBody).slice(0, MAX_ISSUE_BODY_DB)
      : null;
  const labelsVal =
    labelsArr && Array.isArray(labelsArr) && labelsArr.length
      ? labelsArr.map((x) => String(x))
      : null;
  const vulnJson = vulnerabilitySnapshot ? sanitizeVulnerabilitySnapshot(vulnerabilitySnapshot) : null;
  let locKey = bodyStore ? buildStableLocationKeyFromGithubBody(bodyStore) : '';
  locKey = locKey ? String(locKey).slice(0, 1500) : null;
  if (!locKey && vulnJson) locKey = locationKeyFromVulnerabilityJson(vulnJson);
  const sid = snykIssueId != null && String(snykIssueId).trim() !== '' ? String(snykIssueId).slice(0, 256) : null;
  try {
    await pool.query(
      `INSERT INTO github_issue_creation_log (
         repo_normalized, user_id, github_issue_number, github_issue_url, issue_title,
         snyk_issue_id, location_key, issue_body, labels, vulnerability_snapshot, source
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11)`,
      [
        repoNorm,
        userId != null ? Number(userId) : null,
        issueNumber,
        issueUrl || null,
        issueTitle || null,
        sid,
        locKey,
        bodyStore,
        labelsVal,
        vulnJson,
        String(source || 'unknown').slice(0, 32),
      ]
    );
  } catch (e) {
    console.warn('[github] github_issue_creation_log insert:', e.message, e.code || '');
  }
}

async function saveLinkSnapshot(repoNorm, idMap, locationMap, meta) {
  if (!pool || !repoNorm) return;
  try {
    await pool.query(
      `INSERT INTO github_snyk_link_snapshots (repo_normalized, id_map, location_map, meta, updated_at)
       VALUES ($1, $2::jsonb, $3::jsonb, $4::jsonb, NOW())
       ON CONFLICT (repo_normalized) DO UPDATE SET
         id_map = EXCLUDED.id_map,
         location_map = EXCLUDED.location_map,
         meta = EXCLUDED.meta,
         updated_at = NOW()`,
      [repoNorm, JSON.stringify(idMap || {}), JSON.stringify(locationMap || {}), JSON.stringify(meta || {})]
    );
  } catch (e) {
    console.warn('[github] github_snyk_link_snapshots save:', e.message);
  }
}

async function fetchGithubSnykLinkMapsFromDb(repoNorm) {
  if (!pool) return { map: {}, locationMap: {} };
  try {
    const r = await pool.query(
      `SELECT snyk_issue_id, github_issue_number, github_issue_url, issue_title, location_key
       FROM github_snyk_issue_links WHERE repo_normalized = $1`,
      [repoNorm]
    );
    const map = Object.create(null);
    const locationMap = Object.create(null);
    for (const row of r.rows) {
      const entry = {
        issueNumber: row.github_issue_number,
        url: row.github_issue_url || '',
        title: row.issue_title || '',
        state: null,
        source: 'db',
      };
      map[row.snyk_issue_id] = entry;
      if (row.location_key) {
        const prev = locationMap[row.location_key];
        if (!prev || row.github_issue_number > prev.issueNumber) {
          locationMap[row.location_key] = { ...entry };
        }
      }
    }
    return { map, locationMap };
  } catch (e) {
    console.warn('[github] github_snyk_issue_links read:', e.message);
    return { map: {}, locationMap: {} };
  }
}

function mergeSnykLinkMaps(dbMap, ghMap) {
  const out = { ...dbMap };
  for (const [k, v] of Object.entries(ghMap)) {
    const ex = out[k];
    const vNum = v.issueNumber;
    const exNum = ex && ex.issueNumber;
    if (!ex || (vNum != null && (exNum == null || vNum > exNum))) {
      out[k] = { ...v, source: v.source || 'github' };
    }
  }
  return out;
}

function getGithubToken(req) {
  const h = req.headers['x-github-token'];
  if (h != null && String(h).trim() !== '') return String(h).trim();
  const e = process.env.GITHUB_TOKEN;
  return e ? String(e).trim() : '';
}

function githubHeaders(token) {
  return {
    'Authorization': `Bearer ${token}`,
    'Accept': 'application/vnd.github.v3+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28'
  };
}

/** GitHub contents API için güvenli repo içi yol (.. yok) */
function normalizeRepoContentPath(p) {
  const s = String(p || '').replace(/\\/g, '/').trim();
  if (!s) return null;
  const parts = s.split('/').filter(Boolean);
  for (const seg of parts) {
    if (seg === '..' || seg === '.') return null;
  }
  return parts.join('/');
}

function encodeGithubContentsPath(pathNorm) {
  return pathNorm.split('/').map(encodeURIComponent).join('/');
}

function sliceSourceFileLines(text, startLine, endLine, context) {
  const lines = text.split(/\r?\n/);
  const sl = Math.max(1, startLine);
  const el = Math.max(sl, endLine);
  const from = Math.max(1, sl - context);
  const to = Math.min(lines.length, el + context);
  const out = [];
  for (let i = from; i <= to; i += 1) {
    out.push({ num: i, text: lines[i - 1] ?? '' });
  }
  return {
    lines: out,
    highlightStart: sl,
    highlightEnd: el,
    totalLines: lines.length,
  };
}

function mapGithubCommitToMeta(c) {
  if (!c || !c.commit) return null;
  const author = c.commit.author;
  const committer = c.commit.committer;
  const sha = c.sha || '';
  const msg = String(c.commit.message || '').split('\n')[0];
  return {
    sha: sha || null,
    shortSha: sha ? sha.slice(0, 7) : null,
    message: msg.length > 160 ? `${msg.slice(0, 157)}…` : msg,
    authorName: author?.name || committer?.name || '',
    authorEmail: author?.email || '',
    authorLogin: c.author?.login || null,
    committedAt: author?.date || committer?.date || null,
    htmlUrl: c.html_url || null,
  };
}

function mapBlameGraphqlCommit(c) {
  if (!c?.oid) return null;
  const msg = String(c.message || '').split('\n')[0];
  const author = c.author;
  return {
    sha: c.oid,
    shortSha: c.abbreviatedOid || String(c.oid).slice(0, 7),
    message: msg.length > 160 ? `${msg.slice(0, 157)}…` : msg,
    authorName: author?.name || '',
    authorEmail: author?.email || '',
    authorLogin: author?.user?.login || null,
    committedAt: author?.date || null,
    htmlUrl: c.url || null,
  };
}

async function githubGraphql(token, query, variables) {
  try {
    const res = await axios.post(
      `${GITHUB_API_BASE}/graphql`,
      { query, variables },
      {
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        validateStatus: () => true,
      }
    );
    if (res.status !== 200) return { errors: [res.data] };
    if (res.data?.errors?.length) return { errors: res.data.errors };
    return { data: res.data.data };
  } catch (e) {
    return { errors: [e.message || String(e)] };
  }
}

const GITHUB_BLAME_QUERY = `
query BlameAtLine($owner: String!, $name: String!, $commitOid: GitObjectID!, $path: String!) {
  repository(owner: $owner, name: $name) {
    object(oid: $commitOid) {
      ... on Commit {
        blame(path: $path) {
          ranges {
            startingLine
            endingLine
            commit {
              oid
              abbreviatedOid
              message
              url
              author {
                name
                email
                date
                user { login }
              }
            }
          }
        }
      }
    }
  }
}
`;

function blameRangeForLine(ranges, line) {
  if (!Array.isArray(ranges) || !Number.isFinite(line)) return null;
  const l = Math.max(1, Math.floor(line));
  return ranges.find((r) => l >= r.startingLine && l <= r.endingLine) || null;
}

/** Varsayılan dalın HEAD SHA (ref verilmediğinde blame / içerik için) */
async function resolveDefaultBranchHeadSha(token, owner, repo) {
  const base = `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const headers = githubHeaders(token);
  try {
    const repoRes = await axios.get(base, { headers, validateStatus: () => true });
    if (repoRes.status !== 200) return '';
    const branch = repoRes.data?.default_branch;
    if (!branch) return '';
    const commitRes = await axios.get(`${base}/commits/${encodeURIComponent(branch)}`, {
      headers,
      validateStatus: () => true,
    });
    if (commitRes.status !== 200) return '';
    return commitRes.data.sha || '';
  } catch (_) {
    return '';
  }
}

function findFirstLineMatchingNeedles(text, needles) {
  const lines = text.split(/\r?\n/);
  const list = (needles || [])
    .map((n) => String(n).trim())
    .filter(Boolean);
  if (!list.length) return null;
  for (let i = 0; i < lines.length; i += 1) {
    const low = lines[i].toLowerCase();
    for (const n of list) {
      if (low.includes(n.toLowerCase())) {
        return { line: i + 1, needle: n };
      }
    }
  }
  return null;
}

/**
 * Tarama anındaki commit ağacında (commitOid) bu satırı son değiştiren commit — git blame ile uyumlu.
 */
async function fetchBlameAuthorForLine(token, owner, repo, commitOid, pathNorm, line) {
  const gql = await githubGraphql(token, GITHUB_BLAME_QUERY, {
    owner,
    name: repo,
    commitOid,
    path: pathNorm,
  });
  if (gql.errors || !gql.data) return null;
  const obj = gql.data.repository?.object;
  const ranges = obj?.blame?.ranges;
  if (!Array.isArray(ranges) || ranges.length === 0) return null;
  const hit = blameRangeForLine(ranges, line);
  if (!hit?.commit) return null;
  return mapBlameGraphqlCommit(hit.commit);
}

/**
 * ref: Snyk commitId veya dal. Boşsa varsayılan dal HEAD ile blame (SCA manifest satırları için).
 */
async function fetchGithubCommitMeta(token, owner, repo, ref, pathNorm, anchorLine) {
  let effectiveRef = ref != null && String(ref).trim() !== '' ? String(ref).trim() : '';
  let refMode = effectiveRef ? 'explicit' : '';

  if (!effectiveRef) {
    effectiveRef = await resolveDefaultBranchHeadSha(token, owner, repo);
    refMode = 'default-branch';
  }
  if (!effectiveRef) return null;

  const base = `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const headers = githubHeaders(token);

  try {
    const res = await axios.get(`${base}/commits/${encodeURIComponent(effectiveRef)}`, {
      headers,
      validateStatus: () => true,
    });
    if (res.status !== 200) return null;

    const sha = res.data.sha;
    const line = Number(anchorLine);
    if (pathNorm && Number.isFinite(line) && line >= 1 && sha) {
      const blameMeta = await fetchBlameAuthorForLine(token, owner, repo, sha, pathNorm, line);
      if (blameMeta) {
        return {
          ...blameMeta,
          resolvedVia: 'blame',
          refResolvedFrom: refMode,
        };
      }
    }

    const snap = mapGithubCommitToMeta(res.data);
    return snap
      ? { ...snap, resolvedVia: 'snapshot', refResolvedFrom: refMode }
      : null;
  } catch (_) {
    return null;
  }
}

function mapCreationLogDbRowsToItems(rows, wantBody) {
  return rows.map((row) => {
    const base = {
      id: row.id,
      repoNormalized: row.repo_normalized,
      githubIssueNumber: row.github_issue_number,
      githubIssueUrl: row.github_issue_url,
      issueTitle: row.issue_title,
      snykIssueId: row.snyk_issue_id,
      locationKey: row.location_key,
      labels: row.labels,
      vulnerabilitySnapshot: row.vulnerability_snapshot,
      source: row.source,
      createdAt: row.created_at,
    };
    if (wantBody) {
      base.issueBody = row.issue_body || '';
    } else {
      const blen = Number(row.issue_body_length) || 0;
      base.issueBodyLength = blen;
      base.hasIssueBody = blen > 0;
    }
    return base;
  });
}

/** github_snyk_issue_links satırlarını Geçmiş API öğesine çevirir */
function mapSnykLinkRowsToHistoryItems(rows) {
  return rows.map((row) => {
    const t = row.updated_at || row.created_at;
    const blen = Number(row.issue_body_length) || 0;
    return {
      id: `gsl-${row.id}`,
      repoNormalized: row.repo_normalized,
      githubIssueNumber: row.github_issue_number,
      githubIssueUrl: row.github_issue_url,
      issueTitle: row.issue_title,
      snykIssueId: row.snyk_issue_id,
      locationKey: row.location_key,
      labels: row.labels,
      vulnerabilitySnapshot: row.vulnerability_snapshot,
      source: 'snyk_link',
      createdAt: t,
      issueBodyLength: blen,
      hasIssueBody: blen > 0,
    };
  });
}

function historyItemDedupeKey(it) {
  return `${String(it.repoNormalized || '').toLowerCase()}:${it.githubIssueNumber}`;
}

/** creation_log + kullanıcıya ait link kayıtlarını birleştirir; aynı repo+# için en yeni tarih kalır */
function mergeHistoryItemsFromSources(logItems, linkItems) {
  const map = new Map();
  for (const it of logItems) {
    const k = historyItemDedupeKey(it);
    const ex = map.get(k);
    if (!ex || new Date(it.createdAt) > new Date(ex.createdAt)) {
      map.set(k, it);
    }
  }
  for (const it of linkItems) {
    const k = historyItemDedupeKey(it);
    if (!map.has(k)) {
      map.set(k, it);
    }
  }
  return [...map.values()].sort(
    (a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0)
  );
}

/** Giriş yapan kullanıcının issue geçmişi: önce günlük tablosu, sonra bu kullanıcının oluşturduğu github_snyk_issue_links */
router.get('/issue-creation-log/mine', async (req, res, next) => {
  try {
    if (!pool) {
      return res.json({
        items: [],
        sources: { creationLog: 0, mySnykLinks: 0, allLinksFallback: 0 },
      });
    }
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 300, 1), 500);
    const uid = Number(req.user.id);
    if (!Number.isFinite(uid)) {
      return res.status(400).json({ error: 'Geçersiz kullanıcı' });
    }
    const wantBody =
      String(req.query.includeBody || '') === '1' &&
      req.user &&
      req.user.role === 'admin';

    const logR = await pool.query(
      wantBody
        ? `SELECT id, repo_normalized, github_issue_number, github_issue_url, issue_title, snyk_issue_id,
                  location_key, issue_body, labels, vulnerability_snapshot, source, created_at
           FROM github_issue_creation_log
           WHERE user_id = $1
           ORDER BY created_at DESC
           LIMIT $2`
        : `SELECT id, repo_normalized, github_issue_number, github_issue_url, issue_title, snyk_issue_id,
                  location_key, labels, vulnerability_snapshot, source, created_at,
                  LENGTH(COALESCE(issue_body, ''))::int AS issue_body_length
           FROM github_issue_creation_log
           WHERE user_id = $1
           ORDER BY created_at DESC
           LIMIT $2`,
      [uid, limit]
    );
    const logItems = mapCreationLogDbRowsToItems(logR.rows, wantBody);

    const linkR = await pool.query(
      `SELECT id, repo_normalized, snyk_issue_id, github_issue_number, github_issue_url, issue_title,
              location_key, labels, vulnerability_snapshot, created_at, updated_at,
              LENGTH(COALESCE(issue_body, ''))::int AS issue_body_length
       FROM github_snyk_issue_links
       WHERE created_by_user_id = $1
       ORDER BY COALESCE(updated_at, created_at) DESC NULLS LAST
       LIMIT $2`,
      [uid, limit]
    );
    const linkItems = mapSnykLinkRowsToHistoryItems(linkR.rows);

    let merged = mergeHistoryItemsFromSources(logItems, linkItems);
    let allLinksFallback = 0;
    let notice = null;

    if (merged.length === 0 && req.user && req.user.role === 'admin') {
      const allR = await pool.query(
        `SELECT id, repo_normalized, snyk_issue_id, github_issue_number, github_issue_url, issue_title,
                location_key, labels, vulnerability_snapshot, created_at, updated_at,
                LENGTH(COALESCE(issue_body, ''))::int AS issue_body_length
         FROM github_snyk_issue_links
         ORDER BY COALESCE(updated_at, created_at) DESC NULLS LAST
         LIMIT $1`,
        [Math.min(limit, 250)]
      );
      merged = mapSnykLinkRowsToHistoryItems(allR.rows);
      allLinksFallback = merged.length;
      if (allLinksFallback > 0) {
        notice =
          'Kişisel günlük boştu; veritabanındaki tüm Snyk–GitHub issue eşlemeleri gösteriliyor (created_by_user_id eşleşmeyebilir).';
      }
    }

    res.json({
      items: merged.slice(0, limit),
      sources: {
        creationLog: logItems.length,
        mySnykLinks: linkItems.length,
        allLinksFallback,
      },
      ...(notice ? { notice } : {}),
    });
  } catch (err) {
    next(err);
  }
});

// Repository bilgisi doğrula (yönetici bağlantı testi)
router.get('/repos/:owner/:repo', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const { owner, repo } = req.params;
    const response = await axios.get(`${GITHUB_API_BASE}/repos/${owner}/${repo}`, {
      headers: githubHeaders(token)
    });

    res.json({
      id: response.data.id,
      name: response.data.name,
      fullName: response.data.full_name,
      description: response.data.description,
      url: response.data.html_url,
      defaultBranch: response.data.default_branch,
      language: response.data.language,
      openIssuesCount: response.data.open_issues_count
    });
  } catch (err) {
    if (err.response?.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (err.response?.status === 404) {
      return res.status(404).json({ error: 'Repository bulunamadı' });
    }
    next(err);
  }
});

/**
 * Depodan satır aralığı. Query: path, startLine?, endLine?, context?, ref?, search?
 * search: virgülle ayrılmış alt dizeler; dosyada ilk eşleşen satır merkez alınır (SCA manifest).
 */
router.get('/repos/:owner/:repo/source-lines', async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const pathNorm = normalizeRepoContentPath(req.query.path);
    if (!pathNorm) return res.status(400).json({ error: 'Geçerli dosya yolu gerekli' });

    const searchRaw = req.query.search;
    const searchList =
      searchRaw != null && String(searchRaw).trim() !== ''
        ? String(searchRaw)
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [];

    let context = parseInt(String(req.query.context ?? '4'), 10);
    if (!Number.isFinite(context) || context < 0) context = 4;
    context = Math.min(25, context);

    const refRaw = req.query.ref;
    const ref =
      refRaw != null && String(refRaw).trim() !== ''
        ? String(refRaw).trim()
        : undefined;

    const { owner, repo } = req.params;
    const encodedPath = encodeGithubContentsPath(pathNorm);
    const url = `${GITHUB_API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedPath}`;

    const ghRes = await axios.get(url, {
      headers: githubHeaders(token),
      params: ref ? { ref } : {},
      validateStatus: () => true,
    });

    if (ghRes.status === 404) {
      return res.status(404).json({ error: 'Dosya veya ref bulunamadı' });
    }
    if (ghRes.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (ghRes.status === 403) {
      return res.status(403).json({ error: 'Bu dosyaya erişim yok' });
    }
    if (ghRes.status !== 200) {
      return res.status(ghRes.status >= 400 ? ghRes.status : 502).json({
        error: ghRes.data?.message || 'GitHub isteği başarısız',
      });
    }

    const data = ghRes.data;
    if (Array.isArray(data)) {
      return res.status(400).json({ error: 'Klasör yolu; dosya bekleniyor' });
    }
    if (data.type !== 'file') {
      return res.status(400).json({ error: 'İçerik bir dosya değil' });
    }

    let text;
    if (data.encoding === 'base64' && data.content) {
      text = Buffer.from(String(data.content).replace(/\n/g, ''), 'base64').toString('utf8');
    } else if (typeof data.content === 'string') {
      text = data.content;
    } else {
      return res.status(502).json({ error: 'Dosya içeriği okunamadı (beklenmeyen biçim)' });
    }

    const lineCount = text.split(/\r?\n/).length;
    let startLine = parseInt(String(req.query.startLine || '1'), 10);
    let endLine = parseInt(String(req.query.endLine || String(startLine)), 10);
    let searchHit = null;
    let searchMiss = false;

    if (searchList.length > 0) {
      searchHit = findFirstLineMatchingNeedles(text, searchList);
      if (searchHit) {
        startLine = searchHit.line;
        endLine = searchHit.line;
      } else {
        searchMiss = true;
        startLine = 1;
        endLine = Math.min(40, Math.max(1, lineCount));
      }
    } else {
      if (!Number.isFinite(startLine) || startLine < 1) {
        return res.status(400).json({ error: 'startLine geçersiz veya search kullanın' });
      }
      if (!Number.isFinite(endLine) || endLine < startLine) endLine = startLine;
    }

    const sliced = sliceSourceFileLines(text, startLine, endLine, context);
    const anchorForBlame = searchHit ? searchHit.line : startLine;
    const commitMeta = await fetchGithubCommitMeta(
      token,
      owner,
      repo,
      ref,
      pathNorm,
      anchorForBlame
    );
    res.json({
      ...sliced,
      path: pathNorm,
      refRequested: ref || null,
      blobSha: data.sha || null,
      commitMeta,
      searchHit,
      searchMiss,
      searchTerms: searchList,
    });
  } catch (err) {
    next(err);
  }
});

// Tek bir zafiyet için GitHub issue oluştur
router.post('/repos/:owner/:repo/issues', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const { owner, repo } = req.params;
    const {
      title,
      body,
      labels,
      vulnerabilityId,
      snykIssueId,
      vulnerabilitySnapshot,
    } = req.body;

    if (!title || !body) {
      return res.status(400).json({ error: 'title ve body alanları gerekli' });
    }

    const labelList = labels || ['security', 'snyk'];
    const vulSnap = vulnerabilitySnapshot || null;

    const assigneesRaw = req.body.assignees;
    const assignees =
      Array.isArray(assigneesRaw) && assigneesRaw.length > 0
        ? assigneesRaw
            .map((s) => (typeof s === 'string' ? s.trim() : ''))
            .filter(Boolean)
            .slice(0, 10)
        : null;

    const issuePayload = {
      title,
      body,
      labels: labelList,
    };
    if (assignees?.length) issuePayload.assignees = assignees;

    const createUrl = `${GITHUB_API_BASE}/repos/${owner}/${repo}/issues`;
    let response = await axios.post(createUrl, issuePayload, {
      headers: githubHeaders(token),
      validateStatus: () => true,
    });

    let assigneesWarning = null;
    if (response.status === 422 && issuePayload.assignees?.length) {
      assigneesWarning =
        'Assignee atanamadı (collaborator değil). Issue assigneesız oluşturuldu.';
      const { assignees: _a, ...rest } = issuePayload;
      response = await axios.post(createUrl, rest, {
        headers: githubHeaders(token),
        validateStatus: () => true,
      });
    }

    if (response.status !== 201 && response.status !== 200) {
      return res.status(response.status >= 400 ? response.status : 502).json({
        error: response.data?.message || 'Issue oluşturulamadı',
      });
    }

    const repoNorm = normalizeRepoKey(owner, repo);
    const explicit = vulnerabilityId || snykIssueId;
    const parsed = extractSnykIdsFromGithubIssueBody(body);
    const snykId = explicit != null && String(explicit).trim() !== '' ? String(explicit).trim() : parsed[0];
    if (snykId) {
      await upsertGithubSnykLink(
        repoNorm,
        snykId,
        response.data.number,
        response.data.html_url,
        response.data.title,
        req.user && req.user.id,
        body,
        labelList,
        vulSnap
      );
    }

    await insertIssueCreationLog({
      repoNorm,
      userId: req.user && req.user.id,
      issueNumber: response.data.number,
      issueUrl: response.data.html_url,
      issueTitle: response.data.title,
      snykIssueId: snykId || null,
      issueBody: body,
      labelsArr: labelList,
      vulnerabilitySnapshot: vulSnap,
      source: snykId ? 'single' : 'summary',
    });

    res.json({
      issueNumber: response.data.number,
      title: response.data.title,
      url: response.data.html_url,
      state: response.data.state,
      createdAt: response.data.created_at,
      assigneesWarning,
    });
  } catch (err) {
    if (err.response?.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (err.response?.status === 403) {
      return res.status(403).json({ error: 'Issues oluşturma yekiniz yok. Token\'ın "repo" iznine sahip olduğundan emin olun.' });
    }
    if (err.response?.status === 404) {
      return res.status(404).json({ error: 'Repository bulunamadı veya issues kapalı' });
    }
    next(err);
  }
});

// Toplu issue oluşturma (birden fazla zafiyet)
router.post('/repos/:owner/:repo/issues/bulk', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const { owner, repo } = req.params;
    const { issues } = req.body;

    if (!issues || !Array.isArray(issues) || issues.length === 0) {
      return res.status(400).json({ error: 'issues dizisi gerekli' });
    }

    const results = [];
    const errors = [];

    // Rate limiting için sıralı işle (GitHub API limiti: 10/dk)
    for (const issue of issues) {
      try {
        const response = await axios.post(
          `${GITHUB_API_BASE}/repos/${owner}/${repo}/issues`,
          {
            title: issue.title,
            body: issue.body,
            labels: issue.labels || ['security', 'snyk']
          },
          { headers: githubHeaders(token) }
        );

        results.push({
          issueNumber: response.data.number,
          title: response.data.title,
          url: response.data.html_url,
          vulnerabilityId: issue.vulnerabilityId,
          vulnerability: issue.vulnerabilityId,
        });

        const repoNorm = normalizeRepoKey(owner, repo);
        const parsedIds = extractSnykIdsFromGithubIssueBody(issue.body || '');
        const sid =
          issue.vulnerabilityId != null && String(issue.vulnerabilityId).trim() !== ''
            ? String(issue.vulnerabilityId).trim()
            : parsedIds[0];
        const vulSnap = issue.vulnerabilitySnapshot || issue.vulnerability || null;
        const issueLabels = issue.labels || ['security', 'snyk'];
        if (sid) {
          await upsertGithubSnykLink(
            repoNorm,
            sid,
            response.data.number,
            response.data.html_url,
            response.data.title,
            req.user && req.user.id,
            issue.body,
            issueLabels,
            vulSnap
          );
        }

        await insertIssueCreationLog({
          repoNorm,
          userId: req.user && req.user.id,
          issueNumber: response.data.number,
          issueUrl: response.data.html_url,
          issueTitle: response.data.title,
          snykIssueId: sid || null,
          issueBody: issue.body,
          labelsArr: issueLabels,
          vulnerabilitySnapshot: vulSnap,
          source: 'bulk',
        });

        // Rate limit'e takılmamak için bekleme
        await new Promise(r => setTimeout(r, 500));
      } catch (issueErr) {
        errors.push({
          vulnerability: issue.vulnerabilityId,
          error: issueErr.response?.data?.message || issueErr.message
        });
      }
    }

    res.json({
      created: results.length,
      failed: errors.length,
      results,
      errors
    });
  } catch (err) {
    next(err);
  }
});

/**
 * Snyk id → GitHub issue eşlemesi: önce veritabanı (sunucuda oluşturma kaydı), isteğe bağlı GitHub gövde taraması ile birleştirilir.
 * GitHub token yoksa yalnızca DB döner (log tabanlı eşleştirme).
 */
router.get('/repos/:owner/:repo/issues/snyk-link-map', async (req, res, next) => {
  try {
    const { owner, repo } = req.params;
    const repoNorm = normalizeRepoKey(owner, repo);
    const { map: dbMap, locationMap: dbLocMap } = await fetchGithubSnykLinkMapsFromDb(repoNorm);

    const token = getGithubToken(req);
    const ghMap = Object.create(null);
    const ghLocMap = Object.create(null);
    let pagesFetched = 0;
    let issuesScanned = 0;
    let truncated = false;

    if (token) {
      const maxPages = Math.min(Math.max(parseInt(req.query.maxPages, 10) || 40, 1), 50);

      for (let page = 1; page <= maxPages; page += 1) {
        const response = await axios.get(`${GITHUB_API_BASE}/repos/${owner}/${repo}/issues`, {
          headers: githubHeaders(token),
          params: {
            state: 'all',
            per_page: 100,
            page,
            sort: 'updated',
            direction: 'desc',
          },
        });

        const issues = response.data || [];
        pagesFetched += 1;
        if (!Array.isArray(issues) || issues.length === 0) break;

        for (const issue of issues) {
          if (issue.pull_request) continue;
          issuesScanned += 1;
          const num = issue.number;
          const snykIds = extractSnykIdsFromGithubIssueBody(issue.body || '');
          for (const sid of snykIds) {
            const prev = ghMap[sid];
            if (!prev || num > prev.issueNumber) {
              ghMap[sid] = {
                issueNumber: num,
                url: issue.html_url,
                title: issue.title,
                state: issue.state,
                source: 'github',
              };
            }
          }
          const lk = buildStableLocationKeyFromGithubBody(issue.body || '');
          if (lk) {
            const prevL = ghLocMap[lk];
            if (!prevL || num > prevL.issueNumber) {
              ghLocMap[lk] = {
                issueNumber: num,
                url: issue.html_url,
                title: issue.title,
                state: issue.state,
                source: 'github',
              };
            }
          }
        }

        if (issues.length < 100) break;
        if (page === maxPages) truncated = true;
      }
    }

    const map = mergeSnykLinkMaps(dbMap, ghMap);
    const locationMap = expandLocationLinkMapWithAlternates(
      mergeLocationLinkMaps(dbLocMap, ghLocMap)
    );

    const linkCounts = {
      fromDb: Object.keys(dbMap).length,
      fromGithub: Object.keys(ghMap).length,
      merged: Object.keys(map).length,
      locationKeys: Object.keys(locationMap).length,
    };
    const meta = {
      issuesScanned,
      pagesFetched,
      truncated,
      linkCounts,
      githubScanSkipped: !token,
    };
    await saveLinkSnapshot(repoNorm, map, locationMap, meta);

    res.json({
      repo: `${owner}/${repo}`,
      map,
      locationMap,
      issuesScanned,
      pagesFetched,
      truncated,
      linkCounts,
      githubScanSkipped: !token,
    });
  } catch (err) {
    if (err.response?.status === 404) {
      return res.status(404).json({ error: 'Repository bulunamadı' });
    }
    if (err.response?.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (err.response?.status === 403) {
      return res.status(403).json({ error: 'Issue listesine erişim yok' });
    }
    next(err);
  }
});

/** Bu repoda uygulamadan oluşturulan issue’ların sunucu kaydı (issue gövdesi DB’de; liste hafif) */
router.get('/repos/:owner/:repo/issues/creation-log', async (req, res, next) => {
  try {
    const { owner, repo } = req.params;
    const repoNorm = normalizeRepoKey(owner, repo);
    if (!pool) {
      return res.json({ repo: `${owner}/${repo}`, items: [] });
    }
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 200, 1), 500);
    const wantBody =
      String(req.query.includeBody || '') === '1' &&
      req.user &&
      req.user.role === 'admin';
    const r = await pool.query(
      wantBody
        ? `SELECT id, repo_normalized, github_issue_number, github_issue_url, issue_title, snyk_issue_id,
                  location_key, issue_body, labels, vulnerability_snapshot, source, created_at
           FROM github_issue_creation_log
           WHERE repo_normalized = $1
           ORDER BY created_at DESC
           LIMIT $2`
        : `SELECT id, repo_normalized, github_issue_number, github_issue_url, issue_title, snyk_issue_id,
                  location_key, labels, vulnerability_snapshot, source, created_at,
                  LENGTH(COALESCE(issue_body, ''))::int AS issue_body_length
           FROM github_issue_creation_log
           WHERE repo_normalized = $1
           ORDER BY created_at DESC
           LIMIT $2`,
      [repoNorm, limit]
    );
    const items = mapCreationLogDbRowsToItems(r.rows, wantBody);
    res.json({ repo: `${owner}/${repo}`, items });
  } catch (err) {
    next(err);
  }
});

/**
 * Yönetici issue takibi: repo’daki tüm issue’ların güncel open/closed durumu (GitHub Issues API, state=all).
 * @see https://docs.github.com/en/rest/issues/issues#list-repository-issues
 */
router.get('/repos/:owner/:repo/issues/issue-states-map', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const { owner, repo } = req.params;
    const maxPages = Math.min(Math.max(parseInt(req.query.maxPages, 10) || 25, 1), 40);

    const states = Object.create(null);
    let pagesFetched = 0;
    let truncated = false;

    for (let page = 1; page <= maxPages; page += 1) {
      const response = await axios.get(`${GITHUB_API_BASE}/repos/${owner}/${repo}/issues`, {
        headers: githubHeaders(token),
        params: {
          state: 'all',
          per_page: 100,
          page,
          sort: 'updated',
          direction: 'desc',
        },
      });

      const issues = response.data || [];
      pagesFetched += 1;
      if (!Array.isArray(issues) || issues.length === 0) break;

      for (const issue of issues) {
        if (issue.pull_request) continue;
        const n = issue.number;
        if (n == null) continue;
        states[String(n)] = {
          state: issue.state === 'closed' ? 'closed' : 'open',
          title: issue.title || '',
          htmlUrl: issue.html_url || '',
          updatedAt: issue.updated_at || null,
        };
      }

      if (issues.length < 100) break;
      if (page === maxPages) truncated = true;
    }

    res.json({
      repo: `${owner}/${repo}`,
      states,
      count: Object.keys(states).length,
      pagesFetched,
      truncated,
    });
  } catch (err) {
    if (err.response?.status === 404) {
      return res.status(404).json({ error: 'Repository bulunamadı veya issues kapalı' });
    }
    if (err.response?.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (err.response?.status === 403) {
      return res.status(403).json({ error: 'Issue listesine erişim yok' });
    }
    next(err);
  }
});

/**
 * Search API ile yalnızca issue (PR değil) sayılır; repo /issues listesi PR karıştırdığı için sayı şaşırırdı.
 * Yanıtta issueCounts: etiket/durum filtresinden bağımsız repo geneli açık ve kapalı issue sayıları (GitHub Issues özetiyle uyumlu).
 * Query: state=open|closed|all (varsayılan open), labels=virgüllü (opsiyonel, snyk için daraltma),
 * maxPages (varsayılan 15, en fazla 20) — arama en fazla ~1000 sonuç döner.
 */
router.get('/repos/:owner/:repo/issues/assignee-stats', async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const { owner, repo } = req.params;
    const labelsRaw = req.query.labels;
    const labels =
      labelsRaw !== undefined && labelsRaw !== null && String(labelsRaw).trim() !== ''
        ? String(labelsRaw).trim()
        : '';
    const stateRaw = String(req.query.state || 'open').toLowerCase();
    const issueState = stateRaw === 'closed' || stateRaw === 'all' ? stateRaw : 'open';
    const maxPages = Math.min(Math.max(parseInt(req.query.maxPages, 10) || 15, 1), 20);

    const repoIssueBase = `repo:${owner}/${repo} is:issue`;
    const [openSearchRes, closedSearchRes] = await Promise.all([
      axios.get(`${GITHUB_API_BASE}/search/issues`, {
        headers: githubHeaders(token),
        params: { q: `${repoIssueBase} is:open`, per_page: 1 },
      }),
      axios.get(`${GITHUB_API_BASE}/search/issues`, {
        headers: githubHeaders(token),
        params: { q: `${repoIssueBase} is:closed`, per_page: 1 },
      }),
    ]);

    const openTotal = typeof openSearchRes.data?.total_count === 'number' ? openSearchRes.data.total_count : 0;
    const closedTotal =
      typeof closedSearchRes.data?.total_count === 'number' ? closedSearchRes.data.total_count : 0;
    const issueCounts = {
      open: openTotal,
      closed: closedTotal,
      total: openTotal + closedTotal,
      /** Arama API total_count 1000’de üst sınır */
      mayBeCapped: openTotal >= 1000 || closedTotal >= 1000,
    };

    let q = `repo:${owner}/${repo} is:issue`;
    if (issueState === 'open') q += ' is:open';
    else if (issueState === 'closed') q += ' is:closed';

    if (labels) {
      for (const part of labels.split(',')) {
        const lab = part.trim();
        if (!lab) continue;
        const safe = lab.replace(/"/g, '');
        q += safe.includes(' ') ? ` label:"${safe}"` : ` label:${safe}`;
      }
    }

    const byAssignee = new Map();
    let unassignedCount = 0;
    let issueRowCount = 0;
    let githubTotalCount = 0;
    let searchIncomplete = false;

    for (let page = 1; page <= maxPages; page++) {
      const response = await axios.get(`${GITHUB_API_BASE}/search/issues`, {
        headers: githubHeaders(token),
        params: {
          q,
          per_page: 100,
          page,
        },
      });

      const items = response.data.items || [];
      if (page === 1) {
        githubTotalCount = typeof response.data.total_count === 'number' ? response.data.total_count : 0;
        searchIncomplete = response.data.incomplete_results === true;
      }

      if (items.length === 0) break;

      for (const issue of items) {
        issueRowCount += 1;
        const assignees = issue.assignees || [];
        if (assignees.length === 0) {
          unassignedCount += 1;
        } else {
          for (const a of assignees) {
            const login = a.login;
            if (!byAssignee.has(login)) {
              byAssignee.set(login, {
                login,
                htmlUrl: a.html_url,
                avatarUrl: a.avatar_url,
                count: 0,
              });
            }
            byAssignee.get(login).count += 1;
          }
        }
      }

      if (items.length < 100) break;
      if (issueRowCount >= githubTotalCount) break;
    }

    const truncated = githubTotalCount > issueRowCount;
    const rows = Array.from(byAssignee.values()).sort((a, b) => b.count - a.count);

    res.json({
      repo: `${owner}/${repo}`,
      state: issueState,
      labelsFilter: labels || null,
      issueCounts,
      githubTotalCount,
      issueCount: issueRowCount,
      unassignedCount,
      truncated,
      searchIncomplete,
      byAssignee: rows,
    });
  } catch (err) {
    if (err.response?.status === 403) {
      const msg = err.response?.data?.message || '';
      if (/rate limit|API rate limit/i.test(msg)) {
        return res.status(429).json({
          error: 'GitHub arama API kotası doldu; bir dakika sonra yeniden deneyin.',
        });
      }
    }
    if (err.response?.status === 422) {
      return res.status(400).json({
        error: err.response?.data?.message || 'Geçersiz arama (repo veya filtre)',
      });
    }
    if (err.response?.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (err.response?.status === 403) {
      return res.status(403).json({ error: 'Issue listesine erişim yok (repo izinleri)' });
    }
    if (err.response?.status === 404) {
      return res.status(404).json({ error: 'Repository bulunamadı' });
    }
    next(err);
  }
});

function assertNumericGithubIssueParam(raw) {
  const s = String(raw || '').trim();
  if (!/^\d+$/.test(s)) return null;
  const n = parseInt(s, 10);
  return Number.isFinite(n) && n >= 1 ? n : null;
}

/**
 * Tek issue oku / güncelle — mutlaka issues/snyk-link-map, creation-log, assignee-stats
 * rotalarından SONRA tanımlanmalı; aksi halde o yollar :issueNumber ile eşleşir ve eşleme kırılır.
 */
router.get('/repos/:owner/:repo/issues/:issueNumber', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const num = assertNumericGithubIssueParam(req.params.issueNumber);
    if (num == null) return res.status(400).json({ error: 'Geçersiz issue numarası' });

    const { owner, repo } = req.params;
    const response = await axios.get(
      `${GITHUB_API_BASE}/repos/${owner}/${repo}/issues/${num}`,
      { headers: githubHeaders(token) }
    );

    res.json({
      number: response.data.number,
      title: response.data.title,
      body: response.data.body || '',
      state: response.data.state,
      assignees: (response.data.assignees || []).map((a) => a.login).filter(Boolean),
      htmlUrl: response.data.html_url,
    });
  } catch (err) {
    if (err.response?.status === 404) {
      return res.status(404).json({ error: 'Issue bulunamadı' });
    }
    if (err.response?.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (err.response?.status === 403) {
      return res.status(403).json({ error: 'Issue okuma izni yok' });
    }
    next(err);
  }
});

router.patch('/repos/:owner/:repo/issues/:issueNumber', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const num = assertNumericGithubIssueParam(req.params.issueNumber);
    if (num == null) return res.status(400).json({ error: 'Geçersiz issue numarası' });

    const { owner, repo } = req.params;
    const { title, body, labels, assignees, state } = req.body || {};
    const payload = {};
    if (title != null && String(title).trim() !== '') payload.title = String(title).trim();
    if (body != null) payload.body = String(body);
    if (Array.isArray(labels)) payload.labels = labels;
    if (Array.isArray(assignees)) {
      payload.assignees = assignees
        .map((s) => (typeof s === 'string' ? s.trim() : ''))
        .filter(Boolean)
        .slice(0, 10);
    }
    if (state != null && ['open', 'closed'].includes(String(state))) {
      payload.state = String(state);
    }

    if (Object.keys(payload).length === 0) {
      return res.status(400).json({
        error: 'Güncellenecek alan yok (title, body, labels, assignees, state)',
      });
    }

    const url = `${GITHUB_API_BASE}/repos/${owner}/${repo}/issues/${num}`;
    let ghRes = await axios.patch(url, payload, {
      headers: githubHeaders(token),
      validateStatus: () => true,
    });

    let assigneesWarning = null;
    if (ghRes.status === 422 && payload.assignees?.length) {
      assigneesWarning =
        'Assignee atanamadı (collaborator değil veya izin yok). Gövde yine de güncellendi.';
      const { assignees: _a, ...rest } = payload;
      ghRes = await axios.patch(url, rest, {
        headers: githubHeaders(token),
        validateStatus: () => true,
      });
    }

    if (ghRes.status !== 200) {
      return res.status(ghRes.status >= 400 ? ghRes.status : 502).json({
        error: ghRes.data?.message || 'GitHub issue güncellenemedi',
      });
    }

    res.json({
      issueNumber: ghRes.data.number,
      title: ghRes.data.title,
      url: ghRes.data.html_url,
      state: ghRes.data.state,
      assignees: (ghRes.data.assignees || []).map((a) => a.login),
      assigneesWarning,
    });
  } catch (err) {
    if (err.response?.status === 401) {
      return res.status(401).json({ error: 'Geçersiz GitHub token' });
    }
    if (err.response?.status === 403) {
      return res.status(403).json({ error: 'Issue güncelleme izni yok' });
    }
    next(err);
  }
});

// Mevcut issue label'larını listele
router.get('/repos/:owner/:repo/labels', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const { owner, repo } = req.params;
    const response = await axios.get(
      `${GITHUB_API_BASE}/repos/${owner}/${repo}/labels`,
      { headers: githubHeaders(token) }
    );

    res.json(response.data.map(l => ({ name: l.name, color: l.color })));
  } catch (err) {
    next(err);
  }
});

// Security label'larını otomatik oluştur
router.post('/repos/:owner/:repo/labels/setup', requireAdmin, async (req, res, next) => {
  try {
    const token = getGithubToken(req);
    if (!token) return res.status(400).json({ error: 'GitHub token gerekli' });

    const { owner, repo } = req.params;
    const securityLabels = [
      { name: 'security', color: 'e11d48', description: 'Güvenlik açığı' },
      { name: 'snyk', color: '7c3aed', description: 'Snyk tarafından tespit edildi' },
      { name: 'critical', color: 'dc2626', description: 'Kritik önem derecesi' },
      { name: 'high', color: 'f97316', description: 'Yüksek önem derecesi' },
      { name: 'medium', color: 'eab308', description: 'Orta önem derecesi' },
      { name: 'low', color: '22c55e', description: 'Düşük önem derecesi' }
    ];

    const created = [];
    for (const label of securityLabels) {
      try {
        await axios.post(
          `${GITHUB_API_BASE}/repos/${owner}/${repo}/labels`,
          label,
          { headers: githubHeaders(token) }
        );
        created.push(label.name);
      } catch (e) {
        // Label zaten varsa devam et (422 = already exists)
        if (e.response?.status !== 422) {
          console.warn(`Label oluşturulamadı: ${label.name}`, e.message);
        }
      }
    }

    res.json({ message: 'Label kurulumu tamamlandı', created });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
