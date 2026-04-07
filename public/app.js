// ── STORAGE KEYS ──────────────────────────────────────────────────────────
const STORAGE_KEY    = 'snyk_otomasyon_config';
const ISSUES_KEY     = 'snyk_issues_history';
const AUTH_TOKEN_KEY = 'snyk_auth_token';

function getStoredAuthToken() {
  try {
    return sessionStorage.getItem(AUTH_TOKEN_KEY) || '';
  } catch (e) {
    return '';
  }
}

function setStoredAuthToken(token) {
  try {
    if (token) sessionStorage.setItem(AUTH_TOKEN_KEY, token);
    else sessionStorage.removeItem(AUTH_TOKEN_KEY);
  } catch (e) { /* ignore */ }
}

// ── STATE ──────────────────────────────────────────────────────────────────
const state = {
  user: null,
  snykToken:    '',
  githubToken:  '',
  anthropicKey: '',
  githubRepo:   '',
  selectedOrg:     null,
  selectedProject: null,
  scanResults:     null,
  selectedVulnerabilities: new Set(),
  createdIssues: [],
  connected: false,
  teamDevelopers: [],
  issueAssignments: {},
  /** GitHub issue gövdesindeki Snyk ID → { issueNumber, url, title, state } */
  githubSnykLinkMap: {},
  /** Dosya:satır:CWE anahtarı → aynı (Snyk id değişse bile) */
  githubSnykLocationMap: {},
  githubSnykLinkMapRepoNormalized: '',
  /** Ayarlar’daki repo için GitHub’dan çekilen # → { state, title, htmlUrl } (yönetici issue takibi) */
  githubIssueStatesByNumber: {},
  githubIssueStatesMapRepoNorm: '',
  /** SCA projesi: { owner, repo, manifestPath } — proje adı `owner/repo:yol` ise */
  depManifestFromProject: null,
};

function isAdmin() {
  return state.user && state.user.role === 'admin';
}

// ── LOCALSTORAGE + SUNUCU AYARLARI (user_app_settings) ─────────────────────

let persistSettingsTimer = null;

function saveConfigLocalOnly() {
  try {
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        snykToken: state.snykToken,
        githubToken: state.githubToken,
        anthropicKey: state.anthropicKey,
        githubRepo: state.githubRepo,
      })
    );
  } catch (e) {
    /* ignore */
  }
}

/** Token, repo ve son org/proje seçimini PostgreSQL’e yazar (yeni sunucuda aynı profil). */
function persistUserSettingsToServer() {
  if (!state.user) return;
  clearTimeout(persistSettingsTimer);
  persistSettingsTimer = setTimeout(async () => {
    try {
      const orgSel = document.getElementById('org-select');
      const projSel = document.getElementById('project-select');
      const orgVal = orgSel && orgSel.value ? orgSel.value : state.selectedOrg || '';
      const projVal = projSel && projSel.value ? projSel.value : state.selectedProject || '';
      await apiFetch('/api/auth/me/settings', {
        method: 'PUT',
        body: JSON.stringify({
          settings: {
            snykToken: state.snykToken,
            githubToken: state.githubToken,
            anthropicKey: state.anthropicKey,
            githubRepo: state.githubRepo,
            selectedOrg: orgVal || null,
            selectedProject: projVal || null,
          },
        }),
      });
    } catch (e) {
      console.warn('Ayarlar sunucuya yazılamadı:', e.message || e);
    }
  }, 500);
}

async function loadUserSettingsFromServer() {
  if (!state.user) return;
  try {
    const data = await apiFetch('/api/auth/me/settings');
    const s = data.settings || {};
    for (const k of ['snykToken', 'githubToken', 'anthropicKey', 'githubRepo']) {
      if (s[k] != null && String(s[k]).trim() !== '') {
        state[k] = String(s[k]);
      }
    }
    if (s.selectedOrg != null && String(s.selectedOrg).trim() !== '') {
      state.selectedOrg = String(s.selectedOrg).trim();
    }
    if (s.selectedProject != null && String(s.selectedProject).trim() !== '') {
      state.selectedProject = String(s.selectedProject).trim();
    }
    saveConfigLocalOnly();
  } catch (e) {
    console.warn('Sunucu ayarları yüklenemedi:', e.message || e);
  }
}

async function restoreOrgProjectFromSettings() {
  const orgId = state.selectedOrg;
  const projId = state.selectedProject;
  if (!orgId) return;
  const orgSelect = document.getElementById('org-select');
  if (!orgSelect || orgSelect.options.length <= 1) return;
  const hasOrg = [...orgSelect.options].some((o) => o.value === orgId);
  if (!hasOrg) return;
  orgSelect.value = orgId;
  await loadProjects({ silent: true });
  const projSelect = document.getElementById('project-select');
  if (!projSelect || !projId) return;
  const hasProj = [...projSelect.options].some((o) => o.value === projId);
  if (hasProj) projSelect.value = projId;
  updateDepManifestFromSelectedProject();
}

function saveConfig() {
  saveConfigLocalOnly();
  updateConnectionStatus('saved');
  toast('Ayarlar kaydedildi', 'success');
  persistUserSettingsToServer();
}

function loadConfig() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
    state.snykToken    = saved.snykToken    || '';
    state.githubToken  = saved.githubToken  || '';
    state.anthropicKey = saved.anthropicKey || '';
    state.githubRepo   = saved.githubRepo   || '';
  } catch (e) {}
}

function saveIssuesToStorage() {
  localStorage.setItem(ISSUES_KEY, JSON.stringify(state.createdIssues.slice(0, 200)));
}

function loadIssuesFromStorage() {
  try {
    state.createdIssues = JSON.parse(localStorage.getItem(ISSUES_KEY) || '[]');
  } catch (e) {
    state.createdIssues = [];
  }
}

/** GitHub owner/repo karşılaştırması (büyük/küçük harf farkını yok sayar) */
function normalizeGithubRepoRef(repo) {
  const s = String(repo || '').trim();
  if (!s) return '';
  const idx = s.indexOf('/');
  if (idx === -1) return s.toLowerCase();
  return `${s.slice(0, idx).toLowerCase()}/${s.slice(idx + 1).toLowerCase()}`;
}

/** Yönetici: Ayarlar’daki repo için tüm issue’ların open/closed haritası (Geçmiş + tarama rozetleri). */
async function loadGithubIssueStatesForRepo() {
  state.githubIssueStatesByNumber = {};
  state.githubIssueStatesMapRepoNorm = '';
  if (!isAdmin()) return;
  const repo = (state.githubRepo || '').trim();
  const parts = repo.split('/');
  if (parts.length < 2 || !parts[0] || !parts.slice(1).join('/')) return;
  const owner = parts[0];
  const repoName = parts.slice(1).join('/');
  try {
    const data = await apiFetch(
      `/api/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/issues/issue-states-map`
    );
    state.githubIssueStatesByNumber =
      data.states && typeof data.states === 'object' ? data.states : {};
    state.githubIssueStatesMapRepoNorm = normalizeGithubRepoRef(repo);
  } catch (e) {
    console.warn('GitHub issue durumları alınamadı:', e.message || e);
  }
}

async function refreshGithubIssueStatesThenHistory() {
  if (!isAdmin()) return;
  showLoading('GitHub issue durumları çekiliyor...');
  try {
    await loadGithubIssueStatesForRepo();
    renderHistoryTab();
    if (state.scanResults) renderResults(state.scanResults);
    const n = Object.keys(state.githubIssueStatesByNumber || {}).length;
    toast(
      n > 0
        ? `${n} issue için durum güncellendi (açık/kapalı).`
        : 'Durum alınamadı; repo, token veya izinleri kontrol edin.',
      n > 0 ? 'success' : 'info'
    );
  } catch (e) {
    toast(e.message || 'Durum çekilemedi', 'error');
  } finally {
    hideLoading();
  }
}

/** Gönderilmiş issue kaydı için GitHub durumu: önce kayıttaki issueState, sonra durum haritası */
function sentGithubIssueState(sent) {
  if (!sent) return null;
  if (sent.issueState === 'open' || sent.issueState === 'closed') return sent.issueState;
  const n = sent.issueNumber != null ? String(sent.issueNumber) : '';
  if (!n) return null;
  const row = state.githubIssueStatesByNumber[n];
  if (row && (row.state === 'open' || row.state === 'closed')) return row.state;
  return null;
}

/** Repo issue gövdelerinden Snyk id eşlemesini çeker (zafiyet ↔ GitHub issue). */
async function loadGithubSnykLinkMap() {
  const repo = (state.githubRepo || '').trim();
  if (!repo) {
    state.githubSnykLinkMap = {};
    state.githubSnykLocationMap = {};
    state.githubSnykLinkMapRepoNormalized = '';
    return;
  }
  const parts = repo.split('/');
  if (parts.length < 2 || !parts[0] || !parts.slice(1).join('/')) {
    state.githubSnykLinkMap = {};
    state.githubSnykLocationMap = {};
    state.githubSnykLinkMapRepoNormalized = '';
    return;
  }
  const owner = parts[0];
  const repoName = parts.slice(1).join('/');
  try {
    const data = await apiFetch(
      `/api/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/issues/snyk-link-map`
    );
    state.githubSnykLinkMap = data.map && typeof data.map === 'object' ? data.map : {};
    state.githubSnykLocationMap =
      data.locationMap && typeof data.locationMap === 'object' ? data.locationMap : {};
    state.githubSnykLinkMapRepoNormalized = normalizeGithubRepoRef(repo);
  } catch (e) {
    console.warn('GitHub–Snyk issue eşlemesi alınamadı:', e.message || e);
    state.githubSnykLinkMap = {};
    state.githubSnykLocationMap = {};
    state.githubSnykLinkMapRepoNormalized = '';
  }
}

/** Sonuç listesindeyken GitHub’dan Snyk id eşlemesini yeniden çek (issue’ları başka yerden açtıysanız). */
async function refreshGithubSnykIssueLinks() {
  if (!state.scanResults) return;
  showLoading('GitHub–Snyk eşlemesi güncelleniyor...');
  try {
    await loadGithubSnykLinkMap();
    if (isAdmin()) await loadGithubIssueStatesForRepo();
    renderResults(state.scanResults);
    const n = Object.keys(state.githubSnykLinkMap || {}).length;
    const nl = Object.keys(state.githubSnykLocationMap || {}).length;
    toast(
      n > 0 || nl > 0
        ? `Eşleşme: ${n} Snyk id, ${nl} konum (dosya/satır/CWE)`
        : 'Eşleşen issue bulunamadı (repo, token veya migrate kontrol edin)',
      'info'
    );
  } finally {
    hideLoading();
  }
}

/** Parmak izine kısa öz (dataFlow / açıklama ayrımı için) */
function shortHash(str) {
  const s = String(str || '');
  let h = 5381 >>> 0;
  for (let i = 0; i < s.length; i++) {
    h = (((h << 5) + h) ^ s.charCodeAt(i)) >>> 0;
  }
  return h.toString(36);
}

/** Snyk code / SAST satırı (paket adı olmayan dosya tabanlı bulgu) */
function isSnykCodeVuln(v) {
  if (!v || v.type === 'license') return false;
  if (v.issueType === 'code') return true;
  const hasPkg = !!(v.packageName && String(v.packageName).trim());
  return !!(v.filePath && String(v.filePath).trim() && !hasPkg);
}

/**
 * Snyk bağımlılık projesi adı: `Qoex-Team/qoexeco-platform-core:hr-module/hr-service/build.gradle`
 */
function parseSnykDepProjectManifest(projectName) {
  const raw = String(projectName || '').trim();
  if (!raw) return null;
  const m = raw.match(/^([^/]+)\/([^:]+):(.+)$/);
  if (!m) return null;
  const owner = m[1].trim();
  const repo = m[2].trim();
  const manifestPath = m[3].trim().replace(/\\/g, '/').replace(/^\/+/, '');
  if (!owner || !repo || !manifestPath) return null;
  return { owner, repo, manifestPath };
}

function updateDepManifestFromSelectedProject() {
  const sel = document.getElementById('project-select');
  const opt = sel && sel.options[sel.selectedIndex];
  const name = opt && opt.dataset.projectName != null ? String(opt.dataset.projectName).trim() : '';
  state.depManifestFromProject = name ? parseSnykDepProjectManifest(name) : null;
}

/** SCA satırında paket eşleştirmesi için arama terimleri (virgülle birleştirilir) */
function buildDependencySearchTerms(vuln) {
  const out = [];
  const pkg = String(vuln?.packageName || '').trim();
  const ver = String(vuln?.version || '').trim();
  if (pkg.includes(':')) {
    const parts = pkg.split(':');
    const artifact = parts[parts.length - 1].trim();
    const group = parts.slice(0, -1).join(':').trim();
    if (artifact) out.push(artifact, pkg);
    if (group) out.push(group);
    if (artifact && ver) out.push(`${artifact}:${ver}`);
  } else if (pkg) {
    out.push(pkg);
    if (ver) out.push(`${pkg}:${ver}`);
  }
  const fromLast = Array.isArray(vuln?.from) && vuln.from.length
    ? String(vuln.from[vuln.from.length - 1] || '').trim()
    : '';
  if (fromLast && !out.includes(fromLast)) out.push(fromLast);
  return [...new Set(out.filter(Boolean))];
}

function dataFlowForFingerprint(v) {
  const df = v.dataFlow || [];
  return df
    .map((x) =>
      typeof x === 'string'
        ? x
        : [x?.file, x?.line, x?.content].filter(Boolean).join(':')
    )
    .join('\x1f');
}

/**
 * Snyk REST yeni tarama ile issue id değişse bile aynı zafiyeti tanımak için sabit imza.
 * Kod: aynı başlıkta birden fazla bulgu olabilir; dataFlow + konum + url özeti çakışmayı azaltır.
 */
function vulnFingerprint(v) {
  if (!v || typeof v !== 'object') return '';
  try {
    const isLicense = v.type === 'license';
    const isCode = !isLicense && isSnykCodeVuln(v);
    const cves = [...(v.cves || [])].sort().join('|');
    const cwes = [...(v.cwes || [])].sort().join('|');
    if (isLicense) {
      return `lic:${v.packageName || ''}:${String(v.title || '').slice(0, 200)}`;
    }
    if (isCode) {
      const dfStr = dataFlowForFingerprint(v);
      const desc = String(v.description || '').slice(0, 240);
      const refUrl = String(v.url || '');
      return [
        'code',
        v.filePath || '',
        v.startLine ?? '',
        v.endLine ?? '',
        cwes,
        cves,
        `df${shortHash(dfStr)}`,
        `u${shortHash(refUrl)}`,
        `d${shortHash(desc)}`,
      ].join(':');
    }
    return `dep:${v.packageName || ''}:${v.version || ''}:${cves}:${cwes}`;
  } catch (e) {
    return '';
  }
}

/**
 * vulnFingerprint ile aynı ilk segmentler (dataFlow/url/desc hash’leri hariç).
 * Eski “Issue geçmişi” kayıtlarında locationKey yoksa yeniden taramada eşleşmeyi sürdürür.
 */
function vulnStableFingerprintPrefix(v) {
  if (!v || typeof v !== 'object') return '';
  try {
    const isLicense = v.type === 'license';
    const isCode = !isLicense && isSnykCodeVuln(v);
    const cves = [...(v.cves || [])].sort().join('|');
    const cwes = [...(v.cwes || [])].sort().join('|');
    if (isLicense) {
      return `lic:${v.packageName || ''}:${String(v.title || '').slice(0, 200)}`;
    }
    if (isCode) {
      return [
        'code',
        v.filePath || '',
        v.startLine ?? '',
        v.endLine ?? '',
        cwes,
        cves,
      ].join(':');
    }
    return `dep:${v.packageName || ''}:${v.version || ''}:${cves}:${cwes}`;
  } catch (e) {
    return '';
  }
}

/** Sunucu routes/github.js ile aynı mantık (konum anahtarı = GitHub gövdesi eşlemesi) */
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

function vulnerabilityLocationKey(v) {
  if (!v || v.type === 'license') return '';
  const isCode = isSnykCodeVuln(v);
  if (!isCode || !v.filePath) return '';
  return buildStableLocationKeyFromParts(v.filePath, v.startLine, v.endLine, v.cwes || []);
}

/** routes/github.js alternateLocationKeys ile aynı */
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

function allLocationKeyVariants(primary) {
  const k = primary && String(primary).trim();
  if (!k) return [];
  return [k, ...alternateLocationKeys(k)];
}

function locationKeySetsIntersect(aPrimary, bPrimary) {
  const a = new Set(allLocationKeyVariants(aPrimary));
  const b = new Set(allLocationKeyVariants(bPrimary));
  for (const x of a) {
    if (b.has(x)) return true;
  }
  return false;
}

function serverCreationLogToClientRecord(row) {
  const snap = row.vulnerabilitySnapshot;
  const repoDisplay = row.repoNormalized || state.githubRepo;
  let locationKey;
  let matchFingerprint;
  try {
    locationKey =
      row.locationKey || (snap ? vulnerabilityLocationKey(snap) : '') || undefined;
  } catch (_) {
    locationKey = row.locationKey || undefined;
  }
  try {
    matchFingerprint = snap ? vulnFingerprint(snap) : undefined;
  } catch (_) {
    matchFingerprint = undefined;
  }
  return {
    issueNumber: row.githubIssueNumber,
    title: row.issueTitle || '',
    url: row.githubIssueUrl || '',
    createdAt: row.createdAt
      ? new Date(row.createdAt).toISOString()
      : new Date().toISOString(),
    repo: repoDisplay,
    vulnerabilityId: row.snykIssueId || undefined,
    locationKey,
    matchFingerprint,
    fromServer: true,
  };
}

/** Sunucudaki issue oluşturma günlüğü ile yerel geçmişi birleştirir (tüm repolar; GitHub repo alanı boş olsa da). */
async function syncIssueHistoryFromServer() {
  if (!state.user) return;
  try {
    let items = [];
    const mine = await apiFetch('/api/github/issue-creation-log/mine?limit=300').catch(() => ({
      items: [],
    }));
    items = mine.items || [];
    if (mine.notice) {
      toast(mine.notice, 'info');
    }

    const repo = (state.githubRepo || '').trim();
    if (items.length === 0 && repo) {
      const parts = repo.split('/');
      if (parts.length >= 2 && parts[0] && parts.slice(1).join('/')) {
        const owner = parts[0];
        const repoName = parts.slice(1).join('/');
        try {
          const scoped = await apiFetch(
            `/api/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/issues/creation-log?limit=250`
          );
          items = scoped.items || [];
        } catch (_) {
          /* yalnızca mine yeterli */
        }
      }
    }

    const serverRecs = items.map(serverCreationLogToClientRecord);
    const keyOf = (r) => `${normalizeGithubRepoRef(r.repo)}:${r.issueNumber}`;
    const map = new Map();
    for (const r of serverRecs) {
      map.set(keyOf(r), r);
    }
    for (const r of state.createdIssues) {
      const k = keyOf(r);
      if (!map.has(k)) map.set(k, r);
    }
    state.createdIssues = Array.from(map.values())
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
      .slice(0, 300);
    saveIssuesToStorage();
    updateHistoryTabBadge();
  } catch (e) {
    console.warn('Issue geçmişi sunucudan alınamadı:', e.message || e);
  }
}

// ── TAB SİSTEMİ ───────────────────────────────────────────────────────────

function switchTab(tabName) {
  if ((tabName === 'settings' || tabName === 'history' || tabName === 'users' || tabName === 'team') && !isAdmin()) {
    tabName = 'scan';
  }

  document.querySelectorAll('.tab').forEach(t =>
    t.classList.toggle('active', t.dataset.tab === tabName)
  );
  document.querySelectorAll('.tab-content').forEach(c =>
    c.classList.toggle('active', c.id === `tab-${tabName}`)
  );

  if (tabName === 'scan') {
    checkConnectionForScan();
    const orgSelect = document.getElementById('org-select');
    if (orgSelect && orgSelect.options.length <= 1) {
      loadSnykOrgs(true);
    }
  }

  if (tabName === 'history') {
    (async () => {
      await syncIssueHistoryFromServer();
      await loadGithubIssueStatesForRepo();
      renderHistoryTab();
    })();
  }

  if (tabName === 'users' && isAdmin()) {
    loadUsersList();
  }

  if (tabName === 'team' && isAdmin()) {
    loadTeamPage();
  }

  if (tabName === 'stats') {
    loadStatsPage();
  }
}

// ── BAĞLANTI DURUMU ───────────────────────────────────────────────────────

function updateConnectionStatus(mode) {
  const el = document.getElementById('connection-status');
  if (!el) return;

  if (mode === 'connected') {
    el.innerHTML = `<span class="status-badge connected"><span class="status-dot"></span>Bağlı</span>`;
  } else if (mode === 'disconnected') {
    el.innerHTML = `<span class="status-badge disconnected"><span class="status-dot"></span>Bağlı Değil</span>`;
  } else if (mode === 'saved') {
    el.innerHTML = `<span class="status-badge saved"><span class="status-dot"></span>Kaydedildi</span>`;
  } else {
    el.innerHTML = '';
  }
}

function checkConnectionForScan() {
  const banner = document.getElementById('no-connection-banner');
  const text = document.getElementById('no-connection-text');
  if (!banner) return;
  if (!isAdmin()) {
    banner.classList.add('hidden');
    return;
  }
  const need = !state.githubRepo || (!state.snykToken && !state.githubToken);
  if (need) {
    banner.classList.remove('hidden');
    if (text) text.textContent = 'Issue açmak için Ayarlar’da GitHub repo ve isteğe bağlı token alanlarını doldurun (.env ile de çalışır).';
  } else {
    banner.classList.add('hidden');
  }
}

// ── HELPERS ───────────────────────────────────────────────────────────────

function getHeaders() {
  const h = {
    'Content-Type': 'application/json',
    'x-snyk-token': state.snykToken,
    'x-github-token': state.githubToken,
    'x-anthropic-key': state.anthropicKey
  };
  const t = getStoredAuthToken();
  if (t) h['Authorization'] = `Bearer ${t}`;
  return h;
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    credentials: 'include',
    headers: { ...getHeaders(), ...(options.headers || {}) }
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function stripCacheMeta(data) {
  if (!data || typeof data !== 'object') return data;
  const { _cache, ...rest } = data;
  return rest;
}

async function initAuth() {
  const overlay = document.getElementById('auth-overlay');
  const boot = document.getElementById('auth-panel-bootstrap');
  const login = document.getElementById('auth-panel-login');

  try {
    const st = await fetch('/api/auth/bootstrap-status', { credentials: 'include' }).then(r => r.json());
    if (!st.db) {
      toast('DATABASE_URL yapılandırılmadı', 'error');
      return;
    }
    if (st.needsBootstrap) {
      boot.classList.remove('hidden');
      login.classList.add('hidden');
      overlay.classList.remove('hidden');
      return;
    }

    const me = await fetch('/api/auth/me', {
      credentials: 'include',
      headers: getHeaders(),
    });
    if (me.ok) {
      const { user } = await me.json();
      state.user = user;
      overlay.classList.add('hidden');
      applyRoleUI();
      await postLoginInit();
      return;
    }

    boot.classList.add('hidden');
    login.classList.remove('hidden');
    overlay.classList.remove('hidden');
  } catch (e) {
    console.error(e);
    toast('Kimlik doğrulama başlatılamadı', 'error');
  }
}

async function postLoginInit() {
  fillInputsFromState();
  await loadUserSettingsFromServer();
  fillInputsFromState();
  await loadTeamDevelopers();
  await syncIssueHistoryFromServer();
  if (isAdmin() && state.snykToken && state.githubToken && state.anthropicKey && state.githubRepo) {
    updateConnectionStatus('saved');
  }
  updateHistoryTabBadge();
  if (isAdmin()) {
    switchTab('settings');
    if (state.snykToken) {
      await loadSnykOrgs(true);
      await restoreOrgProjectFromSettings();
    }
  } else {
    switchTab('scan');
    await loadSnykOrgs(true);
    await restoreOrgProjectFromSettings();
  }
}

function applyRoleUI() {
  const admin = isAdmin();
  document.querySelectorAll('.admin-only').forEach((el) => {
    el.classList.toggle('hidden', !admin);
  });
  const pill = document.getElementById('user-role-pill');
  const uname = document.getElementById('user-name');
  if (state.user && pill && uname) {
    uname.textContent = state.user.username;
    pill.textContent = state.user.role === 'admin' ? 'Admin' : 'Salt okunur';
    pill.className = 'role-pill ' + (state.user.role === 'admin' ? 'admin' : 'user');
  }
  const tabUsers = document.getElementById('tab-btn-users');
  if (tabUsers) tabUsers.classList.toggle('hidden', !admin);
  const tabTeam = document.getElementById('tab-btn-team');
  if (tabTeam) tabTeam.classList.toggle('hidden', !admin);
}

async function submitLogin() {
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  if (!username || !password) return toast('Kullanıcı adı ve şifre girin', 'error');
  showLoading('Giriş yapılıyor...');
  try {
    const data = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password })
    });
    if (data.token) setStoredAuthToken(data.token);
    state.user = data.user;
    document.getElementById('auth-overlay').classList.add('hidden');
    applyRoleUI();
    await postLoginInit();
    toast('Hoş geldiniz', 'success');
  } catch (e) {
    toast(e.message || 'Giriş başarısız', 'error');
  } finally {
    hideLoading();
  }
}

async function submitBootstrap() {
  const username = document.getElementById('boot-username').value.trim();
  const password = document.getElementById('boot-password').value;
  if (!username || !password) return toast('Alanları doldurun', 'error');
  showLoading('Yönetici oluşturuluyor...');
  try {
    const data = await apiFetch('/api/auth/bootstrap', {
      method: 'POST',
      body: JSON.stringify({ username, password })
    });
    if (data.token) setStoredAuthToken(data.token);
    state.user = data.user;
    document.getElementById('auth-overlay').classList.add('hidden');
    applyRoleUI();
    await postLoginInit();
    toast('İlk yönetici oluşturuldu', 'success');
  } catch (e) {
    toast(e.message || 'Kurulum başarısız', 'error');
  } finally {
    hideLoading();
  }
}

async function logout() {
  try {
    await apiFetch('/api/auth/logout', { method: 'POST' });
  } catch (e) { /* ignore */ }
  setStoredAuthToken('');
  state.user = null;
  state.connected = false;
  document.getElementById('auth-overlay').classList.remove('hidden');
  document.getElementById('auth-panel-bootstrap').classList.add('hidden');
  document.getElementById('auth-panel-login').classList.remove('hidden');
  window.location.reload();
}

function showLoading(text = 'İşlem yapılıyor...') {
  document.getElementById('loading-text').textContent = text;
  document.getElementById('loading').classList.remove('hidden');
}

function hideLoading() {
  document.getElementById('loading').classList.add('hidden');
}

function show(id) { document.getElementById(id)?.classList.remove('hidden'); }
function hide(id) { document.getElementById(id)?.classList.add('hidden'); }

function toast(message, type = 'info', duration = 4000) {
  const container = document.getElementById('toast-container');
  const icons = { success: '✅', error: '❌', info: 'ℹ️', warning: '⚠️' };
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<span>${icons[type] || 'ℹ️'}</span><span>${message}</span>`;
  container.appendChild(el);
  setTimeout(() => el.remove(), duration);
}

function togglePassword(id) {
  const input = document.getElementById(id);
  input.type = input.type === 'password' ? 'text' : 'password';
}

function severityEmoji(s) {
  return { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢', info: '🔵' }[s] || '⚪';
}

// ── INPUT ALANLARINI DOLDUR ────────────────────────────────────────────────

function fillInputsFromState() {
  const fields = [
    ['snyk-token',    'snykToken'],
    ['github-token',  'githubToken'],
    ['anthropic-key', 'anthropicKey'],
    ['github-repo',   'githubRepo'],
  ];
  fields.forEach(([id, key]) => {
    const el = document.getElementById(id);
    if (el && state[key]) el.value = state[key];
  });
}

// ── AYARLAR: KAYDET & TEST ET ──────────────────────────────────────────────

async function saveAndTest() {
  if (!isAdmin()) return toast('Bu işlem yalnızca yöneticiler içindir', 'error');

  state.snykToken    = document.getElementById('snyk-token').value.trim();
  state.githubToken  = document.getElementById('github-token').value.trim();
  state.anthropicKey = document.getElementById('anthropic-key').value.trim();
  state.githubRepo   = document.getElementById('github-repo').value.trim();

  if (!state.githubRepo) return toast('GitHub repository giriniz (kullanici/repo)', 'error');

  const [owner, repo] = state.githubRepo.split('/');
  if (!owner || !repo)     return toast('Repository formatı: kullanici/repo-adi', 'error');

  saveConfigLocalOnly();

  showLoading('Bağlantı test ediliyor...');

  try {
    await apiFetch(`/api/github/repos/${owner}/${repo}`);

    showLoading('Snyk organizasyonları yükleniyor...');
    const orgData = await apiFetch('/api/snyk/orgs?refresh=1');
    const { orgs } = orgData;

    // Org select'i doldur
    const select = document.getElementById('org-select');
    select.innerHTML = '<option value="">Organizasyon seçin...</option>';
    orgs.forEach(org => {
      const opt = document.createElement('option');
      opt.value = org.id;
      opt.textContent = org.name;
      opt.dataset.slug = org.slug;
      select.appendChild(opt);
    });

    // Tek org varsa otomatik seç
    if (orgs.length === 1) {
      select.value = orgs[0].id;
      await loadProjects();
    }

    state.connected = true;
    updateConnectionStatus('connected');
    persistUserSettingsToServer();
    toast(`Bağlantı başarılı! ${orgs.length} organizasyon bulundu.`, 'success');

    // Tarama sekmesine geç
    setTimeout(() => switchTab('scan'), 800);
  } catch (err) {
    state.connected = false;
    updateConnectionStatus('disconnected');
    toast(`Bağlantı hatası: ${err.message}`, 'error');
  } finally {
    hideLoading();
  }
}

// ── SNYK ORG'LARI YÜKLE ───────────────────────────────────────────────────

async function loadSnykOrgs(silent = false) {
  if (!silent) showLoading('Organizasyonlar yükleniyor...');
  try {
    const data = await apiFetch('/api/snyk/orgs');
    const { orgs } = data;
    const select = document.getElementById('org-select');
    select.innerHTML = '<option value="">Organizasyon seçin...</option>';
    orgs.forEach(org => {
      const opt = document.createElement('option');
      opt.value = org.id;
      opt.textContent = org.name;
      opt.dataset.slug = org.slug;
      select.appendChild(opt);
    });
    if (orgs.length === 1) {
      select.value = orgs[0].id;
      await loadProjects();
    }
    state.connected = true;
    updateConnectionStatus('connected');
  } catch (err) {
    if (!silent) toast(`Org yüklenemedi: ${err.message}`, 'error');
  } finally {
    if (!silent) hideLoading();
  }
}

async function syncOrgList(silent = false) {
  if (!isAdmin()) return toast('Yetkisiz', 'error');
  if (!silent) showLoading('Snyk organizasyonları senkronize ediliyor...');
  try {
    await apiFetch('/api/snyk/orgs?refresh=1');
    await loadSnykOrgs(true);
    toast('Organizasyonlar Snyk ile senkronize edildi', 'success');
  } catch (e) {
    toast(e.message || 'Senkronizasyon başarısız', 'error');
  } finally {
    if (!silent) hideLoading();
  }
}

// ── PROJELERİ YÜKLE ──────────────────────────────────────────────────────

async function loadProjects(opts = {}) {
  const silent = opts.silent === true;
  const orgSelect = document.getElementById('org-select');
  const orgId = orgSelect.value;
  const statusEl = document.getElementById('project-status');

  if (!orgId) {
    if (!silent) toast('Önce bir organizasyon seçin', 'error');
    return;
  }

  state.selectedOrg = orgId;
  if (statusEl) statusEl.textContent = 'Yükleniyor...';
  if (!silent) showLoading('Projeler yükleniyor...');

  try {
    const data = await apiFetch(`/api/snyk/orgs/${encodeURIComponent(orgId)}/projects`);
    const projects = data.projects || [];

    const select = document.getElementById('project-select');
    select.innerHTML = '<option value="">Proje seçin...</option>';

    if (projects.length === 0) {
      select.innerHTML = '<option value="">Bu org\'da proje bulunamadı</option>';
      state.depManifestFromProject = null;
      if (statusEl) statusEl.textContent = 'Proje bulunamadı. Snyk\'te proje import edilmiş mi?';
      if (!silent) toast('Bu organizasyonda hiç proje yok', 'info');
      persistUserSettingsToServer();
      return;
    }

    projects.forEach(p => {
      const opt = document.createElement('option');
      opt.value = p.id;
      const typeLabel = p.type === 'sast' ? '🔍 SAST' : p.origin === 'github' ? '📦 Deps' : `📁 ${p.type || '?'}`;
      opt.textContent = `${typeLabel} — ${p.name}`;
      opt.dataset.type = p.type;
      opt.dataset.projectName = p.name != null ? String(p.name) : '';
      select.appendChild(opt);
    });

    updateDepManifestFromSelectedProject();

    if (statusEl) statusEl.textContent = `${projects.length} proje bulundu`;
    if (!silent) toast(`${projects.length} proje yüklendi`, 'success');
    persistUserSettingsToServer();
  } catch (err) {
    console.error('loadProjects hatası:', err);
    if (statusEl) statusEl.textContent = `Hata: ${err.message}`;
    if (!silent) toast(`Proje yüklenemedi: ${err.message}`, 'error');

    const select = document.getElementById('project-select');
    select.innerHTML = '<option value="">Hata oluştu — ↻ ile tekrar deneyin</option>';
  } finally {
    if (!silent) hideLoading();
  }
}

async function syncProjectList(silent = false) {
  if (!isAdmin()) return toast('Yetkisiz', 'error');
  const orgSelect = document.getElementById('org-select');
  const orgId = orgSelect && orgSelect.value;
  if (!orgId) return toast('Önce organizasyon seçin', 'error');
  if (!silent) showLoading('Projeler senkronize ediliyor...');
  try {
    await apiFetch(`/api/snyk/orgs/${encodeURIComponent(orgId)}/projects?refresh=1`);
    await loadProjects();
    toast('Projeler güncellendi', 'success');
  } catch (e) {
    toast(e.message || 'Senkronizasyon başarısız', 'error');
  } finally {
    if (!silent) hideLoading();
  }
}

// ── TARA ──────────────────────────────────────────────────────────────────

async function scanProject(forceRefresh = false) {
  if (forceRefresh && !isAdmin()) return toast('Yetkisiz', 'error');

  const projectSelect = document.getElementById('project-select');
  state.selectedProject = projectSelect.value;
  updateDepManifestFromSelectedProject();

  if (!state.selectedProject) return toast('Lütfen bir proje seçin', 'error');

  const selectedSeverities = [...document.querySelectorAll('input[name="severity"]:checked')]
    .map(cb => cb.value);

  if (selectedSeverities.length === 0) return toast('En az bir önem derecesi seçin', 'error');

  showLoading(forceRefresh ? 'Snyk’ten yenileniyor...' : 'Zafiyetler yükleniyor...');

  try {
    const body = {
      filters: { severities: selectedSeverities },
      refresh: forceRefresh === true
    };
    const data = stripCacheMeta(await apiFetch(
      `/api/snyk/orgs/${encodeURIComponent(state.selectedOrg)}/projects/${encodeURIComponent(state.selectedProject)}/issues`,
      {
        method: 'POST',
        body: JSON.stringify(body)
      }
    ));

    state.scanResults = data;
    state.selectedVulnerabilities.clear();

    showLoading('GitHub issue’ları Snyk id ile eşleştiriliyor...');
    await loadGithubSnykLinkMap();
    if (isAdmin()) await loadGithubIssueStatesForRepo();

    showLoading('Atamalar eşleştiriliyor...');
    await syncAssignmentsAfterScan();

    renderResults(data);
    show('step-results');

    const total = data.vulnerabilities.length + data.licenseIssues.length;
    persistUserSettingsToServer();
    toast(`Tarama tamamlandı: ${total} sorun bulundu`, total > 0 ? 'info' : 'success');
  } catch (err) {
    toast(`Tarama hatası: ${err.message}`, 'error');
  } finally {
    hideLoading();
  }
}

function renderResults(data) {
  const statsGrid = document.getElementById('stats-grid');
  const s = data.summary || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const total = typeof data.total === 'number' ? data.total : (data.vulnerabilities?.length || 0) + (data.licenseIssues?.length || 0);
  statsGrid.innerHTML = `
    <div class="stat-card total">   <div class="stat-number">${total}</div><div class="stat-label">Toplam</div></div>
    <div class="stat-card critical"><div class="stat-number">${s.critical}</div><div class="stat-label">Kritik</div></div>
    <div class="stat-card high">    <div class="stat-number">${s.high}</div><div class="stat-label">Yüksek</div></div>
    <div class="stat-card medium">  <div class="stat-number">${s.medium}</div><div class="stat-label">Orta</div></div>
    <div class="stat-card low">     <div class="stat-number">${s.low}</div><div class="stat-label">Düşük</div></div>
    <div class="stat-card info">    <div class="stat-number">${s.info ?? 0}</div><div class="stat-label">Bilgi</div></div>
  `;

  const list = document.getElementById('vulnerability-list');

  const vulns = data.vulnerabilities || [];
  const licenses = data.licenseIssues || [];
  if (vulns.length === 0 && licenses.length === 0) {
    list.innerHTML = `<div class="empty-state"><div class="empty-icon">🎉</div><p>Hiç zafiyet bulunamadı!</p></div>`;
    return;
  }

  list.innerHTML = '';

  const sorted = [...vulns].sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
  });

  sorted.forEach(vuln => list.appendChild(createVulnItem(vuln)));

  if (licenses.length > 0) {
    const header = document.createElement('div');
    header.style.cssText = 'margin:20px 0 10px;font-size:12px;font-weight:600;color:var(--text-dim);text-transform:uppercase;letter-spacing:.06em;';
    header.textContent = `📜 Lisans Sorunları (${licenses.length})`;
    list.appendChild(header);
    licenses.forEach(issue => list.appendChild(createVulnItem({ ...issue, type: 'license' })));
  }
  applyRoleUI();
}

function createVulnItem(vuln) {
  const div = document.createElement('div');
  const sent = sentIssueRecordForVuln(vuln);
  div.className = 'vuln-item' + (sent ? ' vuln-item--issue-sent' : '');
  div.dataset.id = vuln.id;

  const isCode   = isSnykCodeVuln(vuln);
  const isLicense = vuln.type === 'license';
  const showDepSourcePanel =
    !isCode && !isLicense && !!(vuln.packageName && String(vuln.packageName).trim());
  const allCwes  = vuln.cwes?.length ? vuln.cwes.join(', ') : '';
  const allCves  = vuln.cves?.length ? vuln.cves.join(', ') : '';
  const cvssVal  = vuln.cvssScore || null;

  const subtitle = isCode
    ? (vuln.filePath ? vuln.filePath + (vuln.startLine ? `:${vuln.startLine}` : '') : 'Kod Analizi')
    : (vuln.packageName ? `${vuln.packageName}${vuln.version ? `@${vuln.version}` : ''}` : '');

  const dosyaCell =
    vuln.filePath && String(vuln.filePath).trim()
      ? escapeHtml(vuln.filePath)
      : '⏳';
  let satirCell = '⏳';
  if (
    vuln.startLine != null &&
    String(vuln.startLine).trim() !== ''
  ) {
    const sl = vuln.startLine;
    const el = vuln.endLine;
    satirCell =
      el != null &&
      String(el).trim() !== '' &&
      Number(el) !== Number(sl)
        ? `${escapeHtml(String(sl))}–${escapeHtml(String(el))}`
        : escapeHtml(String(sl));
  }

  // Meta cells
  let metaCells = '';
  if (isCode) {
    metaCells = `
      <div class="meta-cell"><div class="meta-cell-label">Dosya</div><div class="meta-cell-value detail-dosya" style="font-size:11px;">${dosyaCell}</div></div>
      <div class="meta-cell"><div class="meta-cell-label">Satır</div><div class="meta-cell-value detail-satir">${satirCell}</div></div>
      <div class="meta-cell"><div class="meta-cell-label">CWE</div><div class="meta-cell-value">${escapeHtml(allCwes || '—')}</div></div>`;
  } else {
    const fixVal = vuln.fixedIn?.length
      ? `<span class="meta-cell-value ok">${escapeHtml(vuln.fixedIn[0])}</span>`
      : `<span class="meta-cell-value bad">Yok</span>`;
    const exploitMap = { mature:'⚠️ Aktif', 'proof-of-concept':'🔬 PoC', 'no-known-exploit':'Bilinmiyor', 'no-data':'Veri yok' };
    metaCells = `
      <div class="meta-cell"><div class="meta-cell-label">Düzeltme</div>${fixVal}</div>
      <div class="meta-cell"><div class="meta-cell-label">CVE / CWE</div><div class="meta-cell-value">${escapeHtml([allCves, allCwes].filter(Boolean).join(' / ') || '—')}</div></div>
      <div class="meta-cell"><div class="meta-cell-label">Exploit</div><div class="meta-cell-value">${escapeHtml(exploitMap[vuln.exploit] || vuln.exploit || '—')}</div></div>`;
    if (state.depManifestFromProject) {
      const mp = state.depManifestFromProject.manifestPath;
      metaCells += `<div class="meta-cell meta-cell--full"><div class="meta-cell-label">Manifest (proje)</div><div class="meta-cell-value" style="font-size:11px;">${escapeHtml(mp)}</div></div>`;
    }
  }

  const fromHtml = !isCode && vuln.from?.length
    ? `<div class="from-chain">📍 ${vuln.from.map(f => escapeHtml(f)).join(' → ')}</div>` : '';

  const as = state.issueAssignments && state.issueAssignments[vuln.id];
  const devOpts = (state.teamDevelopers || []).map(d =>
    `<option value="${d.id}" ${as && Number(as.developerId) === Number(d.id) ? 'selected' : ''}>${escapeHtml(d.name)}</option>`
  ).join('');
  let hint = '';
  if (as) {
    if (as.source === 'saved') hint = '<span class="assign-badge saved">Kayıtlı</span>';
    else if (as.source === 'rule' && as.matchedPattern) {
      hint = `<span class="assign-badge rule">Kural: ${escapeHtml(as.matchedPattern)}</span>`;
    } else if (as.source === 'rule') hint = '<span class="assign-badge rule">Kural</span>';
  }

  const ghIssueSt = sentGithubIssueState(sent);
  const sentClosedClass = ghIssueSt === 'closed' ? ' vuln-tag-sent--closed' : '';
  const issueNumStr = sent && sent.issueNumber != null ? String(sent.issueNumber) : '';
  const sentBadgeText =
    sent && issueNumStr
      ? ghIssueSt === 'closed'
        ? `Kapalı #${issueNumStr}`
        : `✓ Issue #${issueNumStr}`
      : '✓ Gönderildi';
  const sentBadge =
    sent && sent.url
      ? `<a href="${escapeHtml(sent.url)}" target="_blank" rel="noopener" class="vuln-tag vuln-tag-sent${sentClosedClass}" onclick="event.stopPropagation()" title="GitHub’da aç">${escapeHtml(sentBadgeText)}</a>`
      : sent
        ? `<span class="vuln-tag vuln-tag-sent${sentClosedClass}" title="GitHub issue">${escapeHtml(sentBadgeText)}</span>`
        : '';

  const issueSentNote =
    ghIssueSt === 'closed'
      ? 'Bu zafiyet için oluşturulan issue GitHub’da kapalı.'
      : 'Bu zafiyet için issue oluşturuldu';

  const issueActions = sent && sent.url
    ? `<a href="${escapeHtml(sent.url)}" target="_blank" rel="noopener" class="btn btn-ghost btn-sm">GitHub issue #${escapeHtml(String(sent.issueNumber ?? ''))} ↗</a>
       <span class="issue-sent-note">${escapeHtml(issueSentNote)}</span>
       <button type="button" class="btn btn-ai-issue btn-sm" onclick="event.stopPropagation(); updateSingleIssue('${escapeHtml(vuln.id)}', true)">
         <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
         AI ile Issue Güncelle
       </button>
       <button type="button" class="btn btn-direct-issue btn-sm" onclick="event.stopPropagation(); updateSingleIssue('${escapeHtml(vuln.id)}', false)">
         Direkt güncelle
       </button>`
    : `<button type="button" class="btn btn-ai-issue" onclick="createSingleIssue('${escapeHtml(vuln.id)}', true)">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
          AI ile Issue Aç
        </button>
        <button type="button" class="btn btn-direct-issue" onclick="createSingleIssue('${escapeHtml(vuln.id)}', false)">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="13 17 18 12 13 7"/><polyline points="6 17 11 12 6 7"/></svg>
          Direkt Issue Aç
        </button>`;

  div.innerHTML = `
    <div class="vuln-header" onclick="toggleVuln(this)">
      <input type="checkbox" class="vuln-checkbox"
        ${sent ? 'disabled' : ''}
        onchange="toggleSelect('${escapeHtml(vuln.id)}', this.checked); updateSelectionCount()"
        onclick="event.stopPropagation()"/>
      <span class="sev-badge ${vuln.severity || 'low'}">${vuln.severity || '?'}</span>
      <div class="vuln-main">
        <div class="vuln-title">${escapeHtml(vuln.title)}</div>
        <div class="vuln-sub">${escapeHtml(subtitle)}</div>
      </div>
      <div class="vuln-tags">
        ${sentBadge}
        ${cvssVal ? `<span class="vuln-tag cvss">${cvssVal}</span>` : ''}
        ${allCwes ? `<span class="vuln-tag cwe">${escapeHtml(allCwes.split(',')[0].trim())}</span>` : ''}
        ${allCves ? `<span class="vuln-tag">${escapeHtml(allCves.split(',')[0].trim())}</span>` : ''}
      </div>
      <svg class="vuln-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"/></svg>
    </div>
    <div class="vuln-details">
      <div class="meta-grid">${metaCells}</div>
      ${isCode || showDepSourcePanel ? '<div class="vuln-code-panel" aria-live="polite"></div>' : ''}
      <div class="assignee-row">
        <label class="assignee-label">Sorumlu</label>
        <select class="field-input field-select assign-select" data-issue-id="${escapeHtml(vuln.id)}" onchange="onAssigneeChange(this)">
          <option value="">— Atanmadı —</option>
          ${devOpts}
        </select>
        ${hint}
      </div>
      ${vuln.description ? `<div class="vuln-desc">${escapeHtml(vuln.description.substring(0, 400))}${vuln.description.length > 400 ? '…' : ''}</div>` : ''}
      ${fromHtml}
      <div class="vuln-actions admin-only">
        ${issueActions}
        ${vuln.url ? `<a href="${escapeHtml(vuln.url)}" target="_blank" rel="noopener" class="btn btn-ghost btn-sm">Snyk'te Aç ↗</a>` : ''}
      </div>
    </div>`;
  return div;
}

function pickLongestSnippet(...candidates) {
  const strs = candidates.filter((s) => s && String(s).trim());
  if (!strs.length) return '';
  return strs.sort((a, b) => String(b).length - String(a).length)[0];
}

function resolveDataFlowSteps(vuln, detail) {
  if (detail?.dataFlow?.length) {
    return detail.dataFlow.map((d) => ({
      file: d.file || '',
      line: d.line,
      content: d.content || '',
    }));
  }
  if (vuln?.dataFlowSteps?.length) return vuln.dataFlowSteps;
  const df = vuln?.dataFlow || [];
  return df.map((x) =>
    typeof x === 'string'
      ? { file: '', line: null, content: x }
      : { file: x?.file || '', line: x?.line ?? null, content: x?.content || '' }
  );
}

async function fetchGithubSourceLinesForVuln(detail, vuln) {
  const repo = (state.githubRepo || '').trim();
  if (!repo) return null;
  const loc = detail?.primaryLocation;
  const path = (loc && loc.filePath) || vuln?.filePath;
  if (!path || !String(path).trim()) return null;
  const startLine = loc?.startLine ?? vuln?.startLine;
  const sl = Number(startLine);
  if (!Number.isFinite(sl) || sl < 1) return null;
  const locEnd = loc?.endLine ?? vuln?.endLine;
  const el = Number(locEnd);
  const endLine = Number.isFinite(el) && el >= sl ? el : sl;
  const ref = String(loc?.commitId || vuln?.commitId || '').trim();
  const parts = repo.split('/');
  if (parts.length < 2 || !parts[0]) return null;
  const owner = parts[0];
  const repoName = parts.slice(1).join('/');
  const params = new URLSearchParams({
    path: String(path).trim(),
    startLine: String(sl),
    endLine: String(endLine),
    context: '5',
  });
  if (ref) params.set('ref', ref);
  return apiFetch(
    `/api/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/source-lines?${params.toString()}`
  );
}

async function fetchGithubDepManifestSourceLines(vuln) {
  const ctx = state.depManifestFromProject;
  if (!ctx) return null;
  const terms = buildDependencySearchTerms(vuln);
  const params = new URLSearchParams({ path: ctx.manifestPath, context: '8' });
  if (terms.length) params.set('search', terms.join(','));
  else {
    params.set('startLine', '1');
    params.set('endLine', '35');
  }
  return apiFetch(
    `/api/github/repos/${encodeURIComponent(ctx.owner)}/${encodeURIComponent(ctx.repo)}/source-lines?${params}`
  );
}

async function loadDepManifestPanel(item, vuln) {
  const panelEl = item.querySelector('.vuln-code-panel');
  if (!panelEl) return;

  fillVulnCodePanel(panelEl, vuln, null, {});

  const detailsEl = item.querySelector('.vuln-details');
  const loadingEl = document.createElement('div');
  loadingEl.className = 'detail-loading';
  loadingEl.textContent = 'Manifest ve GitHub’dan satırlar yükleniyor...';
  detailsEl.prepend(loadingEl);

  const ctx = state.depManifestFromProject;
  if (!ctx) {
    loadingEl.remove();
    panelEl.innerHTML = '';
    const w = document.createElement('div');
    w.className = 'vuln-source-fallback-hint';
    w.textContent =
      'Proje adı `sahip/repo:manifest/dosyası` biçiminde değil (ör. Qoex-Team/qoexeco-platform-core:hr-module/hr-service/build.gradle). Snyk’te bu projenin adını kontrol edin.';
    panelEl.appendChild(w);
    item.dataset.detailLoadedDep = '1';
    return;
  }

  const repoConfigured = (state.githubRepo || '').trim();
  const manifestRepo = `${ctx.owner}/${ctx.repo}`;
  const mismatch =
    !!repoConfigured &&
    normalizeGithubRepoRef(repoConfigured) !== normalizeGithubRepoRef(manifestRepo);

  try {
    const src = await fetchGithubDepManifestSourceLines(vuln);
    loadingEl.remove();
    item.dataset.detailLoadedDep = '1';
    fillVulnCodePanel(panelEl, vuln, null, {
      githubSource: src,
      sourceLabel: `Manifest: ${ctx.manifestPath}`,
      depRepoMismatch: mismatch ? manifestRepo : null,
    });
  } catch (e) {
    loadingEl.remove();
    item.dataset.detailLoadedDep = '1';
    fillVulnCodePanel(panelEl, vuln, null, {
      githubSource: { error: e.message || String(e) },
      sourceLabel: `Manifest: ${ctx.manifestPath}`,
      depRepoMismatch: mismatch ? manifestRepo : null,
    });
  }
}

function fillVulnCodePanel(panelEl, vuln, detail, opts) {
  opts = opts || {};
  const ghSrc = opts.githubSource;
  if (!panelEl) return;
  const snippet = pickLongestSnippet(detail?.codeSnippet, vuln?.codeSnippet);
  const steps = resolveDataFlowSteps(vuln, detail);
  panelEl.innerHTML = '';
  if (opts.depRepoMismatch) {
    const warn = document.createElement('div');
    warn.className = 'vuln-source-fallback-hint';
    warn.textContent = `Ayarlarınızdaki repo (${state.githubRepo || '—'}) ile manifest deposu (${opts.depRepoMismatch}) farklı; kaynak satırlar manifest deposundan alındı.`;
    panelEl.appendChild(warn);
  }
  if (snippet) {
    const wrap = document.createElement('div');
    wrap.className = 'vuln-code-block';
    const label = document.createElement('div');
    label.className = 'vuln-code-label';
    label.textContent = 'Zafiyetli kod (Snyk)';
    const pre = document.createElement('pre');
    pre.className = 'code-snippet';
    pre.textContent = snippet;
    wrap.appendChild(label);
    wrap.appendChild(pre);
    panelEl.appendChild(wrap);
  }
  if (ghSrc && ghSrc.lines && ghSrc.lines.length) {
    const wrap = document.createElement('div');
    wrap.className = 'vuln-code-block';
    const label = document.createElement('div');
    label.className = 'vuln-code-label';
    const shortRef =
      ghSrc.refRequested && String(ghSrc.refRequested).length > 12
        ? `${String(ghSrc.refRequested).slice(0, 7)}…`
        : ghSrc.refRequested || '';
    label.textContent =
      opts.sourceLabel ||
      (shortRef ? `Depodan gerçek satırlar (${shortRef})` : 'Depodan gerçek satırlar');
    wrap.appendChild(label);
    const cm = ghSrc.commitMeta;
    if (cm && (cm.authorLogin || cm.authorName)) {
      const metaRow = document.createElement('div');
      metaRow.className = 'vuln-commit-meta';
      const who = document.createElement('span');
      who.className = 'vuln-commit-who';
      if (cm.authorLogin) {
        who.textContent = `@${cm.authorLogin}`;
        if (cm.authorName && cm.authorName.trim() && cm.authorName !== cm.authorLogin) {
          who.textContent += ` (${cm.authorName.trim()})`;
        }
      } else {
        who.textContent = cm.authorName.trim() || '—';
      }
      metaRow.appendChild(who);
      if (cm.committedAt) {
        metaRow.appendChild(document.createTextNode(' · '));
        const timeEl = document.createElement('time');
        timeEl.className = 'vuln-commit-time';
        timeEl.dateTime = cm.committedAt;
        try {
          timeEl.textContent = new Date(cm.committedAt).toLocaleString('tr-TR', {
            dateStyle: 'short',
            timeStyle: 'short',
          });
        } catch (_) {
          timeEl.textContent = cm.committedAt;
        }
        metaRow.appendChild(timeEl);
      }
      if (cm.shortSha) {
        metaRow.appendChild(document.createTextNode(' · '));
        if (cm.htmlUrl) {
          const shaLink = document.createElement('a');
          shaLink.href = cm.htmlUrl;
          shaLink.target = '_blank';
          shaLink.rel = 'noopener noreferrer';
          shaLink.className = 'vuln-commit-sha-link';
          shaLink.textContent = cm.shortSha;
          metaRow.appendChild(shaLink);
        } else {
          const shaSpan = document.createElement('span');
          shaSpan.className = 'vuln-commit-sha';
          shaSpan.textContent = cm.shortSha;
          metaRow.appendChild(shaSpan);
        }
      }
      if (cm.resolvedVia === 'blame') {
        metaRow.title =
          cm.refResolvedFrom === 'default-branch'
            ? 'Bu satırı son değiştiren commit (blame). Snyk ref vermedi; varsayılan dal HEAD kullanıldı.'
            : 'Tarama anındaki commit ağacında bu satırı son değiştiren commit (GitHub blame).';
      } else if (cm.resolvedVia === 'snapshot') {
        metaRow.title =
          'Snyk’in işaret ettiği tarama commit’i; blame alınamadı (yol/izin) veya satır bilgisi eksik.';
      }
      wrap.appendChild(metaRow);
      if (cm.message) {
        const msgEl = document.createElement('div');
        msgEl.className = 'vuln-commit-msg';
        msgEl.textContent = cm.message;
        wrap.appendChild(msgEl);
      }
    }
    const box = document.createElement('div');
    box.className = 'code-snippet code-snippet--file';
    for (const row of ghSrc.lines) {
      const lineRow = document.createElement('div');
      lineRow.className = 'source-file-line';
      if (
        row.num >= ghSrc.highlightStart &&
        row.num <= ghSrc.highlightEnd
      ) {
        lineRow.classList.add('source-file-line--hit');
      }
      const numEl = document.createElement('span');
      numEl.className = 'source-file-line-num';
      numEl.textContent = String(row.num);
      const textEl = document.createElement('span');
      textEl.className = 'source-file-line-text';
      textEl.textContent = row.text;
      lineRow.appendChild(numEl);
      lineRow.appendChild(textEl);
      box.appendChild(lineRow);
    }
    wrap.appendChild(box);
    if (ghSrc.searchMiss) {
      const note = document.createElement('div');
      note.className = 'vuln-source-fallback-hint';
      const terms = (ghSrc.searchTerms || []).join(', ');
      note.textContent = terms
        ? `Paket satırı bulunamadı (denenen: ${terms}). Dosyanın başı gösteriliyor.`
        : 'Arama sonuç vermedi; dosyanın başı gösteriliyor.';
      wrap.appendChild(note);
    }
    panelEl.appendChild(wrap);
  } else if (ghSrc && ghSrc.error) {
    const hint = document.createElement('div');
    hint.className = 'vuln-source-fallback-hint';
    hint.textContent =
      'Depodan satır okunamadı (yol, repo veya token yetkisi). Snyk özeti yukarıda.';
    panelEl.appendChild(hint);
  }
  if (steps.length) {
    const df = document.createElement('div');
    df.className = 'data-flow';
    df.appendChild(document.createTextNode('🔀 '));
    const flowTitle = document.createElement('strong');
    flowTitle.textContent = 'Veri akışı:';
    df.appendChild(flowTitle);
    df.appendChild(document.createTextNode(' '));
    steps.slice(0, 12).forEach((d, i) => {
      if (i > 0) df.appendChild(document.createTextNode(' → '));
      const span = document.createElement('span');
      span.className = 'df-step';
      const loc = [d.file, d.line].filter(Boolean).join(':');
      const bit = d.content
        ? `${loc ? `${loc} — ` : ''}${d.content}`
        : loc || d.content || '';
      span.textContent = bit;
      df.appendChild(span);
    });
    panelEl.appendChild(df);
  }
}

async function toggleVuln(header) {
  const item = header.closest('.vuln-item');
  item.classList.toggle('expanded');

  // Sadece açılırken ve detay henüz çekilmediyse yükle
  if (!item.classList.contains('expanded')) return;

  const vulnId = item.dataset.id;
  const vuln   = state.scanResults?.vulnerabilities.find(v => v.id === vulnId);
  if (!vuln) return;

  if (!isSnykCodeVuln(vuln)) {
    if (vuln.type === 'license') return;
    if (!vuln.packageName || !String(vuln.packageName).trim()) return;
    if (item.dataset.detailLoadedDep) return;
    await loadDepManifestPanel(item, vuln);
    return;
  }

  if (item.dataset.detailLoaded) return;

  const panelEl = item.querySelector('.vuln-code-panel');
  const dosyaEl = item.querySelector('.detail-dosya');
  const satirEl = item.querySelector('.detail-satir');
  if (dosyaEl && vuln.filePath) dosyaEl.textContent = vuln.filePath;
  if (
    satirEl &&
    vuln.startLine != null &&
    String(vuln.startLine).trim() !== ''
  ) {
    const sl = vuln.startLine;
    const el = vuln.endLine;
    satirEl.textContent =
      el != null &&
      String(el).trim() !== '' &&
      Number(el) !== Number(sl)
        ? `${sl}–${el}`
        : String(sl);
  }
  fillVulnCodePanel(panelEl, vuln, null);

  const detailsEl = item.querySelector('.vuln-details');
  const loadingEl = document.createElement('div');
  loadingEl.className = 'detail-loading';
  loadingEl.textContent = 'Detaylar yükleniyor...';
  detailsEl.prepend(loadingEl);

  try {
    const detail = await apiFetch(
      `/api/snyk/orgs/${state.selectedOrg}/issues/${encodeURIComponent(vulnId)}`
    );

    item.dataset.detailLoaded = '1';
    loadingEl.remove();

    const loc = detail.primaryLocation;
    if (loc) {
      if (dosyaEl) dosyaEl.textContent = loc.filePath || dosyaEl.textContent || '—';
      if (satirEl) {
        satirEl.textContent = loc.startLine
          ? `${loc.startLine}${
              loc.endLine && loc.endLine !== loc.startLine
                ? `–${loc.endLine}`
                : ''
            }`
          : satirEl.textContent || '—';
      }
    }

    let githubSource = null;
    if ((state.githubRepo || '').trim()) {
      try {
        githubSource = await fetchGithubSourceLinesForVuln(detail, vuln);
      } catch (err) {
        githubSource = { error: err.message || 'GitHub kaynak hatası' };
      }
    }
    fillVulnCodePanel(panelEl, vuln, detail, { githubSource });
  } catch (e) {
    loadingEl.remove();
    console.warn('Detay yüklenemedi:', e.message);
  }
}

function toggleSelect(id, checked) {
  if (checked) state.selectedVulnerabilities.add(id);
  else state.selectedVulnerabilities.delete(id);
}

function updateSelectionCount() {
  const el = document.getElementById('selection-count');
  if (!el) return;
  const n = state.selectedVulnerabilities.size;
  el.textContent = n > 0 ? `${n} seçili` : '';
}

function selectAll() {
  state.scanResults?.vulnerabilities.forEach((v) => {
    if (sentIssueRecordForVuln(v)) return;
    state.selectedVulnerabilities.add(v.id);
    const item = Array.from(document.querySelectorAll('.vuln-item')).find((el) => el.dataset.id === v.id);
    const cb = item?.querySelector('.vuln-checkbox');
    if (cb) cb.checked = true;
    item?.classList.add('selected');
  });
  updateSelectionCount();
}

function selectNone() {
  state.selectedVulnerabilities.clear();
  document.querySelectorAll('.vuln-checkbox').forEach(cb => cb.checked = false);
  document.querySelectorAll('.vuln-item').forEach(item => item.classList.remove('selected'));
  updateSelectionCount();
}

function resetScan() {
  hide('step-results');
  state.scanResults = null;
  state.selectedVulnerabilities.clear();
  state.issueAssignments = {};
}

// ── ISSUE OLUŞTUR / GÜNCELLE ─────────────────────────────────────────────

/** Snyk detay + GitHub source-lines + blame → AI / issue için zengin nesne */
async function buildEnrichedVulnWithGithubContext(vuln) {
  let v = { ...vuln };

  if (isSnykCodeVuln(vuln) && state.selectedOrg && vuln.id) {
    try {
      showLoading('Snyk detayı çekiliyor...');
      const detail = await apiFetch(
        `/api/snyk/orgs/${state.selectedOrg}/issues/${encodeURIComponent(vuln.id)}`
      );
      v = {
        ...v,
        ...(detail.primaryLocation || {}),
        codeSnippet: pickLongestSnippet(detail.codeSnippet, v.codeSnippet),
        description: detail.description || v.description,
      };
      if (detail.dataFlow?.length) v.dataFlowSteps = detail.dataFlow;
    } catch (_) {
      /* devam */
    }
  }

  const repo = (state.githubRepo || '').trim();

  if (isSnykCodeVuln(v)) {
    if (!repo) return v;

    const path = v.filePath;
    const sl = Number(v.startLine);
    if (!path || !String(path).trim() || !Number.isFinite(sl) || sl < 1) return v;

    const parts = repo.split('/');
    if (parts.length < 2 || !parts[0]) return v;
    const owner = parts[0];
    const repoName = parts.slice(1).join('/');
    const ref = String(v.commitId || '').trim();
    const el = Number(v.endLine);
    const endLine = Number.isFinite(el) && el >= sl ? el : sl;

    const params = new URLSearchParams({
      path: String(path).trim(),
      startLine: String(sl),
      endLine: String(endLine),
      context: '5',
    });
    if (ref) params.set('ref', ref);

    try {
      showLoading('GitHub kaynak satırlar ve commit bilgisi alınıyor...');
      const src = await apiFetch(
        `/api/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/source-lines?${params.toString()}`
      );
      v.githubSourceLines = src.lines;
      v.githubCommitMeta = src.commitMeta || null;
      v.repoSourceLinesText =
        src.lines?.map((row) => `${String(row.num).padStart(4)}| ${row.text}`).join('\n') || '';
      const login = src.commitMeta?.authorLogin && String(src.commitMeta.authorLogin).trim();
      v.suggestedGithubAssigneeLogin = login || null;
    } catch (_) {
      /* token / yol yoksa sessiz */
    }

    return v;
  }

  const ctx = state.depManifestFromProject;
  if (
    !ctx ||
    v.type === 'license' ||
    !v.packageName ||
    !String(v.packageName).trim()
  ) {
    return v;
  }

  const repoConfigured = repo;
  const manifestRepo = `${ctx.owner}/${ctx.repo}`;
  if (
    repoConfigured &&
    normalizeGithubRepoRef(repoConfigured) !== normalizeGithubRepoRef(manifestRepo)
  ) {
    v.githubDepRepoMismatch = { manifestRepo, settingsRepo: repoConfigured };
  }

  try {
    showLoading('Manifest satırları ve commit bilgisi alınıyor...');
    const src = await fetchGithubDepManifestSourceLines(v);
    if (src) {
      v.githubSourceLines = src.lines;
      v.githubCommitMeta = src.commitMeta || null;
      v.depManifestPath = ctx.manifestPath;
      v.repoSourceLinesText =
        src.lines?.map((row) => `${String(row.num).padStart(4)}| ${row.text}`).join('\n') || '';
      const login = src.commitMeta?.authorLogin && String(src.commitMeta.authorLogin).trim();
      v.suggestedGithubAssigneeLogin = login || null;
      if (src.searchMiss) v.depManifestSearchMiss = true;
    }
  } catch (_) {
    /* PAT veya yol */
  }

  return v;
}

async function createSingleIssue(vulnId, useAI = true) {
  if (!isAdmin()) return toast('Issue oluşturma yalnızca yöneticiler içindir', 'error');
  const vuln = state.scanResults?.vulnerabilities.find(v => v.id === vulnId);
  if (!vuln) return toast('Zafiyet bulunamadı', 'error');

  const [owner, repo] = state.githubRepo.split('/');

  try {
    const enrichedVuln = await buildEnrichedVulnWithGithubContext(vuln);

    showLoading(useAI ? 'AI ile özetleniyor...' : 'Issue formatlanıyor...');

    const endpoint = useAI ? '/api/ai/summarize/vulnerability' : '/api/ai/format/vulnerability';
    const formatted = await apiFetch(endpoint, {
      method: 'POST',
      body: JSON.stringify({ vulnerability: enrichedVuln, repoName: state.githubRepo }),
    });

    showLoading('GitHub issue oluşturuluyor...');

    const issueBody = {
      title: formatted.title,
      body: formatted.body,
      labels: formatted.labels,
      vulnerabilityId: vulnId,
      vulnerabilitySnapshot: enrichedVuln,
    };
    if (enrichedVuln.suggestedGithubAssigneeLogin) {
      issueBody.assignees = [enrichedVuln.suggestedGithubAssigneeLogin];
    }

    const issue = await apiFetch(`/api/github/repos/${owner}/${repo}/issues`, {
      method: 'POST',
      body: JSON.stringify(issueBody),
    });

    addCreatedIssue(issue, vulnId, enrichedVuln);
    await loadGithubSnykLinkMap();
    if (isAdmin()) await loadGithubIssueStatesForRepo();
    if (state.scanResults) renderResults(state.scanResults);
    const msg = `Issue oluşturuldu: #${issue.issueNumber}`;
    if (issue.assigneesWarning) toast(issue.assigneesWarning, 'warning');
    toast(
      enrichedVuln.suggestedGithubAssigneeLogin && !issue.assigneesWarning
        ? `${msg} — @${enrichedVuln.suggestedGithubAssigneeLogin} atandı`
        : msg,
      'success'
    );
  } catch (err) {
    toast(`Issue oluşturulamadı: ${err.message}`, 'error');
  } finally {
    hideLoading();
  }
}

async function updateSingleIssue(vulnId, useAI = true) {
  if (!isAdmin()) return toast('Issue güncelleme yalnızca yöneticiler içindir', 'error');
  const vuln = state.scanResults?.vulnerabilities.find(v => v.id === vulnId);
  if (!vuln) return toast('Zafiyet bulunamadı', 'error');

  const sent = sentIssueRecordForVuln(vuln);
  if (sent?.issueNumber == null) {
    return toast('Bu zafiyet için kayıtlı GitHub issue yok', 'error');
  }

  const [owner, repo] = state.githubRepo.split('/');

  try {
    const enrichedVuln = await buildEnrichedVulnWithGithubContext(vuln);

    showLoading('Mevcut issue okunuyor...');
    const existing = await apiFetch(
      `/api/github/repos/${owner}/${repo}/issues/${sent.issueNumber}`
    );

    let formatted;
    if (useAI) {
      showLoading('AI issue gövdesini güncelliyor...');
      formatted = await apiFetch('/api/ai/summarize/vulnerability-issue-update', {
        method: 'POST',
        body: JSON.stringify({
          vulnerability: enrichedVuln,
          repoName: state.githubRepo,
          existingIssue: {
            number: existing.number,
            title: existing.title,
            body: existing.body,
          },
        }),
      });
    } else {
      showLoading('Issue formatlanıyor...');
      formatted = await apiFetch('/api/ai/format/vulnerability', {
        method: 'POST',
        body: JSON.stringify({ vulnerability: enrichedVuln, repoName: state.githubRepo }),
      });
    }

    showLoading('GitHub issue güncelleniyor...');

    const patchBody = {
      body: formatted.body,
    };
    if (formatted.title && String(formatted.title).trim()) {
      patchBody.title = formatted.title;
    }
    if (Array.isArray(formatted.labels) && formatted.labels.length) {
      patchBody.labels = formatted.labels;
    }
    if (enrichedVuln.suggestedGithubAssigneeLogin) {
      patchBody.assignees = [enrichedVuln.suggestedGithubAssigneeLogin];
    }

    const updated = await apiFetch(
      `/api/github/repos/${owner}/${repo}/issues/${sent.issueNumber}`,
      { method: 'PATCH', body: JSON.stringify(patchBody) }
    );

    await loadGithubSnykLinkMap();
    if (isAdmin()) await loadGithubIssueStatesForRepo();
    if (state.scanResults) renderResults(state.scanResults);

    if (updated.assigneesWarning) {
      toast(updated.assigneesWarning, 'warning');
    }
    toast(`Issue #${sent.issueNumber} güncellendi`, 'success');
  } catch (err) {
    toast(`Issue güncellenemedi: ${err.message}`, 'error');
  } finally {
    hideLoading();
  }
}

/**
 * @param {object|string} vulnOrId - Tam zafiyet nesnesi (parmak izi için) veya yalnızca Snyk id
 */
function sentIssueRecordForVuln(vulnOrId) {
  const repo = normalizeGithubRepoRef(state.githubRepo);
  if (!repo) return null;

  const vuln =
    vulnOrId && typeof vulnOrId === 'object' && !Array.isArray(vulnOrId)
      ? vulnOrId
      : null;
  const vulnId =
    vuln?.id ??
    (vulnOrId != null && (typeof vulnOrId === 'string' || typeof vulnOrId === 'number')
      ? vulnOrId
      : null);
  if (vulnId == null && !vuln) return null;

  const fp = vuln ? vulnFingerprint(vuln) : '';

  const sameRepo = (r) => normalizeGithubRepoRef(r.repo) === repo;

  const byId = state.createdIssues.find(
    (r) =>
      sameRepo(r) &&
      vulnId != null &&
      r.vulnerabilityId != null &&
      String(r.vulnerabilityId) === String(vulnId)
  );
  if (byId) return byId;

  const mapRepoOk =
    normalizeGithubRepoRef(state.githubRepo) === state.githubSnykLinkMapRepoNormalized;
  const ghMap = state.githubSnykLinkMap || {};
  if (mapRepoOk && vulnId != null) {
    const link = ghMap[String(vulnId)];
    if (link && link.issueNumber != null) {
      const st = link.state === 'open' || link.state === 'closed' ? link.state : undefined;
      return {
        issueNumber: link.issueNumber,
        url: link.url || '',
        title: link.title || '',
        vulnerabilityId: vulnId,
        repo: state.githubRepo,
        fromGithubSnykBody: true,
        ...(st ? { issueState: st } : {}),
      };
    }
  }

  // Dashboard’dan açılan issue’lar: Snyk id / parmak izi değişse bile dosya+satır+CWE ile geçmişten bul
  if (vuln) {
    const lk = vulnerabilityLocationKey(vuln);
    if (lk) {
      const candidates = state.createdIssues.filter(
        (r) =>
          sameRepo(r) && r.locationKey && locationKeySetsIntersect(r.locationKey, lk)
      );
      if (candidates.length) {
        if (vulnId != null) {
          const byVid = candidates.find(
            (r) =>
              r.vulnerabilityId != null &&
              String(r.vulnerabilityId) === String(vulnId)
          );
          if (byVid) return byVid;
        }
        candidates.sort((a, b) => (b.issueNumber || 0) - (a.issueNumber || 0));
        return candidates[0];
      }
    }
  }

  const locMap = state.githubSnykLocationMap || {};
  if (mapRepoOk && vuln) {
    const locKey = vulnerabilityLocationKey(vuln);
    if (locKey) {
      for (const cand of allLocationKeyVariants(locKey)) {
        const loc = locMap[cand];
        if (loc && loc.issueNumber != null) {
          const st = loc.state === 'open' || loc.state === 'closed' ? loc.state : undefined;
          return {
            issueNumber: loc.issueNumber,
            url: loc.url || '',
            title: loc.title || '',
            vulnerabilityId: vulnId,
            repo: state.githubRepo,
            fromLocationKey: true,
            ...(st ? { issueState: st } : {}),
          };
        }
      }
    }
  }

  if (fp) {
    const fpMatches = state.createdIssues.filter(
      (r) => sameRepo(r) && r.matchFingerprint && r.matchFingerprint === fp
    );
    if (fpMatches.length === 1) return fpMatches[0];
    if (fpMatches.length > 1 && vulnId != null) {
      const byVid = fpMatches.find(
        (r) =>
          r.vulnerabilityId != null &&
          String(r.vulnerabilityId) === String(vulnId)
      );
      if (byVid) return byVid;
    }
  }

  if (vuln) {
    const stablePre = vulnStableFingerprintPrefix(vuln);
    if (stablePre) {
      const loose = state.createdIssues.filter((r) => {
        if (!sameRepo(r) || !r.matchFingerprint) return false;
        const mf = r.matchFingerprint;
        return mf === stablePre || mf.startsWith(stablePre + ':');
      });
      if (loose.length === 1) return loose[0];
      if (loose.length > 1 && vulnId != null) {
        const byVid = loose.find(
          (r) =>
            r.vulnerabilityId != null &&
            String(r.vulnerabilityId) === String(vulnId)
        );
        if (byVid) return byVid;
        loose.sort((a, b) => (b.issueNumber || 0) - (a.issueNumber || 0));
        return loose[0];
      }
    }
  }

  return null;
}

async function bulkCreateIssues(useAI = true) {
  if (!isAdmin()) return toast('Issue oluşturma yalnızca yöneticiler içindir', 'error');
  if (state.selectedVulnerabilities.size === 0) {
    return toast('Lütfen en az bir zafiyet seçin', 'error');
  }

  const selectedAll = state.scanResults.vulnerabilities.filter((v) =>
    state.selectedVulnerabilities.has(v.id)
  );
  const skippedSent = selectedAll.filter((v) => sentIssueRecordForVuln(v));
  const selectedVulns = selectedAll.filter((v) => !sentIssueRecordForVuln(v));

  if (selectedVulns.length === 0) {
    return toast(
      skippedSent.length
        ? 'Seçilen zafiyetlerin hepsi için bu repoda zaten GitHub issue açılmış'
        : 'Lütfen en az bir zafiyet seçin',
      'info'
    );
  }
  if (skippedSent.length) {
    toast(`${skippedSent.length} zafiyet zaten issue’a gönderilmiş, atlandı`, 'info');
  }

  const [owner, repo] = state.githubRepo.split('/');

  showLoading(`${selectedVulns.length} zafiyet ${useAI ? 'AI ile özetleniyor' : 'formatlanıyor'}...`);

  try {
    let formattedIssues = [];

    if (useAI) {
      const { results: aiResults } = await apiFetch('/api/ai/summarize/bulk', {
        method: 'POST',
        body: JSON.stringify({ vulnerabilities: selectedVulns, repoName: state.githubRepo })
      });
      formattedIssues = aiResults.filter(r => !r.error);
      if (formattedIssues.length === 0) { toast('AI özetleme başarısız oldu', 'error'); return; }
    } else {
      showLoading(`${selectedVulns.length} zafiyet formatlanıyor...`);
      for (const v of selectedVulns) {
        try {
          const fmt = await apiFetch('/api/ai/format/vulnerability', {
            method: 'POST',
            body: JSON.stringify({ vulnerability: v, repoName: state.githubRepo })
          });
          formattedIssues.push({ ...fmt, vulnerabilityId: v.id });
        } catch (e) { /* devam et */ }
      }
    }

    const vulnById = new Map(selectedVulns.map((v) => [String(v.id), v]));
    formattedIssues = formattedIssues.map((f) => ({
      ...f,
      vulnerabilitySnapshot: vulnById.get(String(f.vulnerabilityId)) || null,
    }));

    showLoading(`${formattedIssues.length} GitHub issue oluşturuluyor...`);
    const { created, failed, results } = await apiFetch(
      `/api/github/repos/${owner}/${repo}/issues/bulk`,
      { method: 'POST', body: JSON.stringify({ issues: formattedIssues }) }
    );
    results.forEach((issue) => {
      const vid = issue.vulnerabilityId ?? issue.vulnerability;
      addCreatedIssue(
        issue,
        vid != null ? vid : null,
        vid != null ? vulnById.get(String(vid)) : null
      );
    });
    await loadGithubSnykLinkMap();
    if (isAdmin()) await loadGithubIssueStatesForRepo();
    if (state.scanResults) renderResults(state.scanResults);
    toast(`${created} issue oluşturuldu${failed > 0 ? `, ${failed} başarısız` : ''}`, failed > 0 ? 'info' : 'success');
  } catch (err) {
    toast(`Toplu oluşturma hatası: ${err.message}`, 'error');
  } finally {
    hideLoading();
  }
}

async function createProjectSummaryIssue() {
  if (!isAdmin()) return toast('Bu işlem yalnızca yöneticiler içindir', 'error');
  if (!state.scanResults) return;

  const [owner, repo] = state.githubRepo.split('/');
  const projectSelect = document.getElementById('project-select');
  const projectName = projectSelect.options[projectSelect.selectedIndex]?.text || '';

  showLoading('Proje özet raporu hazırlanıyor...');

  try {
    // Önce labels kur
    await apiFetch(`/api/github/repos/${owner}/${repo}/labels/setup`, { method: 'POST' });

    // AI proje özeti oluştur
    const topVulns = [...state.scanResults.vulnerabilities]
      .sort((a, b) => {
        const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
        return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
      })
      .slice(0, 5);

    const aiResult = await apiFetch('/api/ai/summarize/project', {
      method: 'POST',
      body: JSON.stringify({
        summary: state.scanResults.summary,
        projectName,
        repoName: state.githubRepo,
        topVulnerabilities: topVulns
      })
    });

    showLoading('GitHub issue oluşturuluyor...');

    const issue = await apiFetch(`/api/github/repos/${owner}/${repo}/issues`, {
      method: 'POST',
      body: JSON.stringify({
        title: aiResult.title,
        body: aiResult.body,
        labels: aiResult.labels,
        vulnerabilitySnapshot: {
          type: 'project_summary',
          summary: state.scanResults.summary,
          topVulnerabilityIds: topVulns.map((v) => v.id),
        },
      })
    });

    addCreatedIssue(issue);
    await loadGithubSnykLinkMap();
    if (isAdmin()) await loadGithubIssueStatesForRepo();
    renderHistoryTab();
    toast(`Özet rapor issue'su oluşturuldu: #${issue.issueNumber}`, 'success');
  } catch (err) {
    toast(`Özet rapor oluşturulamadı: ${err.message}`, 'error');
  } finally {
    hideLoading();
  }
}

// ── ISSUE GEÇMİŞİ ────────────────────────────────────────────────────────

function addCreatedIssue(issue, explicitVulnId = null, vulnSnapshot = null) {
  const vulnerabilityId =
    explicitVulnId != null && explicitVulnId !== ''
      ? explicitVulnId
      : issue.vulnerabilityId ||
        issue.vulnerability ||
        null;
  const matchFingerprint = vulnSnapshot ? vulnFingerprint(vulnSnapshot) : '';
  const locationKey = vulnSnapshot ? vulnerabilityLocationKey(vulnSnapshot) : '';
  const record = {
    issueNumber: issue.issueNumber || issue.number || null,
    title: issue.title || '',
    url: issue.url || issue.html_url || '',
    createdAt: new Date().toISOString(),
    repo: state.githubRepo,
    vulnerabilityId:
      vulnerabilityId != null && vulnerabilityId !== ''
        ? vulnerabilityId
        : undefined,
    matchFingerprint: matchFingerprint || undefined,
    locationKey: locationKey || undefined,
  };

  state.createdIssues.unshift(record);
  saveIssuesToStorage();

  // Geçmiş tab'ında render et
  renderHistoryTab();

  // Geçmiş badge'i için tab başlığını güncelle
  updateHistoryTabBadge();
}

function renderHistoryTab() {
  const list = document.getElementById('history-list');
  if (!list) return;

  if (state.createdIssues.length === 0) {
    list.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">📭</div>
        <p>Bu hesap için veritabanında issue kaydı yok veya henüz senkronize edilmedi.</p>
        <p style="font-size:13px;max-width:420px;margin:0 auto 16px;line-height:1.5;color:var(--text-muted, #888)">
          Kayıtlar, issue’ları bu uygulamadan oluşturduğunuzda PostgreSQL’e yazılır.
          Eski sürümde açılanlar veya boş veritabanında kayıt görünmez.
          <strong>Geçmiş</strong> sekmesine tekrar gelerek yenileyin; Ayarlar’da GitHub repo tanımlı olması şart değildir.
        </p>
        <button class="btn btn-ghost btn-sm" onclick="syncIssueHistoryFromServer().then(async()=>{ await loadGithubIssueStatesForRepo(); renderHistoryTab(); })">Sunucudan yenile</button>
        <button class="btn btn-ghost btn-sm" onclick="switchTab('scan')">Taramaya Git →</button>
      </div>`;
    return;
  }

  const filterEl = document.getElementById('history-state-filter');
  const filter = filterEl && filterEl.value ? filterEl.value : 'all';

  list.innerHTML = '';
  let shown = 0;

  for (const issue of state.createdIssues) {
    const repoNorm = normalizeGithubRepoRef(issue.repo || '');
    const mapOk = !!repoNorm && repoNorm === state.githubIssueStatesMapRepoNorm;
    const st =
      mapOk && issue.issueNumber != null
        ? state.githubIssueStatesByNumber[String(issue.issueNumber)]?.state
        : null;

    if (filter === 'open' && st !== 'open') continue;
    if (filter === 'closed' && st !== 'closed') continue;
    shown += 1;

    let badgeClass = 'history-badge';
    let badgeText = 'Oluşturuldu';
    if (st === 'open') {
      badgeClass += ' history-badge--open';
      badgeText = 'Açık';
    } else if (st === 'closed') {
      badgeClass += ' history-badge--closed';
      badgeText = 'Kapalı';
    } else {
      badgeClass += ' history-badge--unknown';
      badgeText = mapOk ? 'Durum bilinmiyor' : 'Farklı repo';
    }

    const div = document.createElement('div');
    div.className = 'history-item';
    const dateStr = issue.createdAt
      ? new Date(issue.createdAt).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' })
      : '';
    div.innerHTML = `
      <div class="history-num">${issue.issueNumber ? `#${issue.issueNumber}` : '—'}</div>
      <div class="history-info">
        <div class="history-title">${escapeHtml(issue.title || '')}</div>
        <div class="history-meta">
          <span>${escapeHtml(issue.repo || '')}</span>
          ${dateStr ? `<span>${dateStr}</span>` : ''}
          ${issue.vulnerabilityId ? `<span class="history-snyk-id">Snyk: <code>${escapeHtml(issue.vulnerabilityId)}</code></span>` : ''}
          ${issue.url ? `<a href="${escapeHtml(issue.url)}" target="_blank" rel="noopener" class="history-link">GitHub'da Aç ↗</a>` : ''}
        </div>
      </div>
      <span class="${badgeClass}">${escapeHtml(badgeText)}</span>`;
    list.appendChild(div);
  }

  if (shown === 0) {
    list.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">🔎</div>
        <p>Bu durum filtresine uyan kayıt yok.</p>
        <button type="button" class="btn btn-ghost btn-sm" onclick="document.getElementById('history-state-filter').value='all'; renderHistoryTab();">Tümünü göster</button>
      </div>`;
  }
}

function clearHistory() {
  if (!confirm('Issue geçmişini temizlemek istediğinize emin misiniz?')) return;
  state.createdIssues = [];
  saveIssuesToStorage();
  renderHistoryTab();
  updateHistoryTabBadge();
  if (state.scanResults) renderResults(state.scanResults);
  toast('Geçmiş temizlendi', 'info');
}

function updateHistoryTabBadge() {
  const badge = document.getElementById('history-badge');
  if (!badge) return;
  const count = state.createdIssues.length;
  if (count > 0) {
    badge.textContent = count;
    badge.classList.remove('hidden');
  } else {
    badge.classList.add('hidden');
  }
}

// ── XSS KORUMASI ──────────────────────────────────────────────────────────

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// ── EKİP & ATAMALAR ───────────────────────────────────────────────────────

async function loadTeamDevelopers() {
  try {
    const { developers } = await apiFetch('/api/team/developers');
    state.teamDevelopers = developers || [];
  } catch (e) {
    state.teamDevelopers = [];
    console.warn('loadTeamDevelopers', e);
  }
}

function buildBulkMatchItemsFromScan(data) {
  const items = [];
  const add = (v) => {
    if (!v || !v.id) return;
    items.push({
      id: v.id,
      filePath: v.filePath || '',
      packageName: v.packageName || '',
      from: v.from || [],
    });
  };
  (data.vulnerabilities || []).forEach(add);
  (data.licenseIssues || []).forEach(add);
  return items;
}

async function syncAssignmentsAfterScan() {
  state.issueAssignments = {};
  if (!state.selectedOrg || !state.selectedProject || !state.scanResults) return;
  const items = buildBulkMatchItemsFromScan(state.scanResults);
  if (items.length === 0) return;
  try {
    const { assignments } = await apiFetch('/api/team/assignments/bulk-match', {
      method: 'POST',
      body: JSON.stringify({
        orgId: state.selectedOrg,
        projectId: state.selectedProject,
        items,
      }),
    });
    state.issueAssignments = assignments || {};
  } catch (e) {
    console.warn('syncAssignmentsAfterScan', e);
    state.issueAssignments = {};
  }
}

function updateAssigneeHint(rowEl, issueId) {
  if (!rowEl) return;
  rowEl.querySelectorAll('.assign-badge').forEach((n) => n.remove());
  const as = state.issueAssignments && state.issueAssignments[issueId];
  if (!as) return;
  let html = '';
  if (as.source === 'saved') html = '<span class="assign-badge saved">Kayıtlı</span>';
  else if (as.source === 'rule' && as.matchedPattern) {
    html = `<span class="assign-badge rule">Kural: ${escapeHtml(as.matchedPattern)}</span>`;
  } else if (as.source === 'rule') html = '<span class="assign-badge rule">Kural</span>';
  if (html) rowEl.insertAdjacentHTML('beforeend', html);
}

async function onAssigneeChange(el) {
  const issueId = el.dataset.issueId;
  const developerId = el.value === '' ? null : el.value;
  if (!issueId || !state.selectedOrg || !state.selectedProject) return;

  const vuln = [
    ...(state.scanResults?.vulnerabilities || []),
    ...(state.scanResults?.licenseIssues || []),
  ].find((v) => v.id === issueId);
  const severity = vuln?.severity || null;
  const prev = state.issueAssignments && state.issueAssignments[issueId];

  try {
    if (developerId === null) {
      await apiFetch('/api/team/assignments', {
        method: 'PUT',
        body: JSON.stringify({
          orgId: state.selectedOrg,
          projectId: state.selectedProject,
          issueId,
          developerId: null,
          severity,
        }),
      });
      const { assignments } = await apiFetch('/api/team/assignments/bulk-match', {
        method: 'POST',
        body: JSON.stringify({
          orgId: state.selectedOrg,
          projectId: state.selectedProject,
          items: [
            {
              id: issueId,
              filePath: vuln?.filePath || '',
              packageName: vuln?.packageName || '',
              from: vuln?.from || [],
            },
          ],
        }),
      });
      state.issueAssignments = state.issueAssignments || {};
      if (assignments && assignments[issueId]) {
        state.issueAssignments[issueId] = assignments[issueId];
      }
    } else {
      const data = await apiFetch('/api/team/assignments', {
        method: 'PUT',
        body: JSON.stringify({
          orgId: state.selectedOrg,
          projectId: state.selectedProject,
          issueId,
          developerId: Number(developerId),
          severity,
        }),
      });
      state.issueAssignments = state.issueAssignments || {};
      state.issueAssignments[issueId] = {
        developerId: Number(developerId),
        developerName:
          data.developerName ||
          state.teamDevelopers.find((d) => String(d.id) === String(developerId))?.name,
        source: 'saved',
        matchedPattern: null,
      };
    }
    updateAssigneeHint(el.closest('.assignee-row'), issueId);
  } catch (e) {
    toast(e.message || 'Atama kaydedilemedi', 'error');
    el.value = prev && prev.developerId != null ? String(prev.developerId) : '';
  }
}

function ruleScopeLabel(s) {
  if (s === 'path') return 'Dosya yolu';
  if (s === 'package') return 'Paket';
  return 'Dosya + paket';
}

function ruleStyleLabel(s) {
  return s === 'prefix' ? 'Önek' : 'İçerir';
}

function onTeamRuleScopeChange() {
  const scope = document.getElementById('team-rule-scope');
  const styleSel = document.getElementById('team-rule-style');
  if (!scope || !styleSel) return;
  if (scope.value === 'package') {
    styleSel.value = 'contains';
    styleSel.disabled = true;
  } else {
    styleSel.disabled = false;
  }
}

async function previewPathRule() {
  const filePath = document.getElementById('team-preview-path')?.value.trim() || '';
  const packageName = document.getElementById('team-preview-pkg')?.value.trim() || '';
  const out = document.getElementById('team-preview-result');
  if (!out) return;
  out.classList.remove('has-match', 'no-match');
  if (!filePath && !packageName) {
    out.textContent = 'Dosya yolu veya paketten en az birini girin.';
    out.classList.add('no-match');
    return;
  }
  try {
    const data = await apiFetch('/api/team/path-rules/preview', {
      method: 'POST',
      body: JSON.stringify({ filePath, packageName, from: [] }),
    });
    if (!data.match) {
      out.textContent = 'Hiçbir kural tutmuyor.';
      out.classList.add('no-match');
      return;
    }
    const m = data.match;
    out.textContent = `→ ${escapeHtml(m.developerName)} — “${escapeHtml(m.pattern)}” (${ruleScopeLabel(m.matchScope)}, ${ruleStyleLabel(m.matchStyle)})`;
    out.classList.add('has-match');
  } catch (e) {
    out.textContent = e.message || 'Önizleme başarısız';
    out.classList.add('no-match');
  }
}

async function loadTeamPage() {
  if (!isAdmin()) return;
  await loadTeamDevelopers();
  try {
    const { rules } = await apiFetch('/api/team/path-rules');
    const tbodyDev = document.getElementById('team-dev-table-body');
    const tbodyRules = document.getElementById('team-rules-table-body');
    const sel = document.getElementById('team-rule-dev-select');
    if (tbodyDev) {
      tbodyDev.innerHTML = state.teamDevelopers
        .map(
          (d) => `
        <tr>
          <td>${d.id}</td>
          <td>${escapeHtml(d.name)}</td>
          <td class="table-actions-cell">
            <button type="button" class="btn btn-ghost btn-sm" onclick="deleteTeamDeveloper(${d.id})">Sil</button>
          </td>
        </tr>`
        )
        .join('');
    }
    if (sel) {
      sel.innerHTML =
        '<option value="">Geliştirici seçin...</option>' +
        state.teamDevelopers
          .map((d) => `<option value="${d.id}">${escapeHtml(d.name)}</option>`)
          .join('');
    }
    if (tbodyRules) {
      tbodyRules.innerHTML = (rules || [])
        .map((r) => {
          const scope = r.match_scope || 'all';
          const style = scope === 'package' ? 'contains' : r.match_style || 'contains';
          return `
        <tr>
          <td class="rule-table-pattern">${escapeHtml(r.pattern)}</td>
          <td><span class="rule-table-tag">${escapeHtml(ruleScopeLabel(scope))}</span></td>
          <td><span class="rule-table-tag">${escapeHtml(ruleStyleLabel(style))}</span></td>
          <td>${escapeHtml(r.developer_name)}</td>
          <td class="table-actions-cell">
            <button type="button" class="btn btn-ghost btn-sm" onclick="deletePathRule(${r.id})">Sil</button>
          </td>
        </tr>`;
        })
        .join('');
    }
    onTeamRuleScopeChange();
  } catch (e) {
    toast(e.message || 'Ekip verisi yüklenemedi', 'error');
  }
}

async function addTeamDeveloper() {
  if (!isAdmin()) return;
  const name = document.getElementById('team-dev-name').value.trim();
  if (!name) return toast('İsim girin', 'error');
  showLoading('Kaydediliyor...');
  try {
    await apiFetch('/api/team/developers', { method: 'POST', body: JSON.stringify({ name }) });
    document.getElementById('team-dev-name').value = '';
    toast('Geliştirici eklendi', 'success');
    await loadTeamPage();
  } catch (e) {
    toast(e.message || 'Eklenemedi', 'error');
  } finally {
    hideLoading();
  }
}

async function deleteTeamDeveloper(id) {
  if (!isAdmin()) return;
  if (!confirm('Bu geliştiriciyi silmek istediğinize emin misiniz?')) return;
  try {
    await apiFetch(`/api/team/developers/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Silindi', 'info');
    await loadTeamPage();
  } catch (e) {
    toast(e.message || 'Silinemedi', 'error');
  }
}

async function addPathRule() {
  if (!isAdmin()) return;
  const pattern = document.getElementById('team-rule-pattern').value.trim();
  const developerId = document.getElementById('team-rule-dev-select').value;
  const matchScope = document.getElementById('team-rule-scope')?.value || 'all';
  let matchStyle = document.getElementById('team-rule-style')?.value || 'contains';
  if (matchScope === 'package') matchStyle = 'contains';
  if (!pattern || !developerId) return toast('Metin ve sorumlu seçin', 'error');
  showLoading('Kural kaydediliyor...');
  try {
    await apiFetch('/api/team/path-rules', {
      method: 'POST',
      body: JSON.stringify({
        pattern,
        developerId: Number(developerId),
        matchScope,
        matchStyle,
      }),
    });
    document.getElementById('team-rule-pattern').value = '';
    toast('Kural eklendi', 'success');
    await loadTeamPage();
  } catch (e) {
    toast(e.message || 'Kaydedilemedi', 'error');
  } finally {
    hideLoading();
  }
}

async function deletePathRule(id) {
  if (!isAdmin()) return;
  if (!confirm('Bu kuralı silmek istediğinize emin misiniz?')) return;
  try {
    await apiFetch(`/api/team/path-rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Silindi', 'info');
    await loadTeamPage();
  } catch (e) {
    toast(e.message || 'Silinemedi', 'error');
  }
}

async function loadStatsPage() {
  const orgSelect = document.getElementById('org-select');
  const orgId = orgSelect && orgSelect.value ? String(orgSelect.value).trim() : '';
  const params = new URLSearchParams();
  if (orgId) params.set('orgId', orgId);

  const scopeEl = document.getElementById('stats-scope-label');
  try {
    const qs = params.toString();
    const data = await apiFetch(`/api/team/stats${qs ? `?${qs}` : ''}`);

    if (scopeEl) {
      if (data.dbUnavailable) {
        scopeEl.textContent =
          'Veritabanı (DATABASE_URL) yapılandırılmadığı için atama istatistikleri kullanılamıyor.';
      } else if (data.scope === 'org') {
        scopeEl.textContent =
          'Kapsam: Tarama sekmesinde seçili organizasyondaki tüm projeler (proje seçmeniz gerekmez).';
      } else {
        scopeEl.textContent =
          'Kapsam: Tüm organizasyonlar ve projeler. Belirli bir org ile daraltmak için Tarama’da organizasyon seçin.';
      }
    }

    const totalEl = document.getElementById('stats-total-assigned');
    if (totalEl) totalEl.textContent = String(data.totalAssignedIssues ?? 0);
    const tbody = document.getElementById('stats-table-body');
    if (tbody) {
      const rows = Array.isArray(data.rows) ? data.rows : [];
      if (data.dbUnavailable) {
        tbody.innerHTML = `<tr><td colspan="7" class="stats-empty-cell">PostgreSQL bağlantısı yok; istatistik için DATABASE_URL tanımlayın.</td></tr>`;
      } else if (rows.length) {
        tbody.innerHTML = rows
          .map(
            (row) => `
        <tr>
          <td>${escapeHtml(row.developerName)}</td>
          <td>${row.critical}</td>
          <td>${row.high}</td>
          <td>${row.medium}</td>
          <td>${row.low}</td>
          <td>${row.unknown}</td>
          <td><strong>${row.total}</strong></td>
        </tr>`
          )
          .join('');
      } else {
        tbody.innerHTML = `<tr><td colspan="7" class="stats-empty-cell">Bu kapsamda kayıtlı atama yok. Tarama sonrası zafiyetlere sorumlu atayıp kaydedin (veya Ekip kuralları + kayıt).</td></tr>`;
      }
    }

    const byProjSection = document.getElementById('stats-by-project-section');
    const byProjBody = document.getElementById('stats-by-project-body');
    const byProject = Array.isArray(data.byProject) ? data.byProject : [];
    if (byProjSection && byProjBody) {
      if (byProject.length) {
        byProjSection.classList.remove('hidden');
        byProjBody.innerHTML = byProject
          .map(
            (p) => `
        <tr>
          <td><code class="stats-id-cell">${escapeHtml(p.org_id)}</code></td>
          <td><code class="stats-id-cell">${escapeHtml(p.project_id)}</code></td>
          <td>${p.cnt}</td>
        </tr>`
          )
          .join('');
      } else {
        byProjSection.classList.add('hidden');
        byProjBody.innerHTML = '';
      }
    }
  } catch (e) {
    console.error('loadStatsPage', e);
    toast(e.message || 'İstatistik alınamadı', 'error');
  }
  await loadGithubAssigneeStats();
}

const STATS_GITHUB_BANNER_HINT_DEFAULT =
  'PR sayılmaz; GitHub’daki Issues sekmesiyle aynı mantık (yalnız issue).';

function resetGithubIssueCountBanner() {
  const pairs = [
    ['stats-gh-summary-open', '—'],
    ['stats-gh-summary-open-paren', ''],
    ['stats-gh-summary-closed', '—'],
    ['stats-gh-summary-closed-paren', ''],
  ];
  for (const [id, text] of pairs) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  }
  const bh = document.getElementById('stats-github-banner-hint');
  if (bh) bh.textContent = STATS_GITHUB_BANNER_HINT_DEFAULT;
}

function fillGithubIssueCountBanner(issueCounts) {
  const o = document.getElementById('stats-gh-summary-open');
  const op = document.getElementById('stats-gh-summary-open-paren');
  const c = document.getElementById('stats-gh-summary-closed');
  const cp = document.getElementById('stats-gh-summary-closed-paren');
  if (!o || !op || !c || !cp) return;
  if (
    !issueCounts ||
    typeof issueCounts.open !== 'number' ||
    typeof issueCounts.closed !== 'number'
  ) {
    resetGithubIssueCountBanner();
    return;
  }
  o.textContent = String(issueCounts.open);
  op.textContent = `(${issueCounts.open})`;
  c.textContent = String(issueCounts.closed);
  cp.textContent = `(${issueCounts.closed})`;
}

/** Ayarlardaki repo: snyk etiketli issue’ları GitHub’dan çek, assignee özetini göster */
async function loadGithubAssigneeStats() {
  const hint = document.getElementById('stats-github-assignee-hint');
  const extra = document.getElementById('stats-github-assignee-extra');
  const tbody = document.getElementById('stats-github-assignees-body');
  if (!tbody) return;

  const repo = (state.githubRepo || '').trim();
  if (!repo) {
    resetGithubIssueCountBanner();
    if (hint) {
      hint.textContent =
        'GitHub özetini görmek için Ayarlar’da hedef repository (kullanici/repo) ve GitHub token girin.';
    }
    tbody.innerHTML =
      '<tr><td colspan="2" class="stats-empty-cell">Repo tanımlı değil.</td></tr>';
    if (extra) extra.textContent = '';
    return;
  }

  const parts = repo.split('/');
  if (parts.length < 2 || !parts[0] || !parts.slice(1).join('/')) {
    resetGithubIssueCountBanner();
    if (hint) hint.textContent = '';
    tbody.innerHTML =
      '<tr><td colspan="2" class="stats-empty-cell">Repository formatı: kullanici/repo</td></tr>';
    if (extra) extra.textContent = '';
    return;
  }

  const owner = parts[0];
  const repoName = parts.slice(1).join('/');

  if (hint) hint.textContent = 'GitHub’dan issue listesi yükleniyor…';

  const ghState = document.getElementById('stats-gh-state')?.value || 'open';
  const ghLabels = document.getElementById('stats-gh-labels')?.value || '';
  const ghParams = new URLSearchParams();
  ghParams.set('state', ghState);
  if (ghLabels.trim()) ghParams.set('labels', ghLabels.trim());

  try {
    const data = await apiFetch(
      `/api/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/issues/assignee-stats?${ghParams.toString()}`
    );

    const stateLabel =
      data.state === 'closed' ? 'kapalı' : data.state === 'all' ? 'tümü' : 'açık';
    const labelInfo = data.labelsFilter ? `Etiket: “${data.labelsFilter}”. ` : '';
    if (hint) {
      hint.textContent =
        `${labelInfo}Repo: ${data.repo}, durum: ${stateLabel}. ` +
        'Sayım yalnızca issue içindir (PR yok). Birden fazla assignee olan issue her kullanıcıda bir kez sayılır.';
    }

    fillGithubIssueCountBanner(data.issueCounts);
    const bannerHint = document.getElementById('stats-github-banner-hint');
    if (bannerHint) {
      let t = STATS_GITHUB_BANNER_HINT_DEFAULT;
      if (data.labelsFilter) {
        t +=
          ' Üstteki Open/Closed tüm issue’ları gösterir; etiket filtresi yalnızca aşağıdaki assignee tablosunu daraltır.';
      }
      if (data.issueCounts?.mayBeCapped) {
        t +=
          ' GitHub arama API’si total_count için 1000 üst sınırı uygulayabilir.';
      }
      bannerHint.textContent = t;
    }

    const rows = Array.isArray(data.byAssignee) ? data.byAssignee : [];
    if (rows.length === 0 && !(data.unassignedCount > 0) && !(data.issueCount > 0)) {
      tbody.innerHTML = `<tr><td colspan="2" class="stats-empty-cell">Bu filtreye uyan issue yok.</td></tr>`;
    } else if (rows.length === 0 && (data.issueCount > 0 || data.unassignedCount > 0)) {
      tbody.innerHTML = `<tr><td colspan="2" class="stats-empty-cell">Assignee atanmış issue yok; hepsi “atanmamış” bucket’ında.</td></tr>`;
    } else {
      tbody.innerHTML = rows
        .map(
          (r) => `
        <tr>
          <td>${
            r.htmlUrl
              ? `<a href="${escapeHtml(r.htmlUrl)}" target="_blank" rel="noopener">@${escapeHtml(r.login)}</a>`
              : `@${escapeHtml(r.login)}`
          }</td>
          <td>${r.count}</td>
        </tr>`
        )
        .join('');
    }

    const bits = [];
    const ghTot = data.githubTotalCount;
    if (typeof ghTot === 'number') {
      bits.push(`GitHub toplam (${stateLabel}): ${ghTot}`);
    }
    bits.push(`İşlenen: ${data.issueCount ?? 0}`);
    if (ghTot === data.issueCount && typeof ghTot === 'number') {
      bits.push('sayılar eşleşiyor');
    }
    if (data.unassignedCount > 0) bits.push(`Assignee yok: ${data.unassignedCount}`);
    if (data.truncated) {
      bits.push(
        ghTot >= 1000
          ? 'Arama API en fazla ~1000 sonuç döner; tam sayı GitHub’dan küçük görünebilir'
          : 'Tüm sayfalar çekilmedi; max sayfa sınırı'
      );
    }
    if (data.searchIncomplete) bits.push('GitHub araması eksik sonuç döndü; tekrar deneyin');
    if (extra) extra.textContent = bits.join(' · ');
  } catch (e) {
    console.error('loadGithubAssigneeStats', e);
    resetGithubIssueCountBanner();
    if (hint) hint.textContent = '';
    tbody.innerHTML = `<tr><td colspan="2" class="stats-empty-cell">${escapeHtml(e.message || 'GitHub verisi alınamadı')}</td></tr>`;
    if (extra) extra.textContent = '';
  }
}

async function loadUsersList() {
  if (!isAdmin()) return;
  try {
    const { users } = await apiFetch('/api/users');
    const tbody = document.getElementById('users-table-body');
    if (!tbody) return;
    tbody.innerHTML = users.map(u => `
      <tr>
        <td>${u.id}</td>
        <td>${escapeHtml(u.username)}</td>
        <td>${escapeHtml(u.role)}</td>
        <td>${u.created_at ? new Date(u.created_at).toLocaleString('tr-TR') : '—'}</td>
      </tr>`).join('');
  } catch (e) {
    toast(e.message || 'Liste alınamadı', 'error');
  }
}

async function createUser() {
  if (!isAdmin()) return;
  const username = document.getElementById('new-user-name').value.trim();
  const password = document.getElementById('new-user-pass').value;
  const role = document.getElementById('new-user-role').value;
  if (!username || !password) return toast('Kullanıcı adı ve şifre girin', 'error');
  showLoading('Kullanıcı oluşturuluyor...');
  try {
    await apiFetch('/api/users', {
      method: 'POST',
      body: JSON.stringify({ username, password, role })
    });
    document.getElementById('new-user-name').value = '';
    document.getElementById('new-user-pass').value = '';
    toast('Kullanıcı eklendi', 'success');
    await loadUsersList();
  } catch (e) {
    toast(e.message || 'Oluşturulamadı', 'error');
  } finally {
    hideLoading();
  }
}

// ── SAYFA YÜKLEME ─────────────────────────────────────────────────────────

window.addEventListener('load', async () => {
  loadConfig();
  loadIssuesFromStorage();
  fillInputsFromState();
  updateHistoryTabBadge();
  await initAuth();
  document.getElementById('org-select')?.addEventListener('change', () => {
    if (document.getElementById('tab-stats')?.classList.contains('active')) {
      loadStatsPage();
    }
  });
  document.getElementById('project-select')?.addEventListener('change', () => {
    const el = document.getElementById('project-select');
    if (el) state.selectedProject = el.value;
    updateDepManifestFromSelectedProject();
    persistUserSettingsToServer();
    if (document.getElementById('tab-stats')?.classList.contains('active')) {
      loadStatsPage();
    }
  });
});
