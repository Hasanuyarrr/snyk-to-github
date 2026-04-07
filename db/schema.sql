-- Kullanıcılar (admin | user)
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  username VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);

-- Snyk API yanıtları (orgs, projects, issues özetleri)
CREATE TABLE IF NOT EXISTS snyk_cache (
  cache_key VARCHAR(512) PRIMARY KEY,
  payload JSONB NOT NULL,
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_snyk_cache_updated ON snyk_cache (updated_at);

-- Ekip: geliştiriciler ve dosya yolu / paket desenine göre sahiplik
CREATE TABLE IF NOT EXISTS developers (
  id SERIAL PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS path_owner_rules (
  id SERIAL PRIMARY KEY,
  pattern VARCHAR(512) NOT NULL,
  developer_id INTEGER NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(pattern)
);

CREATE INDEX IF NOT EXISTS idx_path_owner_rules_dev ON path_owner_rules (developer_id);

ALTER TABLE path_owner_rules ADD COLUMN IF NOT EXISTS match_scope VARCHAR(16) NOT NULL DEFAULT 'all';
ALTER TABLE path_owner_rules ADD COLUMN IF NOT EXISTS match_style VARCHAR(16) NOT NULL DEFAULT 'contains';
ALTER TABLE path_owner_rules DROP CONSTRAINT IF EXISTS path_owner_rules_pattern_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_path_owner_rules_unique_rule
  ON path_owner_rules (pattern, match_scope, match_style);

-- Zafiyet ataması (tarama sonrası; kural veya manuel)
CREATE TABLE IF NOT EXISTS vulnerability_assignments (
  id SERIAL PRIMARY KEY,
  org_id VARCHAR(64) NOT NULL,
  project_id VARCHAR(64) NOT NULL,
  snyk_issue_id VARCHAR(128) NOT NULL,
  developer_id INTEGER REFERENCES developers(id) ON DELETE SET NULL,
  severity VARCHAR(32),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(org_id, project_id, snyk_issue_id)
);

CREATE INDEX IF NOT EXISTS idx_vuln_assign_project ON vulnerability_assignments (org_id, project_id);

-- Bu uygulama üzerinden açılan GitHub issue’ların Snyk bulgu id eşlemesi (sunucu “log” / kalıcı kayıt)
CREATE TABLE IF NOT EXISTS github_snyk_issue_links (
  id SERIAL PRIMARY KEY,
  repo_normalized VARCHAR(512) NOT NULL,
  snyk_issue_id VARCHAR(256) NOT NULL,
  github_issue_number INT NOT NULL,
  github_issue_url TEXT,
  issue_title TEXT,
  created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(repo_normalized, snyk_issue_id)
);

CREATE INDEX IF NOT EXISTS idx_github_snyk_links_repo ON github_snyk_issue_links (repo_normalized);

ALTER TABLE github_snyk_issue_links ADD COLUMN IF NOT EXISTS location_key VARCHAR(1500);
CREATE INDEX IF NOT EXISTS idx_github_snyk_links_loc ON github_snyk_issue_links (repo_normalized, location_key);

ALTER TABLE github_snyk_issue_links ADD COLUMN IF NOT EXISTS issue_body TEXT;
ALTER TABLE github_snyk_issue_links ADD COLUMN IF NOT EXISTS labels JSONB;
ALTER TABLE github_snyk_issue_links ADD COLUMN IF NOT EXISTS vulnerability_snapshot JSONB;

-- Son başarılı GitHub+DB birleşik eşleşme haritası (yenile sonrası anlık görüntü)
CREATE TABLE IF NOT EXISTS github_snyk_link_snapshots (
  repo_normalized VARCHAR(512) PRIMARY KEY,
  id_map JSONB NOT NULL DEFAULT '{}',
  location_map JSONB NOT NULL DEFAULT '{}',
  meta JSONB NOT NULL DEFAULT '{}',
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Uygulamadan açılan her GitHub issue için tam denetim kaydı
CREATE TABLE IF NOT EXISTS github_issue_creation_log (
  id SERIAL PRIMARY KEY,
  repo_normalized VARCHAR(512) NOT NULL,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  github_issue_number INT NOT NULL,
  github_issue_url TEXT,
  issue_title TEXT,
  snyk_issue_id VARCHAR(256),
  location_key VARCHAR(1500),
  issue_body TEXT,
  labels JSONB,
  vulnerability_snapshot JSONB,
  source VARCHAR(32) NOT NULL DEFAULT 'unknown',
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_github_issue_log_repo ON github_issue_creation_log (repo_normalized, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_github_issue_log_user ON github_issue_creation_log (user_id, created_at DESC);

-- Kullanıcı başına: token’lar, repo, son seçilen Snyk org/proje (yeni sunucuda aynı profil)
CREATE TABLE IF NOT EXISTS user_app_settings (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  settings JSONB NOT NULL DEFAULT '{}',
  updated_at TIMESTAMPTZ DEFAULT NOW()
);
