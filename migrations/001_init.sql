CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  username VARCHAR(80) NOT NULL UNIQUE,
  display_name VARCHAR(120) NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(20) NOT NULL CHECK (role IN ('super_admin','admin','editor','viewer','hr')),
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS records (
  id BIGSERIAL PRIMARY KEY,
  module VARCHAR(40) NOT NULL CHECK (module IN ('hr','finding','chatting','resources','work_numbers','country','holidays','devices')),
  owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
  title VARCHAR(240) NOT NULL DEFAULT '',
  data JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  updated_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS records_module_idx ON records(module);
CREATE INDEX IF NOT EXISTS records_owner_idx ON records(owner_user_id);
CREATE INDEX IF NOT EXISTS records_data_gin_idx ON records USING GIN(data);
CREATE TABLE IF NOT EXISTS share_links (
  id BIGSERIAL PRIMARY KEY,
  owner_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  label VARCHAR(120) NOT NULL DEFAULT 'HR share',
  can_view BOOLEAN NOT NULL DEFAULT TRUE,
  can_edit BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS comments (
  id BIGSERIAL PRIMARY KEY,
  module VARCHAR(40) NOT NULL,
  record_id BIGINT NOT NULL REFERENCES records(id) ON DELETE CASCADE,
  user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
  body TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS assignments (
  id BIGSERIAL PRIMARY KEY,
  record_id BIGINT NOT NULL REFERENCES records(id) ON DELETE CASCADE,
  assigned_to VARCHAR(160) NOT NULL,
  team VARCHAR(80) NOT NULL DEFAULT '',
  device VARCHAR(120) NOT NULL DEFAULT '',
  status VARCHAR(30) NOT NULL DEFAULT 'in_use',
  notes TEXT NOT NULL DEFAULT '',
  created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(record_id)
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
  action VARCHAR(80) NOT NULL,
  module VARCHAR(40),
  record_id BIGINT,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE assignments ADD COLUMN IF NOT EXISTS platform_nickname VARCHAR(120) NOT NULL DEFAULT '';

ALTER TABLE share_links ALTER COLUMN owner_user_id DROP NOT NULL;
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS disabled_at TIMESTAMPTZ;
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS owner_record_id BIGINT REFERENCES records(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS share_links_owner_record_idx ON share_links(owner_record_id);

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_secret TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT FALSE;


-- V1.6.6: indexes for frequently opened administration lists.
CREATE INDEX IF NOT EXISTS audit_logs_created_at_idx ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS assignments_created_at_idx ON assignments(created_at DESC);
CREATE INDEX IF NOT EXISTS share_links_created_at_idx ON share_links(created_at DESC);
CREATE INDEX IF NOT EXISTS users_created_at_idx ON users(created_at DESC);
CREATE INDEX IF NOT EXISTS records_module_created_idx ON records(module,created_at,id);
CREATE INDEX IF NOT EXISTS records_module_owner_created_idx ON records(module,owner_user_id,created_at,id);

-- V1.7: administrator-created teams use the same account-record workflow as Chatting.
CREATE TABLE IF NOT EXISTS custom_teams (
  id BIGSERIAL PRIMARY KEY,
  name VARCHAR(80) NOT NULL UNIQUE,
  created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE records DROP CONSTRAINT IF EXISTS records_module_check;
CREATE INDEX IF NOT EXISTS custom_teams_created_idx ON custom_teams(created_at,id);

ALTER TABLE share_links ADD COLUMN IF NOT EXISTS token_encrypted TEXT;


-- V1.7.1: persistent payroll records linked to HR employee records.
CREATE TABLE IF NOT EXISTS payroll_entries (
  id BIGSERIAL PRIMARY KEY,
  hr_record_id BIGINT REFERENCES records(id) ON DELETE SET NULL,
  employment_date DATE,
  employee_nickname VARCHAR(240) NOT NULL DEFAULT '',
  employee_position VARCHAR(240) NOT NULL DEFAULT '',
  base_salary NUMERIC(14,2) NOT NULL DEFAULT 0,
  commission NUMERIC(14,2) NOT NULL DEFAULT 0,
  bonus NUMERIC(14,2) NOT NULL DEFAULT 0,
  fine NUMERIC(14,2) NOT NULL DEFAULT 0,
  remarks TEXT NOT NULL DEFAULT '',
  created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  updated_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS payroll_entries_hr_record_idx ON payroll_entries(hr_record_id);
CREATE INDEX IF NOT EXISTS payroll_entries_updated_idx ON payroll_entries(updated_at DESC,id DESC);


-- V1.8.0: studio plans, administrator validity and delegated module permissions.
CREATE TABLE IF NOT EXISTS plan_catalog (
  plan_key VARCHAR(24) PRIMARY KEY,
  plan_name VARCHAR(40) NOT NULL,
  monthly_price NUMERIC(12,2) NOT NULL DEFAULT 0,
  yearly_price NUMERIC(12,2) NOT NULL DEFAULT 0,
  lifetime_price NUMERIC(12,2) NOT NULL DEFAULT 0,
  employee_limit INTEGER NOT NULL,
  admin_limit INTEGER NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO plan_catalog(plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit)
VALUES
 ('starter','Starter',15,150,450,3,1),
 ('professional','Professional',30,300,900,10,2),
 ('business','Business',60,600,1800,25,5)
ON CONFLICT(plan_key) DO NOTHING;

CREATE TABLE IF NOT EXISTS workspaces (
  id BIGSERIAL PRIMARY KEY,
  owner_user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  name VARCHAR(120) NOT NULL DEFAULT 'Workforce Studio',
  plan_tier VARCHAR(24) NOT NULL DEFAULT 'starter' REFERENCES plan_catalog(plan_key),
  billing_cycle VARCHAR(16) NOT NULL DEFAULT 'monthly' CHECK (billing_cycle IN ('monthly','yearly','lifetime')),
  login_expires_at TIMESTAMPTZ,
  telegram_contact VARCHAR(160) NOT NULL DEFAULT '',
  enabled_modules JSONB NOT NULL DEFAULT '["hr","payroll","finding","chatting","resources","work_numbers","devices","country","holidays","search","assignments","users","audit"]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS workspace_id BIGINT REFERENCES workspaces(id) ON DELETE SET NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS module_permissions JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Existing administrator accounts become their own studios. Existing staff are
-- attached to the oldest existing studio so no current account is orphaned.
INSERT INTO workspaces(owner_user_id,name)
SELECT id,COALESCE(NULLIF(display_name,''),username)||' Studio'
FROM users WHERE role='admin'
ON CONFLICT(owner_user_id) DO NOTHING;
UPDATE users u SET workspace_id=w.id
FROM workspaces w
WHERE u.role='admin' AND w.owner_user_id=u.id AND u.workspace_id IS DISTINCT FROM w.id;
UPDATE users u SET workspace_id=creator.workspace_id
FROM audit_logs a JOIN users creator ON creator.id=a.user_id
WHERE a.action='user_created' AND a.details->>'username'=u.username
  AND creator.workspace_id IS NOT NULL AND u.workspace_id IS NULL;
UPDATE users
SET workspace_id=(SELECT id FROM workspaces ORDER BY id LIMIT 1)
WHERE role NOT IN ('super_admin','admin') AND workspace_id IS NULL
  AND EXISTS(SELECT 1 FROM workspaces);

-- Existing users keep the access they had before this upgrade.
UPDATE users
SET module_permissions='{"hr":{"view":true,"edit":true},"payroll":{"view":true,"edit":true},"finding":{"view":true,"edit":true},"chatting":{"view":true,"edit":true},"resources":{"view":true,"edit":true},"work_numbers":{"view":true,"edit":true},"devices":{"view":true,"edit":true},"country":{"view":true,"edit":true},"holidays":{"view":true,"edit":true},"search":{"view":true,"edit":true},"assignments":{"view":true,"edit":true},"users":{"view":true,"edit":true},"audit":{"view":true,"edit":true}}'::jsonb
WHERE module_permissions='{}'::jsonb;
CREATE INDEX IF NOT EXISTS users_workspace_idx ON users(workspace_id);
CREATE INDEX IF NOT EXISTS workspaces_owner_idx ON workspaces(owner_user_id);


-- Ensure existing studio rows receive newly added workspace-level modules on upgrades.
UPDATE workspaces
SET enabled_modules=(
  SELECT COALESCE(jsonb_agg(DISTINCT value),'[]'::jsonb)
  FROM jsonb_array_elements_text(enabled_modules || '["search","assignments","users","audit"]'::jsonb) AS x(value)
);
UPDATE users
SET module_permissions=module_permissions || '{"search":{"view":true,"edit":true},"assignments":{"view":true,"edit":true},"users":{"view":true,"edit":true},"audit":{"view":true,"edit":true}}'::jsonb
WHERE workspace_id IS NOT NULL AND NOT (module_permissions ? 'search');
