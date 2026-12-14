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
