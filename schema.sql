CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Organizations (Multi-tenant beta workspaces)
CREATE TABLE IF NOT EXISTS organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  plan_tier TEXT NOT NULL DEFAULT 'agency',
  compliance_owner_email TEXT NOT NULL,
  retention_days INT NOT NULL DEFAULT 365,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. AI Systems Register (EU AI Act & Vendor Subprocessor Inventory)
CREATE TABLE IF NOT EXISTS ai_systems_register (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  system_name TEXT NOT NULL,
  vendor TEXT NOT NULL,
  role_type TEXT NOT NULL DEFAULT 'deployer',
  use_case_purpose TEXT NOT NULL,
  risk_tier TEXT NOT NULL DEFAULT 'limited',
  pii_policy TEXT NOT NULL DEFAULT 'redact',
  require_human_approval BOOLEAN NOT NULL DEFAULT FALSE,
  owner_name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Proxy Keys (Hashed API keys per registered system)
CREATE TABLE IF NOT EXISTS proxy_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  system_id UUID NOT NULL REFERENCES ai_systems_register(id) ON DELETE CASCADE,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  upstream_provider TEXT NOT NULL DEFAULT 'openai',
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Tamper-Evident Audit Ledger (Append-only + SHA-256 hash chain)
CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  system_id UUID NOT NULL REFERENCES ai_systems_register(id) ON DELETE CASCADE,
  proxy_key_id UUID REFERENCES proxy_keys(id),
  upstream_provider TEXT NOT NULL,
  model_requested TEXT NOT NULL,
  is_streamed BOOLEAN NOT NULL DEFAULT FALSE,
  latency_ms INT NOT NULL DEFAULT 0,
  redacted_prompt JSONB NOT NULL,
  redacted_response TEXT NOT NULL,
  pii_flags TEXT[] NOT NULL DEFAULT '{}',
  review_status TEXT NOT NULL DEFAULT 'auto_approved',
  reviewed_by TEXT,
  review_notes TEXT,
  reviewed_at TIMESTAMPTZ,
  previous_hash TEXT NOT NULL,
  record_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created ON audit_logs (org_id, created_at DESC);

-- 5. Append-Only Tamper Protection Trigger
-- Blocks DELETE and blocks any UPDATE that alters immutable audit fields
CREATE OR REPLACE FUNCTION enforce_audit_log_immutability()
RETURNS TRIGGER AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Audit logs are append-only and cannot be deleted.';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF NEW.org_id IS DISTINCT FROM OLD.org_id
       OR NEW.system_id IS DISTINCT FROM OLD.system_id
       OR NEW.redacted_prompt IS DISTINCT FROM OLD.redacted_prompt
       OR NEW.redacted_response IS DISTINCT FROM OLD.redacted_response
       OR NEW.pii_flags IS DISTINCT FROM OLD.pii_flags
       OR NEW.previous_hash IS DISTINCT FROM OLD.previous_hash
       OR NEW.record_hash IS DISTINCT FROM OLD.record_hash
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'Immutable audit log fields cannot be modified.';
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION enforce_audit_log_immutability();
