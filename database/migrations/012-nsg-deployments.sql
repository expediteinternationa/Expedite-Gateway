DROP INDEX IF EXISTS idx_gateway_configs_nsg_priority;
DROP INDEX IF EXISTS idx_gateway_configs_url_rule_priority;

CREATE TABLE IF NOT EXISTS nsg_policy_deployments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  network_security_group_id UUID REFERENCES gateway_configs(id) ON DELETE SET NULL,
  network_security_group_name TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('apply', 'rollback', 'deactivate')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'applying', 'applied', 'failed')),
  snapshot JSONB NOT NULL,
  error TEXT,
  rollback_of UUID REFERENCES nsg_policy_deployments(id),
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  applied_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_nsg_policy_deployments_group_created
  ON nsg_policy_deployments (network_security_group_id, created_at DESC);

CREATE TABLE IF NOT EXISTS nsg_policy_states (
  network_security_group_id UUID PRIMARY KEY REFERENCES gateway_configs(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('pending', 'applying', 'applied', 'failed')),
  active_deployment_id UUID REFERENCES nsg_policy_deployments(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
