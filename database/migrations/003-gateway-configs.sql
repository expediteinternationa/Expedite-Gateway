CREATE TABLE IF NOT EXISTS gateway_configs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  kind TEXT NOT NULL CHECK (kind IN (
    'backend_pool',
    'backend_setting',
    'health_probe',
    'listener',
    'routing_rule',
    'ssl_setting',
    'waf_policy',
    'load_balancer'
  )),
  name TEXT NOT NULL,
  config JSONB NOT NULL,
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_gateway_configs_kind_name
  ON gateway_configs (kind, lower(name));
CREATE INDEX IF NOT EXISTS idx_gateway_configs_kind_created_at
  ON gateway_configs (kind, created_at DESC);
