CREATE TABLE IF NOT EXISTS ip_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  address_cidr TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
  action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
  expires_at TIMESTAMPTZ,
  note TEXT NOT NULL DEFAULT '',
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (address_cidr, direction)
);

CREATE TABLE IF NOT EXISTS domain_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  domain TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
  action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
  note TEXT NOT NULL DEFAULT '',
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (domain, direction)
);

CREATE TABLE IF NOT EXISTS port_policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'both')),
  direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
  action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
  note TEXT NOT NULL DEFAULT '',
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (port, protocol, direction)
);

CREATE INDEX IF NOT EXISTS idx_ip_rules_created_at ON ip_rules (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_domain_rules_created_at ON domain_rules (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_port_policies_created_at ON port_policies (created_at DESC);
