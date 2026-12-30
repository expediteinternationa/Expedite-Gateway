CREATE TABLE IF NOT EXISTS monitoring_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  source TEXT NOT NULL CHECK (source IN ('nginx', 'haproxy', 'bunkerweb', 'other')),
  component TEXT NOT NULL CHECK (component IN ('application_gateway', 'nsg', 'waf', 'front_door')),
  event_type TEXT NOT NULL CHECK (event_type IN ('request', 'flow', 'waf', 'system')),
  action TEXT NOT NULL CHECK (action IN ('allowed', 'blocked', 'detected', 'routed', 'denied', 'unknown')),
  source_ip INET,
  destination_ip INET,
  source_port INTEGER CHECK (source_port BETWEEN 1 AND 65535),
  destination_port INTEGER CHECK (destination_port BETWEEN 1 AND 65535),
  protocol TEXT CHECK (protocol IN ('tcp', 'udp', 'http', 'https', 'unknown')),
  request_uri TEXT,
  status_code INTEGER CHECK (status_code BETWEEN 100 AND 599),
  message TEXT,
  resource_name TEXT,
  occurred_at TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_monitoring_events_occurred_at
  ON monitoring_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_monitoring_events_component_time
  ON monitoring_events (component, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_monitoring_events_source_time
  ON monitoring_events (source, occurred_at DESC);
