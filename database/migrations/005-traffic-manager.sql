ALTER TABLE gateway_configs
  DROP CONSTRAINT IF EXISTS gateway_configs_kind_check;

ALTER TABLE gateway_configs
  ADD CONSTRAINT gateway_configs_kind_check CHECK (kind IN (
    'backend_pool',
    'backend_setting',
    'health_probe',
    'listener',
    'routing_rule',
    'ssl_setting',
    'waf_policy',
    'load_balancer',
    'edge_endpoint',
    'origin_group',
    'edge_domain',
    'edge_tls',
    'edge_route',
    'edge_rule_set',
    'edge_cache',
    'edge_waf',
    'traffic_profile',
    'traffic_endpoint'
  ));
