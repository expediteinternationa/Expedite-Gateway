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
    'load_balancer_rule',
    'apim_backend',
    'apim_api',
    'apim_operation',
    'apim_product',
    'apim_subscription',
    'apim_policy',
    'edge_endpoint',
    'origin_group',
    'edge_domain',
    'edge_tls',
    'edge_route',
    'edge_rule_set',
    'edge_cache',
    'edge_waf',
    'traffic_profile',
    'traffic_endpoint',
    'network_security_group',
    'nsg_rule',
    'url_rule'
  ));

CREATE UNIQUE INDEX IF NOT EXISTS idx_gateway_configs_load_balancer_rule_port
  ON gateway_configs (
    lower(config->>'loadBalancerName'),
    (config->>'protocol'),
    (config->>'frontendPort')
  )
  WHERE kind = 'load_balancer_rule';
