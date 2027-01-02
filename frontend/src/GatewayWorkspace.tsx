import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Check, Layers3, LockKeyhole, Pencil, Plus, Search, ShieldCheck, ToggleLeft, ToggleRight, Trash2 } from "lucide-react";
import { ApiError, apiRequest, type SessionUser } from "./api";
import { hasModulePermission, permissionForGatewayKind } from "./permissions";

type GatewayKind =
  | "backend_pool"
  | "backend_setting"
  | "health_probe"
  | "listener"
  | "routing_rule"
  | "ssl_setting"
  | "waf_policy"
  | "load_balancer"
  | "load_balancer_rule"
  | "apim_backend"
  | "apim_api"
  | "apim_operation"
  | "apim_product"
  | "apim_subscription"
  | "apim_policy"
  | "edge_endpoint"
  | "origin_group"
  | "edge_domain"
  | "edge_tls"
  | "edge_route"
  | "edge_rule_set"
  | "edge_cache"
  | "edge_waf"
  | "traffic_profile"
  | "traffic_endpoint"
  | "network_security_group"
  | "nsg_rule"
  | "url_rule";
type WafCustomRule = { name: string; address: string; operator: "contains" | "does_not_contain"; action: "allow" | "block" };
type GatewayConfig = Record<string, string | number | boolean | GatewayTarget[] | WafCustomRule[] | string[] | undefined>;
type GatewayTarget = { name?: string; host: string; port: number; protocol: "http" | "https" | "tcp"; weight: number; basePath?: string };
type GatewayRecord = { id: string; kind: GatewayKind; name: string; config: GatewayConfig; created_at: string };
type GatewayUser = SessionUser | null;
type BackendHealthRecord = {
  poolName: string;
  name: string;
  host: string;
  port: number;
  protocol: "http" | "https" | "tcp";
  status: "healthy" | "unhealthy" | "unknown";
  result: string;
  latencyMs?: number;
  lastCheckedAt?: string;
  intervalSeconds?: number;
};
type LoadBalancerRuntimeStatus = {
  id: string;
  status: "active" | "starting" | "error" | "no_targets" | "no_listener";
  httpPort?: number;
  httpStatus?: "starting" | "active" | "error";
  httpsPort?: number;
  httpsStatus?: "starting" | "active" | "error";
};
type LoadBalancerRuleRuntimeStatus = { id: string; status: "active" | "starting" | "error" | "no_targets" };
type NsgRulePreview = {
  name: string;
  networkSecurityGroupName: string;
  resourceScope: string;
  defaultAction: "allow" | "deny";
  direction: "inbound" | "outbound";
  action: "allow" | "deny";
  protocol: "tcp" | "udp" | "any";
  sourceAddressPrefix: string;
  sourcePortRange: string;
  destinationAddressPrefix: string;
  destinationPortRange: string;
  priority: number;
  enabled: boolean;
  description?: string;
};
type NsgDeploymentRecord = {
  id: string;
  action: "apply" | "rollback" | "deactivate";
  status: "pending" | "applying" | "applied" | "failed";
  error?: string | null;
  rollback_of?: string | null;
  created_at: string;
  applied_at?: string | null;
};
type NsgDeploymentState = {
  status: "pending" | "applying" | "applied" | "failed";
  active_deployment_id: string | null;
};
type NsgPolicyPreview = {
  valid: boolean;
  errors: string[];
  confirmationHash: string;
  summary: {
    groupName: string;
    scope: string;
    defaultAction: "allow" | "deny";
    ipRuleCount: number;
    enabledIpRuleCount: number;
    urlRuleCount: number;
    enabledUrlRuleCount: number;
  };
};
type Field = { name: string; label: string; type: "text" | "number" | "select" | "textarea" | "checkbox"; placeholder?: string; min?: number; max?: number; maxLength?: number; defaultValue?: string | number | boolean; options?: { value: string; label: string }[]; referenceKind?: GatewayKind };

const gatewayTabs: { kind: GatewayKind; label: string }[] = [
  { kind: "backend_pool", label: "Backend pools" },
  { kind: "backend_setting", label: "Backend settings" },
  { kind: "health_probe", label: "Health probes" },
  { kind: "ssl_setting", label: "SSL settings" },
  { kind: "listener", label: "Listeners" },
  { kind: "routing_rule", label: "Routing rules" },
  { kind: "waf_policy", label: "WAF" },
];

const loadBalancerTabs: { kind: GatewayKind; label: string }[] = [
  { kind: "load_balancer", label: "Load balancers" },
  { kind: "load_balancer_rule", label: "Load balancing rules" },
];

const apiManagementTabs: { kind: GatewayKind; label: string }[] = [
  { kind: "apim_api", label: "APIs" },
  { kind: "apim_operation", label: "Operations" },
  { kind: "apim_backend", label: "Backends" },
  { kind: "apim_product", label: "Products" },
  { kind: "apim_subscription", label: "Subscriptions" },
  { kind: "apim_policy", label: "Policies" },
];

const edgeTabs: { kind: GatewayKind; label: string }[] = [
  { kind: "edge_endpoint", label: "Endpoints" },
  { kind: "origin_group", label: "Origin groups" },
  { kind: "edge_domain", label: "Custom domains" },
  { kind: "edge_tls", label: "TLS certificates" },
  { kind: "edge_route", label: "Routes" },
  { kind: "edge_rule_set", label: "Rules engine" },
  { kind: "edge_cache", label: "Caching" },
  { kind: "edge_waf", label: "WAF" },
];

const trafficTabs: { kind: GatewayKind; label: string }[] = [
  { kind: "traffic_profile", label: "Profiles" },
  { kind: "traffic_endpoint", label: "Endpoints" },
];

const nsgTabs: { kind: GatewayKind; label: string }[] = [
  { kind: "network_security_group", label: "NSGs" },
  { kind: "nsg_rule", label: "Rules" },
  { kind: "url_rule", label: "URL filtering" },
];

const wafRuleGroups = [
  ["GENERAL", "General attack patterns", true],
  ["SQLI", "SQL injection", true],
  ["XSS", "Cross-site scripting", true],
  ["LFI", "Local file inclusion", true],
  ["RFI", "Remote file inclusion", true],
  ["RCE", "Remote code execution", true],
  ["PHP", "PHP injection", true],
  ["NodeJS", "Node.js attack patterns", true],
  ["PROTOCOL-ATTACK", "HTTP protocol attacks", true],
  ["PROTOCOL-ENFORCEMENT", "HTTP protocol enforcement", true],
  ["METHOD-ENFORCEMENT", "Restrict HTTP methods", true],
  ["SESSION-FIXATION", "Session fixation", true],
  ["MS-ThreatIntel-WebShells", "Microsoft threat-intelligence web shells", false],
] as const;
const managedWafRuleGroups = wafRuleGroups.filter(([, , supported]) => supported).map(([group]) => group);

function isWafCustomRule(value: unknown): value is WafCustomRule {
  if (typeof value !== "object" || value === null) return false;
  const rule = value as Record<string, unknown>;
  return typeof rule.name === "string"
    && typeof rule.address === "string"
    && (rule.operator === "contains" || rule.operator === "does_not_contain")
    && (rule.action === "allow" || rule.action === "block");
}

function isGatewayTarget(value: unknown): value is GatewayTarget {
  if (typeof value !== "object" || value === null) return false;
  const target = value as Record<string, unknown>;
  return typeof target.host === "string"
    && typeof target.port === "number"
    && (target.protocol === "http" || target.protocol === "https" || target.protocol === "tcp")
    && typeof target.weight === "number"
    && (target.basePath === undefined || typeof target.basePath === "string")
    && (target.name === undefined || typeof target.name === "string");
}

function formatBackendTargets(targets: GatewayTarget[]): string {
  return targets.map((target) => {
    const host = target.host.includes(":") ? `[${target.host}]` : target.host;
    const protocol = target.protocol === "http" && !target.basePath ? "" : `${target.protocol}://`;
    const name = target.name ? `${target.name} | ` : "";
    const weight = target.weight > 1 ? ` ${target.weight}` : "";
    return `${name}${protocol}${host}:${target.port}${target.basePath ?? ""}${weight}`;
  }).join("\n");
}

function loadBalancerTargetCount(record: GatewayRecord, records: GatewayRecord[]): number {
  if (Array.isArray(record.config.targets)) return record.config.targets.length;
  const poolName = record.config.backendPoolName;
  const pool = records.find((item) => item.kind === "backend_pool" && item.name === poolName);
  return Array.isArray(pool?.config.targets) ? pool.config.targets.length : 0;
}

const definitions: Record<GatewayKind, { label: string; description: string; endpoint: string; fields: Field[]; roles: SessionUser["role"][] }> = {
  backend_pool: {
    label: "Backend pool",
    description: "Group one or more application servers as routing targets.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [{ name: "targets", label: "Backend targets (one per line)", type: "textarea", placeholder: "Dform Web | http://10.0.0.11:80\nAaheli API | tcp://10.0.0.12:3000\nhttps://10.10.1.21:8443 3" }],
  },
  backend_setting: {
    label: "Backend setting",
    description: "Configure the protocol, port, timeout, and cookie affinity for backend connections.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "protocol", label: "Backend protocol", type: "select", options: [{ value: "http", label: "HTTP" }, { value: "https", label: "HTTPS" }] },
      { name: "port", label: "Backend port", type: "number", min: 1, max: 65535, placeholder: "8080" },
      { name: "connectionTimeoutSeconds", label: "Connection timeout (seconds)", type: "number", min: 1, max: 300, placeholder: "20" },
      { name: "requestTimeoutSeconds", label: "Request timeout (seconds)", type: "number", min: 1, max: 3600, placeholder: "60" },
      { name: "cookieAffinity", label: "Enable cookie-based session affinity", type: "checkbox" },
    ],
  },
  health_probe: {
    label: "Health probe",
    description: "Define how backend health is checked before it receives traffic.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "backendPoolName", label: "Backend pool", type: "select", referenceKind: "backend_pool" },
      { name: "protocol", label: "Probe protocol", type: "select", options: [{ value: "http", label: "HTTP" }, { value: "https", label: "HTTPS" }, { value: "tcp", label: "TCP" }] },
      { name: "path", label: "Probe path", type: "text", placeholder: "/health", defaultValue: "/health" },
      { name: "intervalSeconds", label: "Interval (seconds)", type: "number", min: 5, max: 300, placeholder: "30", defaultValue: 30 },
      { name: "timeoutSeconds", label: "Timeout (seconds)", type: "number", min: 1, max: 120, placeholder: "5", defaultValue: 5 },
      { name: "unhealthyThreshold", label: "Unhealthy threshold", type: "number", min: 1, max: 10, placeholder: "3", defaultValue: 3 },
      { name: "healthyThreshold", label: "Healthy threshold", type: "number", min: 1, max: 10, placeholder: "2", defaultValue: 2 },
      { name: "expectedStatusCode", label: "Expected HTTP status", type: "number", min: 200, max: 599, placeholder: "200", defaultValue: 200 },
    ],
  },
  listener: {
    label: "Listener",
    description: "Set the frontend hostname, port, and HTTP/HTTPS protocol.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "host", label: "Hostname or *", type: "text", placeholder: "app.example.com" },
      { name: "protocol", label: "Protocol", type: "select", options: [{ value: "http", label: "HTTP" }, { value: "https", label: "HTTPS" }] },
      { name: "port", label: "Frontend port", type: "number", min: 1, max: 65535, placeholder: "443" },
      { name: "sslSettingName", label: "SSL setting (required for HTTPS)", type: "select", referenceKind: "ssl_setting" },
    ],
  },
  routing_rule: {
    label: "Routing rule",
    description: "Connect a listener and path pattern to a backend pool and backend setting.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "listenerName", label: "Listener", type: "select", referenceKind: "listener" },
      { name: "pathPrefix", label: "Path prefix", type: "text", placeholder: "/api/*" },
      { name: "backendPoolName", label: "Backend pool", type: "select", referenceKind: "backend_pool" },
      { name: "backendSettingName", label: "Backend setting", type: "select", referenceKind: "backend_setting" },
      { name: "priority", label: "Priority (lower runs first)", type: "number", min: 1, max: 20000, placeholder: "100" },
    ],
  },
  ssl_setting: {
    label: "SSL setting",
    description: "Upload a certificate for the live WAF HTTPS listener or use an external certificate reference.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "certificateSource", label: "Certificate source", type: "select", defaultValue: "uploaded", options: [{ value: "uploaded", label: "Upload certificate files" }, { value: "external", label: "Secret-store reference" }] },
      { name: "hostname", label: "Certificate hostname", type: "text", placeholder: "app.example.com" },
      { name: "certificateSecretRef", label: "External certificate secret reference", type: "text", placeholder: "vault/expedite/app-cert" },
      { name: "tlsMinimumVersion", label: "Minimum TLS version", type: "select", options: [{ value: "1.2", label: "TLS 1.2" }, { value: "1.3", label: "TLS 1.3" }] },
    ],
  },
  waf_policy: {
    label: "WAF policy",
    description: "Save an OWASP Core Rule Set policy in detection or prevention mode.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "security_admin"],
    fields: [
      { name: "mode", label: "Operating mode", type: "select", options: [{ value: "detection", label: "Detection only" }, { value: "prevention", label: "Prevention" }] },
      { name: "ruleset", label: "Rule set", type: "select", options: [{ value: "OWASP CRS 4.x", label: "OWASP CRS 4.x" }, { value: "OWASP CRS 3.3", label: "OWASP CRS 3.3" }] },
      { name: "anomalyThreshold", label: "Anomaly threshold", type: "number", min: 1, max: 20, placeholder: "5" },
      { name: "enabled", label: "Enable this saved policy", type: "checkbox" },
    ],
  },
  load_balancer: {
    label: "Load balancer",
    description: "Choose a load-balancing algorithm and add backend targets directly.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "algorithm", label: "Algorithm", type: "select", options: [{ value: "round_robin", label: "Round robin" }, { value: "least_connections", label: "Least connections" }, { value: "weighted_round_robin", label: "Weighted round robin" }] },
      { name: "targets", label: "Backend targets (one per line)", type: "textarea", placeholder: "https://app-a.example.com/api 2\nhttp://10.0.0.12:8080\nName | tcp://10.0.0.13:9000 3" },
    ],
  },
  load_balancer_rule: {
    label: "Load balancing rule",
    description: "Add a live TCP or UDP listener with an automatically assigned public port.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "loadBalancerName", label: "Load balancer", type: "select", referenceKind: "load_balancer" },
      { name: "protocol", label: "Protocol", type: "select", options: [{ value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }] },
      { name: "frontendPort", label: "Configured frontend port (reference)", type: "number", min: 1, max: 65535, placeholder: "443" },
      { name: "backendPort", label: "Backend port", type: "number", min: 1, max: 65535, placeholder: "8080" },
    ],
  },
  apim_backend: {
    label: "API backend",
    description: "Register an HTTP(S) service target for your API.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "baseUrl", label: "Backend base URL", type: "text", placeholder: "https://services.internal.example/api" },
      { name: "description", label: "Description (optional)", type: "text", placeholder: "Internal orders service" },
    ],
  },
  apim_api: {
    label: "API",
    description: "Publish an API definition with a base path, version, backend, and subscription setting.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "backendName", label: "Backend", type: "select", referenceKind: "apim_backend" },
      { name: "path", label: "API base path", type: "text", placeholder: "/orders" },
      { name: "version", label: "Version", type: "text", placeholder: "v1" },
      { name: "description", label: "Description (optional)", type: "text", placeholder: "Orders API" },
      { name: "subscriptionRequired", label: "Require a product subscription", type: "checkbox", defaultValue: true },
    ],
  },
  apim_operation: {
    label: "API operation",
    description: "Define an HTTP method and route under a saved API.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "apiName", label: "API", type: "select", referenceKind: "apim_api" },
      { name: "method", label: "HTTP method", type: "select", options: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((method) => ({ value: method, label: method })) },
      { name: "path", label: "Operation path", type: "text", placeholder: "/items/{itemId}" },
      { name: "description", label: "Description (optional)", type: "text", placeholder: "Get an item by ID" },
    ],
  },
  apim_product: {
    label: "API product",
    description: "Bundle APIs and set product publication and subscription approval behavior.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "apiNames", label: "APIs (one saved API name per line)", type: "textarea", placeholder: "Orders API\nInventory API" },
      { name: "description", label: "Description (optional)", type: "text", placeholder: "Internal business APIs" },
      { name: "published", label: "Publish this product", type: "checkbox" },
      { name: "approvalRequired", label: "Require approval for subscriptions", type: "checkbox" },
    ],
  },
  apim_subscription: {
    label: "Product subscription",
    description: "Record a consumer's subscription to a saved product.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "productName", label: "Product", type: "select", referenceKind: "apim_product" },
      { name: "ownerEmail", label: "Subscriber email", type: "text", placeholder: "developer@example.com" },
      { name: "state", label: "State", type: "select", options: [{ value: "active", label: "Active" }, { value: "suspended", label: "Suspended" }] },
    ],
  },
  apim_policy: {
    label: "API policy",
    description: "Save request limits, source IP/CIDR restrictions, and JWT validation settings for an API.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "apiName", label: "API", type: "select", referenceKind: "apim_api" },
      { name: "requestsPerMinute", label: "Request limit per minute", type: "number", min: 1, max: 100000, placeholder: "60", defaultValue: 60 },
      { name: "allowedSourceCidrs", label: "Allowed source IP/CIDR (one per line; optional)", type: "textarea", placeholder: "192.0.2.0/24" },
      { name: "validateJwt", label: "Require JWT validation", type: "checkbox" },
      { name: "jwtIssuer", label: "JWT issuer URL (required when enabled)", type: "text", placeholder: "https://identity.example.com/" },
      { name: "jwtAudience", label: "JWT audience (required when enabled)", type: "text", placeholder: "orders-api" },
    ],
  },
  edge_endpoint: {
    label: "Edge endpoint",
    description: "Register a public edge hostname for domain and route configuration.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "hostname", label: "Endpoint hostname", type: "text", placeholder: "edge.expediteintl.in" },
      { name: "enabled", label: "Enable in saved configuration", type: "checkbox" },
    ],
  },
  origin_group: {
    label: "Origin group",
    description: "Group origin servers and define health sampling, priority, and weighted distribution.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "origins", label: "Origins (one URL, weight, priority per line)", type: "textarea", placeholder: "https://10.10.1.20:443 1 1\nhttp://10.10.2.20:8080 2 2" },
      { name: "probePath", label: "Origin health path", type: "text", placeholder: "/health" },
      { name: "probeIntervalSeconds", label: "Probe interval (seconds)", type: "number", min: 5, max: 300, placeholder: "30" },
      { name: "sampleSize", label: "Health sample size", type: "number", min: 1, max: 10, placeholder: "4" },
      { name: "successfulSamples", label: "Successful samples required", type: "number", min: 1, max: 10, placeholder: "3" },
      { name: "latencySensitivityMs", label: "Latency sensitivity (ms)", type: "number", min: 0, max: 1000, placeholder: "50" },
    ],
  },
  edge_domain: {
    label: "Custom domain",
    description: "Associate a company hostname with an edge endpoint and validation method.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "hostname", label: "Custom domain", type: "text", placeholder: "www.expediteintl.in" },
      { name: "endpointName", label: "Edge endpoint", type: "select", referenceKind: "edge_endpoint" },
      { name: "validationMethod", label: "Domain validation", type: "select", options: [{ value: "cname", label: "CNAME record" }, { value: "dns_txt", label: "DNS TXT record" }] },
    ],
  },
  edge_tls: {
    label: "TLS certificate",
    description: "Reference a certificate in your secret store for a validated custom domain.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "domainName", label: "Custom domain", type: "select", referenceKind: "edge_domain" },
      { name: "certificateSecretRef", label: "Certificate secret reference", type: "text", placeholder: "vault/expedite/edge-certificate" },
      { name: "minimumTlsVersion", label: "Minimum TLS version", type: "select", options: [{ value: "1.2", label: "TLS 1.2" }, { value: "1.3", label: "TLS 1.3" }] },
    ],
  },
  edge_route: {
    label: "Edge route",
    description: "Map endpoint hostnames and path patterns to origin groups with forwarding and redirect options.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "endpointName", label: "Edge endpoint", type: "select", referenceKind: "edge_endpoint" },
      { name: "domainName", label: "Custom domain (optional)", type: "select", referenceKind: "edge_domain" },
      { name: "originGroupName", label: "Origin group", type: "select", referenceKind: "origin_group" },
      { name: "pathPatterns", label: "Path patterns (one per line)", type: "textarea", placeholder: "/*\n/api/*" },
      { name: "forwardingProtocol", label: "Origin forwarding protocol", type: "select", options: [{ value: "https_only", label: "HTTPS only" }, { value: "http_only", label: "HTTP only" }, { value: "match_incoming", label: "Match incoming request" }] },
      { name: "httpsRedirect", label: "Redirect HTTP requests to HTTPS", type: "checkbox" },
      { name: "compressionEnabled", label: "Enable response compression", type: "checkbox" },
    ],
  },
  edge_rule_set: {
    label: "Rules engine rule",
    description: "Save a constrained match and action rule for a route.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin", "security_admin"],
    fields: [
      { name: "routeName", label: "Edge route", type: "select", referenceKind: "edge_route" },
      { name: "matchType", label: "Match condition", type: "select", options: [{ value: "url_path", label: "URL path" }, { value: "request_header", label: "Request header" }, { value: "query_string", label: "Query string" }] },
      { name: "operator", label: "Operator", type: "select", options: [{ value: "equals", label: "Equals" }, { value: "contains", label: "Contains" }, { value: "begins_with", label: "Begins with" }] },
      { name: "matchValue", label: "Match value", type: "text", placeholder: "/legacy/*" },
      { name: "action", label: "Action", type: "select", options: [{ value: "redirect", label: "Redirect" }, { value: "rewrite", label: "URL rewrite" }, { value: "add_response_header", label: "Add response header" }, { value: "block", label: "Block request" }] },
      { name: "actionValue", label: "Action value (optional for block)", type: "text", placeholder: "https://new.example.com or X-Header: value" },
    ],
  },
  edge_cache: {
    label: "Cache policy",
    description: "Save a route cache behavior, TTL, query-string selection, and compression preference.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "routeName", label: "Edge route", type: "select", referenceKind: "edge_route" },
      { name: "behavior", label: "Query-string behavior", type: "select", options: [{ value: "disabled", label: "Do not cache" }, { value: "ignore_query_string", label: "Ignore query strings" }, { value: "use_query_string", label: "Include query strings" }] },
      { name: "queryStringParameters", label: "Query parameters to include (comma-separated)", type: "text", placeholder: "lang,version" },
      { name: "defaultTtlSeconds", label: "Default TTL (seconds)", type: "number", min: 0, max: 86400, placeholder: "3600" },
      { name: "compressionEnabled", label: "Enable compression", type: "checkbox" },
    ],
  },
  edge_waf: {
    label: "Edge WAF policy",
    description: "Save an OWASP CRS policy and bot-protection preference for an edge endpoint.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "security_admin"],
    fields: [
      { name: "endpointName", label: "Edge endpoint", type: "select", referenceKind: "edge_endpoint" },
      { name: "mode", label: "Operating mode", type: "select", options: [{ value: "detection", label: "Detection only" }, { value: "prevention", label: "Prevention" }] },
      { name: "ruleset", label: "Rule set", type: "select", options: [{ value: "OWASP CRS 4.x", label: "OWASP CRS 4.x" }, { value: "OWASP CRS 3.3", label: "OWASP CRS 3.3" }] },
      { name: "anomalyThreshold", label: "Anomaly threshold", type: "number", min: 1, max: 20, placeholder: "5" },
      { name: "botProtection", label: "Enable bot-protection policy", type: "checkbox" },
    ],
  },
  traffic_profile: {
    label: "Traffic profile",
    description: "Configure a DNS traffic profile, routing method, DNS TTL, and endpoint health monitoring.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "dnsName", label: "Profile DNS name", type: "text", placeholder: "traffic.expediteintl.in" },
      { name: "routingMethod", label: "Routing method", type: "select", options: [{ value: "priority", label: "Priority" }, { value: "weighted", label: "Weighted" }, { value: "performance", label: "Performance" }, { value: "geographic", label: "Geographic" }, { value: "multivalue", label: "Multi-value" }, { value: "subnet", label: "Subnet" }] },
      { name: "dnsTtlSeconds", label: "DNS TTL (seconds)", type: "number", min: 0, max: 86400, placeholder: "60" },
      { name: "monitorProtocol", label: "Monitor protocol", type: "select", options: [{ value: "https", label: "HTTPS" }, { value: "http", label: "HTTP" }] },
      { name: "monitorPort", label: "Monitor port", type: "number", min: 1, max: 65535, placeholder: "443" },
      { name: "monitorPath", label: "Monitor path", type: "text", placeholder: "/health" },
      { name: "monitorIntervalSeconds", label: "Monitor interval (seconds)", type: "number", min: 10, max: 120, placeholder: "30" },
      { name: "toleratedFailures", label: "Tolerated failures", type: "number", min: 1, max: 10, placeholder: "3" },
    ],
  },
  traffic_endpoint: {
    label: "Traffic endpoint",
    description: "Add an endpoint to a saved profile, including routing priority, weight, health state, and optional geo/subnet selectors.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "profileName", label: "Traffic profile", type: "select", referenceKind: "traffic_profile" },
      { name: "endpointType", label: "Endpoint type", type: "select", options: [{ value: "external_endpoint", label: "External endpoint" }, { value: "nested_endpoint", label: "Nested profile endpoint" }, { value: "azure_endpoint", label: "Azure-hosted DNS target" }] },
      { name: "target", label: "Target hostname or IP", type: "text", placeholder: "app.expediteintl.in" },
      { name: "priority", label: "Priority (1 is highest)", type: "number", min: 1, max: 100, placeholder: "1" },
      { name: "weight", label: "Weight (1–1000)", type: "number", min: 1, max: 1000, placeholder: "100" },
      { name: "geographicLocation", label: "Geographic location (geographic profiles)", type: "text", placeholder: "India" },
      { name: "sourceCidrs", label: "Source CIDRs (subnet profiles; one per line)", type: "textarea", placeholder: "203.0.113.0/24\n2001:db8::/32" },
      { name: "enabled", label: "Enable in saved configuration", type: "checkbox" },
    ],
  },
  network_security_group: {
    label: "Network security group",
    description: "Configure the protected gateway ingress and its default action for unmatched requests.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "resourceScope", label: "Enforcement scope", type: "select", defaultValue: "gateway_ingress", options: [{ value: "gateway_ingress", label: "WAF gateway ingress (HTTP/HTTPS)" }] },
      { name: "targetResource", label: "Target note (optional)", type: "text", placeholder: "e.g. public Expedite Gateway" },
      { name: "defaultAction", label: "Default action for unmatched traffic", type: "select", defaultValue: "deny", options: [{ value: "deny", label: "Deny (recommended)" }, { value: "allow", label: "Allow" }] },
    ],
  },
  nsg_rule: {
    label: "NSG rule",
    description: "Define priority-ordered inbound or outbound IP/CIDR allow/deny rules with source and destination ports.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "networkSecurityGroupName", label: "Network security group", type: "select", referenceKind: "network_security_group" },
      { name: "direction", label: "Direction", type: "select", options: [{ value: "inbound", label: "Inbound" }, { value: "outbound", label: "Outbound" }] },
      { name: "priority", label: "Priority (lower runs first)", type: "number", min: 1, max: Number.MAX_SAFE_INTEGER, placeholder: "100" },
      { name: "protocol", label: "Protocol", type: "select", options: [{ value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }, { value: "any", label: "Any" }] },
      { name: "sourceAddressPrefix", label: "Source IP/CIDR or *", type: "text", placeholder: "203.0.113.0/24 or *" },
      { name: "sourcePortRange", label: "Source port or range", type: "text", placeholder: "* or 1024-65535" },
      { name: "destinationAddressPrefix", label: "Destination IP/CIDR or *", type: "text", placeholder: "10.0.0.0/24 or *" },
      { name: "destinationPortRange", label: "Destination port or range", type: "text", placeholder: "443 or 8000-8100" },
      { name: "action", label: "Action", type: "select", options: [{ value: "allow", label: "Allow" }, { value: "deny", label: "Deny" }] },
      { name: "description", label: "Description (optional)", type: "text", placeholder: "Allow HTTPS from the partner network" },
      { name: "enabled", label: "Enabled", type: "checkbox", defaultValue: true },
    ],
  },
  url_rule: {
    label: "URL rule",
    description: "Allow or block a hostname or exact HTTP(S) URL within a saved network security group.",
    endpoint: "/api/gateway-configs",
    roles: ["super_admin", "network_admin"],
    fields: [
      { name: "networkSecurityGroupName", label: "Network security group", type: "select", referenceKind: "network_security_group" },
      { name: "direction", label: "Direction", type: "select", options: [{ value: "inbound", label: "Inbound" }, { value: "outbound", label: "Outbound" }] },
      { name: "priority", label: "Priority (lower runs first)", type: "number", min: 1, max: Number.MAX_SAFE_INTEGER, placeholder: "100" },
      { name: "matchType", label: "Match type", type: "select", options: [{ value: "hostname", label: "Exact hostname" }, { value: "wildcard", label: "Wildcard subdomain" }, { value: "url", label: "Exact URL" }, { value: "path", label: "Path pattern" }] },
      { name: "matchValue", label: "Hostname, URL, or path pattern", type: "text", maxLength: 2048, placeholder: "example.com, *.example.com, https://example.com/path, or /admin/*" },
      { name: "action", label: "Action", type: "select", options: [{ value: "allow", label: "Allow" }, { value: "block", label: "Block" }] },
      { name: "description", label: "Description (optional)", type: "text", placeholder: "Reason for this URL rule" },
      { name: "enabled", label: "Enabled", type: "checkbox", defaultValue: true },
    ],
  },
};

const roleLabels: Record<SessionUser["role"], string> = {
  super_admin: "Super Administrator",
  network_admin: "Network Administrator",
  security_admin: "Security Administrator",
  application_admin: "Application Administrator",
  monitoring_user: "Monitoring User",
  custom_user: "Custom user",
};

export function GatewayWorkspace({
  scope,
  initialKind,
  user,
  onSignIn,
  onSessionExpired,
  apiError,
}: {
  scope: "application-gateway" | "load-balancer" | "api-management" | "edge-delivery" | "traffic-manager" | "network-security-group";
  initialKind?: GatewayKind;
  user: GatewayUser;
  onSignIn: () => void;
  onSessionExpired: () => void;
  apiError: string;
}) {
  const defaultKind = initialKind ?? (scope === "load-balancer" ? "load_balancer" : scope === "api-management" ? "apim_api" : scope === "edge-delivery" ? "edge_endpoint" : scope === "traffic-manager" ? "traffic_profile" : scope === "network-security-group" ? "network_security_group" : "backend_pool");
  const [selectedKind, setSelectedKind] = useState<GatewayKind>(defaultKind);
  const [records, setRecords] = useState<GatewayRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<GatewayRecord | null>(null);
  const [showBackendHealth, setShowBackendHealth] = useState(false);
  const [selectedNsgName, setSelectedNsgName] = useState("");
  const [selectedRuleIds, setSelectedRuleIds] = useState<string[]>([]);
  const [draggedRuleId, setDraggedRuleId] = useState<string | null>(null);
  const [nsgDeploymentState, setNsgDeploymentState] = useState<NsgDeploymentState | null>(null);
  const [nsgDeployments, setNsgDeployments] = useState<NsgDeploymentRecord[]>([]);
  const [nsgPreview, setNsgPreview] = useState<NsgPolicyPreview | null>(null);
  const [loadingNsgState, setLoadingNsgState] = useState(false);
  const [loadBalancerStatuses, setLoadBalancerStatuses] = useState<LoadBalancerRuntimeStatus[]>([]);
  const [loadBalancerRuleStatuses, setLoadBalancerRuleStatuses] = useState<LoadBalancerRuleRuntimeStatus[]>([]);
  const [loadBalancerStatusError, setLoadBalancerStatusError] = useState("");
  useEffect(() => {
    setSelectedKind(defaultKind);
    setSearch("");
    setError("");
    setModalOpen(false);
    setEditingRecord(null);
    setShowBackendHealth(false);
  }, [defaultKind]);
  const kinds = scope === "load-balancer"
    ? loadBalancerTabs
    : scope === "api-management" ? apiManagementTabs
    : scope === "edge-delivery" ? edgeTabs : scope === "traffic-manager" ? trafficTabs : scope === "network-security-group" ? nsgTabs : gatewayTabs;
  const definition = definitions[selectedKind];
  const sectionTitle = pluralize(definition.label);
  const selectedModule = permissionForGatewayKind(selectedKind);
  const canRead = hasModulePermission(user, selectedModule, "read");
  const canWrite = hasModulePermission(user, selectedModule, "operate");
  const nsgGroups = useMemo(() => records.filter((record) => record.kind === "network_security_group"), [records]);
  const selectedNsgGroup = nsgGroups.find((record) => record.name === selectedNsgName);

  useEffect(() => {
    if (scope !== "network-security-group") return;
    if (!nsgGroups.some((record) => record.name === selectedNsgName)) {
      setSelectedNsgName(nsgGroups[0]?.name ?? "");
    }
  }, [nsgGroups, scope, selectedNsgName]);

  const refreshNsgDeployment = useCallback(async (groupId: string) => {
    setLoadingNsgState(true);
    try {
      const state = await apiRequest<{ state: NsgDeploymentState; deployments: NsgDeploymentRecord[] }>(
        `/api/network-security-groups/${encodeURIComponent(groupId)}/deployments`,
      );
      setNsgDeploymentState(state.state);
      setNsgDeployments(state.deployments);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not load NSG deployment status.");
    } finally {
      setLoadingNsgState(false);
    }
  }, [onSessionExpired]);

  useEffect(() => {
    if (scope !== "load-balancer" || !user) {
      setLoadBalancerStatuses([]);
      setLoadBalancerRuleStatuses([]);
      setLoadBalancerStatusError("");
      return;
    }

    let active = true;
    const refresh = async () => {
      try {
        const status = await apiRequest<{
          loadBalancers: LoadBalancerRuntimeStatus[];
          rules: LoadBalancerRuleRuntimeStatus[];
        }>("/api/load-balancer-status");
        if (active) {
          setLoadBalancerStatuses(status.loadBalancers);
          setLoadBalancerRuleStatuses(status.rules);
          setLoadBalancerStatusError("");
        }
      } catch (cause) {
        if (!active) return;
        if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
        setLoadBalancerStatuses([]);
        setLoadBalancerRuleStatuses([]);
        setLoadBalancerStatusError(cause instanceof Error ? cause.message : "Could not load live load-balancer status.");
      }
    };
    void refresh();
    const timer = window.setInterval(() => void refresh(), 5_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [onSessionExpired, scope, user]);

  useEffect(() => {
    setSelectedRuleIds([]);
    if (scope !== "network-security-group" || !user || !selectedNsgGroup) {
      setNsgDeploymentState(null);
      setNsgDeployments([]);
      return;
    }
    void refreshNsgDeployment(selectedNsgGroup.id);
  }, [refreshNsgDeployment, scope, selectedNsgGroup?.id, user]);

  useEffect(() => {
    if (!user) {
      setRecords([]);
      setError("");
      return;
    }

    let active = true;
    setLoading(true);
    setError("");
    apiRequest<{ configs: GatewayRecord[] }>("/api/gateway-configs")
      .then(({ configs }) => { if (active) setRecords(configs); })
      .catch((cause: unknown) => {
        if (!active) return;
        if (cause instanceof ApiError && cause.status === 401) {
          setError("Your session expired. Sign in again to load gateway configurations.");
          onSessionExpired();
        } else {
          setError(cause instanceof Error ? cause.message : "Could not load gateway configurations.");
        }
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [user, onSessionExpired]);

  const visibleRecords = useMemo(() => {
    const filtered = records
      .filter((record) => record.kind === selectedKind)
      .filter((record) => (selectedKind !== "nsg_rule" && selectedKind !== "url_rule")
        || !selectedNsgName
        || record.config.networkSecurityGroupName === selectedNsgName)
      .filter((record) => `${record.name} ${summarize(record)}`.toLowerCase().includes(search.toLowerCase()));
    return selectedKind === "nsg_rule" || selectedKind === "url_rule"
      ? filtered.sort((left, right) => Number(left.config.priority) - Number(right.config.priority)
        || left.created_at.localeCompare(right.created_at)
        || left.id.localeCompare(right.id))
      : selectedKind === "load_balancer_rule"
        ? filtered.sort((left, right) => Number(left.config.frontendPort) - Number(right.config.frontendPort))
        : filtered;
  }, [records, search, selectedKind, selectedNsgName]);

  const saveConfig = async (form: FormData) => {
    let config: GatewayConfig;
    try {
      config = buildConfig(selectedKind, form);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Check the configuration values.");
      return;
    }

    setSaving(true);
    setError("");
    try {
      let saved: { config: GatewayRecord };
      if (selectedKind === "ssl_setting" && config.certificateSource === "uploaded") {
        const format = String(form.get("certificateUploadFormat") ?? "pem");
        const certificateFile = form.get("certificateFile");
        const privateKeyFile = form.get("privateKeyFile");
        const bundleFile = form.get("bundleFile");
        const hasCertificateFiles = [certificateFile, privateKeyFile, bundleFile]
          .some((value) => value instanceof File && value.size > 0);
        if (hasCertificateFiles) {
          if (format === "pem" && (!(certificateFile instanceof File) || !(privateKeyFile instanceof File)
            || certificateFile.size === 0 || privateKeyFile.size === 0)) {
            throw new Error("Choose both the PEM certificate and matching private key files.");
          }
          if (format === "pfx" && (!(bundleFile instanceof File) || bundleFile.size === 0)) {
            throw new Error("Choose a PFX/PKCS#12 bundle file.");
          }
          const uploadBody = {
            name: String(form.get("name") ?? "").trim(),
            config: { hostname: String(config.hostname), tlsMinimumVersion: String(config.tlsMinimumVersion) },
            format,
            ...(format === "pem" && certificateFile instanceof File && privateKeyFile instanceof File
              ? { certificateBase64: await fileToBase64(certificateFile), privateKeyBase64: await fileToBase64(privateKeyFile) }
              : {}),
            ...(format === "pfx" && bundleFile instanceof File ? { bundleBase64: await fileToBase64(bundleFile) } : {}),
            ...(String(form.get("certificatePassword") ?? "") ? { password: String(form.get("certificatePassword")) } : {}),
          };
          saved = await apiRequest<{ config: GatewayRecord }>(
            editingRecord
              ? `/api/gateway-configs/${encodeURIComponent(editingRecord.id)}/ssl-setting-upload`
              : "/api/gateway-configs/ssl-setting-upload",
            { method: editingRecord ? "PUT" : "POST", body: JSON.stringify(uploadBody) },
          );
        } else if (editingRecord && config.certificateUploadId && config.certificateActive === true) {
          saved = await apiRequest<{ config: GatewayRecord }>(`/api/gateway-configs/${encodeURIComponent(editingRecord.id)}`, {
            method: "PUT",
            body: JSON.stringify({ kind: selectedKind, name: String(form.get("name") ?? "").trim(), config }),
          });
        } else {
          throw new Error("Upload a certificate and private key (or PFX/PKCS#12 bundle) to use HTTPS.");
        }
      } else {
        saved = await apiRequest<{ config: GatewayRecord }>(editingRecord ? `/api/gateway-configs/${encodeURIComponent(editingRecord.id)}` : definition.endpoint, {
          method: editingRecord ? "PUT" : "POST",
          body: JSON.stringify({ kind: selectedKind, name: String(form.get("name") ?? "").trim(), config }),
        });
      }
      setRecords((current) => editingRecord
        ? current.map((record) => record.id === saved.config.id ? saved.config : record)
        : [saved.config, ...current]);
      if ((saved.config.kind === "nsg_rule" || saved.config.kind === "url_rule")
        && typeof saved.config.config.networkSecurityGroupName === "string") {
        const group = nsgGroups.find((record) => record.name === saved.config.config.networkSecurityGroupName);
        if (group) void refreshNsgDeployment(group.id);
      }
      setModalOpen(false);
      setEditingRecord(null);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not save this configuration.");
    } finally {
      setSaving(false);
    }
  };

  const toggleNsgRule = async (record: GatewayRecord) => {
    const config = { ...record.config, enabled: record.config.enabled !== true };
    setError("");
    try {
      const result = await apiRequest<{ config: GatewayRecord }>(`/api/gateway-configs/${encodeURIComponent(record.id)}`, {
        method: "PUT",
        body: JSON.stringify({ name: record.name, config }),
      });
      setRecords((current) => current.map((saved) => saved.id === record.id ? result.config : saved));
      if (selectedNsgGroup) void refreshNsgDeployment(selectedNsgGroup.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not update this rule.");
    }
  };

  const removeConfig = async (record: GatewayRecord) => {
    const warning = record.kind === "network_security_group"
      ? `Delete NSG ${record.name}? Active policies must be deactivated first.`
      : record.kind === "load_balancer"
        ? `Delete load balancer ${record.name}? Its load-balancing rules will also be deleted.`
      : `Delete ${record.name}?`;
    if (!window.confirm(warning)) return;
    setError("");
    try {
      const result = await apiRequest<{ config: GatewayRecord; deletedRelatedIds?: string[] }>(
        `/api/gateway-configs/${encodeURIComponent(record.id)}`,
        { method: "DELETE" },
      );
      const deletedIds = new Set([record.id, ...(result.deletedRelatedIds ?? [])]);
      setRecords((current) => current.filter((saved) => !deletedIds.has(saved.id)));
      if (selectedNsgGroup && (record.kind === "nsg_rule" || record.kind === "url_rule")) {
        void refreshNsgDeployment(selectedNsgGroup.id);
      }
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not delete this configuration.");
    }
  };

  const previewNsgRule = async (form: FormData): Promise<NsgRulePreview> => {
    const config = buildConfig("nsg_rule", form);
    setSaving(true);
    try {
      const result = await apiRequest<{ preview: NsgRulePreview }>("/api/gateway-configs/nsg-rule-preview", {
        method: "POST",
        body: JSON.stringify({
          name: String(form.get("name") ?? "").trim(),
          config,
          ...(editingRecord ? { excludeId: editingRecord.id } : {}),
        }),
      });
      return result.preview;
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      throw cause;
    } finally {
      setSaving(false);
    }
  };

  const previewNsgPolicy = async () => {
    if (!selectedNsgGroup) {
      setError("Create or select a network security group first.");
      return;
    }
    setSaving(true);
    setError("");
    try {
      const result = await apiRequest<NsgPolicyPreview>(
        `/api/network-security-groups/${encodeURIComponent(selectedNsgGroup.id)}/preview`,
        { method: "POST", body: JSON.stringify({}) },
      );
      setNsgPreview(result);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not validate the NSG policy.");
    } finally {
      setSaving(false);
    }
  };

  const applyNsgPolicy = async () => {
    if (!selectedNsgGroup || !nsgPreview?.valid) return;
    setSaving(true);
    setError("");
    try {
      await apiRequest<{ deployment: NsgDeploymentRecord }>(
        `/api/network-security-groups/${encodeURIComponent(selectedNsgGroup.id)}/apply`,
        { method: "POST", body: JSON.stringify({ confirmationHash: nsgPreview.confirmationHash }) },
      );
      setNsgPreview(null);
      await refreshNsgDeployment(selectedNsgGroup.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not apply the NSG policy.");
      await refreshNsgDeployment(selectedNsgGroup.id);
    } finally {
      setSaving(false);
    }
  };

  const duplicateRule = async (record: GatewayRecord) => {
    const names = new Set(records.filter((item) => item.kind === record.kind).map((item) => item.name.toLowerCase()));
    let copyName = `${record.name} copy`;
    for (let suffix = 2; names.has(copyName.toLowerCase()); suffix += 1) copyName = `${record.name} copy ${suffix}`;
    setError("");
    try {
      const result = await apiRequest<{ config: GatewayRecord }>("/api/gateway-configs", {
        method: "POST",
        body: JSON.stringify({ kind: record.kind, name: copyName, config: record.config }),
      });
      setRecords((current) => [result.config, ...current]);
      if (selectedNsgGroup) void refreshNsgDeployment(selectedNsgGroup.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not duplicate this rule.");
    }
  };

  const bulkDeleteRules = async () => {
    if (!selectedRuleIds.length) return;
    if (!window.confirm(`Permanently delete ${selectedRuleIds.length} selected rule(s)? The active policy will remain unchanged until you apply the pending changes.`)) return;
    setError("");
    try {
      await apiRequest<{ deletedCount: number }>("/api/network-security-groups/rules/bulk-delete", {
        method: "POST",
        body: JSON.stringify({ ruleIds: selectedRuleIds }),
      });
      const deleted = new Set(selectedRuleIds);
      setRecords((current) => current.filter((record) => !deleted.has(record.id)));
      setSelectedRuleIds([]);
      if (selectedNsgGroup) void refreshNsgDeployment(selectedNsgGroup.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not delete the selected rules.");
    }
  };

  const reorderRules = async (target: GatewayRecord) => {
    if (!selectedNsgGroup || !draggedRuleId || draggedRuleId === target.id
      || search.trim()
      || (selectedKind !== "nsg_rule" && selectedKind !== "url_rule")) return;
    const ordered = [...visibleRecords];
    const from = ordered.findIndex((record) => record.id === draggedRuleId);
    const to = ordered.findIndex((record) => record.id === target.id);
    if (from < 0 || to < 0) return;
    const [dragged] = ordered.splice(from, 1);
    ordered.splice(to, 0, dragged);
    setDraggedRuleId(null);
    setError("");
    try {
      const result = await apiRequest<{ configs: GatewayRecord[] }>(
        `/api/network-security-groups/${encodeURIComponent(selectedNsgGroup.id)}/reorder`,
        { method: "POST", body: JSON.stringify({ kind: selectedKind, ruleIds: ordered.map((record) => record.id) }) },
      );
      const updated = new Map(result.configs.map((record) => [record.id, record]));
      setRecords((current) => current.map((record) => updated.get(record.id) ?? record));
      if (selectedNsgGroup) void refreshNsgDeployment(selectedNsgGroup.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not reorder NSG rules.");
    }
  };

  const rollbackNsgPolicy = async () => {
    if (!selectedNsgGroup) return;
    const previous = nsgDeployments.find((deployment) =>
      deployment.status === "applied"
      && deployment.action !== "deactivate"
      && deployment.id !== nsgDeploymentState?.active_deployment_id);
    if (!previous) return;
    if (!window.confirm(`Restore the previously applied policy from ${new Date(previous.applied_at ?? previous.created_at).toLocaleString()}?`)) return;
    setSaving(true);
    setError("");
    try {
      await apiRequest<{ deployment: NsgDeploymentRecord }>(
        `/api/network-security-groups/${encodeURIComponent(selectedNsgGroup.id)}/rollback`,
        { method: "POST", body: JSON.stringify({ deploymentId: previous.id }) },
      );
      await refreshNsgDeployment(selectedNsgGroup.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not roll back the NSG policy.");
    } finally {
      setSaving(false);
    }
  };

  const deactivateNsgPolicy = async () => {
    if (!selectedNsgGroup || !nsgDeploymentState?.active_deployment_id) return;
    if (!window.confirm(`Deactivate ${selectedNsgGroup.name}? This removes its gateway-ingress rules; unmatched requests will be allowed by the gateway.`)) return;
    setSaving(true);
    setError("");
    try {
      await apiRequest<{ deployment: NsgDeploymentRecord }>(
        `/api/network-security-groups/${encodeURIComponent(selectedNsgGroup.id)}/deactivate`,
        { method: "POST", body: JSON.stringify({ confirm: true }) },
      );
      await refreshNsgDeployment(selectedNsgGroup.id);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not deactivate the NSG policy.");
    } finally {
      setSaving(false);
    }
  };

  const nsgRules = records.filter((record) =>
    record.kind === "nsg_rule" && (!selectedNsgName || record.config.networkSecurityGroupName === selectedNsgName));
  const isLoadBalancerList = scope === "load-balancer" && selectedKind === "load_balancer";
  const loadBalancerStatusById = new Map(loadBalancerStatuses.map((status) => [status.id, status]));

  return (
    <>
      <section className="gateway-workspace">
        <div className="gateway-disclaimer"><AlertTriangle size={17} /><div><strong>{scope === "application-gateway" ? "Local WAF runtime is protecting the test origin." : scope === "api-management" ? "In-house API Management · saved configuration only." : scope === "network-security-group" ? "NSG rules are deployed to the WAF gateway only after preview and confirmation." : scope === "load-balancer" ? "Live load-balancer listeners run on automatically assigned ports." : "Configuration records are not deployed."}</strong><span>{scope === "application-gateway" ? "HTTP traffic on port 80 redirects to HTTPS on port 443, then passes through OWASP ModSecurity CRS in prevention mode to the Expedite Gateway UI at frontend:8080. The image's generated certificate is self-signed for testing; install a trusted certificate for production. Listener, pool, and WAF records do not change request routing. Configured health probes perform read-only backend checks." : scope === "network-security-group" ? "This engine filters inbound HTTP/HTTPS requests that pass through the Compose WAF gateway. It is not a host firewall: outbound rules, UDP, arbitrary destination IPs, and non-gateway ports are rejected during validation. No UI action executes shell commands." : scope === "api-management" ? "APIs, backends, products, subscriptions, and request policies are stored and audited here. No proxy is running: API requests are not routed, subscription records do not issue credentials, and limits, IP restrictions, or JWT settings are not enforced." : scope === "load-balancer" ? "HTTP/HTTPS and TCP/UDP traffic is distributed by the live runtime. Endpoints use ports 20000–20199; allow that range in the server and cloud firewalls. These ports bypass the WAF and NSG HTTP filtering. HTTPS uses a self-signed test certificate." : "Changes are saved and audited, but no listener, route, load balancer, SSL certificate, health check, or WAF policy is applied to live traffic."}</span></div></div>
        {scope === "application-gateway" && <div className="gateway-workflow">
          <strong>Recommended setup order</strong>
          <span>Backend pools → Backend settings → Health probes (optional) → SSL settings (HTTPS only) → Listeners → Routing rules. WAF policies are saved separately; backend health checks are read-only and do not route traffic.</span>
        </div>}
        <div className="gateway-layout">
          <nav className="gateway-tabs" aria-label={scope === "load-balancer" ? "Load Balancer configuration tabs" : scope === "api-management" ? "API Management configuration tabs" : scope === "edge-delivery" ? "Edge Delivery configuration tabs" : scope === "traffic-manager" ? "Traffic Manager configuration tabs" : scope === "network-security-group" ? "Network Security Group configuration tabs" : "Application Gateway configuration tabs"}>
            {kinds.map(({ kind, label }) => (
              <button key={kind} className={`gateway-tab ${!showBackendHealth && selectedKind === kind ? "active" : ""}`} onClick={() => { setShowBackendHealth(false); setSelectedKind(kind); setSearch(""); setError(""); setSelectedRuleIds([]); }} aria-current={!showBackendHealth && selectedKind === kind ? "page" : undefined}>
                {label}
              </button>
            ))}
            {scope === "application-gateway" && <button className={`gateway-tab ${showBackendHealth ? "active" : ""}`} onClick={() => { setShowBackendHealth(true); setSearch(""); setError(""); }} aria-current={showBackendHealth ? "page" : undefined}>Backend health</button>}
          </nav>
          {showBackendHealth && scope === "application-gateway" ? (
            hasModulePermission(user, "application_gateway", "read")
              ? <BackendHealthWorkspace user={user} onSignIn={onSignIn} onSessionExpired={onSessionExpired} />
              : <div className="panel gateway-panel policy-empty"><LockKeyhole size={22} /><strong>Read access is not assigned</strong><span>Ask a Super Administrator to grant Application Gateway access.</span></div>
          ) : <div className="panel gateway-panel">
            {scope === "network-security-group" && selectedKind === "nsg_rule" && user && <div className="nsg-rule-summary">
              <NsgRuleMetric label="Allow rules" count={nsgRules.filter((record) => record.config.action === "allow").length} />
              <NsgRuleMetric label="Deny rules" count={nsgRules.filter((record) => record.config.action === "deny").length} />
              <NsgRuleMetric label="Enabled" count={nsgRules.filter((record) => record.config.enabled === true).length} />
              <span className="nsg-preview-badge">Gateway ingress · HTTP/S</span>
            </div>}
            {scope === "network-security-group" && (selectedKind === "nsg_rule" || selectedKind === "url_rule") && user && <div className="nsg-deployment-toolbar">
              <label className="form-label">Network security group
                <select value={selectedNsgName} onChange={(event) => { setSelectedNsgName(event.target.value); setSelectedRuleIds([]); }}>
                  <option value="">Select an NSG</option>
                  {nsgGroups.map((group) => <option key={group.id} value={group.name}>{group.name}</option>)}
                </select>
              </label>
              <span className={`nsg-deployment-status ${nsgDeploymentState?.status ?? "pending"}`}>
                {loadingNsgState ? "Loading status…" : (nsgDeploymentState?.status ?? "pending").toUpperCase()}
              </span>
              <button className="button button-secondary" disabled={!selectedNsgGroup || saving || loadingNsgState} onClick={() => void previewNsgPolicy()}>
                {saving ? "Working…" : "Preview & apply"}
              </button>
              <button className="button button-secondary" disabled={!nsgDeployments.some((deployment) => deployment.status === "applied" && deployment.action !== "deactivate" && deployment.id !== nsgDeploymentState?.active_deployment_id) || saving} onClick={() => void rollbackNsgPolicy()}>
                Roll back
              </button>
              {nsgDeploymentState?.active_deployment_id && hasModulePermission(user, "network_security", "admin") && <button className="button button-secondary" disabled={saving} onClick={() => void deactivateNsgPolicy()}>Deactivate</button>}
            </div>}
            <div className="gateway-toolbar">
              <div className="gateway-title"><div className="gateway-heading-icon"><Layers3 size={17} /></div><div><h2>{scope === "load-balancer" ? "Load balancers" : scope === "api-management" ? `API Management · ${sectionTitle}` : scope === "edge-delivery" ? `Edge Delivery · ${sectionTitle}` : scope === "traffic-manager" ? `Traffic Manager · ${sectionTitle}` : scope === "network-security-group" ? `Network Security Groups · ${sectionTitle}` : sectionTitle}</h2><p>{definition.description}</p></div></div>
              <div className="gateway-actions">
                <label className="search-field gateway-search"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search..." aria-label="Search configurations" /></label>
                {canWrite && <button className="button button-primary" onClick={() => { setEditingRecord(null); setModalOpen(true); }}><Plus size={15} /> {selectedKind === "nsg_rule" ? "Create security rule" : selectedKind === "url_rule" ? "Add URL rule" : selectedKind === "load_balancer_rule" ? "Add load balancing rule" : `Add ${definition.label.toLowerCase()}`}</button>}
                {!user && <button className="button button-primary" onClick={onSignIn}>Sign in to manage</button>}
              </div>
            </div>
            {error && <div role="alert" className="policy-error">{error}</div>}
            {scope === "network-security-group" && (selectedKind === "nsg_rule" || selectedKind === "url_rule") && hasModulePermission(user, "network_security", "admin") && selectedRuleIds.length > 0 && <div className="nsg-bulk-actions">
              <span>{selectedRuleIds.length} selected</span>
              <button className="button button-secondary" onClick={() => void bulkDeleteRules()}>Delete selected rules</button>
            </div>}
            {!user ? (
              <div className="policy-empty"><Layers3 size={22} /><strong>Sign in to view saved configurations</strong><span>{apiError || "Configuration records are available to authorized administrators."}</span><button className="button button-secondary" onClick={onSignIn}>Sign in</button></div>
            ) : loading ? (
              <div className="policy-empty"><span>Loading saved configurations…</span></div>
            ) : !canRead ? (
              <div className="policy-empty"><LockKeyhole size={22} /><strong>Read access is not assigned</strong><span>Ask a Super Administrator to grant access to this module.</span></div>
            ) : (
              <div className="table-scroll">
                <table className="gateway-table">
                  <thead><tr>
                    {isLoadBalancerList ? <>
                      <th>LOAD BALANCER</th><th>ALGORITHM</th><th>BACKEND TARGETS</th><th>STATUS</th>
                    </> : <>
                      <th>{scope === "network-security-group" && hasModulePermission(user, "network_security", "admin") && (selectedKind === "nsg_rule" || selectedKind === "url_rule")
                        ? <input type="checkbox" aria-label="Select all visible rules" checked={visibleRecords.length > 0 && visibleRecords.every((record) => selectedRuleIds.includes(record.id))} onChange={(event) => setSelectedRuleIds(event.target.checked ? visibleRecords.map((record) => record.id) : [])} />
                        : null}</th>
                      <th>NAME</th><th>CONFIGURATION</th><th>CREATED</th><th>STATUS</th>
                    </>}
                    <th />
                  </tr></thead>
                  <tbody>
                    {visibleRecords.map((record) => {
                      const runtimeStatus = loadBalancerStatusById.get(record.id);
                      const statusLabel = runtimeStatus?.status === "active" ? "Active"
                        : runtimeStatus?.status === "error" ? "Listener error"
                        : runtimeStatus?.status === "no_targets" ? "No backends"
                        : runtimeStatus?.status === "no_listener" ? "No listener"
                        : loadBalancerStatusError ? "Unavailable" : "Starting";
                      const ruleRuntimeStatus = loadBalancerRuleStatuses.find((status) => status.id === record.id);
                      const ruleStatusLabel = ruleRuntimeStatus?.status === "active" ? "Active"
                        : ruleRuntimeStatus?.status === "error" ? "Listener error"
                        : ruleRuntimeStatus?.status === "no_targets" ? "No backends"
                        : loadBalancerStatusError ? "Unavailable" : "Starting";
                      const targetCount = loadBalancerTargetCount(record, records);
                      const endpointHost = typeof window === "undefined" ? "localhost" : window.location.hostname;
                      return (
                      <tr key={record.id}
                        draggable={scope === "network-security-group" && canWrite && !search.trim() && (record.kind === "nsg_rule" || record.kind === "url_rule")}
                        onDragStart={() => setDraggedRuleId(record.id)}
                        onDragOver={(event) => { if (draggedRuleId) event.preventDefault(); }}
                        onDrop={(event) => { event.preventDefault(); void reorderRules(record); }}>
                        {isLoadBalancerList ? <>
                          <td><strong className="policy-value">{record.name}</strong></td>
                          <td className="policy-muted">{String(record.config.algorithm).replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase())}</td>
                          <td className="policy-muted">{targetCount}</td>
                          <td>
                            <span className={`stored-badge lb-status-${runtimeStatus?.status ?? "starting"}`}><i />{statusLabel}</span>
                            {runtimeStatus && <div className="load-balancer-endpoints">
                              {runtimeStatus.httpStatus === "active" && runtimeStatus.httpPort && <a href={`http://${endpointHost}:${runtimeStatus.httpPort}/`} target="_blank" rel="noreferrer">HTTP :{runtimeStatus.httpPort}</a>}
                              {runtimeStatus.httpsStatus === "active" && runtimeStatus.httpsPort && <a href={`https://${endpointHost}:${runtimeStatus.httpsPort}/`} target="_blank" rel="noreferrer">HTTPS :{runtimeStatus.httpsPort}</a>}
                            </div>}
                          </td>
                        </> : <>
                          <td>{user && hasModulePermission(user, "network_security", "admin") && (record.kind === "nsg_rule" || record.kind === "url_rule")
                            ? <input type="checkbox" aria-label={`Select ${record.name}`} checked={selectedRuleIds.includes(record.id)} onChange={(event) => setSelectedRuleIds((current) => event.target.checked ? [...current, record.id] : current.filter((id) => id !== record.id))} />
                            : null}</td>
                          <td><strong className="policy-value">{record.name}</strong></td>
                          <td className="policy-muted">{summarize(record)}</td>
                          <td className="policy-muted">{new Date(record.created_at).toLocaleDateString()}</td>
                          <td>{record.kind === "load_balancer_rule"
                            ? <><span className={`stored-badge lb-status-${ruleRuntimeStatus?.status ?? "starting"}`}><i />{ruleStatusLabel}</span>
                              {typeof record.config.runtimePort === "number" && <div className="load-balancer-endpoints">
                                <span>{String(record.config.protocol).toUpperCase()}://{endpointHost}:{record.config.runtimePort}</span>
                              </div>}</>
                            : record.kind === "url_rule" || record.kind === "nsg_rule"
                            ? <span className={`stored-badge ${record.config.enabled === true ? "rule-enabled" : ""}`}><i />{record.config.enabled === true ? "Enabled" : "Disabled"}</span>
                            : <span className="stored-badge"><i />Stored only</span>}</td>
                        </>}
                        <td>{user && hasModulePermission(user, permissionForGatewayKind(record.kind), "operate") && <div className="gateway-row-actions">
                          <button className="plain-icon-button gateway-edit-action" aria-label={`Edit ${record.name}`} title="Edit configuration" onClick={() => { setEditingRecord(record); setError(""); setModalOpen(true); }}><Pencil size={14} /><span>Edit</span></button>
                          {(record.kind === "nsg_rule" || record.kind === "url_rule") && canWrite && <button className="plain-icon-button" aria-label={`Duplicate ${record.name}`} title="Duplicate rule" onClick={() => void duplicateRule(record)}><Plus size={14} /></button>}
                          {(record.kind === "nsg_rule" || record.kind === "url_rule") && <>
                            <button className="plain-icon-button" aria-label={`${record.config.enabled === true ? "Disable" : "Enable"} ${record.name}`} title={record.config.enabled === true ? "Disable rule" : "Enable rule"} onClick={() => void toggleNsgRule(record)}>{record.config.enabled === true ? <ToggleRight size={17} /> : <ToggleLeft size={17} />}</button>
                          </>}
                          {hasModulePermission(user, permissionForGatewayKind(record.kind), "admin") && <button className="plain-icon-button delete-rule" aria-label={`Delete ${record.name}`} onClick={() => void removeConfig(record)}><Trash2 size={15} /></button>}
                        </div>}</td>
                      </tr>
                    );})}
                    {visibleRecords.length === 0 && <tr><td className="policy-no-rules" colSpan={isLoadBalancerList ? 5 : 6}>{search ? "No configurations match that search." : `No saved ${sectionTitle.toLowerCase()} yet.`}</td></tr>}
                  </tbody>
                </table>
              </div>
            )}
            {isLoadBalancerList && loadBalancerStatusError && <div role="status" className="policy-guidance">Live runtime status is unavailable: {loadBalancerStatusError}</div>}
            {user && <div className="policy-footer"><span><ShieldCheck size={14} /> Signed in as {user.email} · {roleLabels[user.role]}</span><span>{visibleRecords.length} {definition.label.toLowerCase()}{visibleRecords.length === 1 ? "" : "s"}</span></div>}
            {scope === "network-security-group" && selectedKind === "nsg_rule" && user && <div className="nsg-deployment-history">
              <strong>Recent policy deployments</strong>
              {!nsgDeployments.length && <span>No deployment history yet.</span>}
              {nsgDeployments.slice(0, 5).map((deployment) => <div key={deployment.id}>
                <span>{deployment.action} · {deployment.status.toUpperCase()} · {new Date(deployment.created_at).toLocaleString()}</span>
                {deployment.error && <small>{deployment.error}</small>}
              </div>)}
            </div>}
            {user && canRead && !canWrite && <div className="policy-guidance"><LockKeyhole size={14} /> Read-only access: changes are not allowed.</div>}
          </div>}
        </div>
        {scope === "application-gateway" && !showBackendHealth && selectedKind === "waf_policy" && <WafRuleCoverage />}
        <div className="policy-guidance"><Check size={14} /><span>{scope === "api-management" ? "API definitions and policies can be edited and audited. This in-house control plane does not connect to Azure API Management or enforce requests." : scope === "load-balancer" ? "Active means the listener is bound and ready; it does not guarantee every backend is healthy. HTTP/HTTPS links use the current host and assigned port; HTTPS uses a self-signed test certificate. Load-balancer ports bypass the WAF and NSG HTTP filtering." : scope === "edge-delivery" ? "Edge Delivery is a self-hosted configuration workspace inspired by Azure Front Door concepts. These saved policies do not provide a CDN or affect live traffic." : scope === "traffic-manager" ? "Traffic Manager records define DNS-routing intent only; no DNS records are published and no health checks or traffic steering run." : scope === "network-security-group" ? "Applied policies filter inbound web requests routed through the WAF gateway. Outbound traffic and host-level firewall rules are not supported by this engine." : scope === "application-gateway" ? "Backend health shows real HTTP, HTTPS, or TCP probes for configured backend pool targets; it does not enable or remove targets from live traffic routing." : "Load Balancers has its own separate navigation page and configuration records."}</span></div>
      </section>
      {modalOpen && <GatewayConfigModal
        kind={selectedKind}
        records={records}
        saving={saving}
        error={error}
        onClose={() => setModalOpen(false)}
        onSubmit={saveConfig}
        onPreview={selectedKind === "nsg_rule" ? previewNsgRule : undefined}
        initialRecord={editingRecord ?? undefined}
      />}
      {nsgPreview && <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !saving) setNsgPreview(null); }}>
        <section className="modal-card nsg-policy-confirmation" role="dialog" aria-modal="true" aria-labelledby="nsg-policy-confirmation-title">
          <div className="modal-heading"><div><div className="modal-icon"><ShieldCheck size={17} /></div><h2 id="nsg-policy-confirmation-title">Review network policy</h2><p>{nsgPreview.summary.groupName} · {nsgPreview.summary.scope}</p></div><button className="plain-icon-button" aria-label="Close preview" disabled={saving} onClick={() => setNsgPreview(null)}>×</button></div>
          <div className="nsg-policy-preview">
            <strong>Policy preview</strong>
            <span>Unmatched requests: <b>{nsgPreview.summary.defaultAction.toUpperCase()}</b></span>
            <span>IP rules: {nsgPreview.summary.enabledIpRuleCount} enabled / {nsgPreview.summary.ipRuleCount} total</span>
            <span>URL rules: {nsgPreview.summary.enabledUrlRuleCount} enabled / {nsgPreview.summary.urlRuleCount} total</span>
            {!nsgPreview.valid && <div role="alert" className="policy-error">
              <strong>Cannot deploy this policy:</strong>
              <ul>{nsgPreview.errors.map((message, index) => <li key={`${index}-${message}`}>{message}</li>)}</ul>
            </div>}
            {nsgPreview.valid && <p>Applying replaces the currently active gateway policy. The last known-good policy remains active if deployment fails.</p>}
          </div>
          <div className="gateway-form-actions">
            <button type="button" className="button button-secondary" disabled={saving} onClick={() => setNsgPreview(null)}>Cancel</button>
            <button type="button" className="button button-primary" disabled={!nsgPreview.valid || saving} onClick={() => void applyNsgPolicy()}>{saving ? "Applying…" : "Confirm and apply to gateway"}</button>
          </div>
        </section>
      </div>}
    </>
  );
}

function parseBackendTargets(input: string): GatewayTarget[] {
  const targets = input.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).map((line): GatewayTarget => {
    const separator = line.indexOf("|");
    const name = separator >= 0 ? line.slice(0, separator).trim() : undefined;
    const targetText = separator >= 0 ? line.slice(separator + 1).trim() : line;
    if (separator >= 0 && !name) throw new Error(`Enter a backend name before |: ${line}`);
    const [address, weightText, ...extras] = targetText.split(/\s+/);
    const weight = weightText ? Number(weightText) : 1;
    if (extras.length || !Number.isInteger(weight) || weight < 1 || weight > 100) {
      throw new Error(`Use a backend address and optional weight from 1 to 100: ${line}`);
    }
    let url: URL;
    try {
      url = new URL(address.includes("://") ? address : `http://${address}`);
    } catch {
      throw new Error(`Invalid backend target: ${line}`);
    }
    if (!["http:", "https:", "tcp:"].includes(url.protocol) || url.username || url.password || url.search || url.hash
      || (url.protocol === "tcp:" && url.pathname !== "/")) {
      throw new Error(`Use a host/IP with optional HTTP(S) URL path, or a TCP target without a path: ${line}`);
    }
    const protocol: GatewayTarget["protocol"] = url.protocol === "https:" ? "https" : url.protocol === "tcp:" ? "tcp" : "http";
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (protocol === "tcp" && !url.port) throw new Error(`TCP backend targets require an explicit port: ${line}`);
    const port = url.port ? Number(url.port) : protocol === "https" ? 443 : 80;
    const basePath = url.pathname === "/" ? undefined : url.pathname;
    return { ...(name ? { name } : {}), host, port, protocol, weight, ...(basePath ? { basePath } : {}) };
  });
  if (targets.length === 0) throw new Error("Enter at least one backend target.");
  if (targets.length > 32) throw new Error("Enter no more than 32 backend targets.");
  return targets;
}

function buildConfig(kind: GatewayKind, form: FormData): GatewayConfig {
  const value = (name: string) => String(form.get(name) ?? "");
  const number = (name: string) => Number(value(name));
  const checkbox = (name: string) => value(name) === "true";
  switch (kind) {
    case "backend_pool":
      return { targets: parseBackendTargets(value("targets")) };
    case "backend_setting":
      return { protocol: value("protocol"), port: number("port"), connectionTimeoutSeconds: number("connectionTimeoutSeconds"), requestTimeoutSeconds: number("requestTimeoutSeconds"), cookieAffinity: checkbox("cookieAffinity") };
    case "health_probe":
      return { backendPoolName: value("backendPoolName"), protocol: value("protocol"), path: value("path"), intervalSeconds: number("intervalSeconds"), timeoutSeconds: number("timeoutSeconds"), unhealthyThreshold: number("unhealthyThreshold"), healthyThreshold: number("healthyThreshold"), expectedStatusCode: number("expectedStatusCode") };
    case "listener":
      return { host: value("host"), protocol: value("protocol"), port: number("port"), ...(value("sslSettingName") ? { sslSettingName: value("sslSettingName") } : {}) };
    case "routing_rule":
      return { listenerName: value("listenerName"), pathPrefix: value("pathPrefix"), backendPoolName: value("backendPoolName"), backendSettingName: value("backendSettingName"), priority: number("priority") };
    case "ssl_setting": {
      const certificateSource = value("certificateSource") === "uploaded" ? "uploaded" : "external";
      return {
        hostname: value("hostname"),
        certificateSource,
        ...(certificateSource === "external"
          ? { certificateSecretRef: value("certificateSecretRef") }
          : {
              ...(value("certificateUploadId") ? { certificateUploadId: value("certificateUploadId") } : {}),
              ...(checkbox("certificateActive") ? { certificateActive: true } : {}),
            }),
        tlsMinimumVersion: value("tlsMinimumVersion"),
      };
    }
    case "waf_policy":
      {
        let customRules: unknown;
        try {
          customRules = JSON.parse(value("customRules") || "[]");
        } catch {
          throw new Error("Custom WAF rules could not be read. Remove and add the custom rules again.");
        }
        if (!Array.isArray(customRules) || !customRules.every(isWafCustomRule)) {
          throw new Error("Complete each custom IP rule before saving.");
        }
        return {
          mode: value("mode"),
          ruleset: value("ruleset"),
          anomalyThreshold: number("anomalyThreshold"),
          enabled: checkbox("enabled"),
          managedRuleGroups: form.getAll("managedRuleGroups").map(String),
          customRules,
        };
      }
    case "load_balancer":
      return { algorithm: value("algorithm"), targets: parseBackendTargets(value("targets")) };
    case "load_balancer_rule":
      return {
        loadBalancerName: value("loadBalancerName"),
        protocol: value("protocol"),
        frontendPort: number("frontendPort"),
        backendPort: number("backendPort"),
      };
    case "apim_backend":
      return { baseUrl: value("baseUrl").trim(), description: value("description").trim() || undefined };
    case "apim_api":
      return {
        backendName: value("backendName"),
        path: value("path").trim(),
        version: value("version").trim(),
        description: value("description").trim() || undefined,
        subscriptionRequired: checkbox("subscriptionRequired"),
      };
    case "apim_operation":
      return {
        apiName: value("apiName"),
        method: value("method"),
        path: value("path").trim(),
        description: value("description").trim() || undefined,
      };
    case "apim_product":
      return {
        apiNames: value("apiNames").split(/\r?\n/).map((name) => name.trim()).filter(Boolean),
        description: value("description").trim() || undefined,
        published: checkbox("published"),
        approvalRequired: checkbox("approvalRequired"),
      };
    case "apim_subscription":
      return { productName: value("productName"), ownerEmail: value("ownerEmail").trim(), state: value("state") };
    case "apim_policy":
      return {
        apiName: value("apiName"),
        requestsPerMinute: number("requestsPerMinute"),
        allowedSourceCidrs: value("allowedSourceCidrs").split(/\r?\n/).map((address) => address.trim()).filter(Boolean),
        validateJwt: checkbox("validateJwt"),
        jwtIssuer: value("jwtIssuer").trim() || undefined,
        jwtAudience: value("jwtAudience").trim() || undefined,
      };
    case "edge_endpoint":
      return { hostname: value("hostname"), enabled: checkbox("enabled") };
    case "origin_group": {
      const origins = value("origins").split(/\r?\n/).map((line) => line.trim()).filter(Boolean).map((line): GatewayTarget & { priority: number } => {
        const [address, weightText, priorityText, ...extras] = line.split(/\s+/);
        const weight = weightText ? Number(weightText) : 1;
        const priority = priorityText ? Number(priorityText) : 1;
        let url: URL;
        try {
          url = new URL(address);
        } catch {
          throw new Error(`Use an origin URL and optional weight and priority: ${line}`);
        }
        if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.pathname !== "/" || url.search || url.hash
          || extras.length || !Number.isInteger(weight) || weight < 1 || weight > 100 || !Number.isInteger(priority) || priority < 1 || priority > 5) {
          throw new Error(`Use an HTTP(S) origin URL followed by a weight (1–100) and priority (1–5): ${line}`);
        }
        const protocol = url.protocol === "https:" ? "https" : "http";
        return { host: url.hostname.replace(/^\[|\]$/g, ""), port: url.port ? Number(url.port) : protocol === "https" ? 443 : 80, protocol, weight, priority };
      });
      if (!origins.length) throw new Error("Enter at least one origin.");
      return {
        origins,
        probePath: value("probePath"),
        probeIntervalSeconds: number("probeIntervalSeconds"),
        sampleSize: number("sampleSize"),
        successfulSamples: number("successfulSamples"),
        latencySensitivityMs: number("latencySensitivityMs"),
      };
    }
    case "edge_domain":
      return { hostname: value("hostname"), endpointName: value("endpointName"), validationMethod: value("validationMethod") };
    case "edge_tls":
      return { domainName: value("domainName"), certificateSecretRef: value("certificateSecretRef"), minimumTlsVersion: value("minimumTlsVersion") };
    case "edge_route":
      return {
        endpointName: value("endpointName"),
        ...(value("domainName") ? { domainName: value("domainName") } : {}),
        originGroupName: value("originGroupName"),
        pathPatterns: value("pathPatterns").split(/\r?\n/).map((path) => path.trim()).filter(Boolean),
        forwardingProtocol: value("forwardingProtocol"),
        httpsRedirect: checkbox("httpsRedirect"),
        compressionEnabled: checkbox("compressionEnabled"),
      };
    case "edge_rule_set":
      return {
        routeName: value("routeName"),
        matchType: value("matchType"),
        operator: value("operator"),
        matchValue: value("matchValue"),
        action: value("action"),
        ...(value("actionValue") ? { actionValue: value("actionValue") } : {}),
      };
    case "edge_cache":
      return {
        routeName: value("routeName"),
        behavior: value("behavior"),
        queryStringParameters: value("queryStringParameters").split(",").map((parameter) => parameter.trim()).filter(Boolean),
        defaultTtlSeconds: number("defaultTtlSeconds"),
        compressionEnabled: checkbox("compressionEnabled"),
      };
    case "edge_waf":
      return {
        endpointName: value("endpointName"),
        mode: value("mode"),
        ruleset: value("ruleset"),
        anomalyThreshold: number("anomalyThreshold"),
        botProtection: checkbox("botProtection"),
      };
    case "traffic_profile":
      return {
        dnsName: value("dnsName"),
        routingMethod: value("routingMethod"),
        dnsTtlSeconds: number("dnsTtlSeconds"),
        monitorProtocol: value("monitorProtocol"),
        monitorPort: number("monitorPort"),
        monitorPath: value("monitorPath"),
        monitorIntervalSeconds: number("monitorIntervalSeconds"),
        toleratedFailures: number("toleratedFailures"),
      };
    case "traffic_endpoint":
      return {
        profileName: value("profileName"),
        endpointType: value("endpointType"),
        target: value("target"),
        priority: number("priority"),
        weight: number("weight"),
        ...(value("geographicLocation") ? { geographicLocation: value("geographicLocation") } : {}),
        sourceCidrs: value("sourceCidrs").split(/\r?\n/).map((cidr) => cidr.trim()).filter(Boolean),
        enabled: checkbox("enabled"),
      };
    case "network_security_group":
      return {
        resourceScope: value("resourceScope"),
        ...(value("targetResource") ? { targetResource: value("targetResource") } : {}),
        defaultAction: value("defaultAction"),
      };
    case "nsg_rule":
      return {
        networkSecurityGroupName: value("networkSecurityGroupName"),
        direction: value("direction"),
        priority: number("priority"),
        protocol: value("protocol"),
        sourceAddressPrefix: value("sourceAddressPrefix"),
        sourcePortRange: value("sourcePortRange"),
        destinationAddressPrefix: value("destinationAddressPrefix"),
        destinationPortRange: value("destinationPortRange"),
        action: value("action"),
        ...(value("description") ? { description: value("description") } : {}),
        enabled: checkbox("enabled"),
      };
    case "url_rule":
      return {
        networkSecurityGroupName: value("networkSecurityGroupName"),
        direction: value("direction"),
        priority: number("priority"),
        matchType: value("matchType"),
        matchValue: value("matchValue").trim(),
        action: value("action"),
        ...(value("description") ? { description: value("description") } : {}),
        enabled: checkbox("enabled"),
      };
  }
}

function pluralize(label: string): string {
  if (label.endsWith("y")) return `${label.slice(0, -1)}ies`;
  if (label.endsWith("s")) return label;
  return `${label}s`;
}

async function fileToBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunkSize = 32 * 1024;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function summarize(record: GatewayRecord): string {
  const config = record.config;
  switch (record.kind) {
    case "backend_pool": return `${(config.targets as GatewayTarget[] | undefined)?.length ?? 0} backend target(s)`;
    case "backend_setting": return `${String(config.protocol).toUpperCase()} :${config.port} · ${config.requestTimeoutSeconds}s request timeout`;
    case "health_probe": return `${String(config.protocol).toUpperCase()} ${config.path} · pool ${config.backendPoolName}`;
    case "listener": return `${String(config.protocol).toUpperCase()}://${config.host}:${config.port}${config.sslSettingName ? ` · SSL ${config.sslSettingName}` : ""}`;
    case "routing_rule": return `${config.listenerName} · ${config.pathPrefix} → ${config.backendPoolName} · priority ${config.priority}`;
    case "ssl_setting": return `${config.hostname} · TLS ${config.tlsMinimumVersion} · ${config.certificateSource === "uploaded" ? (config.certificateActive === true ? "active on live WAF" : "uploaded certificate") : "external secret reference"}`;
    case "waf_policy": return `${config.mode} · ${config.ruleset} · ${Array.isArray(config.managedRuleGroups) ? config.managedRuleGroups.length : managedWafRuleGroups.length} OWASP groups · ${Array.isArray(config.customRules) ? config.customRules.length : 0} custom IP rules · ${config.enabled ? "enabled in saved policy" : "disabled in saved policy"}`;
    case "load_balancer": return `${String(config.algorithm).replace(/_/g, " ")} · ${Array.isArray(config.targets) ? `${config.targets.length} backend target(s)` : `pool ${config.backendPoolName}`}`;
    case "load_balancer_rule": return `${config.loadBalancerName} · ${String(config.protocol).toUpperCase()} ${config.frontendPort} → ${config.backendPort} · runtime :${config.runtimePort ?? "allocating"}`;
    case "apim_backend": return `${config.baseUrl}${config.description ? ` · ${config.description}` : ""}`;
    case "apim_api": return `${config.path} · ${config.version} · backend ${config.backendName} · ${config.subscriptionRequired ? "subscription required" : "open"}`;
    case "apim_operation": return `${config.apiName} · ${config.method} ${config.path}`;
    case "apim_product": return `${Array.isArray(config.apiNames) ? config.apiNames.join(", ") : ""} · ${config.published ? "published" : "unpublished"} · ${config.approvalRequired ? "approval required" : "approval not required"}`;
    case "apim_subscription": return `${config.productName} · ${config.ownerEmail} · ${config.state}`;
    case "apim_policy": return `${config.apiName} · ${config.requestsPerMinute} requests/min · ${Array.isArray(config.allowedSourceCidrs) && config.allowedSourceCidrs.length ? `${config.allowedSourceCidrs.length} IP range(s)` : "no IP restriction"} · ${config.validateJwt ? "JWT validation configured" : "JWT validation off"}`;
    case "edge_endpoint": return `${config.hostname} · ${config.enabled ? "enabled in saved policy" : "disabled in saved policy"}`;
    case "origin_group": return `${(config.origins as GatewayTarget[] | undefined)?.length ?? 0} origin(s) · ${config.probePath} health probe`;
    case "edge_domain": return `${config.hostname} · endpoint ${config.endpointName} · ${String(config.validationMethod).replace(/_/g, " ")}`;
    case "edge_tls": return `${config.domainName} · TLS ${config.minimumTlsVersion} · secret reference`;
    case "edge_route": return `${config.endpointName} · ${String(config.pathPatterns).replace(/,/g, ", ")} → ${config.originGroupName}`;
    case "edge_rule_set": return `${config.routeName} · ${config.matchType} ${config.operator} · ${config.action}`;
    case "edge_cache": return `${config.routeName} · ${config.behavior} · TTL ${config.defaultTtlSeconds}s`;
    case "edge_waf": return `${config.endpointName} · ${config.mode} · ${config.ruleset}`;
    case "traffic_profile": return `${config.dnsName} · ${String(config.routingMethod).replace(/_/g, " ")} · TTL ${config.dnsTtlSeconds}s · ${config.monitorProtocol}:${config.monitorPort}${config.monitorPath}`;
    case "traffic_endpoint": return `${config.target} · ${config.endpointType} · priority ${config.priority} · weight ${config.weight}${config.geographicLocation ? ` · ${config.geographicLocation}` : ""}`;
    case "network_security_group": return `${config.resourceScope}${config.targetResource ? ` · ${config.targetResource}` : ""} · default ${config.defaultAction ?? "deny"}`;
    case "nsg_rule": return `${config.direction} · ${String(config.protocol).toUpperCase()} · ${config.sourceAddressPrefix}:${config.sourcePortRange} → ${config.destinationAddressPrefix}:${config.destinationPortRange} · ${config.action} · priority ${config.priority} · ${config.enabled ? "enabled" : "disabled"}`;
    case "url_rule": return `${config.direction} · ${config.matchType} ${config.matchValue} · ${config.action} · priority ${config.priority} · ${config.enabled ? "enabled" : "disabled"}`;
  }
}

function BackendHealthWorkspace({ user, onSignIn, onSessionExpired }: {
  user: GatewayUser;
  onSignIn: () => void;
  onSessionExpired: () => void;
}) {
  const [backends, setBackends] = useState<BackendHealthRecord[]>([]);
  const [lastHealthCheckAt, setLastHealthCheckAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!user) {
      setBackends([]);
      setLoading(false);
      return;
    }
    let active = true;
    let sessionExpired = false;
    const load = async () => {
      if (!active || sessionExpired) return;
      try {
        const result = await apiRequest<{ backends: BackendHealthRecord[]; lastHealthCheckAt: string | null }>("/api/backend-health");
        if (!active) return;
        setBackends(result.backends);
        setLastHealthCheckAt(result.lastHealthCheckAt);
        setError("");
      } catch (cause) {
        if (!active) return;
        if (cause instanceof ApiError && cause.status === 401) {
          sessionExpired = true;
          onSessionExpired();
        }
        setError(cause instanceof Error ? cause.message : "Could not load backend health.");
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    const timer = window.setInterval(() => void load(), 5_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [user, onSessionExpired]);

  const counts = {
    healthy: backends.filter((backend) => backend.status === "healthy").length,
    unhealthy: backends.filter((backend) => backend.status === "unhealthy").length,
    unknown: backends.filter((backend) => backend.status === "unknown").length,
  };
  const lastCheckLabel = lastHealthCheckAt ? new Date(lastHealthCheckAt).toLocaleString() : "Not checked yet";
  const intervals = [...new Set(backends.map((backend) => backend.intervalSeconds).filter((value): value is number => value !== undefined))].sort((a, b) => a - b);

  return (
    <section className="panel gateway-panel backend-health-panel">
      <div className="backend-health-heading">
        <div><h2>Backend Health</h2><p>Live checks for targets in configured backend pools and health probes.</p></div>
        <span className="backend-health-live"><i />Live · refreshes every 5 seconds</span>
      </div>
      {!user ? (
        <div className="policy-empty"><strong>Sign in to view backend health</strong><button className="button button-secondary" onClick={onSignIn}>Sign in</button></div>
      ) : (
        <>
          <div className="backend-health-metrics" aria-label="Backend health totals">
            <HealthMetric label="Healthy" count={counts.healthy} status="healthy" />
            <HealthMetric label="Unhealthy" count={counts.unhealthy} status="unhealthy" />
            <HealthMetric label="Unknown" count={counts.unknown} status="unknown" />
          </div>
          {error && <div role="alert" className="policy-error">{error}</div>}
          {loading ? <div className="policy-empty"><span>Loading backend health…</span></div> : backends.length === 0 ? (
            <div className="policy-empty"><strong>No backend targets configured</strong><span>Add a backend pool and a health probe in the Application Gateway tabs to start real checks.</span></div>
          ) : (
            <div className="backend-health-list" aria-live="polite">
              {backends.map((backend) => (
                <article className="backend-health-row" key={`${backend.poolName}:${backend.name}:${backend.host}:${backend.port}`}>
                  <span className={`backend-health-heart ${backend.status}`} role="img" aria-label={backend.status}>♥</span>
                  <div className="backend-health-target">
                    <strong>{backend.name}</strong>
                    <span>{backend.protocol.toUpperCase()}://{backend.host}:{backend.port} · Pool: {backend.poolName}</span>
                  </div>
                  <div className="backend-health-result">
                    <span className={`backend-health-status ${backend.status}`}>{backend.status}</span>
                    <span>{backend.latencyMs === undefined ? backend.result : `${backend.latencyMs} ms · ${backend.result}`}</span>
                  </div>
                  <span className="backend-health-probe">{backend.intervalSeconds ? `${backend.intervalSeconds}s interval` : "No probe"}</span>
                </article>
              ))}
            </div>
          )}
          <div className="backend-health-footer">
            <span>Last health check: <strong>{lastCheckLabel}</strong></span>
            <span>{intervals.length ? `Probe interval: ${intervals.map((interval) => `${interval}s`).join(", ")}` : "No health probes configured"}</span>
          </div>
        </>
      )}
    </section>
  );
}

function HealthMetric({ label, count, status }: { label: string; count: number; status: BackendHealthRecord["status"] }) {
  return (
    <article className={`backend-health-metric ${status}`}>
      <span className={`backend-health-heart ${status}`} aria-hidden="true">♥</span>
      <div><strong>{count}</strong><span>{label}</span></div>
    </article>
  );
}

function NsgRuleMetric({ label, count }: { label: string; count: number }) {
  return <article className="nsg-rule-metric"><strong>{count}</strong><span>{label}</span></article>;
}

function GatewayConfigModal({ kind, records, saving, error, onClose, onSubmit, onPreview, initialRecord }: {
  kind: GatewayKind;
  records: GatewayRecord[];
  saving: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (data: FormData) => Promise<void>;
  onPreview?: (data: FormData) => Promise<NsgRulePreview>;
  initialRecord?: GatewayRecord;
}) {
  const definition = definitions[kind];
  const formRef = useRef<HTMLFormElement>(null);
  const [preview, setPreview] = useState<NsgRulePreview | null>(null);
  const [previewError, setPreviewError] = useState("");
  const [loadBalancerName, setLoadBalancerName] = useState(initialRecord?.name ?? "");
  const [listenerProtocol, setListenerProtocol] = useState(initialRecord?.config.protocol === "https" ? "https" : "http");
  const [sslCertificateSource, setSslCertificateSource] = useState(
    initialRecord?.config.certificateSource === "uploaded" ? "uploaded" : initialRecord ? "external" : "uploaded",
  );
  const [sslCertificateFormat, setSslCertificateFormat] = useState<"pem" | "pfx">("pem");
  const [customRules, setCustomRules] = useState<WafCustomRule[]>(() => {
    const savedRules = initialRecord?.config.customRules;
    return Array.isArray(savedRules) ? savedRules.filter(isWafCustomRule) : [];
  });
  const savedManagedGroups = initialRecord?.config.managedRuleGroups;
  const selectedManagedGroups = Array.isArray(savedManagedGroups)
    ? savedManagedGroups.filter((group): group is string => typeof group === "string")
    : managedWafRuleGroups;
  const preparePreview = async () => {
    const form = formRef.current;
    if (!form || !onPreview || !form.reportValidity()) return;
    setPreview(null);
    setPreviewError("");
    try {
      setPreview(await onPreview(new FormData(form)));
    } catch (cause) {
      setPreviewError(cause instanceof Error ? cause.message : "Could not prepare this NSG rule.");
    }
  };
  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="modal-card gateway-modal" role="dialog" aria-modal="true" aria-labelledby="gateway-modal-title">
        <div className="modal-heading"><div><div className="modal-icon"><Layers3 size={17} /></div><h2 id="gateway-modal-title">{initialRecord ? `Edit ${definition.label.toLowerCase()}` : `Add ${definition.label.toLowerCase()}`}</h2><p>{definition.description}</p></div><button className="plain-icon-button" aria-label="Close" onClick={onClose}>×</button></div>
        <form ref={formRef} onChange={() => { setPreview(null); setPreviewError(""); }} onSubmit={(event) => { event.preventDefault(); void onSubmit(new FormData(event.currentTarget)); }}>
          <label className="form-label">{kind === "nsg_rule" || kind === "url_rule" || kind === "load_balancer_rule" ? "Rule name" : "Name"}{kind === "load_balancer"
            ? <input required name="name" maxLength={100} placeholder={`e.g. Production ${definition.label}`} value={loadBalancerName} onChange={(event) => setLoadBalancerName(event.target.value)} autoFocus />
            : <input required name="name" maxLength={100} placeholder={kind === "nsg_rule" ? "e.g. Allow-HTTPS" : kind === "url_rule" ? "e.g. Block-social-site" : kind === "load_balancer_rule" ? "e.g. HTTPS-to-apps" : `e.g. Production ${definition.label}`} defaultValue={initialRecord?.name} autoFocus />}</label>
          <div className="gateway-form-fields">
            {definition.fields.map((field) => {
              if (kind === "ssl_setting" && field.name === "certificateSecretRef" && sslCertificateSource === "uploaded") return null;
              const referenceOptions = field.referenceKind ? records.filter((record) => record.kind === field.referenceKind) : [];
              const savedValue = initialRecord?.config[field.name];
              const backendTargetsDefault = field.name === "targets" && Array.isArray(savedValue)
                ? formatBackendTargets(savedValue.filter(isGatewayTarget))
                : undefined;
              const stringArrayDefault = (field.name === "apiNames" || field.name === "allowedSourceCidrs") && Array.isArray(savedValue)
                ? savedValue.filter((value): value is string => typeof value === "string").join("\n")
                : undefined;
              const required = field.name === "sslSettingName" && kind === "listener"
                ? listenerProtocol === "https"
                : field.name === "certificateSecretRef" && kind === "ssl_setting"
                  ? sslCertificateSource === "external"
                  : !field.label.includes("optional");
              const sslNotApplicable = field.name === "sslSettingName"
                && kind === "listener"
                && listenerProtocol !== "https";
              const textDefault = typeof savedValue === "string" || typeof savedValue === "number"
                ? savedValue
                : typeof field.defaultValue === "string" || typeof field.defaultValue === "number"
                  ? field.defaultValue
                  : backendTargetsDefault ?? stringArrayDefault;
              return <label className={`form-label ${field.type === "checkbox" ? "checkbox-field" : ""}`} key={field.name}>
                {field.type === "checkbox"
                  ? <><input type="checkbox" name={field.name} value="true" defaultChecked={initialRecord ? savedValue === true : field.defaultValue === true} />{field.label}</>
                  : <>{field.label}
                    {field.type === "select" ? <select
                      name={field.name}
                      required={required}
                      disabled={sslNotApplicable}
                      onChange={field.name === "protocol" && kind === "listener"
                        ? (event) => setListenerProtocol(event.currentTarget.value)
                        : field.name === "certificateSource" && kind === "ssl_setting"
                          ? (event) => setSslCertificateSource(event.currentTarget.value)
                          : undefined}
                      defaultValue={String(field.name === "certificateSource" && kind === "ssl_setting"
                        ? sslCertificateSource
                        : savedValue ?? (field.referenceKind ? "" : field.defaultValue ?? field.options?.[0]?.value ?? ""))}>
                      {field.options?.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
                      {field.referenceKind && <><option value="">{sslNotApplicable ? "Not required for HTTP" : referenceOptions.length ? "Select a saved item" : `Save a ${field.referenceKind.replace(/_/g, " ")} first`}</option>{referenceOptions.map((record) => <option key={record.id} value={record.name}>{record.name}</option>)}</>}
                    </select>
                      : field.type === "textarea"
                        ? <textarea name={field.name} required={!field.label.includes("optional")} placeholder={field.placeholder} rows={4} defaultValue={textDefault} />
                        : <input name={field.name} type={field.type} required={!field.label.includes("optional")} min={field.min} max={field.max} maxLength={field.type === "text" ? field.maxLength ?? 253 : undefined} placeholder={field.placeholder} defaultValue={textDefault} />}</>}
              </label>;
            })}
          </div>
          {kind === "ssl_setting" && sslCertificateSource === "uploaded" && <>
            <label className="form-label">Certificate upload format
              <select name="certificateUploadFormat" value={sslCertificateFormat} onChange={(event) => {
                if (event.currentTarget.value === "pem" || event.currentTarget.value === "pfx") {
                  setSslCertificateFormat(event.currentTarget.value);
                }
              }}>
                <option value="pem">PEM certificate + private key</option>
                <option value="pfx">PFX / PKCS#12 bundle</option>
              </select>
            </label>
            {sslCertificateFormat === "pem" ? <div className="gateway-form-fields">
              <label className="form-label">Certificate chain file (.pem/.crt)
                <input type="file" name="certificateFile" accept=".pem,.crt,.cer,application/x-pem-file" required={!initialRecord || initialRecord.config.certificateSource !== "uploaded"} />
              </label>
              <label className="form-label">Private key file (.pem/.key)
                <input type="file" name="privateKeyFile" accept=".pem,.key,application/x-pem-file" required={!initialRecord || initialRecord.config.certificateSource !== "uploaded"} />
              </label>
            </div> : <label className="form-label">PFX / PKCS#12 bundle (.pfx/.p12)
              <input type="file" name="bundleFile" accept=".pfx,.p12,application/x-pkcs12" required={!initialRecord || initialRecord.config.certificateSource !== "uploaded"} />
            </label>}
            <label className="form-label">Certificate password / encrypted PEM key passphrase (if required)
              <input type="password" name="certificatePassword" autoComplete="new-password" />
            </label>
            {initialRecord?.config.certificateSource === "uploaded" && initialRecord.config.certificateActive === true
              && <input type="hidden" name="certificateUploadId" value={String(initialRecord.config.certificateUploadId ?? "")} />}
            {initialRecord?.config.certificateSource === "uploaded" && initialRecord.config.certificateActive === true
              && <input type="hidden" name="certificateActive" value="true" />}
            <div className="form-note"><AlertTriangle size={15} /><span>Uploading replaces the certificate used by the live WAF on HTTPS port 443. HTTP on port 80 does not use a certificate. Upload the complete chain and a key matching the certificate. The private key is stored in the restricted Docker certificate volume, not in the database or audit log. App Gateway routing records remain saved-only.</span></div>
          </>}
          {kind === "load_balancer" && <div className="load-balancer-endpoint-preview">
            <span>Frontend endpoint</span>
            <strong>Assigned automatically after save</strong>
            <small>HTTP/HTTPS listeners use an available port in 20000–20199. The live endpoint appears in the list after its listener starts.</small>
          </div>}
          {kind === "waf_policy" && <>
            <fieldset className="waf-managed-groups">
              <legend>OWASP CRS managed rule groups</legend>
              <div>{managedWafRuleGroups.map((group) => (
                <label key={group}><input type="checkbox" name="managedRuleGroups" value={group} defaultChecked={selectedManagedGroups.includes(group)} />{group}</label>
              ))}</div>
            </fieldset>
            <section className="waf-custom-rules" aria-label="Custom client IP rules">
              <div className="waf-custom-rules-heading"><strong>Custom IP rules</strong><button type="button" className="button button-secondary" disabled={customRules.length >= 50} onClick={() => setCustomRules((current) => [...current, { name: "", address: "", operator: "contains", action: "allow" }])}>Add IP rule</button></div>
              {customRules.map((rule, index) => (
                <div className="waf-custom-rule" key={index}>
                  <label className="form-label">Rule name<input required maxLength={100} value={rule.name} onChange={(event) => setCustomRules((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, name: event.target.value } : item))} placeholder="Trusted office IP" /></label>
                  <label className="form-label">Remote address (IP/CIDR)<input required maxLength={64} value={rule.address} onChange={(event) => setCustomRules((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, address: event.target.value } : item))} placeholder="203.0.113.0/24" /></label>
                  <label className="form-label">Operation<select value={rule.operator} onChange={(event) => {
                    const operator = event.target.value;
                    if (operator === "contains" || operator === "does_not_contain") {
                      setCustomRules((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, operator } : item));
                    }
                  }}><option value="contains">Does contain</option><option value="does_not_contain">Does not contain</option></select></label>
                  <label className="form-label">Action<select value={rule.action} onChange={(event) => {
                    const action = event.target.value;
                    if (action === "allow" || action === "block") {
                      setCustomRules((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, action } : item));
                    }
                  }}><option value="allow">Allow</option><option value="block">Block</option></select></label>
                  <button type="button" className="plain-icon-button delete-rule" aria-label={`Remove custom IP rule ${index + 1}`} onClick={() => setCustomRules((current) => current.filter((_, itemIndex) => itemIndex !== index))}><Trash2 size={15} /></button>
                </div>
              ))}
              <input type="hidden" name="customRules" value={JSON.stringify(customRules)} />
              <p className="gateway-field-help">Remote address matches the client source IP. Does contain checks whether it falls within the entered IP/CIDR; Does not contain checks whether it falls outside it. Up to 50 custom rules may be saved.</p>
            </section>
          </>}
          {kind === "backend_pool" && <p className="gateway-field-help">Use one HTTP(S) or TCP target per line. Add a backend name as <code>Name | target</code>; add an optional weight after the target. TCP targets require an explicit port.</p>}
          {kind === "health_probe" && <p className="gateway-field-help">Checks start automatically for targets in the selected pool. HTTP/HTTPS probes use the path and expected status; TCP probes test whether the port accepts a connection. Status changes follow the configured healthy and unhealthy thresholds.</p>}
          {kind === "listener" && <p className="gateway-field-help">HTTPS requires a saved SSL setting; HTTP does not. Listener records are saved configuration and do not change live traffic.</p>}
          {kind === "origin_group" && <p className="gateway-field-help">Use one HTTP(S) URL per line, followed by optional weight (1–100) and priority (1–5; 1 is highest).</p>}
          {kind === "edge_rule_set" && <p className="gateway-field-help">Actions use fixed, validated fields only; scripts and arbitrary header commands are not supported.</p>}
          {kind === "traffic_endpoint" && <p className="gateway-field-help">Geographic profiles require a location; subnet profiles require at least one source CIDR. Other routing methods ignore those optional selectors.</p>}
          {kind === "nsg_rule" && <p className="gateway-field-help">Enter an IPv4/IPv6 address, CIDR range, or * for any IP. Source and destination ports accept *, one port, or an inclusive range. Select TCP, UDP, or Any; lower priorities run first. This rule is saved for preview only and does not change a live firewall.</p>}
          {kind === "url_rule" && <p className="gateway-field-help">Hostname rules match that exact hostname. Full URL rules require HTTP or HTTPS and match the exact URL (including path and query when provided); fragments are not supported. URL rules are saved only and do not filter live traffic.</p>}
          {kind === "load_balancer" && <p className="gateway-field-help">Enter one backend IP, host:port, or HTTP(S) URL per line. HTTP(S) URLs may include a base path, such as https://app.example.com/api. Add an optional weight after the address, or a name as Name | address. HTTP/HTTPS listeners are created automatically; TCP targets need a TCP/UDP rule to receive traffic.</p>}
          {kind === "load_balancer_rule" && <p className="gateway-field-help">The runtime assigns a public listener port from 20000–20199, shown in the status column. The configured frontend port is a reference; traffic is forwarded to the selected backend port on one of this load balancer's targets.</p>}
          {kind === "apim_subscription" && <p className="gateway-field-help">This saves subscriber and product metadata only. It does not issue subscription keys or grant access to a live API.</p>}
          {kind === "apim_policy" && <p className="gateway-field-help">Rate limits, source CIDR restrictions, and JWT issuer/audience settings are saved for future enforcement only. No API requests are currently processed by this workspace.</p>}
          {kind === "nsg_rule" && onPreview && <button type="button" className="button button-secondary nsg-prepare-button" disabled={saving} onClick={() => void preparePreview()}>{saving ? "Preparing…" : "Prepare this NSG rule"}</button>}
          {previewError && <div role="alert" className="policy-error">{previewError}</div>}
          {preview && <section className="nsg-rule-preview" aria-label="NSG rule preview">
            <strong>Rule preview · {preview.name}</strong>
            <span>{preview.direction} · {preview.action.toUpperCase()} · {preview.protocol.toUpperCase()} · priority {preview.priority}</span>
            <span>Source {preview.sourceAddressPrefix}:{preview.sourcePortRange} → Destination {preview.destinationAddressPrefix}:{preview.destinationPortRange}</span>
            <span>Scope: {preview.resourceScope.replace(/_/g, " ")} · unmatched traffic: {preview.defaultAction.toUpperCase()}</span>
            <p>This is a configuration preview, not an active firewall or saved rule.</p>
          </section>}
          {kind === "ssl_setting" && sslCertificateSource === "external" && <div className="form-note"><AlertTriangle size={15} /><span>External references are saved as metadata and are not retrieved by the live WAF. Choose certificate upload to install a certificate on the live HTTPS listener.</span></div>}
          {kind === "edge_tls" && <div className="form-note"><AlertTriangle size={15} /><span>Enter a secret-store reference only. Do not paste or upload private keys in this form.</span></div>}
          {kind === "waf_policy" && <div className="form-note"><AlertTriangle size={15} /><span>The local OWASP CRS runtime enforces its bundled rules. This saved policy does not alter runtime settings yet. Microsoft-specific ThreatIntel web-shell rules are not part of OWASP CRS.</span></div>}
          {kind === "edge_waf" && <div className="form-note"><AlertTriangle size={15} /><span>This saves edge WAF intent only; no WAF rules are currently loaded or enforced.</span></div>}
          {error && <div role="alert" className="policy-error">{error}</div>}
          <div className="form-note"><AlertTriangle size={15} /><span>{kind === "ssl_setting" && sslCertificateSource === "uploaded"
            ? <>Uploaded certificates update the live WAF HTTPS listener. App Gateway listener, routing, and minimum-TLS settings remain saved-only.</>
            : <>Saved configurations are audited but are <strong>not deployed to live traffic</strong>.</>}</span></div>
          <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose}>Cancel</button><button type="submit" className="button button-primary" disabled={saving || (kind === "nsg_rule" && Boolean(onPreview) && !preview)}>{saving ? "Saving…" : kind === "nsg_rule" || kind === "url_rule" || kind === "load_balancer_rule" ? "Save rule" : "Save configuration"}</button></div>
        </form>
      </section>
    </div>
  );
}

function WafRuleCoverage() {
  return (
    <div className="panel waf-rule-groups">
      <div className="waf-rule-groups-heading">
        <div><strong>Live local runtime rule coverage</strong><p>OWASP Core Rule Set 4.32 · prevention mode</p></div>
        <span>ModSecurity WAF</span>
      </div>
      <table>
        <thead><tr><th>Rule group</th><th>Protection</th><th>Status</th></tr></thead>
        <tbody>{wafRuleGroups.map(([group, protection, supported]) => (
          <tr key={group}><td>{group}</td><td>{protection}</td><td><span className={`waf-group-status ${supported ? "active" : "unavailable"}`}>{supported ? "Included in CRS" : "Not included"}</span></td></tr>
        ))}</tbody>
      </table>
      <p className="waf-rule-group-note">Rule-group names describe protection families; Microsoft-specific ThreatIntel rules require a separate managed ruleset.</p>
    </div>
  );
}
