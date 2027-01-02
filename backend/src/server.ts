import "dotenv/config";
import cookieParser from "cookie-parser";
import cors from "cors";
import { createHash, randomBytes, timingSafeEqual, randomUUID } from "node:crypto";
import express, { type NextFunction, type Request, type Response } from "express";
import { isIP } from "node:net";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import jwt, { type JwtPayload } from "jsonwebtoken";
import type { PoolClient } from "pg";
import { z } from "zod";
import { pool } from "./db.js";
import { getBackendHealthSnapshot, refreshBackendHealth } from "./backendHealth.js";
import { collectRuntimePorts, NoRuntimePortsError, withRuntimePorts } from "./loadBalancerPorts.js";
import { validateNsgPolicySnapshot, type NsgPolicySnapshot } from "./nsgPolicy.js";
import {
  activateUploadedCertificate,
  CertificateUploadError,
  getActiveCertificateId,
  prepareCertificateStorage,
  validateActiveCertificateHostname,
  type CertificateUpload,
  WafCertificateReloadError,
} from "./sslCertificateUpload.js";
import {
  compileLocalLogQuery,
  emptyMonitoringSummary,
  getSelfHostedLogSourceStatus,
  LocalLogQueryError,
  redactRequestUri,
  type MonitoringComponent,
  type MonitoringEvent,
} from "./monitoring.js";

const app = express();
const port = Number(process.env.PORT ?? 3001);
const jwtSecret = process.env.JWT_SECRET;
const allowedOrigin = process.env.APP_ORIGIN;

if (!jwtSecret || jwtSecret.length < 32) {
  throw new Error("JWT_SECRET must be set to a random value of at least 32 characters");
}

if (process.env.WAF_CERTIFICATE_DIR) prepareCertificateStorage();

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({
  origin: allowedOrigin ? [allowedOrigin] : false,
  credentials: true,
}));
app.use(express.json({ limit: "2mb" }));
app.use(cookieParser());

type Role = "super_admin" | "network_admin" | "security_admin" | "application_admin" | "monitoring_user" | "custom_user";
type PermissionModule =
  | "applications"
  | "application_gateway"
  | "network_security"
  | "ip_management"
  | "port_management"
  | "waf"
  | "load_balancer"
  | "api_management"
  | "edge_delivery"
  | "traffic_manager"
  | "monitoring";
type PermissionLevel = "none" | "read" | "operate" | "admin";
type ModulePermissions = Record<PermissionModule, PermissionLevel>;
type SessionClaims = JwtPayload & { sub: string; email: string; role: Role };
type AuthenticatedUser = SessionClaims & { permissions: ModulePermissions; mustChangePassword: boolean };
type AuthenticatedRequest = Request & { user?: AuthenticatedUser };
type UserRecord = {
  id: string;
  email: string;
  role: Role;
  permissions: unknown;
  is_active: boolean;
  must_change_password: boolean;
  created_at: Date;
};

const permissionModules: PermissionModule[] = [
  "applications",
  "application_gateway",
  "network_security",
  "ip_management",
  "port_management",
  "waf",
  "load_balancer",
  "api_management",
  "edge_delivery",
  "traffic_manager",
  "monitoring",
];
const permissionLevels: PermissionLevel[] = ["none", "read", "operate", "admin"];
const permissionRanks: Record<PermissionLevel, number> = { none: 0, read: 1, operate: 2, admin: 3 };
const rolePermissions: Partial<Record<Role, Partial<ModulePermissions>>> = {
  network_admin: {
    application_gateway: "admin",
    network_security: "admin",
    port_management: "admin",
    load_balancer: "admin",
    api_management: "admin",
    edge_delivery: "admin",
    traffic_manager: "admin",
    monitoring: "operate",
  },
  security_admin: {
    ip_management: "admin",
    waf: "admin",
    edge_delivery: "operate",
    monitoring: "operate",
  },
  application_admin: { applications: "admin" },
  monitoring_user: { monitoring: "read" },
};
const modulePermissionsSchema = z.object({
  applications: z.enum(["none", "read", "operate", "admin"]),
  application_gateway: z.enum(["none", "read", "operate", "admin"]),
  network_security: z.enum(["none", "read", "operate", "admin"]),
  ip_management: z.enum(["none", "read", "operate", "admin"]),
  port_management: z.enum(["none", "read", "operate", "admin"]),
  waf: z.enum(["none", "read", "operate", "admin"]),
  load_balancer: z.enum(["none", "read", "operate", "admin"]),
  api_management: z.enum(["none", "read", "operate", "admin"]),
  edge_delivery: z.enum(["none", "read", "operate", "admin"]),
  traffic_manager: z.enum(["none", "read", "operate", "admin"]),
  monitoring: z.enum(["none", "read", "operate", "admin"]),
});
const newUserSchema = z.object({
  email: z.string().trim().email().max(254),
  permissions: modulePermissionsSchema,
});
const updateUserSchema = z.object({
  permissions: modulePermissionsSchema,
  isActive: z.boolean(),
});
const passwordChangeSchema = z.object({
  currentPassword: z.string().min(1).max(200),
  newPassword: z.string().min(14).max(200),
});

function effectiveModulePermissions(role: Role, stored: unknown): ModulePermissions {
  const values = typeof stored === "object" && stored !== null
    ? stored as Record<string, unknown>
    : {};
  const explicit: Partial<ModulePermissions> = {};
  for (const module of permissionModules) {
    const level = values[module];
    if (typeof level === "string" && permissionLevels.includes(level as PermissionLevel)) {
      explicit[module] = level as PermissionLevel;
    }
  }

  if (role === "super_admin") {
    return Object.fromEntries(permissionModules.map((module) => [module, "admin"])) as ModulePermissions;
  }

  const hasExplicitPermissions = Object.keys(explicit).length > 0;
  const defaults = rolePermissions[role] ?? {};
  return Object.fromEntries(permissionModules.map((module) => [
    module,
    role === "custom_user" || hasExplicitPermissions
      ? explicit[module] ?? "none"
      : defaults[module] ?? "none",
  ])) as ModulePermissions;
}

function hasModulePermission(user: AuthenticatedUser, module: PermissionModule, required: PermissionLevel): boolean {
  return permissionRanks[user.permissions[module]] >= permissionRanks[required];
}

function requireModulePermission(module: PermissionModule, required: PermissionLevel) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (!req.user || !hasModulePermission(req.user, module, required)) {
      res.status(403).json({ error: "You do not have permission to access this module" });
      return;
    }
    next();
  };
}

function serializeSessionUser(user: {
  id: string;
  email: string;
  role: Role;
  permissions: unknown;
  must_change_password: boolean;
}) {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    permissions: effectiveModulePermissions(user.role, user.permissions),
    mustChangePassword: user.must_change_password,
  };
}

const cookieOptions = {
  httpOnly: true,
  secure: process.env.COOKIE_SECURE !== "false",
  sameSite: "strict" as const,
  path: "/",
  maxAge: 8 * 60 * 60 * 1000,
};

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Try again later." },
});

const logIngestLimiter = rateLimit({
  windowMs: 60_000,
  limit: 180,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Log ingestion rate limit reached. Retry after the current window." },
});

const logQueryLimiter = rateLimit({
  windowMs: 60_000,
  limit: 12,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Log query rate limit reached. Retry after the current window." },
});

const loginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(200),
});

const applicationSchema = z.object({
  name: z.string().trim().min(1).max(120),
  domain: z.string().trim().min(1).max(253).regex(/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/),
  access: z.enum(["internet_intranet", "intranet_only", "internet_only"]),
});

const noteSchema = z.string().trim().max(200).default("");
const directionSchema = z.enum(["inbound", "outbound"]);
const actionSchema = z.enum(["allow", "block"]);
const ipRuleSchema = z.object({
  address: z.string().trim().max(64).refine((value) => {
    const parts = value.split("/");
    if (parts.length > 2 || isIP(parts[0]) === 0) return false;
    if (parts.length === 1) return true;
    if (!/^\d+$/.test(parts[1])) return false;
    const prefix = Number(parts[1]);
    return prefix >= 0 && prefix <= (isIP(parts[0]) === 4 ? 32 : 128);
  }, "Enter an IPv4/IPv6 address or CIDR range"),
  direction: directionSchema,
  action: actionSchema,
  expiresAt: z.string().datetime({ offset: true }).optional(),
  note: noteSchema,
});
const domainRuleSchema = z.object({
  domain: z.string().trim().toLowerCase().max(253)
    .regex(/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/, "Enter a domain only, without a URL, path, or wildcard"),
  direction: directionSchema,
  action: actionSchema,
  note: noteSchema,
});
const portPolicySchema = z.object({
  port: z.coerce.number().int().min(1).max(65535),
  protocol: z.enum(["tcp", "udp", "both"]),
  direction: directionSchema,
  action: actionSchema,
  note: noteSchema,
});
const monitoringComponentSchema = z.enum(["application_gateway", "nsg", "waf", "front_door"]);
const monitoringEventSchema = z.object({
  source: z.enum(["nginx", "haproxy", "bunkerweb", "other"]),
  component: monitoringComponentSchema,
  eventType: z.enum(["request", "flow", "waf", "system"]),
  action: z.enum(["allowed", "blocked", "detected", "routed", "denied", "unknown"]),
  sourceIp: z.string().max(45).refine((value) => isIP(value) !== 0, "Enter a valid source IP").optional(),
  destinationIp: z.string().max(45).refine((value) => isIP(value) !== 0, "Enter a valid destination IP").optional(),
  sourcePort: z.coerce.number().int().min(1).max(65535).optional(),
  destinationPort: z.coerce.number().int().min(1).max(65535).optional(),
  protocol: z.enum(["tcp", "udp", "http", "https", "unknown"]).optional(),
  requestUri: z.string().max(2048).transform((value) => redactRequestUri(value)).optional(),
  requestMethod: z.string().regex(/^[!#$%&'*+.^_`|~0-9A-Z-]{1,16}$/).optional(),
  statusCode: z.coerce.number().int().min(100).max(599).optional(),
  message: z.string().max(512).transform((value) => value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\b(password|secret|token|api[_-]?key)\b\s*[:=]\s*([^\s,;]+)/gi, "$1=[REDACTED]")
    .replace(/(bearer\s+)[a-zA-Z0-9._~+/-]+=*/gi, "$1[REDACTED]"))
    .optional(),
  ruleDescription: z.string().max(512).transform((value) => value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\b(password|secret|token|cookie|set-cookie|authorization|api[_-]?key)\b\s*[:=]\s*([^\s,;]+)/gi, "$1=[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED]"))
    .optional(),
  matchedPattern: z.enum([
    "Rule match in REQUEST_URI (matched value redacted)",
    "Rule match in REQUEST_HEADERS (matched value redacted)",
    "Rule match in REQUEST_BODY (matched value redacted)",
    "Rule match in REQUEST_COOKIES (matched value redacted)",
    "Rule match in ARGS (matched value redacted)",
    "Rule match in XML (matched value redacted)",
    "Rule match in FILES (matched value redacted)",
    "Rule match in MULTIPART_PART_HEADERS (matched value redacted)",
    "Rule matched request data (matched value redacted)",
  ]).optional(),
  userAgent: z.string().max(512).transform((value) => value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\b(password|secret|token|cookie|set-cookie|authorization|api[_-]?key)\b\s*[:=]\s*([^\s,;]+)/gi, "$1=[REDACTED]")
    .replace(/(bearer\s+)[a-zA-Z0-9._~+/-]+=*/gi, "$1[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED]"))
    .optional(),
  resourceName: z.string().max(256).optional(),
  timestamp: z.string().datetime({ offset: true }).optional(),
  ruleId: z.string().regex(/^\d{1,20}$/).optional(),
  attackCategory: z.enum(["General", "Injection", "LFI", "Node.js", "PHP", "RCE", "RFI", "SQLi", "XSS", "Method enforcement", "Protocol attack", "Protocol enforcement"]).optional(),
  severity: z.coerce.number().int().min(0).max(7).optional(),
  engineVersion: z.string().regex(/^ModSecurity v[0-9][A-Za-z0-9.+-]{0,31}$/).optional(),
  crsVersion: z.string().regex(/^[0-9][A-Za-z0-9.+-]{0,31}$/).optional(),
  transactionId: z.string().regex(/^[A-Za-z0-9._-]{1,128}$/).optional(),
});
const monitoringBatchSchema = z.array(monitoringEventSchema).min(1).max(100);
const monitoringQuerySchema = z.object({
  minutes: z.coerce.number().int().min(5).max(10080).default(60),
  component: monitoringComponentSchema.optional(),
  source: z.enum(["all", "nginx", "haproxy", "bunkerweb", "other"]).default("all"),
  sourceIp: z.string().max(45).refine((value) => isIP(value) !== 0, "Enter a valid source IP").optional(),
});
const localLogQuerySchema = z.object({
  query: z.string().trim().min(1).max(4000),
});

const gatewayConfigKindSchema = z.enum([
  "backend_pool",
  "backend_setting",
  "health_probe",
  "listener",
  "routing_rule",
  "ssl_setting",
  "waf_policy",
  "load_balancer",
  "load_balancer_rule",
  "apim_backend",
  "apim_api",
  "apim_operation",
  "apim_product",
  "apim_subscription",
  "apim_policy",
  "edge_endpoint",
  "origin_group",
  "edge_domain",
  "edge_tls",
  "edge_route",
  "edge_rule_set",
  "edge_cache",
  "edge_waf",
  "traffic_profile",
  "traffic_endpoint",
  "network_security_group",
  "nsg_rule",
  "url_rule",
]);
type GatewayConfigKind = z.infer<typeof gatewayConfigKindSchema>;

const gatewayNameSchema = z.string().trim().min(1).max(100)
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9 ._-]*$/, "Use letters, numbers, spaces, dots, underscores, or hyphens");
const wafManagedRuleGroupSchema = z.enum([
  "GENERAL",
  "SQLI",
  "XSS",
  "LFI",
  "RFI",
  "RCE",
  "PHP",
  "NodeJS",
  "PROTOCOL-ATTACK",
  "PROTOCOL-ENFORCEMENT",
  "METHOD-ENFORCEMENT",
  "SESSION-FIXATION",
]);
const wafCustomRuleSchema = z.object({
  name: gatewayNameSchema,
  address: z.string().trim().max(64).refine((value) => {
    const parts = value.split("/");
    if (parts.length > 2 || isIP(parts[0]) === 0) return false;
    if (parts.length === 1) return true;
    if (!/^\d+$/.test(parts[1])) return false;
    const prefix = Number(parts[1]);
    return prefix >= 0 && prefix <= (isIP(parts[0]) === 4 ? 32 : 128);
  }, "Enter an IPv4/IPv6 address or CIDR range"),
  operator: z.enum(["contains", "does_not_contain"]),
  action: z.enum(["allow", "block"]),
});
const gatewayHostSchema = z.string().trim().max(253).refine((value) =>
  isIP(value) !== 0 || /^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(value),
"Enter an IP address or DNS hostname");
const nsgAddressPrefixSchema = z.string().trim().min(1).max(64).refine((value) => {
  if (value === "*") return true;
  const [address, prefixText, ...extras] = value.split("/");
  const ipVersion = isIP(address);
  if (ipVersion === 0 || extras.length > 0) return false;
  if (prefixText === undefined) return true;
  if (!/^\d+$/.test(prefixText)) return false;
  const prefix = Number(prefixText);
  return prefix >= 0 && prefix <= (ipVersion === 4 ? 32 : 128);
}, "Use * or a valid IPv4/IPv6 address or CIDR range");
const nsgPortRangeSchema = z.string().trim().regex(/^(?:\*|\d{1,5}(?:-\d{1,5})?)$/)
  .refine((value) => {
    if (value === "*") return true;
    const [startText, endText] = value.split("-");
    const start = Number(startText);
    const end = endText === undefined ? start : Number(endText);
    return start >= 1 && end <= 65535 && start <= end;
  }, "Use *, a port from 1 to 65535, or an inclusive port range");
const networkProtocolSchema = z.enum(["http", "https"]);
const portNumberSchema = z.coerce.number().int().min(1).max(65535);
const gatewayTargetSchema = z.object({
  name: gatewayNameSchema.optional(),
  host: gatewayHostSchema,
  port: portNumberSchema,
  protocol: z.enum(["http", "https", "tcp"]),
  weight: z.coerce.number().int().min(1).max(100).default(1),
  basePath: z.string().max(2048).regex(/^\/[a-zA-Z0-9._~!$&'()*+,;=:@%/-]*$/).refine((value) => !value.includes("..")).optional(),
}).superRefine((target, context) => {
  if (target.protocol === "tcp" && target.basePath) {
    context.addIssue({ code: "custom", path: ["basePath"], message: "TCP backend targets cannot include a URL path" });
  }
});
const networkSecurityGroupSchema = z.object({
  resourceScope: z.enum(["gateway_ingress", "subnet", "network_interface", "host", "docker_network", "host_and_docker"]).default("gateway_ingress"),
  targetResource: z.string().trim().max(200).optional(),
  defaultAction: z.enum(["allow", "deny"]).default("deny"),
});
const nsgRuleSchema = z.object({
  networkSecurityGroupName: gatewayNameSchema,
  direction: z.enum(["inbound", "outbound"]),
  priority: z.coerce.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  protocol: z.enum(["tcp", "udp", "any"]),
  sourceAddressPrefix: nsgAddressPrefixSchema,
  sourcePortRange: nsgPortRangeSchema,
  destinationAddressPrefix: nsgAddressPrefixSchema,
  destinationPortRange: nsgPortRangeSchema,
  action: z.enum(["allow", "deny"]),
  description: z.string().trim().max(140).optional(),
  enabled: z.boolean().default(true),
});
const urlRuleSchema = z.object({
  networkSecurityGroupName: gatewayNameSchema,
  direction: z.enum(["inbound", "outbound"]),
  priority: z.coerce.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  matchType: z.enum(["hostname", "wildcard", "url", "path"]),
  matchValue: z.string().trim().min(1).max(2048),
  action: z.enum(["allow", "block"]),
  description: z.string().trim().max(140).optional(),
  enabled: z.boolean().default(true),
}).superRefine((rule, context) => {
  let valid = false;
  if (rule.matchType === "hostname") {
    valid = domainRuleSchema.shape.domain.safeParse(rule.matchValue).success;
  } else if (rule.matchType === "wildcard") {
    const suffix = rule.matchValue.startsWith("*.") ? rule.matchValue.slice(2) : "";
    valid = domainRuleSchema.shape.domain.safeParse(suffix).success;
  } else if (rule.matchType === "path") {
    valid = rule.matchValue.startsWith("/")
      && /^\/[a-zA-Z0-9._~/*?=&%-]*$/.test(rule.matchValue)
      && !rule.matchValue.includes("..")
      && (!rule.matchValue.includes("*") || rule.matchValue.endsWith("*"));
  } else {
    try {
      const url = new URL(rule.matchValue);
      valid = (url.protocol === "http:" || url.protocol === "https:")
        && !url.username
        && !url.password
        && !url.hash
        && gatewayHostSchema.safeParse(url.hostname).success;
    } catch {
      valid = false;
    }
  }
  if (!valid) {
    context.addIssue({
      code: "custom",
      path: ["matchValue"],
      message: rule.matchType === "hostname" || rule.matchType === "wildcard"
        ? "Enter a valid hostname, or a wildcard domain such as *.example.com"
        : rule.matchType === "path"
          ? "Enter a valid absolute path; * is supported only at the end"
          : "Enter a complete HTTP or HTTPS URL without credentials or a fragment",
    });
  }
});
const loadBalancerSchema = z.object({
  algorithm: z.enum(["round_robin", "least_connections", "weighted_round_robin"]),
  targets: z.array(gatewayTargetSchema).min(1).max(32).optional(),
  backendPoolName: gatewayNameSchema.optional(),
  healthProbeName: gatewayNameSchema.optional(),
  sessionPersistence: z.boolean().optional().default(false),
}).superRefine((config, context) => {
  if (!config.targets && !config.backendPoolName) {
    context.addIssue({ code: "custom", path: ["targets"], message: "Add at least one backend target" });
  }
  if (config.targets && config.backendPoolName) {
    context.addIssue({ code: "custom", path: ["targets"], message: "Use direct backend targets or a saved pool, not both" });
  }
});
const loadBalancerRuleSchema = z.object({
  loadBalancerName: gatewayNameSchema,
  protocol: z.enum(["tcp", "udp"]),
  frontendPort: portNumberSchema,
  backendPort: portNumberSchema,
});
const apimBackendUrlSchema = z.string().trim().min(8).max(2048).url().refine((value) => {
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:")
      && !url.username
      && !url.password
      && !url.search
      && !url.hash;
  } catch {
    return false;
  }
}, "Use an HTTP(S) backend URL without credentials, query, or fragment");
const apimApiPathSchema = z.string().trim().min(1).max(256)
  .regex(/^\/[a-zA-Z0-9._~/*?=&%{}-]*$/)
  .refine((path) => !path.includes(".."), "Path traversal is not allowed");
const apimApiNamesSchema = z.array(gatewayNameSchema).min(1).max(64).superRefine((names, context) => {
  if (new Set(names.map((name) => name.toLowerCase())).size !== names.length) {
    context.addIssue({ code: "custom", message: "An API can appear only once in a product" });
  }
});
const apimPolicySchema = z.object({
  apiName: gatewayNameSchema,
  requestsPerMinute: z.coerce.number().int().min(1).max(100000),
  allowedSourceCidrs: z.array(nsgAddressPrefixSchema).max(50),
  validateJwt: z.boolean(),
  jwtIssuer: z.string().trim().max(2048).optional(),
  jwtAudience: z.string().trim().max(512).optional(),
}).superRefine((policy, context) => {
  if (policy.validateJwt) {
    if (!policy.jwtIssuer || !z.string().url().safeParse(policy.jwtIssuer).success) {
      context.addIssue({ code: "custom", path: ["jwtIssuer"], message: "JWT validation requires a valid issuer URL" });
    }
    if (!policy.jwtAudience) {
      context.addIssue({ code: "custom", path: ["jwtAudience"], message: "JWT validation requires an audience" });
    }
  }
});
const gatewayConfigSchemas = {
  backend_pool: z.object({
    targets: z.array(gatewayTargetSchema).min(1).max(32),
  }),
  backend_setting: z.object({
    protocol: networkProtocolSchema,
    port: portNumberSchema,
    connectionTimeoutSeconds: z.coerce.number().int().min(1).max(300),
    requestTimeoutSeconds: z.coerce.number().int().min(1).max(3600),
    cookieAffinity: z.boolean(),
  }),
  health_probe: z.object({
    backendPoolName: gatewayNameSchema,
    protocol: z.enum(["http", "https", "tcp"]),
    path: z.string().regex(/^\/[a-zA-Z0-9._~/*?=&%-]*$/).refine((path) => !path.includes(".."), "Path traversal is not allowed"),
    intervalSeconds: z.coerce.number().int().min(5).max(300),
    timeoutSeconds: z.coerce.number().int().min(1).max(120),
    unhealthyThreshold: z.coerce.number().int().min(1).max(10),
    healthyThreshold: z.coerce.number().int().min(1).max(10).default(2),
    expectedStatusCode: z.coerce.number().int().min(200).max(599).default(200),
  }),
  listener: z.object({
    host: z.union([z.literal("*"), gatewayHostSchema]),
    protocol: networkProtocolSchema,
    port: portNumberSchema,
    sslSettingName: gatewayNameSchema.optional(),
  }).superRefine((config, context) => {
    if (config.protocol === "https" && !config.sslSettingName) {
      context.addIssue({ code: "custom", path: ["sslSettingName"], message: "HTTPS listeners must reference an SSL setting" });
    }
  }),
  routing_rule: z.object({
    listenerName: gatewayNameSchema,
    pathPrefix: z.string().regex(/^\/[a-zA-Z0-9._~/*?=&%-]*$/).refine((path) => !path.includes(".."), "Path traversal is not allowed"),
    backendPoolName: gatewayNameSchema,
    backendSettingName: gatewayNameSchema,
    priority: z.coerce.number().int().min(1).max(20000),
  }),
  ssl_setting: z.object({
    hostname: gatewayHostSchema,
    certificateSource: z.enum(["external", "uploaded"]).default("external"),
    certificateSecretRef: z.string().trim().min(2).max(128)
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/)
      .refine((value) => !value.includes(".."), "Secret reference cannot contain parent path segments")
      .optional(),
    certificateUploadId: z.string().uuid().optional(),
    certificateActive: z.boolean().optional(),
    tlsMinimumVersion: z.enum(["1.2", "1.3"]),
  }).superRefine((config, context) => {
    if (config.certificateSource === "external" && !config.certificateSecretRef) {
      context.addIssue({ code: "custom", path: ["certificateSecretRef"], message: "External certificates require a secret reference" });
    }
    if (config.certificateSource === "uploaded" && (!config.certificateUploadId || config.certificateActive !== true)) {
      context.addIssue({ code: "custom", path: ["certificateUploadId"], message: "Uploaded certificates must be installed on the live WAF" });
    }
  }),
  waf_policy: z.object({
    mode: z.enum(["detection", "prevention"]),
    ruleset: z.enum(["OWASP CRS 3.3", "OWASP CRS 4.x"]),
    anomalyThreshold: z.coerce.number().int().min(1).max(20),
    enabled: z.boolean(),
    managedRuleGroups: z.array(wafManagedRuleGroupSchema).max(12).default([
      "GENERAL", "SQLI", "XSS", "LFI", "RFI", "RCE", "PHP", "NodeJS",
      "PROTOCOL-ATTACK", "PROTOCOL-ENFORCEMENT", "METHOD-ENFORCEMENT", "SESSION-FIXATION",
    ]).superRefine((groups, context) => {
      if (new Set(groups).size !== groups.length) {
        context.addIssue({ code: "custom", message: "Managed rule groups must be unique" });
      }
    }),
    customRules: z.array(wafCustomRuleSchema).max(50).default([]).superRefine((rules, context) => {
      const names = new Set<string>();
      rules.forEach((rule, index) => {
        const key = rule.name.toLowerCase();
        if (names.has(key)) {
          context.addIssue({ code: "custom", path: [index, "name"], message: "Custom rule names must be unique" });
        }
        names.add(key);
      });
    }),
  }),
  load_balancer: loadBalancerSchema,
  load_balancer_rule: loadBalancerRuleSchema,
  apim_backend: z.object({
    baseUrl: apimBackendUrlSchema,
    description: z.string().trim().max(512).optional(),
  }),
  apim_api: z.object({
    backendName: gatewayNameSchema,
    path: apimApiPathSchema,
    version: gatewayNameSchema,
    description: z.string().trim().max(512).optional(),
    subscriptionRequired: z.boolean(),
  }),
  apim_operation: z.object({
    apiName: gatewayNameSchema,
    method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]),
    path: apimApiPathSchema,
    description: z.string().trim().max(512).optional(),
  }),
  apim_product: z.object({
    description: z.string().trim().max(512).optional(),
    apiNames: apimApiNamesSchema,
    published: z.boolean(),
    approvalRequired: z.boolean(),
  }),
  apim_subscription: z.object({
    productName: gatewayNameSchema,
    ownerEmail: z.string().trim().email().max(254),
    state: z.enum(["active", "suspended"]),
  }),
  apim_policy: apimPolicySchema,
  edge_endpoint: z.object({
    hostname: gatewayHostSchema,
    enabled: z.boolean(),
  }),
  origin_group: z.object({
    origins: z.array(z.object({
      host: gatewayHostSchema,
      port: portNumberSchema,
      protocol: networkProtocolSchema,
      weight: z.coerce.number().int().min(1).max(100).default(1),
      priority: z.coerce.number().int().min(1).max(5).default(1),
    })).min(1).max(32),
    probePath: z.string().regex(/^\/[a-zA-Z0-9._~/*?=&%-]*$/).refine((path) => !path.includes(".."), "Path traversal is not allowed"),
    probeIntervalSeconds: z.coerce.number().int().min(5).max(300),
    sampleSize: z.coerce.number().int().min(1).max(10),
    successfulSamples: z.coerce.number().int().min(1).max(10),
    latencySensitivityMs: z.coerce.number().int().min(0).max(1000),
  }).refine((config) => config.successfulSamples <= config.sampleSize, {
    path: ["successfulSamples"],
    message: "Successful samples cannot exceed the sample size",
  }),
  edge_domain: z.object({
    hostname: gatewayHostSchema,
    endpointName: gatewayNameSchema,
    validationMethod: z.enum(["cname", "dns_txt"]),
  }),
  edge_tls: z.object({
    domainName: gatewayNameSchema,
    certificateSecretRef: z.string().trim().min(2).max(128)
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/)
      .refine((value) => !value.includes(".."), "Secret reference cannot contain parent path segments"),
    minimumTlsVersion: z.enum(["1.2", "1.3"]),
  }),
  edge_route: z.object({
    endpointName: gatewayNameSchema,
    domainName: gatewayNameSchema.optional(),
    originGroupName: gatewayNameSchema,
    pathPatterns: z.array(
      z.string().regex(/^\/[a-zA-Z0-9._~/*?=&%-]*$/).refine((path) => !path.includes(".."), "Path traversal is not allowed"),
    ).min(1).max(32),
    forwardingProtocol: z.enum(["http_only", "https_only", "match_incoming"]),
    httpsRedirect: z.boolean(),
    compressionEnabled: z.boolean(),
  }),
  edge_rule_set: z.object({
    routeName: gatewayNameSchema,
    matchType: z.enum(["url_path", "request_header", "query_string"]),
    selector: z.string().trim().min(1).max(128).regex(/^[a-zA-Z0-9_-]+$/).optional(),
    operator: z.enum(["equals", "contains", "begins_with"]),
    matchValue: z.string().trim().min(1).max(512).refine((value) => !/[\r\n]/.test(value), "Newlines are not allowed"),
    action: z.enum(["redirect", "rewrite", "add_response_header", "block"]),
    actionValue: z.string().trim().max(512).refine((value) => !/[\r\n]/.test(value), "Newlines are not allowed").optional(),
  }).superRefine((config, context) => {
    if (config.matchType !== "url_path" && !config.selector) {
      context.addIssue({ code: "custom", path: ["selector"], message: "A header or query parameter name is required for this match type" });
    }
    if (config.action !== "block" && !config.actionValue) {
      context.addIssue({ code: "custom", path: ["actionValue"], message: "This action requires a value" });
    }
    if (config.action === "redirect" && config.actionValue && !/^\/(?!\/)[a-zA-Z0-9._~/*?=&%-]*$/.test(config.actionValue) && !/^https:\/\/[a-zA-Z0-9.-]+(?::\d{1,5})?(?:\/[a-zA-Z0-9._~/*?=&%-]*)?$/.test(config.actionValue)) {
      context.addIssue({ code: "custom", path: ["actionValue"], message: "Use a relative path or HTTPS URL for redirects" });
    }
    if (config.action === "rewrite" && config.actionValue && (!/^\/[a-zA-Z0-9._~/*?=&%-]*$/.test(config.actionValue) || config.actionValue.includes(".."))) {
      context.addIssue({ code: "custom", path: ["actionValue"], message: "Use a safe internal path for rewrites" });
    }
    if (config.action === "add_response_header" && config.actionValue && !/^[a-zA-Z0-9-]+:\s*[^:\r\n]*$/.test(config.actionValue)) {
      context.addIssue({ code: "custom", path: ["actionValue"], message: "Use a header name and value separated by a colon" });
    }
  }),
  edge_cache: z.object({
    routeName: gatewayNameSchema,
    behavior: z.enum(["disabled", "ignore_query_string", "use_query_string"]),
    queryStringParameters: z.array(z.string().trim().min(1).max(64).regex(/^[a-zA-Z0-9._~-]+$/)).max(32),
    defaultTtlSeconds: z.coerce.number().int().min(0).max(86400),
    compressionEnabled: z.boolean(),
  }),
  edge_waf: z.object({
    endpointName: gatewayNameSchema,
    mode: z.enum(["detection", "prevention"]),
    ruleset: z.enum(["OWASP CRS 3.3", "OWASP CRS 4.x"]),
    anomalyThreshold: z.coerce.number().int().min(1).max(20),
    botProtection: z.boolean(),
  }),
  traffic_profile: z.object({
    dnsName: gatewayHostSchema,
    routingMethod: z.enum(["priority", "weighted", "performance", "geographic", "multivalue", "subnet"]),
    dnsTtlSeconds: z.coerce.number().int().min(0).max(86400),
    monitorProtocol: networkProtocolSchema,
    monitorPort: portNumberSchema,
    monitorPath: z.string().regex(/^\/[a-zA-Z0-9._~/*?=&%-]*$/).refine((path) => !path.includes(".."), "Path traversal is not allowed"),
    monitorIntervalSeconds: z.coerce.number().int().min(10).max(120),
    toleratedFailures: z.coerce.number().int().min(1).max(10),
  }),
  traffic_endpoint: z.object({
    profileName: gatewayNameSchema,
    endpointType: z.enum(["external_endpoint", "nested_endpoint", "azure_endpoint"]),
    target: gatewayHostSchema,
    priority: z.coerce.number().int().min(1).max(100),
    weight: z.coerce.number().int().min(1).max(1000),
    geographicLocation: z.string().trim().max(64).regex(/^[a-zA-Z0-9 -]*$/).optional(),
    sourceCidrs: z.array(z.string().max(64).refine((value) => {
      const parts = value.split("/");
      if (parts.length > 2 || isIP(parts[0]) === 0) return false;
      if (parts.length === 1) return true;
      if (!/^\d+$/.test(parts[1])) return false;
      const prefix = Number(parts[1]);
      return prefix >= 0 && prefix <= (isIP(parts[0]) === 4 ? 32 : 128);
    }, "Enter an IPv4/IPv6 address or CIDR range")).max(50),
    enabled: z.boolean(),
  }),
  network_security_group: networkSecurityGroupSchema,
  nsg_rule: nsgRuleSchema,
  url_rule: urlRuleSchema,
} satisfies Record<GatewayConfigKind, z.ZodTypeAny>;

const sslCertificateUploadRequestSchema = z.object({
  name: gatewayNameSchema,
  config: z.object({
    hostname: gatewayHostSchema,
    tlsMinimumVersion: z.enum(["1.2", "1.3"]),
  }),
  format: z.enum(["pem", "pfx"]),
  certificateBase64: z.string().max(700000).optional(),
  privateKeyBase64: z.string().max(700000).optional(),
  bundleBase64: z.string().max(700000).optional(),
  password: z.string().max(1024).refine((value) => !/[\r\n]/.test(value), "Password cannot contain line breaks").optional(),
}).superRefine((request, context) => {
  if (request.format === "pem" && (!request.certificateBase64 || !request.privateKeyBase64)) {
    context.addIssue({ code: "custom", path: ["certificateBase64"], message: "PEM uploads require both a certificate and a private key file" });
  }
  if (request.format === "pfx" && !request.bundleBase64) {
    context.addIssue({ code: "custom", path: ["bundleBase64"], message: "PFX/PKCS#12 uploads require a bundle file" });
  }
});

function gatewayModuleForKind(kind: GatewayConfigKind): PermissionModule {
  if (kind === "waf_policy") return "waf";
  if (kind === "load_balancer" || kind === "load_balancer_rule") return "load_balancer";
  if (kind.startsWith("apim_")) return "api_management";
  if (kind.startsWith("edge_") || kind === "origin_group") return "edge_delivery";
  if (kind.startsWith("traffic_")) return "traffic_manager";
  if (kind === "network_security_group" || kind === "nsg_rule" || kind === "url_rule") return "network_security";
  return "application_gateway";
}

function gatewayConfigReferences(kind: GatewayConfigKind, config: Record<string, unknown>) {
  const refs: { kind: GatewayConfigKind; name: string }[] = [];
  if (kind === "listener" && config.sslSettingName) refs.push({ kind: "ssl_setting", name: String(config.sslSettingName) });
  if (kind === "health_probe") refs.push({ kind: "backend_pool", name: String(config.backendPoolName) });
  if (kind === "routing_rule") {
    refs.push(
      { kind: "listener", name: String(config.listenerName) },
      { kind: "backend_pool", name: String(config.backendPoolName) },
      { kind: "backend_setting", name: String(config.backendSettingName) },
    );
  }
  if (kind === "load_balancer") {
    if (config.backendPoolName) refs.push({ kind: "backend_pool", name: String(config.backendPoolName) });
    if (config.healthProbeName) refs.push({ kind: "health_probe", name: String(config.healthProbeName) });
  }
  if (kind === "load_balancer_rule") refs.push({ kind: "load_balancer", name: String(config.loadBalancerName) });
  if (kind === "apim_api") refs.push({ kind: "apim_backend", name: String(config.backendName) });
  if (kind === "apim_operation" || kind === "apim_policy") refs.push({ kind: "apim_api", name: String(config.apiName) });
  if (kind === "apim_product" && Array.isArray(config.apiNames)) {
    for (const name of config.apiNames) refs.push({ kind: "apim_api", name: String(name) });
  }
  if (kind === "apim_subscription") refs.push({ kind: "apim_product", name: String(config.productName) });
  if (kind === "edge_domain") refs.push({ kind: "edge_endpoint", name: String(config.endpointName) });
  if (kind === "edge_tls") refs.push({ kind: "edge_domain", name: String(config.domainName) });
  if (kind === "edge_route") {
    refs.push(
      { kind: "edge_endpoint", name: String(config.endpointName) },
      { kind: "origin_group", name: String(config.originGroupName) },
    );
    if (config.domainName) refs.push({ kind: "edge_domain", name: String(config.domainName) });
  }
  if (kind === "edge_rule_set" || kind === "edge_cache") {
    refs.push({ kind: "edge_route", name: String(config.routeName) });
  }
  if (kind === "edge_waf") refs.push({ kind: "edge_endpoint", name: String(config.endpointName) });
  if (kind === "traffic_endpoint") refs.push({ kind: "traffic_profile", name: String(config.profileName) });
  if (kind === "nsg_rule") refs.push({ kind: "network_security_group", name: String(config.networkSecurityGroupName) });
  if (kind === "url_rule") refs.push({ kind: "network_security_group", name: String(config.networkSecurityGroupName) });
  return refs;
}

const editableGatewayConfigKinds = new Set<GatewayConfigKind>([
  "backend_pool",
  "backend_setting",
  "health_probe",
  "listener",
  "routing_rule",
  "ssl_setting",
  "waf_policy",
  "load_balancer",
  "load_balancer_rule",
  "apim_backend",
  "apim_api",
  "apim_operation",
  "apim_product",
  "apim_subscription",
  "apim_policy",
  "edge_endpoint",
  "origin_group",
  "edge_domain",
  "edge_tls",
  "edge_route",
  "edge_rule_set",
  "edge_cache",
  "edge_waf",
  "traffic_profile",
  "traffic_endpoint",
  "network_security_group",
  "nsg_rule",
  "url_rule",
]);

async function hasGatewayConfigDependents(
  client: PoolClient,
  kind: GatewayConfigKind,
  name: string,
): Promise<boolean> {
  const result = await client.query(
    `SELECT 1 FROM gateway_configs WHERE
       ($1 = 'ssl_setting' AND kind = 'listener' AND lower(config->>'sslSettingName') = lower($2)) OR
       ($1 = 'backend_pool' AND (
         (kind = 'health_probe' AND lower(config->>'backendPoolName') = lower($2)) OR
         (kind = 'routing_rule' AND lower(config->>'backendPoolName') = lower($2)) OR
         (kind = 'load_balancer' AND lower(config->>'backendPoolName') = lower($2))
       )) OR
       ($1 = 'backend_setting' AND kind = 'routing_rule' AND lower(config->>'backendSettingName') = lower($2)) OR
       ($1 = 'listener' AND kind = 'routing_rule' AND lower(config->>'listenerName') = lower($2)) OR
       ($1 = 'health_probe' AND kind = 'load_balancer' AND lower(config->>'healthProbeName') = lower($2)) OR
       ($1 = 'load_balancer' AND kind = 'load_balancer_rule' AND lower(config->>'loadBalancerName') = lower($2)) OR
       ($1 = 'apim_backend' AND kind = 'apim_api' AND lower(config->>'backendName') = lower($2)) OR
       ($1 = 'apim_api' AND (
         (kind IN ('apim_operation', 'apim_policy') AND lower(config->>'apiName') = lower($2)) OR
         (kind = 'apim_product' AND EXISTS (
           SELECT 1 FROM jsonb_array_elements_text(config->'apiNames') AS api_names(api_name)
           WHERE lower(api_names.api_name) = lower($2)
         ))
       )) OR
       ($1 = 'apim_product' AND kind = 'apim_subscription' AND lower(config->>'productName') = lower($2)) OR
       ($1 = 'edge_endpoint' AND (
         (kind = 'edge_domain' AND lower(config->>'endpointName') = lower($2)) OR
         (kind = 'edge_route' AND lower(config->>'endpointName') = lower($2)) OR
         (kind = 'edge_waf' AND lower(config->>'endpointName') = lower($2))
       )) OR
       ($1 = 'origin_group' AND kind = 'edge_route' AND lower(config->>'originGroupName') = lower($2)) OR
       ($1 = 'edge_domain' AND (
         (kind = 'edge_tls' AND lower(config->>'domainName') = lower($2)) OR
         (kind = 'edge_route' AND lower(config->>'domainName') = lower($2))
       )) OR
       ($1 = 'edge_route' AND (
         (kind = 'edge_rule_set' AND lower(config->>'routeName') = lower($2)) OR
         (kind = 'edge_cache' AND lower(config->>'routeName') = lower($2))
       )) OR
       ($1 = 'traffic_profile' AND kind = 'traffic_endpoint' AND lower(config->>'profileName') = lower($2)) OR
       ($1 = 'network_security_group' AND (
         (kind = 'nsg_rule' AND lower(config->>'networkSecurityGroupName') = lower($2)) OR
         (kind = 'url_rule' AND lower(config->>'networkSecurityGroupName') = lower($2))
       ))
     LIMIT 1`,
    [kind, name],
  );
  return (result.rowCount ?? 0) > 0;
}

function mayManageGatewayConfig(user: AuthenticatedUser, kind: GatewayConfigKind, level: PermissionLevel): boolean {
  return hasModulePermission(user, gatewayModuleForKind(kind), level);
}

async function ensureLoadBalancerRuntimePorts(client: PoolClient): Promise<void> {
  await client.query("SELECT pg_advisory_xact_lock(hashtextextended('load-balancer-runtime-ports', 0))");
  const configs = await client.query(
    `SELECT id, kind, config FROM gateway_configs
     WHERE kind IN ('load_balancer', 'load_balancer_rule')
     ORDER BY id FOR UPDATE`,
  );
  const usedPorts = new Set<number>();
  for (const row of configs.rows as { id: string; kind: "load_balancer" | "load_balancer_rule"; config: Record<string, unknown> }[]) {
    const updatedConfig = withRuntimePorts(row.kind, row.config, usedPorts);
    if (JSON.stringify(updatedConfig) !== JSON.stringify(row.config)) {
      await client.query("UPDATE gateway_configs SET config = $2::jsonb WHERE id = $1", [row.id, JSON.stringify(updatedConfig)]);
    }
  }
}

async function attachLoadBalancerRuntimePorts(
  client: PoolClient,
  id: string,
  kind: "load_balancer" | "load_balancer_rule",
  config: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const existing = await client.query(
    `SELECT kind, config FROM gateway_configs
     WHERE kind IN ('load_balancer', 'load_balancer_rule') AND id <> $1
     ORDER BY id`,
    [id],
  );
  const usedPorts = new Set<number>();
  for (const row of existing.rows as { kind: "load_balancer" | "load_balancer_rule"; config: Record<string, unknown> }[]) {
    for (const port of collectRuntimePorts(row.kind, row.config)) usedPorts.add(port);
  }
  const updatedConfig = withRuntimePorts(kind, config, usedPorts);
  const updated = await client.query(
    `UPDATE gateway_configs SET config = $2::jsonb
     WHERE id = $1 RETURNING id, kind, name, config, created_at`,
    [id, JSON.stringify(updatedConfig)],
  );
  return updated.rows[0] as Record<string, unknown>;
}

type PolicyDefinition = {
  path: string;
  table: "ip_rules" | "domain_rules" | "port_policies";
  columns: string[];
  schema: z.ZodType;
  values: (data: Record<string, unknown>, userId: string) => unknown[];
  module: PermissionModule;
  resourceType: string;
};

function isUniqueViolation(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "23505";
}

function isAuthorizedNsgEnforcerRequest(req: Request): boolean {
  const authorization = req.headers.authorization;
  const expectedToken = process.env.NSG_ENFORCER_TOKEN;
  if (typeof authorization !== "string" || !authorization.startsWith("Bearer ") || !expectedToken) return false;
  const supplied = Buffer.from(authorization.slice(7));
  const expected = Buffer.from(expectedToken);
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

async function markNsgPolicyPending(client: PoolClient, groupName: string): Promise<void> {
  await client.query(
    `INSERT INTO nsg_policy_states (network_security_group_id, status)
     SELECT id, 'pending' FROM gateway_configs
     WHERE kind = 'network_security_group' AND lower(name) = lower($1)
     ON CONFLICT (network_security_group_id)
     DO UPDATE SET status = 'pending', updated_at = now()`,
    [groupName],
  );
}

async function lockNsgPolicyGroups(client: PoolClient, groupNames: string[]): Promise<void> {
  const names = [...new Set(groupNames.map((name) => name.trim()).filter(Boolean))]
    .sort((left, right) => left.toLowerCase().localeCompare(right.toLowerCase()));
  for (const name of names) {
    const group = await client.query(
      "SELECT id FROM gateway_configs WHERE kind = 'network_security_group' AND lower(name) = lower($1)",
      [name],
    );
    if (group.rowCount === 0) throw new Error(`Network security group "${name}" must be saved first`);
    await client.query(
      "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
      [`nsg-policy:${group.rows[0].id}`],
    );
  }
}

async function loadNsgPolicySnapshot(client: PoolClient, groupId: string): Promise<{ snapshot?: NsgPolicySnapshot; errors: string[] }> {
  const groupResult = await client.query(
    "SELECT id, name, config FROM gateway_configs WHERE id = $1 AND kind = 'network_security_group'",
    [groupId],
  );
  if (groupResult.rowCount === 0) return { errors: ["Network security group not found."] };
  const group = groupResult.rows[0] as { id: string; name: string; config: unknown };
  const parsedGroup = networkSecurityGroupSchema.safeParse(group.config);
  if (!parsedGroup.success) return { errors: ["The network security group configuration is invalid."] };
  const result = await client.query(
    `SELECT id, kind, name, config
     FROM gateway_configs
     WHERE kind IN ('nsg_rule', 'url_rule')
       AND lower(config->>'networkSecurityGroupName') = lower($1)
     ORDER BY (config->>'priority')::bigint, created_at, id`,
    [group.name],
  );
  const snapshot: NsgPolicySnapshot = {
    id: group.id,
    name: group.name,
    config: parsedGroup.data,
    ipRules: result.rows
      .filter((rule: { kind: string }) => rule.kind === "nsg_rule")
      .map((rule: { id: string; name: string; config: Record<string, unknown> }) => ({ id: rule.id, name: rule.name, config: rule.config })),
    urlRules: result.rows
      .filter((rule: { kind: string }) => rule.kind === "url_rule")
      .map((rule: { id: string; name: string; config: Record<string, unknown> }) => ({ id: rule.id, name: rule.name, config: rule.config })),
  };
  const validated = validateNsgPolicySnapshot(snapshot);
  return { snapshot, errors: validated.errors };
}

function hashNsgPolicySnapshot(snapshot: NsgPolicySnapshot): string {
  return createHash("sha256").update(JSON.stringify(snapshot)).digest("hex");
}

async function callNsgEnforcer(path: string, method: "GET" | "POST", body?: unknown): Promise<Record<string, unknown>> {
  const baseUrl = process.env.NSG_ENFORCER_URL;
  const token = process.env.NSG_ENFORCER_TOKEN;
  if (!baseUrl || !token) throw new Error("The NSG enforcement gateway is not configured");
  const response = await fetch(new URL(path, baseUrl), {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(10_000),
  });
  const text = await response.text();
  let result: Record<string, unknown> = {};
  try {
    result = text ? JSON.parse(text) as Record<string, unknown> : {};
  } catch {
    throw new Error("The NSG enforcement gateway returned an unreadable response");
  }
  if (!response.ok) {
    const message = typeof result.error === "string" ? result.error : `The NSG enforcement gateway returned HTTP ${response.status}`;
    throw new Error(message);
  }
  return result;
}

async function deployNsgPolicy(
  groupId: string,
  userId: string,
  snapshot: NsgPolicySnapshot,
  action: "apply" | "rollback" | "deactivate",
  rollbackOf?: string,
  expectedHash?: string,
): Promise<Record<string, unknown>> {
  const client = await pool.connect();
  const deploymentId = randomUUID();
  let targetSnapshot = snapshot;
  let groupName = snapshot.name;
  let previousDeploymentId: string | null = null;
  let previousSnapshot: NsgPolicySnapshot | null = null;
  let engineApplied = false;
  let deploymentInserted = false;
  let transactionOpen = false;
  try {
    await client.query("SELECT pg_advisory_lock(hashtextextended($1, 0))", [`nsg-policy:${groupId}`]);
    const group = await client.query(
      "SELECT id, name FROM gateway_configs WHERE id = $1 AND kind = 'network_security_group'",
      [groupId],
    );
    if (group.rowCount === 0) throw new Error("Network security group not found");
    groupName = String(group.rows[0].name);
    if (action === "apply" && expectedHash) {
      const current = await loadNsgPolicySnapshot(client, groupId);
      if (!current.snapshot || current.errors.length) throw new Error(current.errors.join(" ") || "NSG policy is invalid");
      if (hashNsgPolicySnapshot(current.snapshot) !== expectedHash) {
        throw new Error("NSG rules changed after preview. Validate the latest version before applying.");
      }
      targetSnapshot = current.snapshot;
    }
    if (targetSnapshot.id !== groupId) throw new Error("The previewed policy no longer matches this NSG");
    const validation = validateNsgPolicySnapshot(targetSnapshot);
    if (action !== "deactivate" && !validation.snapshot) {
      throw new Error(validation.errors.join(" "));
    }

    await client.query("BEGIN");
    transactionOpen = true;
    const state = await client.query(
      "SELECT active_deployment_id FROM nsg_policy_states WHERE network_security_group_id = $1 FOR UPDATE",
      [groupId],
    );
    previousDeploymentId = state.rows[0]?.active_deployment_id ?? null;
    if (previousDeploymentId) {
      const previous = await client.query(
        "SELECT snapshot FROM nsg_policy_deployments WHERE id = $1 AND status = 'applied'",
        [previousDeploymentId],
      );
      if (previous.rowCount) previousSnapshot = previous.rows[0].snapshot as NsgPolicySnapshot;
    }
    await client.query(
      `INSERT INTO nsg_policy_deployments
         (id, network_security_group_id, network_security_group_name, action, status, snapshot, rollback_of, created_by)
       VALUES ($1, $2, $3, $4, 'pending', $5::jsonb, $6, $7)`,
      [deploymentId, groupId, groupName, action, JSON.stringify(targetSnapshot), rollbackOf ?? null, userId],
    );
    deploymentInserted = true;
    await client.query(
      `INSERT INTO nsg_policy_states (network_security_group_id, status)
       VALUES ($1, 'applying')
       ON CONFLICT (network_security_group_id)
       DO UPDATE SET status = 'applying', updated_at = now()`,
      [groupId],
    );
    await client.query(
      "UPDATE nsg_policy_deployments SET status = 'applying' WHERE id = $1",
      [deploymentId],
    );
    await client.query("COMMIT");
    transactionOpen = false;

    let deployError: unknown;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const result = await callNsgEnforcer("/_internal/nsg/apply", "POST", {
          deploymentId,
          groupId,
          action: action === "deactivate" ? "deactivate" : "apply",
          snapshot: targetSnapshot,
        });
        if (result.status !== "applied") throw new Error("The enforcement gateway did not confirm the policy");
        engineApplied = true;
        deployError = undefined;
        break;
      } catch (error) {
        deployError = error;
      }
    }
    if (deployError) throw deployError;

    await client.query("BEGIN");
    transactionOpen = true;
    await client.query(
      `UPDATE nsg_policy_deployments
       SET status = 'applied', applied_at = now(), error = NULL
       WHERE id = $1`,
      [deploymentId],
    );
    await client.query(
      `UPDATE nsg_policy_states
       SET status = 'applied', active_deployment_id = $2, updated_at = now()
       WHERE network_security_group_id = $1`,
      [groupId, action === "deactivate" ? null : deploymentId],
    );
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, $2, 'network_security_group', $3, $4::jsonb)`,
      [userId, `nsg.policy.${action}`, groupId, JSON.stringify({ deploymentId, rollbackOf: rollbackOf ?? null, snapshot: targetSnapshot })],
    );
    const saved = await client.query(
      "SELECT id, network_security_group_name, action, status, error, rollback_of, created_at, applied_at FROM nsg_policy_deployments WHERE id = $1",
      [deploymentId],
    );
    await client.query("COMMIT");
    transactionOpen = false;
    return saved.rows[0] as Record<string, unknown>;
  } catch (error) {
    if (transactionOpen) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error("Could not roll back NSG deployment transaction", rollbackError);
      }
    }
    if (engineApplied) {
      try {
        await callNsgEnforcer("/_internal/nsg/apply", "POST", previousSnapshot
          ? {
            deploymentId: previousDeploymentId,
            groupId,
            action: "apply",
            snapshot: previousSnapshot,
          }
          : {
            deploymentId: randomUUID(),
            groupId,
            action: "deactivate",
            snapshot: targetSnapshot,
          });
      } catch (restoreError) {
        console.error("Could not restore the last known-good NSG policy", restoreError);
      }
    }
    const message = error instanceof Error ? error.message : "NSG policy deployment failed";
    if (deploymentInserted) {
      try {
        await client.query("BEGIN");
        await client.query(
          "UPDATE nsg_policy_deployments SET status = 'failed', error = $2 WHERE id = $1",
          [deploymentId, message.slice(0, 1000)],
        );
        await client.query(
          `UPDATE nsg_policy_states
           SET status = 'failed', active_deployment_id = $2, updated_at = now()
           WHERE network_security_group_id = $1`,
          [groupId, previousDeploymentId],
        );
        await client.query(
          `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
           VALUES ($1, 'nsg.policy.failed', 'network_security_group', $2, $3::jsonb)`,
          [userId, groupId, JSON.stringify({ deploymentId, action, error: message.slice(0, 1000) })],
        );
        await client.query("COMMIT");
      } catch (failureRecordError) {
        try {
          await client.query("ROLLBACK");
        } catch (rollbackError) {
          console.error("Could not roll back failed NSG deployment status", rollbackError);
        }
        console.error("Could not persist failed NSG deployment status", failureRecordError);
      }
    }
    throw new Error(message);
  } finally {
    try {
      await client.query("SELECT pg_advisory_unlock(hashtextextended($1, 0))", [`nsg-policy:${groupId}`]);
    } catch (unlockError) {
      console.error("Could not release NSG deployment lock", unlockError);
    }
    client.release();
  }
}

function registerPolicyRoutes(definition: PolicyDefinition) {
  const { path, table, columns, schema, values, module, resourceType } = definition;
  const columnList = [...columns, "created_by"].join(", ");
  const placeholders = [...columns, "created_by"].map((_, index) => `$${index + 1}`).join(", ");

  app.get(path, requireAuth, requireModulePermission(module, "read"), async (_req, res, next) => {
    try {
      const result = await pool.query(`SELECT * FROM ${table} ORDER BY created_at DESC`);
      res.json({ rules: result.rows });
    } catch (error) {
      next(error);
    }
  });

  app.post(path, requireAuth, requireModulePermission(module, "operate"), async (req: AuthenticatedRequest, res, next) => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid policy details", details: parsed.error.flatten().fieldErrors });
      return;
    }

    let client: PoolClient | undefined;
    try {
      client = await pool.connect();
      await client.query("BEGIN");
      const result = await client.query(
        `INSERT INTO ${table} (${columnList}) VALUES (${placeholders}) RETURNING *`,
        [...values(parsed.data as Record<string, unknown>, req.user!.sub)],
      );
      const rule = result.rows[0] as Record<string, unknown>;
      await client.query(
        `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
         VALUES ($1, $2, $3, $4, $5::jsonb)`,
        [req.user!.sub, `${resourceType}.created`, resourceType, rule.id, JSON.stringify(rule)],
      );
      await client.query("COMMIT");
      res.status(201).json({ rule });
    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (rollbackError) {
          next(rollbackError);
          return;
        }
      }
      if (isUniqueViolation(error)) {
        res.status(409).json({ error: "A rule already exists for that value and direction" });
        return;
      }
      next(error);
    } finally {
      client?.release();
    }
  });

  app.delete(`${path}/:id`, requireAuth, requireModulePermission(module, "admin"), async (req: AuthenticatedRequest, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success) {
      res.status(400).json({ error: "Invalid rule id" });
      return;
    }
    let client: PoolClient | undefined;
    try {
      client = await pool.connect();
      await client.query("BEGIN");
      const result = await client.query(`DELETE FROM ${table} WHERE id = $1 RETURNING *`, [id.data]);
      if (result.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(404).json({ error: "Rule not found" });
        return;
      }
      const rule = result.rows[0] as Record<string, unknown>;
      await client.query(
        `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
         VALUES ($1, $2, $3, $4, $5::jsonb)`,
        [req.user!.sub, `${resourceType}.deleted`, resourceType, rule.id, JSON.stringify(rule)],
      );
      await client.query("COMMIT");
      res.status(200).json({ rule });
    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (rollbackError) {
          next(rollbackError);
          return;
        }
      }
      next(error);
    } finally {
      client?.release();
    }
  });
}

registerPolicyRoutes({
  path: "/api/ip-rules",
  table: "ip_rules",
  columns: ["address_cidr", "direction", "action", "expires_at", "note"],
  schema: ipRuleSchema,
  values: (data, userId) => [data.address, data.direction, data.action, data.expiresAt ?? null, data.note, userId],
  module: "ip_management",
  resourceType: "ip_rule",
});

registerPolicyRoutes({
  path: "/api/domain-rules",
  table: "domain_rules",
  columns: ["domain", "direction", "action", "note"],
  schema: domainRuleSchema,
  values: (data, userId) => [data.domain, data.direction, data.action, data.note, userId],
  module: "ip_management",
  resourceType: "domain_rule",
});

registerPolicyRoutes({
  path: "/api/port-policies",
  table: "port_policies",
  columns: ["port", "protocol", "direction", "action", "note"],
  schema: portPolicySchema,
  values: (data, userId) => [data.port, data.protocol, data.direction, data.action, data.note, userId],
  module: "port_management",
  resourceType: "port_policy",
});

app.get("/internal/nsg-policies", async (req, res, next) => {
  if (!isAuthorizedNsgEnforcerRequest(req)) {
    res.status(404).json({ error: "Not found" });
    return;
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const interrupted = await client.query(
      `UPDATE nsg_policy_deployments SET status = 'failed', error = 'Enforcement service restarted during deployment'
       WHERE status = 'applying' RETURNING id, network_security_group_id, created_by`,
    );
    for (const deployment of interrupted.rows) {
      if (deployment.network_security_group_id) {
        await client.query(
          "UPDATE nsg_policy_states SET status = 'failed', updated_at = now() WHERE network_security_group_id = $1 AND status = 'applying'",
          [deployment.network_security_group_id],
        );
      }
      await client.query(
        `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
         VALUES ($1, 'nsg.policy.failed', 'network_security_group', $2, $3::jsonb)`,
        [deployment.created_by, deployment.network_security_group_id, JSON.stringify({ deploymentId: deployment.id, error: "Enforcement service restarted during deployment" })],
      );
    }
    const result = await client.query(
      `SELECT d.id AS "deploymentId", d.snapshot
       FROM nsg_policy_states s
       JOIN nsg_policy_deployments d ON d.id = s.active_deployment_id
       WHERE d.status = 'applied'`,
    );
    await client.query("COMMIT");
    res.json({ policies: result.rows });
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (rollbackError) {
      next(rollbackError);
      return;
    }
    next(error);
  } finally {
    client.release();
  }
});

app.get("/internal/load-balancers", async (req, res, next) => {
  if (!isAuthorizedNsgEnforcerRequest(req)) {
    res.status(404).json({ error: "Not found" });
    return;
  }
  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    await ensureLoadBalancerRuntimePorts(client);
    const result = await client.query(
      `SELECT load_balancer.id, load_balancer.name, load_balancer.config->>'algorithm' AS algorithm,
              load_balancer.config->'runtimePorts' AS "runtimePorts",
              CASE WHEN load_balancer.config ? 'targets' THEN load_balancer.config->'targets'
                   ELSE COALESCE(backend_pool.config->'targets', '[]'::jsonb)
              END AS targets
       FROM gateway_configs AS load_balancer
       LEFT JOIN gateway_configs AS backend_pool
         ON backend_pool.kind = 'backend_pool'
        AND lower(backend_pool.name) = lower(load_balancer.config->>'backendPoolName')
       WHERE load_balancer.kind = 'load_balancer'`,
    );
    const ruleResult = await client.query(
      `SELECT rule.id, rule.name,
              load_balancer.id AS "loadBalancerId",
              rule.config->>'protocol' AS protocol,
              (rule.config->>'frontendPort')::integer AS "frontendPort",
              (rule.config->>'backendPort')::integer AS "backendPort",
              (rule.config->>'runtimePort')::integer AS "runtimePort"
       FROM gateway_configs AS rule
       JOIN gateway_configs AS load_balancer
         ON load_balancer.kind = 'load_balancer'
        AND lower(load_balancer.name) = lower(rule.config->>'loadBalancerName')
       WHERE rule.kind = 'load_balancer_rule'
       ORDER BY rule.id`,
    );
    await client.query("COMMIT");
    const loadBalancers = result.rows.map((row: {
      id: string;
      name: string;
      algorithm: string;
      runtimePorts: { http: number; https: number };
      targets: { host: string; port: number; protocol: string; weight: number; basePath?: string }[];
    }) => row);
    res.json({ loadBalancers, rules: ruleResult.rows });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.get(
  "/api/network-security-groups/:id/deployments",
  requireAuth,
  requireModulePermission("network_security", "read"),
  async (req, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success) {
      res.status(400).json({ error: "Invalid network security group id" });
      return;
    }
    try {
      const [group, state, deployments] = await Promise.all([
        pool.query("SELECT id, name FROM gateway_configs WHERE id = $1 AND kind = 'network_security_group'", [id.data]),
        pool.query("SELECT status, active_deployment_id FROM nsg_policy_states WHERE network_security_group_id = $1", [id.data]),
        pool.query(
          `SELECT id, action, status, error, rollback_of, created_at, applied_at
           FROM nsg_policy_deployments WHERE network_security_group_id = $1
           ORDER BY created_at DESC LIMIT 50`,
          [id.data],
        ),
      ]);
      if (group.rowCount === 0) {
        res.status(404).json({ error: "Network security group not found" });
        return;
      }
      res.json({
        group: group.rows[0],
        state: state.rows[0] ?? { status: "pending", active_deployment_id: null },
        deployments: deployments.rows,
      });
    } catch (error) {
      next(error);
    }
  },
);

app.post(
  "/api/network-security-groups/:id/preview",
  requireAuth,
  requireModulePermission("network_security", "operate"),
  async (req, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success) {
      res.status(400).json({ error: "Invalid network security group id" });
      return;
    }
    const client = await pool.connect();
    try {
      const { snapshot, errors } = await loadNsgPolicySnapshot(client, id.data);
      if (!snapshot) {
        res.status(404).json({ error: errors.join(" ") });
        return;
      }
      res.json({
        valid: errors.length === 0,
        errors,
        confirmationHash: hashNsgPolicySnapshot(snapshot),
        summary: {
          groupName: snapshot.name,
          scope: snapshot.config.resourceScope,
          defaultAction: snapshot.config.defaultAction,
          ipRuleCount: snapshot.ipRules.length,
          enabledIpRuleCount: snapshot.ipRules.filter((rule) => rule.config.enabled === true).length,
          urlRuleCount: snapshot.urlRules.length,
          enabledUrlRuleCount: snapshot.urlRules.filter((rule) => rule.config.enabled === true).length,
        },
      });
    } catch (error) {
      next(error);
    } finally {
      client.release();
    }
  },
);

app.post(
  "/api/network-security-groups/:id/apply",
  requireAuth,
  requireModulePermission("network_security", "operate"),
  async (req: AuthenticatedRequest, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    const confirmationHash = z.string().regex(/^[a-f0-9]{64}$/).safeParse(req.body?.confirmationHash);
    if (!id.success || !confirmationHash.success) {
      res.status(400).json({ error: "A valid group id and policy preview confirmation are required" });
      return;
    }
    const client = await pool.connect();
    let snapshot: NsgPolicySnapshot | undefined;
    let errors: string[] = [];
    try {
      ({ snapshot, errors } = await loadNsgPolicySnapshot(client, id.data));
      if (!snapshot) {
        res.status(404).json({ error: errors.join(" ") });
        return;
      }
      if (errors.length) {
        res.status(400).json({ error: "This policy cannot be deployed through the selected gateway", details: errors });
        return;
      }
      if (hashNsgPolicySnapshot(snapshot) !== confirmationHash.data) {
        res.status(409).json({ error: "NSG rules changed after preview. Validate the latest version before applying." });
        return;
      }
    } catch (error) {
      next(error);
      return;
    } finally {
      client.release();
    }
    try {
      const deployment = await deployNsgPolicy(id.data, req.user!.sub, snapshot, "apply", undefined, confirmationHash.data);
      res.json({ deployment });
    } catch (error) {
      res.status(502).json({ error: error instanceof Error ? error.message : "NSG policy deployment failed" });
    }
  },
);

app.post(
  "/api/network-security-groups/:id/rollback",
  requireAuth,
  requireModulePermission("network_security", "operate"),
  async (req: AuthenticatedRequest, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    const deploymentId = z.string().uuid().safeParse(req.body?.deploymentId);
    if (!id.success || !deploymentId.success) {
      res.status(400).json({ error: "A valid NSG and previous deployment are required" });
      return;
    }
    try {
      const [group, target, active] = await Promise.all([
        pool.query("SELECT name FROM gateway_configs WHERE id = $1 AND kind = 'network_security_group'", [id.data]),
        pool.query(
          "SELECT snapshot FROM nsg_policy_deployments WHERE id = $1 AND network_security_group_id = $2 AND status = 'applied' AND action <> 'deactivate'",
          [deploymentId.data, id.data],
        ),
        pool.query("SELECT active_deployment_id FROM nsg_policy_states WHERE network_security_group_id = $1", [id.data]),
      ]);
      if (group.rowCount === 0 || target.rowCount === 0) {
        res.status(404).json({ error: "The selected previous applied policy was not found" });
        return;
      }
      if (active.rows[0]?.active_deployment_id === deploymentId.data) {
        res.status(409).json({ error: "That policy is already active" });
        return;
      }
      const snapshot = target.rows[0].snapshot as NsgPolicySnapshot;
      const deployment = await deployNsgPolicy(id.data, req.user!.sub, snapshot, "rollback", deploymentId.data);
      res.json({ deployment });
    } catch (error) {
      if (error instanceof Error && error.message === "Network security group not found") {
        res.status(404).json({ error: error.message });
        return;
      }
      res.status(502).json({ error: error instanceof Error ? error.message : "NSG rollback failed" });
    }
  },
);

app.post(
  "/api/network-security-groups/:id/deactivate",
  requireAuth,
  requireModulePermission("network_security", "admin"),
  async (req: AuthenticatedRequest, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success || req.body?.confirm !== true) {
      res.status(400).json({ error: "Explicit confirmation is required to deactivate an NSG" });
      return;
    }
    const client = await pool.connect();
    try {
      const group = await client.query(
        "SELECT id, name, config FROM gateway_configs WHERE id = $1 AND kind = 'network_security_group'",
        [id.data],
      );
      if (group.rowCount === 0) {
        res.status(404).json({ error: "Network security group not found" });
        return;
      }
      const state = await client.query(
        `SELECT d.snapshot FROM nsg_policy_states s
         LEFT JOIN nsg_policy_deployments d ON d.id = s.active_deployment_id
         WHERE s.network_security_group_id = $1`,
        [id.data],
      );
      const snapshot = state.rows[0]?.snapshot as NsgPolicySnapshot | undefined
        ?? {
          id: id.data,
          name: String(group.rows[0].name),
          config: networkSecurityGroupSchema.parse(group.rows[0].config),
          ipRules: [],
          urlRules: [],
        };
      const deployment = await deployNsgPolicy(id.data, req.user!.sub, snapshot, "deactivate");
      res.json({ deployment });
    } catch (error) {
      res.status(502).json({ error: error instanceof Error ? error.message : "NSG deactivation failed" });
    } finally {
      client.release();
    }
  },
);

app.post(
  "/api/network-security-groups/rules/bulk-delete",
  requireAuth,
  requireModulePermission("network_security", "admin"),
  async (req: AuthenticatedRequest, res, next) => {
    const parsed = z.object({
      ruleIds: z.array(z.string().uuid()).min(1).max(10000).superRefine((ids, context) => {
        if (new Set(ids).size !== ids.length) context.addIssue({ code: "custom", message: "Rule ids must be unique" });
      }),
    }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Select one or more valid NSG rules" });
      return;
    }
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const selected = await client.query(
        `SELECT id, kind, name, config FROM gateway_configs
         WHERE id = ANY($1::uuid[]) AND kind IN ('nsg_rule', 'url_rule')
         FOR UPDATE`,
        [parsed.data.ruleIds],
      );
      if (selected.rowCount !== parsed.data.ruleIds.length) {
        await client.query("ROLLBACK");
        res.status(400).json({ error: "The selection contains a missing or non-NSG rule" });
        return;
      }
      const groups = new Set<string>();
      for (const rule of selected.rows) {
        const groupName = String(rule.config.networkSecurityGroupName);
        groups.add(groupName);
        await client.query(
          `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
           VALUES ($1, 'gateway_config.deleted', $2, $3, $4::jsonb)`,
          [req.user!.sub, rule.kind, rule.id, JSON.stringify({ ...rule, bulk: true })],
        );
      }
      await lockNsgPolicyGroups(client, [...groups]);
      await client.query("DELETE FROM gateway_configs WHERE id = ANY($1::uuid[])", [parsed.data.ruleIds]);
      for (const groupName of groups) await markNsgPolicyPending(client, groupName);
      await client.query("COMMIT");
      res.json({ deletedCount: selected.rowCount });
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
      next(error);
    } finally {
      client.release();
    }
  },
);

app.post(
  "/api/network-security-groups/:id/reorder",
  requireAuth,
  requireModulePermission("network_security", "operate"),
  async (req: AuthenticatedRequest, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    const parsed = z.object({
      kind: z.enum(["nsg_rule", "url_rule"]),
      ruleIds: z.array(z.string().uuid()).min(1).max(100000).superRefine((ids, context) => {
        if (new Set(ids).size !== ids.length) context.addIssue({ code: "custom", message: "Rule ids must be unique" });
      }),
    }).safeParse(req.body);
    if (!id.success || !parsed.success) {
      res.status(400).json({ error: "A valid NSG and ordered rule list are required" });
      return;
    }
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const group = await client.query(
        "SELECT id, name FROM gateway_configs WHERE id = $1 AND kind = 'network_security_group'",
        [id.data],
      );
      if (group.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(404).json({ error: "Network security group not found" });
        return;
      }
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`nsg-policy:${id.data}`]);
      const current = await client.query(
        `SELECT id, name, config FROM gateway_configs
         WHERE kind = $1 AND lower(config->>'networkSecurityGroupName') = lower($2)
         FOR UPDATE`,
        [parsed.data.kind, group.rows[0].name],
      );
      if (current.rowCount !== parsed.data.ruleIds.length
        || !current.rows.every((rule: { id: string }) => parsed.data.ruleIds.includes(rule.id))) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "The rule list changed. Refresh the NSG rules and try again." });
        return;
      }
      const beforeById = new Map(current.rows.map((rule: { id: string; config: Record<string, unknown> }) => [rule.id, rule]));
      const updatedRecords: Record<string, unknown>[] = [];
      for (const [index, ruleId] of parsed.data.ruleIds.entries()) {
        const before = beforeById.get(ruleId)!;
        const config = { ...before.config, priority: index + 1 };
        const updated = await client.query(
          `UPDATE gateway_configs SET config = $2::jsonb, updated_at = now()
           WHERE id = $1 RETURNING id, kind, name, config, created_at`,
          [ruleId, JSON.stringify(config)],
        );
        updatedRecords.push(updated.rows[0] as Record<string, unknown>);
        await client.query(
          `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
           VALUES ($1, 'gateway_config.updated', $2, $3, $4::jsonb)`,
          [req.user!.sub, parsed.data.kind, ruleId, JSON.stringify({ before, after: updated.rows[0], reason: "priority_reorder" })],
        );
      }
      await markNsgPolicyPending(client, String(group.rows[0].name));
      await client.query("COMMIT");
      res.json({ configs: updatedRecords });
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
      next(error);
    } finally {
      client.release();
    }
  },
);

app.get("/api/gateway-configs", requireAuth, async (req: AuthenticatedRequest, res, next) => {
  const kind = req.query.kind === undefined ? undefined : gatewayConfigKindSchema.safeParse(req.query.kind);
  if (kind && !kind.success) {
    res.status(400).json({ error: "Unknown gateway configuration type" });
    return;
  }
  try {
    const result = kind
      ? await pool.query("SELECT id, kind, name, config, created_at FROM gateway_configs WHERE kind = $1 ORDER BY created_at DESC", [kind.data])
      : await pool.query("SELECT id, kind, name, config, created_at FROM gateway_configs ORDER BY kind, created_at DESC");
    if (kind && !hasModulePermission(req.user!, gatewayModuleForKind(kind.data), "read")) {
      res.status(403).json({ error: "You do not have permission to view this module" });
      return;
    }
    res.json({
      configs: result.rows.filter((record: { kind: GatewayConfigKind }) =>
        hasModulePermission(req.user!, gatewayModuleForKind(record.kind), "read")),
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/backend-health", requireAuth, requireModulePermission("application_gateway", "read"), async (_req, res, next) => {
  try {
    res.json(await getBackendHealthSnapshot());
  } catch (error) {
    next(error);
  }
});

app.get("/api/load-balancer-status", requireAuth, requireModulePermission("load_balancer", "read"), async (_req, res, next) => {
  try {
    res.json(await callNsgEnforcer("/_internal/nsg/load-balancer-status", "GET"));
  } catch (error) {
    next(error);
  }
});

app.post(
  "/api/gateway-configs/nsg-rule-preview",
  requireAuth,
  requireModulePermission("network_security", "operate"),
  async (req, res, next) => {
    const name = gatewayNameSchema.safeParse(req.body?.name);
    const rule = nsgRuleSchema.safeParse(req.body?.config);
    const excludeId = req.body?.excludeId === undefined ? undefined : z.string().uuid().safeParse(req.body.excludeId);
    if (!name.success || !rule.success || (excludeId !== undefined && !excludeId.success)) {
      res.status(400).json({
        error: "Invalid NSG rule preview",
        details: {
          name: name.success ? undefined : name.error.issues,
          config: rule.success ? undefined : rule.error.issues,
          excludeId: excludeId === undefined || excludeId.success ? undefined : excludeId.error.issues,
        },
      });
      return;
    }
    try {
      if (excludeId?.success) {
        const existing = await pool.query(
          "SELECT 1 FROM gateway_configs WHERE id = $1 AND kind = 'nsg_rule'",
          [excludeId.data],
        );
        if (existing.rowCount === 0) {
          res.status(404).json({ error: "NSG rule to edit was not found" });
          return;
        }
      }
      const groupResult = await pool.query(
        "SELECT config FROM gateway_configs WHERE kind = 'network_security_group' AND lower(name) = lower($1)",
        [rule.data.networkSecurityGroupName],
      );
      if (groupResult.rowCount === 0) {
        res.status(400).json({ error: "Save the selected network security group before preparing a rule" });
        return;
      }
      const group = networkSecurityGroupSchema.safeParse(groupResult.rows[0].config);
      if (!group.success) {
        res.status(500).json({ error: "The selected network security group has invalid saved settings" });
        return;
      }
      const duplicateName = await pool.query(
        `SELECT 1 FROM gateway_configs
         WHERE kind = 'nsg_rule' AND lower(name) = lower($1)
           AND ($2::uuid IS NULL OR id <> $2::uuid)`,
        [name.data, excludeId?.success ? excludeId.data : null],
      );
      if (duplicateName.rowCount && duplicateName.rowCount > 0) {
        res.status(409).json({ error: "An NSG rule with this name already exists" });
        return;
      }
      res.json({
        preview: {
          name: name.data,
          resourceScope: group.data.resourceScope,
          targetResource: group.data.targetResource,
          defaultAction: group.data.defaultAction,
          ...rule.data,
          active: false,
          saved: false,
        },
      });
    } catch (error) {
      next(error);
    }
  },
);

app.post("/api/gateway-configs", requireAuth, async (req: AuthenticatedRequest, res, next) => {
  const kind = gatewayConfigKindSchema.safeParse(req.body?.kind);
  if (!kind.success) {
    res.status(400).json({ error: "Unknown gateway configuration type" });
    return;
  }
  if (!mayManageGatewayConfig(req.user!, kind.data, "operate")) {
    res.status(403).json({ error: "You do not have permission to operate this module" });
    return;
  }
  const name = gatewayNameSchema.safeParse(req.body?.name);
  const config = gatewayConfigSchemas[kind.data].safeParse(req.body?.config);
  if (!name.success || !config.success) {
    res.status(400).json({
      error: "Invalid gateway configuration",
      details: {
        name: name.success ? undefined : name.error.issues,
        config: config.success ? undefined : config.error.issues,
      },
    });
    return;
  }
  if (kind.data === "ssl_setting") {
    const sslConfig = gatewayConfigSchemas.ssl_setting.safeParse(req.body?.config);
    if (sslConfig.success && sslConfig.data.certificateSource === "uploaded") {
      res.status(400).json({ error: "Upload certificates through the SSL setting certificate upload form" });
      return;
    }
  }

  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    await client.query(
      "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
      [`gateway-config-name:${kind.data}:${name.data.toLowerCase()}`],
    );
    const duplicateName = await client.query(
      "SELECT 1 FROM gateway_configs WHERE kind = $1 AND lower(name) = lower($2)",
      [kind.data, name.data],
    );
    if (duplicateName.rowCount && duplicateName.rowCount > 0) {
      await client.query("ROLLBACK");
      res.status(409).json({ error: `A ${kind.data.replace(/_/g, " ")} named "${name.data}" already exists` });
      return;
    }
    if (kind.data === "load_balancer" || kind.data === "load_balancer_rule") {
      await ensureLoadBalancerRuntimePorts(client);
    }
    for (const reference of gatewayConfigReferences(kind.data, config.data as Record<string, unknown>)) {
      const lockReferencedLoadBalancer = kind.data === "load_balancer_rule" && reference.kind === "load_balancer";
      const exists = await client.query(
        `SELECT 1 FROM gateway_configs WHERE kind = $1 AND lower(name) = lower($2)${lockReferencedLoadBalancer ? " FOR UPDATE" : ""}`,
        [reference.kind, reference.name],
      );
      if (exists.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(400).json({ error: `${reference.kind.replace(/_/g, " ")} "${reference.name}" must be saved first` });
        return;
      }
    }
    if (kind.data === "nsg_rule" || kind.data === "url_rule") {
      await lockNsgPolicyGroups(client, [(config.data as { networkSecurityGroupName: string }).networkSecurityGroupName]);
    }
    if (kind.data === "traffic_endpoint") {
      const endpoint = config.data as { profileName: string; geographicLocation?: string; sourceCidrs: string[] };
      const profile = await client.query(
        "SELECT config->>'routingMethod' AS routing_method FROM gateway_configs WHERE kind = 'traffic_profile' AND lower(name) = lower($1)",
        [endpoint.profileName],
      );
      const routingMethod = profile.rows[0]?.routing_method;
      if (routingMethod === "geographic" && !endpoint.geographicLocation?.trim()) {
        await client.query("ROLLBACK");
        res.status(400).json({ error: "Geographic routing profiles require a location on each endpoint" });
        return;
      }
      if (routingMethod === "subnet" && endpoint.sourceCidrs.length === 0) {
        await client.query("ROLLBACK");
        res.status(400).json({ error: "Subnet routing profiles require at least one source CIDR on each endpoint" });
        return;
      }
    }
    if (kind.data === "load_balancer_rule") {
      const rule = config.data as { loadBalancerName: string; protocol: string; frontendPort: number };
      const duplicatePort = await client.query(
        `SELECT 1 FROM gateway_configs
         WHERE kind = 'load_balancer_rule'
           AND lower(config->>'loadBalancerName') = lower($1)
           AND config->>'protocol' = $2
           AND config->>'frontendPort' = $3`,
        [rule.loadBalancerName, rule.protocol, String(rule.frontendPort)],
      );
      if (duplicatePort.rowCount && duplicatePort.rowCount > 0) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "That load balancer already has a rule for this protocol and frontend port" });
        return;
      }
    }

    const result = await client.query(
      `INSERT INTO gateway_configs (kind, name, config, created_by)
       VALUES ($1, $2, $3::jsonb, $4)
       RETURNING id, kind, name, config, created_at`,
      [kind.data, name.data, JSON.stringify(config.data), req.user!.sub],
    );
    let saved = result.rows[0] as Record<string, unknown>;
    if (kind.data === "load_balancer" || kind.data === "load_balancer_rule") {
      saved = await attachLoadBalancerRuntimePorts(
        client,
        String(saved.id),
        kind.data,
        saved.config as Record<string, unknown>,
      );
    }
    if (kind.data === "nsg_rule" || kind.data === "url_rule") {
      await markNsgPolicyPending(client, String((config.data as { networkSecurityGroupName: string }).networkSecurityGroupName));
    }
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'gateway_config.created', $2, $3, $4::jsonb)`,
      [req.user!.sub, kind.data, saved.id, JSON.stringify(saved)],
    );
    await client.query("COMMIT");
    res.status(201).json({ config: saved });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    if (error instanceof NoRuntimePortsError) {
      res.status(503).json({ error: error.message });
      return;
    }
    if (isUniqueViolation(error)) {
      const constraint = typeof error === "object" && error !== null && "constraint" in error
        ? String(error.constraint)
        : "";
      if (constraint === "idx_gateway_configs_nsg_priority") {
        res.status(409).json({ error: "That NSG already has a rule with this priority" });
        return;
      }
      if (constraint === "idx_gateway_configs_url_rule_priority") {
        res.status(409).json({ error: "That NSG already has a URL rule with this priority" });
        return;
      }
      if (constraint === "idx_gateway_configs_load_balancer_rule_port") {
        res.status(409).json({ error: "That load balancer already has a rule for this protocol and frontend port" });
        return;
      }
      if (constraint === "idx_gateway_configs_apim_api_path_version") {
        res.status(409).json({ error: "An API already uses that base path and version" });
        return;
      }
      if (constraint === "idx_gateway_configs_apim_operation_route") {
        res.status(409).json({ error: "That API already has an operation with this method and path" });
        return;
      }
      if (constraint === "idx_gateway_configs_apim_policy_api") {
        res.status(409).json({ error: "That API already has a saved policy" });
        return;
      }
      res.status(409).json({ error: "A configuration with that name already exists in this section" });
      return;
    }
    next(error);
  } finally {
    client?.release();
  }
});

async function saveUploadedSslSetting(req: AuthenticatedRequest, res: Response, next: NextFunction, existingId?: string): Promise<void> {
  const parsed = sslCertificateUploadRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid uploaded SSL certificate configuration", details: parsed.error.issues });
    return;
  }
  if (!process.env.WAF_CERTIFICATE_DIR) {
    res.status(503).json({ error: "Direct certificate upload is available only when the live WAF certificate volume is mounted." });
    return;
  }
  if (!mayManageGatewayConfig(req.user!, "ssl_setting", "operate")) {
    res.status(403).json({ error: "You do not have permission to operate this module" });
    return;
  }

  const name = parsed.data.name;
  const id = existingId ?? randomUUID();
  const upload: CertificateUpload = {
    format: parsed.data.format,
    hostname: parsed.data.config.hostname,
    ...(parsed.data.certificateBase64 ? { certificateBase64: parsed.data.certificateBase64 } : {}),
    ...(parsed.data.privateKeyBase64 ? { privateKeyBase64: parsed.data.privateKeyBase64 } : {}),
    ...(parsed.data.bundleBase64 ? { bundleBase64: parsed.data.bundleBase64 } : {}),
    ...(parsed.data.password ? { password: parsed.data.password } : {}),
  };
  let client: PoolClient | undefined;
  let restoreCertificate: (() => Promise<void>) | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtextextended('active-waf-certificate', 0))");
    await client.query(
      "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
      [`gateway-config-name:ssl_setting:${name.toLowerCase()}`],
    );

    let existing: Record<string, unknown> | undefined;
    if (existingId) {
      const current = await client.query(
        "SELECT id, kind, name, config, created_at FROM gateway_configs WHERE id = $1 AND kind = 'ssl_setting' FOR UPDATE",
        [existingId],
      );
      if (current.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(404).json({ error: "SSL setting to edit was not found" });
        return;
      }
      existing = current.rows[0] as Record<string, unknown>;
      if (String(existing.name).toLowerCase() !== name.toLowerCase()
        && await hasGatewayConfigDependents(client, "ssl_setting", String(existing.name))) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "Update or remove dependent configurations before renaming this SSL setting" });
        return;
      }
    }

    const activeSettings = await client.query(
      `SELECT id FROM gateway_configs
       WHERE kind = 'ssl_setting' AND config->>'certificateActive' = 'true' AND id <> $1
       FOR UPDATE`,
      [id],
    );
    if (activeSettings.rowCount && activeSettings.rowCount > 0) {
      await client.query("ROLLBACK");
      res.status(409).json({ error: "A live WAF certificate is already configured. Edit that SSL setting to replace it." });
      return;
    }

    const duplicate = await client.query(
      "SELECT 1 FROM gateway_configs WHERE kind = 'ssl_setting' AND lower(name) = lower($1) AND id <> $2",
      [name, id],
    );
    if (duplicate.rowCount && duplicate.rowCount > 0) {
      await client.query("ROLLBACK");
      res.status(409).json({ error: "An SSL setting with this name already exists" });
      return;
    }

    const config = gatewayConfigSchemas.ssl_setting.safeParse({
      ...parsed.data.config,
      certificateSource: "uploaded",
      certificateUploadId: id,
      certificateActive: true,
    });
    if (!config.success) {
      await client.query("ROLLBACK");
      res.status(400).json({ error: "Invalid uploaded SSL setting", details: config.error.issues });
      return;
    }

    let saved: Record<string, unknown>;
    if (existing) {
      const updated = await client.query(
        `UPDATE gateway_configs SET name = $2, config = $3::jsonb, updated_at = now()
         WHERE id = $1
         RETURNING id, kind, name, config, created_at`,
        [id, name, JSON.stringify(config.data)],
      );
      saved = updated.rows[0] as Record<string, unknown>;
    } else {
      const inserted = await client.query(
        `INSERT INTO gateway_configs (id, kind, name, config, created_by)
         VALUES ($1, 'ssl_setting', $2, $3::jsonb, $4)
         RETURNING id, kind, name, config, created_at`,
        [id, name, JSON.stringify(config.data), req.user!.sub],
      );
      saved = inserted.rows[0] as Record<string, unknown>;
    }

    restoreCertificate = await activateUploadedCertificate(upload, id);
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, $2, 'ssl_setting', $3, $4::jsonb)`,
      [
        req.user!.sub,
        existing ? "gateway_config.updated" : "gateway_config.created",
        id,
        JSON.stringify({ ...(existing ? { before: existing } : {}), after: saved }),
      ],
    );
    await client.query("COMMIT");
    restoreCertificate = undefined;
    res.status(existing ? 200 : 201).json({ config: saved });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    if (restoreCertificate) {
      try {
        await restoreCertificate();
      } catch (restoreError) {
        next(new AggregateError([error, restoreError], "The certificate update failed and the previous certificate could not be restored"));
        return;
      }
    }
    if (error instanceof WafCertificateReloadError) {
      res.status(503).json({ error: error.message });
      return;
    }
    if (error instanceof CertificateUploadError) {
      res.status(400).json({ error: error.message });
      return;
    }
    if (isUniqueViolation(error)) {
      res.status(409).json({ error: "An SSL setting with this name already exists" });
      return;
    }
    next(error);
  } finally {
    client?.release();
  }
}

app.post("/api/gateway-configs/ssl-setting-upload", requireAuth, async (req: AuthenticatedRequest, res, next) => {
  await saveUploadedSslSetting(req, res, next);
});

app.put("/api/gateway-configs/:id/ssl-setting-upload", requireAuth, async (req: AuthenticatedRequest, res, next) => {
  const id = z.string().uuid().safeParse(req.params.id);
  if (!id.success) {
    res.status(400).json({ error: "Invalid SSL setting ID" });
    return;
  }
  await saveUploadedSslSetting(req, res, next, id.data);
});

app.put("/api/gateway-configs/:id", requireAuth, async (req: AuthenticatedRequest, res, next) => {
  const id = z.string().uuid().safeParse(req.params.id);
  const name = gatewayNameSchema.safeParse(req.body?.name);
  if (!id.success || !name.success) {
    res.status(400).json({ error: "Invalid gateway configuration update" });
    return;
  }

  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    await ensureLoadBalancerRuntimePorts(client);
    const existing = await client.query(
      "SELECT id, kind, name, config, created_at FROM gateway_configs WHERE id = $1 FOR UPDATE",
      [id.data],
    );
    if (existing.rowCount === 0) {
      await client.query("ROLLBACK");
      res.status(404).json({ error: "Editable gateway configuration not found" });
      return;
    }

    const configKind = gatewayConfigKindSchema.safeParse(existing.rows[0].kind);
    if (!configKind.success || !editableGatewayConfigKinds.has(configKind.data)) {
      await client.query("ROLLBACK");
      res.status(404).json({ error: "Editable gateway configuration not found" });
      return;
    }
    const editableKind = configKind.data;
    if (req.body?.kind !== undefined && req.body.kind !== editableKind) {
      await client.query("ROLLBACK");
      res.status(400).json({ error: "Configuration type cannot be changed" });
      return;
    }
    if (!mayManageGatewayConfig(req.user!, editableKind, "operate")) {
      await client.query("ROLLBACK");
      res.status(403).json({ error: "You do not have permission to operate this module" });
      return;
    }

    const config = gatewayConfigSchemas[editableKind].safeParse(req.body?.config);
    if (!config.success) {
      await client.query("ROLLBACK");
      res.status(400).json({ error: "Invalid gateway configuration", details: config.error.issues });
      return;
    }
    if (editableKind === "ssl_setting") {
      const sslConfig = gatewayConfigSchemas.ssl_setting.safeParse(req.body?.config);
      if (!sslConfig.success) {
        await client.query("ROLLBACK");
        res.status(400).json({ error: "Invalid SSL setting", details: sslConfig.error.issues });
        return;
      }
      const currentConfig = existing.rows[0].config as Record<string, unknown>;
      if (sslConfig.data.certificateSource === "uploaded") {
        if (sslConfig.data.certificateUploadId !== id.data || getActiveCertificateId() !== id.data) {
          await client.query("ROLLBACK");
          res.status(409).json({ error: "Upload a replacement certificate through the SSL setting form before marking it active" });
          return;
        }
        try {
          validateActiveCertificateHostname(sslConfig.data.hostname);
        } catch (error) {
          await client.query("ROLLBACK");
          res.status(400).json({ error: error instanceof Error ? error.message : "The active certificate is invalid" });
          return;
        }
      } else if (currentConfig.certificateActive === true && getActiveCertificateId() === id.data) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "Replace the active WAF certificate before changing this setting to an external reference" });
        return;
      }
    }

    if (editableKind === "nsg_rule" || editableKind === "url_rule") {
      const rule = config.data as { networkSecurityGroupName: string; priority: number };
      const group = await client.query(
        "SELECT 1 FROM gateway_configs WHERE kind = 'network_security_group' AND lower(name) = lower($1)",
        [rule.networkSecurityGroupName],
      );
      if (group.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(400).json({ error: "Save the selected network security group before saving this rule" });
        return;
      }
      const duplicates = await client.query(
        "SELECT 1 FROM gateway_configs WHERE kind = $1 AND lower(name) = lower($2) AND id <> $3",
        [editableKind, name.data, id.data],
      );
      if (duplicates.rowCount && duplicates.rowCount > 0) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: `An ${editableKind === "url_rule" ? "URL " : ""}NSG rule with this name already exists` });
        return;
      }
      await lockNsgPolicyGroups(client, [
        String((existing.rows[0].config as { networkSecurityGroupName: string }).networkSecurityGroupName),
        rule.networkSecurityGroupName,
      ]);
    } else if (editableKind === "load_balancer_rule") {
      const rule = config.data as { loadBalancerName: string; protocol: string; frontendPort: number };
      const loadBalancer = await client.query(
        "SELECT 1 FROM gateway_configs WHERE kind = 'load_balancer' AND lower(name) = lower($1)",
        [rule.loadBalancerName],
      );
      if (loadBalancer.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(400).json({ error: "Save the selected load balancer before saving this rule" });
        return;
      }
      const duplicates = await client.query(
        `SELECT
           EXISTS (SELECT 1 FROM gateway_configs WHERE kind = 'load_balancer_rule' AND lower(name) = lower($1) AND id <> $2) AS duplicate_name,
           EXISTS (SELECT 1 FROM gateway_configs
                   WHERE kind = 'load_balancer_rule'
                     AND lower(config->>'loadBalancerName') = lower($3)
                     AND config->>'protocol' = $4
                     AND config->>'frontendPort' = $5
                     AND id <> $2) AS duplicate_port`,
        [name.data, id.data, rule.loadBalancerName, rule.protocol, String(rule.frontendPort)],
      );
      if (duplicates.rows[0].duplicate_name) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "A load balancing rule with this name already exists" });
        return;
      }
      if (duplicates.rows[0].duplicate_port) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "That load balancer already has a rule for this protocol and frontend port" });
        return;
      }
    } else {
      for (const reference of gatewayConfigReferences(editableKind, config.data as Record<string, unknown>)) {
        const exists = await client.query(
          "SELECT 1 FROM gateway_configs WHERE kind = $1 AND lower(name) = lower($2)",
          [reference.kind, reference.name],
        );
        if (exists.rowCount === 0) {
          await client.query("ROLLBACK");
          res.status(400).json({ error: `${reference.kind.replace(/_/g, " ")} "${reference.name}" must be saved first` });
          return;
        }
      }
      const existingName = String(existing.rows[0].name);
      const renaming = existingName.toLowerCase() !== name.data.toLowerCase();
      if (renaming && await hasGatewayConfigDependents(client, editableKind, existingName)) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "Update or remove dependent configurations before renaming this item" });
        return;
      }
      if (editableKind === "network_security_group") {
        await lockNsgPolicyGroups(client, [existingName]);
        if (renaming) {
          const activePolicy = await client.query(
            "SELECT active_deployment_id FROM nsg_policy_states WHERE network_security_group_id = $1 FOR UPDATE",
            [id.data],
          );
          if (activePolicy.rows[0]?.active_deployment_id) {
            await client.query("ROLLBACK");
            res.status(409).json({ error: "Deactivate this NSG policy before changing the group name" });
            return;
          }
        }
      }
      if (editableKind === "traffic_endpoint") {
        const endpoint = config.data as { profileName: string; geographicLocation?: string; sourceCidrs: string[] };
        const profile = await client.query(
          "SELECT config->>'routingMethod' AS routing_method FROM gateway_configs WHERE kind = 'traffic_profile' AND lower(name) = lower($1)",
          [endpoint.profileName],
        );
        const routingMethod = profile.rows[0]?.routing_method;
        if (routingMethod === "geographic" && !endpoint.geographicLocation?.trim()) {
          await client.query("ROLLBACK");
          res.status(400).json({ error: "Geographic routing profiles require a location on each endpoint" });
          return;
        }
        if (routingMethod === "subnet" && endpoint.sourceCidrs.length === 0) {
          await client.query("ROLLBACK");
          res.status(400).json({ error: "Subnet routing profiles require at least one source CIDR on each endpoint" });
          return;
        }
      }
      const duplicateName = await client.query(
        "SELECT 1 FROM gateway_configs WHERE kind = $1 AND lower(name) = lower($2) AND id <> $3",
        [editableKind, name.data, id.data],
      );
      if (duplicateName.rowCount && duplicateName.rowCount > 0) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: `A ${editableKind.replace(/_/g, " ")} with this name already exists` });
        return;
      }
    }

    const updatedConfig = { ...(config.data as Record<string, unknown>) };
    if (editableKind === "load_balancer" || editableKind === "load_balancer_rule") {
      const currentConfig = existing.rows[0].config as Record<string, unknown>;
      if (editableKind === "load_balancer" && currentConfig.runtimePorts) {
        updatedConfig.runtimePorts = currentConfig.runtimePorts;
      } else if (editableKind === "load_balancer_rule" && currentConfig.runtimePort) {
        updatedConfig.runtimePort = currentConfig.runtimePort;
      }
    }
    const updated = await client.query(
      `UPDATE gateway_configs
       SET name = $2, config = $3::jsonb, updated_at = now()
       WHERE id = $1
       RETURNING id, kind, name, config, created_at`,
      [id.data, name.data, JSON.stringify(updatedConfig)],
    );
    if (editableKind === "nsg_rule" || editableKind === "url_rule") {
      const oldGroupName = String((existing.rows[0].config as { networkSecurityGroupName: string }).networkSecurityGroupName);
      const newGroupName = String((config.data as { networkSecurityGroupName: string }).networkSecurityGroupName);
      await markNsgPolicyPending(client, oldGroupName);
      if (oldGroupName.toLowerCase() !== newGroupName.toLowerCase()) {
        await markNsgPolicyPending(client, newGroupName);
      }
    } else if (editableKind === "network_security_group") {
      await markNsgPolicyPending(client, name.data);
    }
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'gateway_config.updated', $2, $3, $4::jsonb)`,
      [req.user!.sub, editableKind, id.data, JSON.stringify({ before: existing.rows[0], after: updated.rows[0] })],
    );
    await client.query("COMMIT");
    res.json({ config: updated.rows[0] });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    if (error instanceof NoRuntimePortsError) {
      res.status(503).json({ error: error.message });
      return;
    }
    if (isUniqueViolation(error)) {
      const constraint = typeof error === "object" && error !== null && "constraint" in error
        ? String(error.constraint)
        : "";
      if (constraint === "idx_gateway_configs_apim_api_path_version") {
        res.status(409).json({ error: "An API already uses that base path and version" });
        return;
      }
      if (constraint === "idx_gateway_configs_apim_operation_route") {
        res.status(409).json({ error: "That API already has an operation with this method and path" });
        return;
      }
      if (constraint === "idx_gateway_configs_apim_policy_api") {
        res.status(409).json({ error: "That API already has a saved policy" });
        return;
      }
      res.status(409).json({ error: "A configuration with that name or priority already exists" });
      return;
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.delete("/api/gateway-configs/:id", requireAuth, async (req: AuthenticatedRequest, res, next) => {
  const id = z.string().uuid().safeParse(req.params.id);
  if (!id.success) {
    res.status(400).json({ error: "Invalid gateway configuration id" });
    return;
  }

  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    const found = await client.query(
      "SELECT id, kind, name, config, created_at FROM gateway_configs WHERE id = $1 FOR UPDATE",
      [id.data],
    );
    if (found.rowCount === 0) {
      await client.query("ROLLBACK");
      res.status(404).json({ error: "Gateway configuration not found" });
      return;
    }
    const configRecord = found.rows[0] as { id: string; kind: GatewayConfigKind; name: string; config: Record<string, unknown> };
    if (!mayManageGatewayConfig(req.user!, configRecord.kind, "admin")) {
      await client.query("ROLLBACK");
      res.status(403).json({ error: "Your role cannot manage this gateway configuration" });
      return;
    }

    if (configRecord.kind === "ssl_setting"
      && configRecord.config.certificateActive === true
      && getActiveCertificateId() === configRecord.id) {
      await client.query("ROLLBACK");
      res.status(409).json({ error: "The active live WAF certificate cannot be deleted. Upload a replacement certificate first." });
      return;
    }

    if (configRecord.kind === "network_security_group") {
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`nsg-policy:${configRecord.id}`]);
      const activePolicy = await client.query(
        "SELECT active_deployment_id FROM nsg_policy_states WHERE network_security_group_id = $1 FOR UPDATE",
        [configRecord.id],
      );
      if (activePolicy.rows[0]?.active_deployment_id) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: "This NSG has an active policy. Deactivate it before deleting the group." });
        return;
      }
    }

    const deletedRelatedIds: string[] = [];
    if (configRecord.kind === "load_balancer") {
      const linkedRules = await client.query(
        `SELECT id, kind, name, config FROM gateway_configs
         WHERE kind = 'load_balancer_rule'
           AND lower(config->>'loadBalancerName') = lower($1)
         FOR UPDATE`,
        [configRecord.name],
      );
      for (const rule of linkedRules.rows as { id: string; kind: string; name: string; config: Record<string, unknown> }[]) {
        await client.query(
          `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
           VALUES ($1, 'gateway_config.deleted', $2, $3, $4::jsonb)`,
          [req.user!.sub, rule.kind, rule.id, JSON.stringify(rule)],
        );
        deletedRelatedIds.push(rule.id);
      }
      if (deletedRelatedIds.length) {
        await client.query("DELETE FROM gateway_configs WHERE id = ANY($1::uuid[])", [deletedRelatedIds]);
      }
    }

    const references = await client.query(
      `SELECT id FROM gateway_configs WHERE
        ($1 = 'ssl_setting' AND kind = 'listener' AND lower(config->>'sslSettingName') = lower($2)) OR
        ($1 = 'backend_pool' AND (
          (kind = 'health_probe' AND lower(config->>'backendPoolName') = lower($2)) OR
          (kind = 'routing_rule' AND lower(config->>'backendPoolName') = lower($2)) OR
          (kind = 'load_balancer' AND lower(config->>'backendPoolName') = lower($2))
        )) OR
        ($1 = 'load_balancer' AND kind = 'load_balancer_rule' AND lower(config->>'loadBalancerName') = lower($2)) OR
        ($1 = 'apim_backend' AND kind = 'apim_api' AND lower(config->>'backendName') = lower($2)) OR
        ($1 = 'apim_api' AND (
          (kind IN ('apim_operation', 'apim_policy') AND lower(config->>'apiName') = lower($2)) OR
          (kind = 'apim_product' AND EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(config->'apiNames') AS api_names(api_name)
            WHERE lower(api_names.api_name) = lower($2)
          ))
        )) OR
        ($1 = 'apim_product' AND kind = 'apim_subscription' AND lower(config->>'productName') = lower($2)) OR
        ($1 = 'backend_setting' AND kind = 'routing_rule' AND lower(config->>'backendSettingName') = lower($2)) OR
        ($1 = 'listener' AND kind = 'routing_rule' AND lower(config->>'listenerName') = lower($2)) OR
        ($1 = 'health_probe' AND kind = 'load_balancer' AND lower(config->>'healthProbeName') = lower($2)) OR
        ($1 = 'edge_endpoint' AND (
          (kind = 'edge_domain' AND lower(config->>'endpointName') = lower($2)) OR
          (kind = 'edge_route' AND lower(config->>'endpointName') = lower($2)) OR
          (kind = 'edge_waf' AND lower(config->>'endpointName') = lower($2))
        )) OR
        ($1 = 'origin_group' AND kind = 'edge_route' AND lower(config->>'originGroupName') = lower($2)) OR
        ($1 = 'edge_domain' AND (
          (kind = 'edge_tls' AND lower(config->>'domainName') = lower($2)) OR
          (kind = 'edge_route' AND lower(config->>'domainName') = lower($2))
        )) OR
        ($1 = 'edge_route' AND (
          (kind = 'edge_rule_set' AND lower(config->>'routeName') = lower($2)) OR
          (kind = 'edge_cache' AND lower(config->>'routeName') = lower($2))
        )) OR
        ($1 = 'traffic_profile' AND kind = 'traffic_endpoint' AND lower(config->>'profileName') = lower($2)) OR
        ($1 = 'network_security_group' AND (
          (kind = 'nsg_rule' AND lower(config->>'networkSecurityGroupName') = lower($2)) OR
          (kind = 'url_rule' AND lower(config->>'networkSecurityGroupName') = lower($2))
        ))
        `,
      [configRecord.kind, configRecord.name],
    );
    if (references.rowCount && references.rowCount > 0) {
      await client.query("ROLLBACK");
      res.status(409).json({ error: "Other saved configurations refer to this item. Remove those references first." });
      return;
    }

    if (configRecord.kind === "nsg_rule" || configRecord.kind === "url_rule") {
      const groupName = String(configRecord.config.networkSecurityGroupName);
      await lockNsgPolicyGroups(client, [groupName]);
      await markNsgPolicyPending(client, groupName);
    }
    await client.query("DELETE FROM gateway_configs WHERE id = $1", [id.data]);
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'gateway_config.deleted', $2, $3, $4::jsonb)`,
      [req.user!.sub, configRecord.kind, configRecord.id, JSON.stringify(configRecord)],
    );
    await client.query("COMMIT");
    res.json({ config: configRecord, deletedRelatedIds });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    next(error);
  } finally {
    client?.release();
  }
});

async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const token = req.cookies?.gateway_session;
  if (!token) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }

  let claims: SessionClaims;
  try {
    claims = jwt.verify(token, jwtSecret!) as SessionClaims;
  } catch {
    res.clearCookie("gateway_session", cookieOptions);
    res.status(401).json({ error: "Session is invalid or expired" });
    return;
  }

  try {
    const result = await pool.query(
      "SELECT id, email, role, permissions, is_active, must_change_password FROM users WHERE id = $1",
      [claims.sub],
    );
    const current = result.rows[0] as {
      id: string;
      email: string;
      role: Role;
      permissions: unknown;
      is_active: boolean;
      must_change_password: boolean;
    } | undefined;
    if (!current || !current.is_active) {
      res.clearCookie("gateway_session", cookieOptions);
      res.status(401).json({ error: "This account is inactive or no longer exists" });
      return;
    }

    req.user = {
      ...claims,
      email: current.email,
      role: current.role,
      permissions: effectiveModulePermissions(current.role, current.permissions),
      mustChangePassword: current.must_change_password,
    };
    if (
      req.user.mustChangePassword
      && !(req.method === "GET" && req.path === "/api/auth/me")
      && !(req.method === "POST" && req.path === "/api/auth/change-password")
    ) {
      res.status(403).json({ error: "Change your temporary password before continuing", code: "password_change_required" });
      return;
    }
    next();
  } catch (error) {
    next(error);
  }
}

function requireRoles(...roles: Role[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (!req.user || !roles.includes(req.user.role)) {
      res.status(403).json({ error: "You do not have permission to perform this action" });
      return;
    }
    next();
  };
}

app.get("/api/monitoring/events", requireAuth, requireModulePermission("monitoring", "read"), async (req, res, next) => {
  const parsed = monitoringQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid monitoring filters", details: parsed.error.flatten().fieldErrors });
    return;
  }

  const { minutes, component, source, sourceIp } = parsed.data;
  const localEvents: MonitoringEvent[] = [];
  const summary = emptyMonitoringSummary();
  const clauses = ["occurred_at >= now() - ($1::int * interval '1 minute')"];
  const parameters: (string | number)[] = [minutes];
  if (component) {
    parameters.push(component);
    clauses.push(`component = $${parameters.length}`);
  }
  if (source !== "all") {
    parameters.push(source);
    clauses.push(`source = $${parameters.length}`);
  }
  if (sourceIp) {
    parameters.push(sourceIp);
    clauses.push(`source_ip = $${parameters.length}::inet`);
  }
  const whereClause = clauses.join(" AND ");

  try {
    const [eventsResult, summaryResult, totalsResult] = await Promise.all([
      pool.query(
        `SELECT id, source, component, event_type, action, host(source_ip) AS source_ip,
                host(destination_ip) AS destination_ip, destination_port, protocol, request_uri,
                request_method, status_code, message, rule_description, matched_pattern, user_agent,
                resource_name, rule_id, attack_category, severity, engine_version, crs_version,
                transaction_id, occurred_at
         FROM monitoring_events WHERE ${whereClause}
         ORDER BY occurred_at DESC LIMIT 200`,
        parameters,
      ),
      pool.query(
        `SELECT component, count(*)::int AS total,
                count(*) FILTER (WHERE action IN ('blocked', 'denied') OR action ILIKE '%block%' OR action ILIKE '%deny%')::int AS blocked,
                count(*) FILTER (WHERE status_code >= 400)::int AS errors
         FROM monitoring_events WHERE ${whereClause} GROUP BY component`,
        parameters,
      ),
      pool.query(
        `SELECT count(*)::int AS total,
                count(*) FILTER (WHERE action IN ('blocked', 'denied') OR action ILIKE '%block%' OR action ILIKE '%deny%')::int AS blocked,
                count(*) FILTER (WHERE action IN ('allowed', 'detected'))::int AS allowed,
                count(*) FILTER (WHERE status_code >= 400)::int AS errors,
                count(DISTINCT source_ip)::int AS unique_source_ips
         FROM monitoring_events WHERE ${whereClause}`,
        parameters,
      ),
    ]);
    for (const row of eventsResult.rows as Record<string, unknown>[]) {
      localEvents.push({
        id: String(row.id),
        timestamp: new Date(String(row.occurred_at)).toISOString(),
        sourceType: "self_hosted",
        source: String(row.source),
        component: String(row.component) as MonitoringComponent,
        eventType: String(row.event_type),
        action: String(row.action),
        sourceIp: row.source_ip ? String(row.source_ip) : null,
        destinationIp: row.destination_ip ? String(row.destination_ip) : null,
        destinationPort: row.destination_port === null ? null : Number(row.destination_port),
        protocol: row.protocol ? String(row.protocol) : null,
        requestUri: row.request_uri ? String(row.request_uri) : null,
        requestMethod: row.request_method ? String(row.request_method) : null,
        statusCode: row.status_code === null ? null : Number(row.status_code),
        message: row.message ? String(row.message) : null,
        ruleDescription: row.rule_description ? String(row.rule_description) : null,
        matchedPattern: row.matched_pattern ? String(row.matched_pattern) : null,
        userAgent: row.user_agent ? String(row.user_agent) : null,
        resourceName: row.resource_name ? String(row.resource_name) : null,
        ruleId: row.rule_id ? String(row.rule_id) : null,
        attackCategory: row.attack_category ? String(row.attack_category) : null,
        severity: row.severity === null ? null : Number(row.severity),
        engineVersion: row.engine_version ? String(row.engine_version) : null,
        crsVersion: row.crs_version ? String(row.crs_version) : null,
        transactionId: row.transaction_id ? String(row.transaction_id) : null,
      });
    }
    for (const row of summaryResult.rows as { component: MonitoringComponent; total: number }[]) {
      summary.components[row.component] += row.total;
    }
    const totals = totalsResult.rows[0] as {
      total: number;
      blocked: number;
      allowed: number;
      errors: number;
      unique_source_ips: number;
    };
    summary.total = totals.total;
    summary.blocked = totals.blocked;
    summary.allowed = totals.allowed;
    summary.errors = totals.errors;
    summary.uniqueSourceIps = totals.unique_source_ips;
    const events = localEvents.slice(0, 200);
    res.json({
      events,
      summary,
      sources: {
        selfHosted: getSelfHostedLogSourceStatus(),
      },
    });
  } catch (error) {
    next(error);
  }
});

app.post(
  "/api/monitoring/ingest",
  logIngestLimiter,
  async (req, res, next) => {
    const ingestToken = process.env.LOG_INGEST_TOKEN ?? "";
    if (ingestToken.length < 32) {
      res.status(503).json({ error: "Self-hosted log ingestion is not configured" });
      return;
    }
    const suppliedToken = req.get("X-Log-Ingest-Token") ?? "";
    const suppliedBytes = Buffer.from(suppliedToken);
    const expectedBytes = Buffer.from(ingestToken);
    if (suppliedBytes.length !== expectedBytes.length || !timingSafeEqual(suppliedBytes, expectedBytes)) {
      res.status(401).json({ error: "Invalid log ingestion token" });
      return;
    }
    const parsed = monitoringBatchSchema.safeParse(Array.isArray(req.body) ? req.body : [req.body]);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid monitoring event batch", details: parsed.error.flatten().fieldErrors });
      return;
    }

    const columns = [
      "source", "component", "event_type", "action", "source_ip", "destination_ip",
      "source_port", "destination_port", "protocol", "request_uri", "status_code",
      "message", "resource_name", "occurred_at", "request_method", "rule_id",
      "attack_category", "severity", "engine_version", "crs_version", "transaction_id",
      "rule_description", "matched_pattern", "user_agent",
    ];
    const values: unknown[] = [];
    const rowPlaceholders = parsed.data.map((event, rowIndex) => {
      const offset = rowIndex * columns.length;
      values.push(
        event.source,
        event.component,
        event.eventType,
        event.action,
        event.sourceIp ?? null,
        event.destinationIp ?? null,
        event.sourcePort ?? null,
        event.destinationPort ?? null,
        event.protocol ?? null,
        event.requestUri ?? null,
        event.statusCode ?? null,
        event.message ?? null,
        event.resourceName ?? null,
        event.timestamp ? new Date(event.timestamp) : new Date(),
        event.requestMethod ?? null,
        event.ruleId ?? null,
        event.attackCategory ?? null,
        event.severity ?? null,
        event.engineVersion ?? null,
        event.crsVersion ?? null,
        event.transactionId ?? null,
        event.ruleDescription ?? null,
        event.matchedPattern ?? null,
        event.userAgent ?? null,
      );
      const placeholders = columns.map((column, columnIndex) => {
        const placeholder = `$${offset + columnIndex + 1}`;
        return column === "source_ip" || column === "destination_ip"
          ? `${placeholder}::inet`
          : placeholder;
      });
      return `(${placeholders.join(", ")})`;
    });
    try {
      await pool.query(
        `INSERT INTO monitoring_events (${columns.join(", ")})
         VALUES ${rowPlaceholders.join(", ")}`,
        values,
      );
      res.status(202).json({ accepted: parsed.data.length });
    } catch (error) {
      next(error);
    }
  },
);

app.post(
  "/api/monitoring/query",
  requireAuth,
  requireModulePermission("monitoring", "operate"),
  logQueryLimiter,
  async (req, res) => {
    const parsed = localLogQuerySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Enter a local log query up to 4,000 characters", details: parsed.error.flatten().fieldErrors });
      return;
    }
    try {
      const compiled = compileLocalLogQuery(parsed.data.query);
      const result = await pool.query(compiled.sql, compiled.values);
      res.json({
        columns: compiled.columns.map((name) => ({ name })),
        rows: result.rows.map((row) => compiled.columns.map((name) => row[name] ?? null)),
      });
    } catch (error) {
      if (error instanceof LocalLogQueryError) {
        res.status(400).json({ error: error.message });
        return;
      }
      res.status(500).json({ error: "Could not query self-hosted monitoring events" });
    }
  },
);

app.get("/api/health", async (_req, res, next) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", database: "connected" });
  } catch (error) {
    next(error);
  }
});

app.get("/api/users", requireAuth, requireRoles("super_admin"), async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, email, role, permissions, is_active, must_change_password, created_at
       FROM users ORDER BY lower(email)`,
    );
    res.json({
      users: (result.rows as UserRecord[]).map((user) => ({
        id: user.id,
        email: user.email,
        role: user.role,
        permissions: effectiveModulePermissions(user.role, user.permissions),
        isActive: user.is_active,
        mustChangePassword: user.must_change_password,
        createdAt: user.created_at,
      })),
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/users", requireAuth, requireRoles("super_admin"), async (req: AuthenticatedRequest, res, next) => {
  const parsed = newUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Enter a valid email and module permissions", details: parsed.error.flatten().fieldErrors });
    return;
  }

  const email = parsed.data.email.toLowerCase();
  const temporaryPassword = randomBytes(32).toString("base64url");
  const bcrypt = await import("bcryptjs");
  const passwordHash = await bcrypt.hash(temporaryPassword, 12);
  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    const existing = await client.query("SELECT 1 FROM users WHERE lower(email) = lower($1)", [email]);
    if (existing.rowCount) {
      await client.query("ROLLBACK");
      res.status(409).json({ error: "An account already exists for this email address" });
      return;
    }
    const created = await client.query(
      `INSERT INTO users (email, password_hash, role, permissions, must_change_password)
       VALUES ($1, $2, 'custom_user', $3::jsonb, true)
       RETURNING id, email, role, permissions, is_active, must_change_password, created_at`,
      [email, passwordHash, JSON.stringify(parsed.data.permissions)],
    );
    const user = created.rows[0] as UserRecord;
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'user.created', 'user', $2, $3::jsonb)`,
      [req.user!.sub, user.id, JSON.stringify({ email, permissions: parsed.data.permissions })],
    );
    await client.query("COMMIT");
    res.status(201).json({
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        permissions: effectiveModulePermissions(user.role, user.permissions),
        isActive: user.is_active,
        mustChangePassword: user.must_change_password,
        createdAt: user.created_at,
      },
      temporaryPassword,
    });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    if (isUniqueViolation(error)) {
      res.status(409).json({ error: "An account already exists for this email address" });
      return;
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.put("/api/users/:id", requireAuth, requireRoles("super_admin"), async (req: AuthenticatedRequest, res, next) => {
  const id = z.string().uuid().safeParse(req.params.id);
  const parsed = updateUserSchema.safeParse(req.body);
  if (!id.success || !parsed.success) {
    res.status(400).json({ error: "Invalid user permissions or status" });
    return;
  }
  if (id.data === req.user!.sub && !parsed.data.isActive) {
    res.status(400).json({ error: "You cannot deactivate your own account" });
    return;
  }

  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    const existing = await client.query(
      "SELECT id, email, role, permissions, is_active FROM users WHERE id = $1 FOR UPDATE",
      [id.data],
    );
    if (!existing.rowCount) {
      await client.query("ROLLBACK");
      res.status(404).json({ error: "User not found" });
      return;
    }
    if (existing.rows[0].role === "super_admin") {
      await client.query("ROLLBACK");
      res.status(403).json({ error: "Super Administrator accounts cannot be changed here" });
      return;
    }
    const updated = await client.query(
      `UPDATE users SET role = 'custom_user', permissions = $2::jsonb,
         is_active = $3, updated_at = now()
       WHERE id = $1
       RETURNING id, email, role, permissions, is_active, must_change_password, created_at`,
      [id.data, JSON.stringify(parsed.data.permissions), parsed.data.isActive],
    );
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'user.permissions_updated', 'user', $2, $3::jsonb)`,
      [
        req.user!.sub,
        id.data,
        JSON.stringify({
          before: { permissions: existing.rows[0].permissions, isActive: existing.rows[0].is_active },
          after: parsed.data,
        }),
      ],
    );
    await client.query("COMMIT");
    const user = updated.rows[0] as UserRecord;
    res.json({
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        permissions: effectiveModulePermissions(user.role, user.permissions),
        isActive: user.is_active,
        mustChangePassword: user.must_change_password,
        createdAt: user.created_at,
      },
    });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/users/:id/reset-password", requireAuth, requireRoles("super_admin"), async (req: AuthenticatedRequest, res, next) => {
  const id = z.string().uuid().safeParse(req.params.id);
  if (!id.success) {
    res.status(400).json({ error: "Invalid user id" });
    return;
  }
  if (id.data === req.user!.sub) {
    res.status(400).json({ error: "Use Change password to update your own password" });
    return;
  }

  const temporaryPassword = randomBytes(32).toString("base64url");
  const bcrypt = await import("bcryptjs");
  const passwordHash = await bcrypt.hash(temporaryPassword, 12);
  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    const target = await client.query("SELECT id, email FROM users WHERE id = $1 FOR UPDATE", [id.data]);
    if (!target.rowCount) {
      await client.query("ROLLBACK");
      res.status(404).json({ error: "User not found" });
      return;
    }
    await client.query(
      "UPDATE users SET password_hash = $2, must_change_password = true, updated_at = now() WHERE id = $1",
      [id.data, passwordHash],
    );
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'user.password_reset', 'user', $2, $3::jsonb)`,
      [req.user!.sub, id.data, JSON.stringify({ email: target.rows[0].email })],
    );
    await client.query("COMMIT");
    res.json({ temporaryPassword });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.post("/api/auth/login", loginLimiter, async (req, res, next) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Enter a valid email and password" });
    return;
  }

  try {
    const result = await pool.query(
      `SELECT id, email, password_hash, role, permissions, is_active, must_change_password
       FROM users WHERE lower(email) = lower($1) AND is_active = true`,
      [parsed.data.email],
    );
    const user = result.rows[0] as (UserRecord & { password_hash: string }) | undefined;
    const bcrypt = await import("bcryptjs");
    const passwordMatches = user ? await bcrypt.compare(parsed.data.password, user.password_hash) : false;

    if (!user || !passwordMatches) {
      res.status(401).json({ error: "Email or password is incorrect" });
      return;
    }

    const claims: SessionClaims = { sub: user.id, email: user.email, role: user.role };
    const token = jwt.sign(claims, jwtSecret!, { expiresIn: "8h", issuer: "expedite-gateway" });
    res.cookie("gateway_session", token, cookieOptions);
    res.json({ user: serializeSessionUser(user) });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie("gateway_session", cookieOptions);
  res.status(204).end();
});

app.post("/api/auth/change-password", requireAuth, async (req: AuthenticatedRequest, res, next) => {
  const parsed = passwordChangeSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "The new password must be at least 14 characters", details: parsed.error.flatten().fieldErrors });
    return;
  }

  let client: PoolClient | undefined;
  try {
    const current = await pool.query(
      "SELECT password_hash FROM users WHERE id = $1 AND is_active = true",
      [req.user!.sub],
    );
    if (!current.rowCount) {
      res.status(401).json({ error: "Account is inactive or no longer exists" });
      return;
    }
    const bcrypt = await import("bcryptjs");
    const matches = await bcrypt.compare(parsed.data.currentPassword, current.rows[0].password_hash);
    if (!matches) {
      res.status(400).json({ error: "Current password is incorrect" });
      return;
    }
    if (await bcrypt.compare(parsed.data.newPassword, current.rows[0].password_hash)) {
      res.status(400).json({ error: "Choose a password different from the current password" });
      return;
    }

    const passwordHash = await bcrypt.hash(parsed.data.newPassword, 12);
    client = await pool.connect();
    await client.query("BEGIN");
    await client.query(
      "UPDATE users SET password_hash = $2, must_change_password = false, updated_at = now() WHERE id = $1",
      [req.user!.sub, passwordHash],
    );
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'user.password_changed', 'user', $1, '{}'::jsonb)`,
      [req.user!.sub],
    );
    await client.query("COMMIT");
    res.json({
      user: {
        id: req.user!.sub,
        email: req.user!.email,
        role: req.user!.role,
        permissions: req.user!.permissions,
        mustChangePassword: false,
      },
    });
  } catch (error) {
    if (client) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
    }
    next(error);
  } finally {
    client?.release();
  }
});

app.get("/api/auth/me", requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({ user: serializeSessionUser({
    id: req.user!.sub,
    email: req.user!.email,
    role: req.user!.role,
    permissions: req.user!.permissions,
    must_change_password: req.user!.mustChangePassword,
  }) });
});

app.get("/api/applications", requireAuth, requireModulePermission("applications", "read"), async (_req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, name, domain, access_mode, is_enabled, created_at
       FROM applications ORDER BY created_at DESC`,
    );
    res.json({ applications: result.rows });
  } catch (error) {
    next(error);
  }
});

app.post(
  "/api/applications",
  requireAuth,
  requireModulePermission("applications", "operate"),
  async (req: AuthenticatedRequest, res, next) => {
    const parsed = applicationSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid application details", details: parsed.error.flatten().fieldErrors });
      return;
    }

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const created = await client.query(
        `INSERT INTO applications (name, domain, access_mode, created_by)
         VALUES ($1, $2, $3, $4)
         RETURNING id, name, domain, access_mode, is_enabled, created_at`,
        [parsed.data.name, parsed.data.domain.toLowerCase(), parsed.data.access, req.user!.sub],
      );
      await client.query(
        `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
         VALUES ($1, 'application.created', 'application', $2, $3::jsonb)`,
        [req.user!.sub, created.rows[0].id, JSON.stringify({ name: parsed.data.name, domain: parsed.data.domain })],
      );
      await client.query("COMMIT");
      res.status(201).json({ application: created.rows[0] });
    } catch (error) {
      await client.query("ROLLBACK");
      if (typeof error === "object" && error !== null && "code" in error && error.code === "23505") {
        res.status(409).json({ error: "An application with this domain already exists" });
        return;
      }
      next(error);
    } finally {
      client.release();
    }
  },
);

app.delete(
  "/api/applications/:id",
  requireAuth,
  requireModulePermission("applications", "admin"),
  async (req: AuthenticatedRequest, res, next) => {
    const id = z.string().uuid().safeParse(req.params.id);
    if (!id.success) {
      res.status(400).json({ error: "Invalid application id" });
      return;
    }

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const deleted = await client.query(
        "DELETE FROM applications WHERE id = $1 RETURNING id, name, domain",
        [id.data],
      );
      if (deleted.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(404).json({ error: "Application not found" });
        return;
      }
      await client.query(
        `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
         VALUES ($1, 'application.deleted', 'application', $2, $3::jsonb)`,
        [
          req.user!.sub,
          deleted.rows[0].id,
          JSON.stringify({ name: deleted.rows[0].name, domain: deleted.rows[0].domain }),
        ],
      );
      await client.query("COMMIT");
      res.status(204).end();
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        next(rollbackError);
        return;
      }
      next(error);
    } finally {
      client.release();
    }
  },
);

app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
  console.error("API request failed", error);
  if (res.headersSent) return;
  res.status(500).json({ error: "An unexpected server error occurred" });
});

const server = app.listen(port, "0.0.0.0", () => {
  console.log(`Expedite Gateway API listening on port ${port}`);
});

const backendHealthTimer = setInterval(() => {
  void refreshBackendHealth().catch((error: unknown) => {
    console.error("Backend health checks failed", error);
  });
}, 5_000);
backendHealthTimer.unref();
void refreshBackendHealth().catch((error: unknown) => {
  console.error("Initial backend health checks failed", error);
});

function shutdown() {
  clearInterval(backendHealthTimer);
  server.close(() => {
    void pool.end().then(() => process.exit(0));
  });
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
