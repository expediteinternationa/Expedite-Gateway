import "dotenv/config";
import cookieParser from "cookie-parser";
import cors from "cors";
import { randomBytes, timingSafeEqual } from "node:crypto";
import express, { type NextFunction, type Request, type Response } from "express";
import { isIP } from "node:net";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import jwt, { type JwtPayload } from "jsonwebtoken";
import type { PoolClient } from "pg";
import { z } from "zod";
import { pool } from "./db.js";
import { getBackendHealthSnapshot, refreshBackendHealth } from "./backendHealth.js";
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

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({
  origin: allowedOrigin ? [allowedOrigin] : false,
  credentials: true,
}));
app.use(express.json({ limit: "32kb" }));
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
  statusCode: z.coerce.number().int().min(100).max(599).optional(),
  message: z.string().max(512).transform((value) => value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\b(password|secret|token|api[_-]?key)\b\s*[:=]\s*([^\s,;]+)/gi, "$1=[REDACTED]")
    .replace(/(bearer\s+)[a-zA-Z0-9._~+/-]+=*/gi, "$1[REDACTED]"))
    .optional(),
  resourceName: z.string().max(256).optional(),
  timestamp: z.string().datetime({ offset: true }).optional(),
});
const monitoringBatchSchema = z.array(monitoringEventSchema).min(1).max(100);
const monitoringQuerySchema = z.object({
  minutes: z.coerce.number().int().min(5).max(10080).default(60),
  component: monitoringComponentSchema.optional(),
  source: z.enum(["all", "nginx", "haproxy", "bunkerweb", "other"]).default("all"),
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
});
const networkSecurityGroupSchema = z.object({
  resourceScope: z.enum(["subnet", "network_interface", "host", "docker_network", "host_and_docker"]).default("host_and_docker"),
  targetResource: z.string().trim().max(200).optional(),
  defaultAction: z.enum(["allow", "deny"]).default("deny"),
});
const nsgRuleSchema = z.object({
  networkSecurityGroupName: gatewayNameSchema,
  direction: z.enum(["inbound", "outbound"]),
  priority: z.coerce.number().int().min(100).max(4096),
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
  priority: z.coerce.number().int().min(100).max(4096),
  matchType: z.enum(["hostname", "url"]),
  matchValue: z.string().trim().min(1).max(2048),
  action: z.enum(["allow", "block"]),
  description: z.string().trim().max(140).optional(),
  enabled: z.boolean().default(true),
}).superRefine((rule, context) => {
  let valid = false;
  if (rule.matchType === "hostname") {
    valid = domainRuleSchema.shape.domain.safeParse(rule.matchValue).success;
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
      message: rule.matchType === "hostname"
        ? "Enter a valid hostname or domain"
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
const gatewayConfigSchemas: Record<GatewayConfigKind, z.ZodTypeAny> = {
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
    certificateSecretRef: z.string().trim().min(2).max(128)
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/)
      .refine((value) => !value.includes(".."), "Secret reference cannot contain parent path segments"),
    tlsMinimumVersion: z.enum(["1.2", "1.3"]),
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
};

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

function mayManageGatewayConfig(user: AuthenticatedUser, kind: GatewayConfigKind, level: PermissionLevel): boolean {
  return hasModulePermission(user, gatewayModuleForKind(kind), level);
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
      const [duplicateName, duplicatePriority] = await Promise.all([
        pool.query(
          `SELECT 1 FROM gateway_configs
           WHERE kind = 'nsg_rule' AND lower(name) = lower($1)
             AND ($2::uuid IS NULL OR id <> $2::uuid)`,
          [name.data, excludeId?.success ? excludeId.data : null],
        ),
        pool.query(
          `SELECT 1 FROM gateway_configs
           WHERE kind = 'nsg_rule'
             AND lower(config->>'networkSecurityGroupName') = lower($1)
             AND config->>'priority' = $2
             AND ($3::uuid IS NULL OR id <> $3::uuid)`,
          [rule.data.networkSecurityGroupName, String(rule.data.priority), excludeId?.success ? excludeId.data : null],
        ),
      ]);
      if (duplicateName.rowCount && duplicateName.rowCount > 0) {
        res.status(409).json({ error: "An NSG rule with this name already exists" });
        return;
      }
      if (duplicatePriority.rowCount && duplicatePriority.rowCount > 0) {
        res.status(409).json({ error: "That NSG already has a rule with this priority" });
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

  let client: PoolClient | undefined;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    for (const reference of gatewayConfigReferences(kind.data, config.data as Record<string, unknown>)) {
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
    if (kind.data === "nsg_rule" || kind.data === "url_rule") {
      const rule = config.data as { networkSecurityGroupName: string; priority: number };
      const duplicatePriority = await client.query(
        `SELECT 1 FROM gateway_configs
         WHERE kind = $1
           AND lower(config->>'networkSecurityGroupName') = lower($2)
           AND config->>'priority' = $3`,
        [kind.data, rule.networkSecurityGroupName, String(rule.priority)],
      );
      if (duplicatePriority.rowCount && duplicatePriority.rowCount > 0) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: `That NSG already has a ${kind.data === "url_rule" ? "URL " : ""}rule with this priority` });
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
    const saved = result.rows[0] as Record<string, unknown>;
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
    if (!configKind.success || (configKind.data !== "nsg_rule" && configKind.data !== "waf_policy" && configKind.data !== "url_rule" && configKind.data !== "load_balancer" && configKind.data !== "load_balancer_rule")) {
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
        `SELECT
           EXISTS (SELECT 1 FROM gateway_configs WHERE kind = $1 AND lower(name) = lower($2) AND id <> $4) AS duplicate_name,
           EXISTS (SELECT 1 FROM gateway_configs
                   WHERE kind = $1
                     AND lower(config->>'networkSecurityGroupName') = lower($3)
                     AND config->>'priority' = $5
                     AND id <> $4) AS duplicate_priority`,
        [editableKind, name.data, rule.networkSecurityGroupName, id.data, String(rule.priority)],
      );
      if (duplicates.rows[0].duplicate_name) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: `An ${editableKind === "url_rule" ? "URL " : ""}NSG rule with this name already exists` });
        return;
      }
      if (duplicates.rows[0].duplicate_priority) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: `That NSG already has a ${editableKind === "url_rule" ? "URL " : ""}rule with this priority` });
        return;
      }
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
      if (editableKind === "load_balancer" && String(existing.rows[0].name).toLowerCase() !== name.data.toLowerCase()) {
        const linkedRules = await client.query(
          "SELECT 1 FROM gateway_configs WHERE kind = 'load_balancer_rule' AND lower(config->>'loadBalancerName') = lower($1)",
          [existing.rows[0].name],
        );
        if (linkedRules.rowCount && linkedRules.rowCount > 0) {
          await client.query("ROLLBACK");
          res.status(409).json({ error: "Delete this load balancer's rules before changing its name" });
          return;
        }
      }
      if (editableKind.startsWith("apim_") && String(existing.rows[0].name).toLowerCase() !== name.data.toLowerCase()) {
        const linkedRecords = await client.query(
          `SELECT 1 FROM gateway_configs WHERE
             ($1 = 'apim_backend' AND kind = 'apim_api' AND lower(config->>'backendName') = lower($2)) OR
             ($1 = 'apim_api' AND (
               (kind IN ('apim_operation', 'apim_policy') AND lower(config->>'apiName') = lower($2)) OR
               (kind = 'apim_product' AND EXISTS (
                 SELECT 1 FROM jsonb_array_elements_text(config->'apiNames') AS api_names(api_name)
                 WHERE lower(api_names.api_name) = lower($2)
               ))
             )) OR
             ($1 = 'apim_product' AND kind = 'apim_subscription' AND lower(config->>'productName') = lower($2))`,
          [editableKind, existing.rows[0].name],
        );
        if (linkedRecords.rowCount && linkedRecords.rowCount > 0) {
          await client.query("ROLLBACK");
          res.status(409).json({ error: "Remove or update the linked API Management records before changing this name" });
          return;
        }
      }
      const duplicateName = await client.query(
        "SELECT 1 FROM gateway_configs WHERE kind = $1 AND lower(name) = lower($2) AND id <> $3",
        [editableKind, name.data, id.data],
      );
      if (duplicateName.rowCount && duplicateName.rowCount > 0) {
        await client.query("ROLLBACK");
        res.status(409).json({ error: `A ${editableKind === "waf_policy" ? "WAF policy" : "load balancer"} with this name already exists` });
        return;
      }
    }

    const updated = await client.query(
      `UPDATE gateway_configs
       SET name = $2, config = $3::jsonb, updated_at = now()
       WHERE id = $1
       RETURNING id, kind, name, config, created_at`,
      [id.data, name.data, JSON.stringify(config.data)],
    );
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

    await client.query("DELETE FROM gateway_configs WHERE id = $1", [id.data]);
    await client.query(
      `INSERT INTO audit_logs (user_id, action, resource_type, resource_id, details)
       VALUES ($1, 'gateway_config.deleted', $2, $3, $4::jsonb)`,
      [req.user!.sub, configRecord.kind, configRecord.id, JSON.stringify(configRecord)],
    );
    await client.query("COMMIT");
    res.json({ config: configRecord });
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

  const { minutes, component, source } = parsed.data;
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
  const whereClause = clauses.join(" AND ");

  try {
    const [eventsResult, summaryResult] = await Promise.all([
      pool.query(
        `SELECT id, source, component, event_type, action, host(source_ip) AS source_ip,
                host(destination_ip) AS destination_ip, destination_port, protocol, request_uri,
                status_code, message, resource_name, occurred_at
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
        statusCode: row.status_code === null ? null : Number(row.status_code),
        message: row.message ? String(row.message) : null,
        resourceName: row.resource_name ? String(row.resource_name) : null,
      });
    }
    for (const row of summaryResult.rows as { component: MonitoringComponent; total: number; blocked: number; errors: number }[]) {
      summary.total += row.total;
      summary.blocked += row.blocked;
      summary.errors += row.errors;
      summary.components[row.component] += row.total;
    }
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
      "message", "resource_name", "occurred_at",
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
      );
      return `($${offset + 1}, $${offset + 2}, $${offset + 3}, $${offset + 4},
        $${offset + 5}::inet, $${offset + 6}::inet, $${offset + 7}, $${offset + 8},
        $${offset + 9}, $${offset + 10}, $${offset + 11}, $${offset + 12},
        $${offset + 13}, $${offset + 14})`;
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
