import type { PermissionLevel, PermissionModule, SessionUser } from "./api";

export const permissionModules: { key: PermissionModule; label: string }[] = [
  { key: "applications", label: "Applications" },
  { key: "application_gateway", label: "Application Gateway" },
  { key: "network_security", label: "Network Security Groups" },
  { key: "ip_management", label: "IP and website policies" },
  { key: "port_management", label: "Port policies" },
  { key: "waf", label: "Web Application Firewall" },
  { key: "load_balancer", label: "Load Balancer" },
  { key: "api_management", label: "API Management" },
  { key: "edge_delivery", label: "Edge Delivery" },
  { key: "traffic_manager", label: "Traffic Manager" },
  { key: "monitoring", label: "Monitoring" },
];

export const permissionLevelLabels: Record<PermissionLevel, string> = {
  none: "No access",
  read: "Read-only",
  operate: "Operator",
  admin: "Admin",
};

const permissionRank: Record<PermissionLevel, number> = {
  none: 0,
  read: 1,
  operate: 2,
  admin: 3,
};

export function hasModulePermission(
  user: SessionUser | null,
  module: PermissionModule,
  required: PermissionLevel,
): boolean {
  return user !== null && permissionRank[user.permissions[module]] >= permissionRank[required];
}

export function permissionForPage(page: string): PermissionModule | undefined {
  const modules: Record<string, PermissionModule> = {
    Applications: "applications",
    "Application Gateway": "application_gateway",
    "Backend Servers": "application_gateway",
    "Network Security Groups": "network_security",
    "IP Management": "ip_management",
    "Network Policies": "ip_management",
    "Port Management": "port_management",
    "WAF Security": "waf",
    "Load Balancers": "load_balancer",
    "API Management": "api_management",
    "Edge Delivery": "edge_delivery",
    "Traffic Manager": "traffic_manager",
    Monitoring: "monitoring",
  };
  return modules[page];
}

export function permissionForGatewayKind(kind: string): PermissionModule {
  if (kind === "waf_policy") return "waf";
  if (kind === "load_balancer" || kind === "load_balancer_rule") return "load_balancer";
  if (kind.startsWith("apim_")) return "api_management";
  if (kind.startsWith("edge_") || kind === "origin_group") return "edge_delivery";
  if (kind.startsWith("traffic_")) return "traffic_manager";
  if (kind === "network_security_group" || kind === "nsg_rule" || kind === "url_rule") return "network_security";
  return "application_gateway";
}
