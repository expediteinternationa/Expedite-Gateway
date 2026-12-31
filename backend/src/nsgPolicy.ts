import { isIP } from "node:net";

export type NsgAction = "allow" | "deny" | "block";

export type NsgPolicyRule = {
  id: string;
  name: string;
  config: Record<string, unknown>;
};

export type NsgPolicySnapshot = {
  id: string;
  name: string;
  config: { resourceScope: string; defaultAction: "allow" | "deny" };
  ipRules: NsgPolicyRule[];
  urlRules: NsgPolicyRule[];
};

export type AppliedNsgPolicy = {
  deploymentId: string;
  snapshot: NsgPolicySnapshot;
};

export type PolicyDecision = {
  allowed: boolean;
  networkSecurityGroupName?: string;
  ruleName?: string;
  action: "allow" | "deny";
};

function validAddressPrefix(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (value === "*") return true;
  const [address, prefixText, ...extras] = value.split("/");
  const version = isIP(address);
  if (version === 0 || extras.length > 0) return false;
  if (prefixText === undefined) return true;
  if (!/^\d+$/.test(prefixText)) return false;
  const prefix = Number(prefixText);
  return prefix >= 0 && prefix <= (version === 4 ? 32 : 128);
}

function validPathPattern(value: string): boolean {
  return value.startsWith("/")
    && /^\/[a-zA-Z0-9._~/*?=&%-]*$/.test(value)
    && !value.includes("..")
    && (!value.includes("*") || value.endsWith("*"));
}

function validUrlMatch(rule: NsgPolicyRule): boolean {
  const { matchType, matchValue } = rule.config;
  if (typeof matchType !== "string" || typeof matchValue !== "string") return false;
  if (matchType === "hostname") {
    return isIP(matchValue) !== 0 || /^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(matchValue);
  }
  if (matchType === "wildcard") {
    const suffix = matchValue.startsWith("*.") ? matchValue.slice(2) : "";
    return Boolean(suffix)
      && (isIP(suffix) === 0)
      && /^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(suffix);
  }
  if (matchType === "path") return validPathPattern(matchValue);
  if (matchType !== "url") return false;
  try {
    const url = new URL(matchValue);
    return (url.protocol === "http:" || url.protocol === "https:")
      && !url.username
      && !url.password
      && !url.hash
      && (isIP(url.hostname) !== 0 || /^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(url.hostname));
  } catch {
    return false;
  }
}

export function validateNsgPolicySnapshot(value: unknown): { snapshot?: NsgPolicySnapshot; errors: string[] } {
  const errors: string[] = [];
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { errors: ["The NSG policy snapshot is malformed."] };
  }
  const snapshot = value as NsgPolicySnapshot;
  if (typeof snapshot.id !== "string" || typeof snapshot.name !== "string" || typeof snapshot.config !== "object" || snapshot.config === null) {
    errors.push("The NSG identity or configuration is malformed.");
  }
  if (snapshot.config?.resourceScope !== "gateway_ingress") {
    errors.push("Only the selected gateway-ingress scope can be deployed through this enforcement engine.");
  }
  if (snapshot.config?.defaultAction !== "allow" && snapshot.config?.defaultAction !== "deny") {
    errors.push("The NSG default action must be Allow or Deny.");
  }
  if (!Array.isArray(snapshot.ipRules) || !Array.isArray(snapshot.urlRules)) {
    errors.push("The NSG rule collections are malformed.");
  } else {
    for (const rule of snapshot.ipRules) {
      const config = rule?.config;
      if (config?.enabled !== true) continue;
      if (!config || config.direction !== "inbound") errors.push(`IP rule "${rule?.name ?? "unknown"}" is not an inbound rule.`);
      if (!["tcp", "any"].includes(String(config?.protocol))) errors.push(`IP rule "${rule?.name ?? "unknown"}" uses a protocol the gateway cannot inspect.`);
      if (config?.sourcePortRange !== "*") errors.push(`IP rule "${rule?.name ?? "unknown"}" must use * for its source port.`);
      if (config?.destinationAddressPrefix !== "*") errors.push(`IP rule "${rule?.name ?? "unknown"}" must use * for its destination address.`);
      if (!["*", "443"].includes(String(config?.destinationPortRange))) errors.push(`IP rule "${rule?.name ?? "unknown"}" must target HTTPS port 443 or *.`);
      if (!validAddressPrefix(config?.sourceAddressPrefix)) errors.push(`IP rule "${rule?.name ?? "unknown"}" has an invalid source IP/CIDR.`);
      if (config?.action !== "allow" && config?.action !== "deny") errors.push(`IP rule "${rule?.name ?? "unknown"}" has an invalid action.`);
      if (!Number.isSafeInteger(config?.priority) || Number(config?.priority) < 1) errors.push(`IP rule "${rule?.name ?? "unknown"}" has an invalid priority.`);
    }
    for (const rule of snapshot.urlRules) {
      const config = rule?.config;
      if (config?.enabled !== true) continue;
      if (!config || config.direction !== "inbound") errors.push(`URL rule "${rule?.name ?? "unknown"}" is not an inbound rule.`);
      if (config?.action !== "allow" && config?.action !== "block") errors.push(`URL rule "${rule?.name ?? "unknown"}" has an invalid action.`);
      if (!Number.isSafeInteger(config?.priority) || Number(config?.priority) < 1) errors.push(`URL rule "${rule?.name ?? "unknown"}" has an invalid priority.`);
      if (!validUrlMatch(rule)) errors.push(`URL rule "${rule?.name ?? "unknown"}" has an invalid hostname, URL, wildcard, or path pattern.`);
    }
  }
  return errors.length ? { errors } : { snapshot, errors };
}

function ipValue(address: string): { version: number; value: bigint } | undefined {
  if (isIP(address) === 4) {
    const parts = address.split(".").map(Number);
    return { version: 4, value: parts.reduce((value, part) => (value << 8n) | BigInt(part), 0n) };
  }
  if (isIP(address) !== 6) return undefined;
  const normalized = address.toLowerCase().split("%")[0];
  const mappedV4 = normalized.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mappedV4) return ipValue(mappedV4[1]);
  const halves = normalized.split("::");
  if (halves.length > 2) return undefined;
  const parseHalf = (half: string): number[] => half ? half.split(":").map((part) => parseInt(part, 16)) : [];
  const left = parseHalf(halves[0]);
  const right = parseHalf(halves[1] ?? "");
  const groups = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill(0), ...right] : left;
  if (groups.length !== 8 || groups.some((part) => !Number.isInteger(part) || part < 0 || part > 0xffff)) return undefined;
  if (groups.slice(0, 5).every((part) => part === 0) && groups[5] === 0xffff) {
    return { version: 4, value: (BigInt(groups[6]) << 16n) | BigInt(groups[7]) };
  }
  return { version: 6, value: groups.reduce((value, part) => (value << 16n) | BigInt(part), 0n) };
}

export function ipMatchesPrefix(address: string, prefix: string): boolean {
  if (prefix === "*") return true;
  const [network, prefixText] = prefix.split("/");
  const addressValue = ipValue(address);
  const networkValue = ipValue(network);
  if (!addressValue || !networkValue || addressValue.version !== networkValue.version) return false;
  const bitCount = addressValue.version === 4 ? 32 : 128;
  const prefixLength = prefixText === undefined ? bitCount : Number(prefixText);
  if (!Number.isInteger(prefixLength) || prefixLength < 0 || prefixLength > bitCount) return false;
  const shift = BigInt(bitCount - prefixLength);
  return (addressValue.value >> shift) === (networkValue.value >> shift);
}

function matchesPath(pattern: string, requestPath: string): boolean {
  return pattern.endsWith("*")
    ? requestPath.startsWith(pattern.slice(0, -1))
    : requestPath === pattern;
}

function urlRuleMatches(rule: NsgPolicyRule, host: string, path: string, query: string, scheme: string): boolean {
  const type = rule.config.matchType;
  const value = String(rule.config.matchValue);
  let hostname = host.toLowerCase();
  try {
    hostname = new URL(`${scheme}://${host}`).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (type === "hostname") return hostname === value.toLowerCase();
  if (type === "wildcard") {
    const suffix = value.slice(1).toLowerCase();
    return hostname.endsWith(suffix) && hostname !== suffix.slice(1);
  }
  if (type === "path") return matchesPath(value, path);
  try {
    const target = new URL(value);
    return target.protocol === `${scheme}:`
      && target.hostname.toLowerCase() === hostname
      && target.pathname === path
      && target.search === query;
  } catch {
    return false;
  }
}

function portMatches(rulePort: unknown, port: number): boolean {
  if (rulePort === "*") return true;
  if (typeof rulePort !== "string") return false;
  const range = rulePort.split("-").map(Number);
  return range.length === 1 ? range[0] === port : range[0] <= port && port <= range[1];
}

export function evaluateNsgPolicies(
  policies: Map<string, AppliedNsgPolicy>,
  request: { sourceIp: string; destinationPort: number; host: string; path: string; query: string; scheme: string },
): PolicyDecision {
  for (const applied of policies.values()) {
    const snapshot = applied.snapshot;
    const ipRule = snapshot.ipRules
      .filter((rule) => rule.config.enabled === true && rule.config.direction === "inbound")
      .sort((left, right) => Number(left.config.priority) - Number(right.config.priority) || left.id.localeCompare(right.id))
      .find((rule) =>
        (rule.config.protocol === "any" || rule.config.protocol === "tcp")
        && ipMatchesPrefix(request.sourceIp, String(rule.config.sourceAddressPrefix))
        && rule.config.sourcePortRange === "*"
        && rule.config.destinationAddressPrefix === "*"
        && portMatches(rule.config.destinationPortRange, request.destinationPort));
    if (ipRule?.config.action === "deny") {
      return {
        allowed: false,
        networkSecurityGroupName: snapshot.name,
        ruleName: ipRule.name,
        action: "deny",
      };
    }
    const urlRule = snapshot.urlRules
      .filter((rule) => rule.config.enabled === true && rule.config.direction === "inbound")
      .sort((left, right) => Number(left.config.priority) - Number(right.config.priority) || left.id.localeCompare(right.id))
      .find((rule) => urlRuleMatches(rule, request.host, request.path, request.query, request.scheme));
    if (urlRule?.config.action === "block") {
      return {
        allowed: false,
        networkSecurityGroupName: snapshot.name,
        ruleName: urlRule.name,
        action: "deny",
      };
    }
    if (!ipRule && !urlRule && snapshot.config.defaultAction === "deny") {
      return {
        allowed: false,
        networkSecurityGroupName: snapshot.name,
        action: "deny",
      };
    }
  }
  return { allowed: true, action: "allow" };
}
