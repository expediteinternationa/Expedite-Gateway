import { isIP } from "node:net";
import { redactRequestUri } from "./monitoring.js";

export type WafMonitoringEvent = {
  source: "nginx";
  component: "waf";
  eventType: "waf";
  action: "allowed" | "blocked" | "detected" | "unknown";
  sourceIp?: string;
  sourcePort?: number;
  destinationPort?: number;
  protocol?: "http" | "https";
  requestUri?: string;
  requestMethod?: string;
  statusCode?: number;
  message?: string;
  ruleDescription?: string;
  matchedPattern?: string;
  userAgent?: string;
  resourceName?: string;
  destinationIp?: string;
  timestamp?: string;
  ruleId?: string;
  attackCategory?: string;
  severity?: number;
  engineVersion?: string;
  crsVersion?: string;
  transactionId?: string;
};

type WafAuditPortMap = {
  httpInternalPort?: number;
  httpsInternalPort?: number;
  httpExternalPort?: number;
  httpsExternalPort?: number;
};

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function boundedPort(value: unknown): number | undefined {
  const port = typeof value === "number" ? value : Number(value);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : undefined;
}

function boundedStatusCode(value: unknown): number | undefined {
  const statusCode = typeof value === "number" ? value : Number(value);
  return Number.isInteger(statusCode) && statusCode >= 100 && statusCode <= 599 ? statusCode : undefined;
}

function safeHostname(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > 253 || !/^[a-zA-Z0-9.-]+$/.test(value)) return undefined;
  const labels = value.split(".");
  if (labels.some((label) => !label || label.length > 63 || label.startsWith("-") || label.endsWith("-"))) return undefined;
  return value.toLowerCase();
}

function sanitizeRuleMessage(value: string): string {
  return value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\b(password|secret|token|cookie|set-cookie|authorization|api[_-]?key)\b\s*[:=]\s*([^\s,;]+)/gi, "$1=[REDACTED]")
    .replace(/\b(bearer\s+)[a-zA-Z0-9._~+/-]+=*/gi, "$1[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED]")
    .slice(0, 512);
}

function requestPath(value: unknown): string | undefined {
  if (typeof value !== "string" || !value) return undefined;
  const redacted = redactRequestUri(value);
  if (!redacted) return undefined;
  return redacted.split("?", 1)[0].slice(0, 2048);
}

function ruleSummary(messages: unknown): string | undefined {
  if (!Array.isArray(messages)) return undefined;
  const summaries = messages.flatMap((entry) => {
    const message = asRecord(entry);
    if (!message) return [];
    const details = asRecord(message.details);
    const ruleId = details?.ruleId === undefined ? "" : String(details.ruleId);
    const description = typeof message.message === "string" ? message.message : "";
    const summary = [ruleId ? `CRS ${ruleId}` : "", description].filter(Boolean).join(": ");
    return summary ? [sanitizeRuleMessage(summary)] : [];
  });
  const unique = [...new Set(summaries)].slice(0, 5);
  return unique.length ? unique.join(" · ").slice(0, 512) : undefined;
}

function firstRuleDescription(messages: unknown): string | undefined {
  if (!Array.isArray(messages)) return undefined;
  for (const entry of messages) {
    const message = asRecord(entry)?.message;
    if (typeof message === "string" && message) return sanitizeRuleMessage(message);
  }
  return undefined;
}

function firstRuleDetails(messages: unknown): Record<string, unknown> | null {
  if (!Array.isArray(messages)) return null;
  for (const entry of messages) {
    const details = asRecord(asRecord(entry)?.details);
    if (details) return details;
  }
  return null;
}

function safeMatchedPattern(details: Record<string, unknown> | null): string | undefined {
  if (typeof details?.data !== "string" || !details.data) return undefined;
  const match = details.data.match(/\bfound within\s+(REQUEST_URI|REQUEST_HEADERS|REQUEST_BODY|REQUEST_COOKIES|ARGS|XML|FILES|MULTIPART_PART_HEADERS)\b/i);
  return match
    ? `Rule match in ${match[1].toUpperCase()} (matched value redacted)`
    : "Rule matched request data (matched value redacted)";
}

function requestUserAgent(request: Record<string, unknown>): string | undefined {
  const headers = asRecord(request.headers);
  if (!headers) return undefined;
  const entry = Object.entries(headers).find(([name]) => name.toLowerCase() === "user-agent");
  return typeof entry?.[1] === "string" ? sanitizeRuleMessage(entry[1]).slice(0, 512) : undefined;
}

function attackCategory(details: Record<string, unknown> | null): string | undefined {
  const categories: Record<string, string> = {
    "attack-generic": "General",
    "attack-injection": "Injection",
    "attack-lfi": "LFI",
    "attack-nodejs": "Node.js",
    "attack-php": "PHP",
    "attack-rce": "RCE",
    "attack-rfi": "RFI",
    "attack-sqli": "SQLi",
    "attack-xss": "XSS",
    "method-enforcement": "Method enforcement",
    "protocol-attack": "Protocol attack",
    "protocol-enforcement": "Protocol enforcement",
  };
  const tags = Array.isArray(details?.tags) ? details.tags : [];
  for (const tag of tags) {
    const category = typeof tag === "string" ? tag.toLowerCase() : "";
    if (Object.hasOwn(categories, category)) return categories[category];
  }
  return undefined;
}

function safeVersion(value: unknown, pattern: RegExp, prefix?: string): string | undefined {
  if (typeof value !== "string") return undefined;
  const version = value.match(pattern)?.[1];
  return version ? `${prefix ?? ""}${version}`.slice(0, 80) : undefined;
}

export function normalizeWafAuditRecord(value: unknown, ports: WafAuditPortMap = {}): WafMonitoringEvent | null {
  const audit = asRecord(value);
  const transaction = asRecord(audit?.transaction);
  const request = asRecord(transaction?.request);
  const response = asRecord(transaction?.response);
  const producer = asRecord(audit?.producer);
  if (!transaction || !request || !response) return null;

  const sourceIp = typeof transaction.client_ip === "string" && isIP(transaction.client_ip) !== 0
    ? transaction.client_ip
    : undefined;
  const destinationIp = typeof transaction.host_ip === "string" && isIP(transaction.host_ip) !== 0
    ? transaction.host_ip
    : undefined;
  const sourcePort = boundedPort(transaction.client_port);
  const hostPort = boundedPort(transaction.host_port);
  const statusCode = boundedStatusCode(response.http_code);
  const interrupted = transaction.is_interrupted === true;
  const message = ruleSummary(transaction.messages);
  const details = firstRuleDetails(transaction.messages);
  const ruleId = typeof details?.ruleId === "string" || typeof details?.ruleId === "number"
    ? String(details.ruleId)
    : undefined;
  const severityValue = typeof details?.severity === "string" ? Number(details.severity) : details?.severity;
  const severity = typeof severityValue === "number" && Number.isInteger(severityValue) && severityValue >= 0 && severityValue <= 7
    ? severityValue
    : undefined;
  const method = typeof request.method === "string" && /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,16}$/.test(request.method)
    ? request.method.toUpperCase()
    : undefined;
  const action = interrupted
    ? "blocked"
    : message
      ? "detected"
      : statusCode === undefined || statusCode >= 400
        ? "unknown"
        : "allowed";
  const requestProtocol = hostPort === (ports.httpsInternalPort ?? 8443)
    ? "https"
    : hostPort === (ports.httpInternalPort ?? 8080)
      ? "http"
      : undefined;
  const destinationPort = requestProtocol === "https"
    ? boundedPort(ports.httpsExternalPort) ?? 443
    : requestProtocol === "http"
      ? boundedPort(ports.httpExternalPort) ?? 80
      : undefined;
  const timestampValue = typeof transaction.time_stamp === "string" ? Date.parse(transaction.time_stamp) : Number.NaN;
  const hostname = safeHostname(request.hostname);
  const uri = requestPath(request.uri);
  const engineVersion = safeVersion(producer?.modsecurity, /\bModSecurity(?:\s+v)?\s*([0-9][A-Za-z0-9.+-]{0,31})/i, "ModSecurity v");
  const producerComponents = Array.isArray(producer?.components) ? producer.components : [];
  const crsVersion = [
    producer?.rules,
    ...producerComponents,
  ].map((component) => safeVersion(component, /OWASP[_ ]CRS\/?v?\s*([0-9][A-Za-z0-9.+-]{0,31})/i))
    .find((version): version is string => Boolean(version));
  const category = attackCategory(details);
  const ruleDescription = firstRuleDescription(transaction.messages);
  const matchedPattern = safeMatchedPattern(details);
  const userAgent = requestUserAgent(request);
  const transactionId = typeof transaction.transaction_id === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(transaction.transaction_id)
    ? transaction.transaction_id
    : undefined;

  return {
    source: "nginx",
    component: "waf",
    eventType: "waf",
    action,
    ...(sourceIp ? { sourceIp } : {}),
    ...(sourcePort ? { sourcePort } : {}),
    ...(requestProtocol && destinationPort ? { protocol: requestProtocol, destinationPort } : {}),
    ...(uri ? { requestUri: uri } : {}),
    ...(method ? { requestMethod: method } : {}),
    ...(statusCode ? { statusCode } : {}),
    ...(message ? { message } : {}),
    ...(ruleDescription ? { ruleDescription } : {}),
    ...(matchedPattern ? { matchedPattern } : {}),
    ...(userAgent ? { userAgent } : {}),
    ...(hostname ? { resourceName: hostname } : {}),
    ...(destinationIp ? { destinationIp } : {}),
    ...(Number.isFinite(timestampValue) ? { timestamp: new Date(timestampValue).toISOString() } : {}),
    ...(ruleId && /^\d{1,20}$/.test(ruleId) ? { ruleId } : {}),
    ...(category ? { attackCategory: category } : {}),
    ...(severity !== undefined ? { severity } : {}),
    ...(engineVersion ? { engineVersion } : {}),
    ...(crsVersion ? { crsVersion } : {}),
    ...(transactionId ? { transactionId } : {}),
  };
}
