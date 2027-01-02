export type MonitoringComponent = "application_gateway" | "nsg" | "waf" | "front_door";

export type MonitoringEvent = {
  id: string;
  timestamp: string;
  sourceType: "self_hosted";
  source: string;
  component: MonitoringComponent;
  eventType: string;
  action: string;
  sourceIp: string | null;
  destinationIp: string | null;
  destinationPort: number | null;
  protocol: string | null;
  requestUri: string | null;
  requestMethod: string | null;
  statusCode: number | null;
  message: string | null;
  ruleDescription: string | null;
  matchedPattern: string | null;
  userAgent: string | null;
  resourceName: string | null;
  ruleId: string | null;
  attackCategory: string | null;
  severity: number | null;
  engineVersion: string | null;
  crsVersion: string | null;
  transactionId: string | null;
};

export type MonitoringSummary = {
  total: number;
  blocked: number;
  allowed: number;
  errors: number;
  uniqueSourceIps: number;
  components: Record<MonitoringComponent, number>;
};

export type LogSourceStatus = {
  status: "configured" | "not_configured";
  message: string;
};

export class LocalLogQueryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LocalLogQueryError";
  }
}

function invalidQuery(message: string): never {
  throw new LocalLogQueryError(message);
}

const emptySummary = (): MonitoringSummary => ({
  total: 0,
  blocked: 0,
  allowed: 0,
  errors: 0,
  uniqueSourceIps: 0,
  components: { application_gateway: 0, nsg: 0, waf: 0, front_door: 0 },
});

const sensitiveQueryKey = /(token|secret|password|passwd|authorization|api[_-]?key|client[_-]?secret|code)/i;

export function redactRequestUri(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    const isRelative = value.startsWith("/");
    const url = new URL(value, "http://redact.invalid");
    url.username = "";
    url.password = "";
    for (const key of [...url.searchParams.keys()]) {
      if (sensitiveQueryKey.test(key)) url.searchParams.set(key, "[REDACTED]");
    }
    return `${isRelative ? "" : url.origin}${url.pathname}${url.search}`;
  } catch {
    return value.split("?", 1)[0].slice(0, 2048);
  }
}

export function getSelfHostedLogSourceStatus(): LogSourceStatus {
  const token = process.env.LOG_INGEST_TOKEN;
  return token && token.length >= 32
    ? { status: "configured", message: "Self-hosted log ingestion is ready for authenticated event batches." }
    : { status: "not_configured", message: "Set LOG_INGEST_TOKEN to enable authenticated self-hosted log ingestion." };
}

type FieldInfo = { sql: string; type: "string" | "number" | "timestamp" };

const queryFields: Record<string, FieldInfo> = {
  timestamp: { sql: "occurred_at", type: "timestamp" },
  timegenerated: { sql: "occurred_at", type: "timestamp" },
  source: { sql: "source", type: "string" },
  component: { sql: "component", type: "string" },
  event_type: { sql: "event_type", type: "string" },
  eventtype: { sql: "event_type", type: "string" },
  action: { sql: "action", type: "string" },
  source_ip: { sql: "host(source_ip)", type: "string" },
  sourceip: { sql: "host(source_ip)", type: "string" },
  destination_ip: { sql: "host(destination_ip)", type: "string" },
  destinationip: { sql: "host(destination_ip)", type: "string" },
  source_port: { sql: "source_port", type: "number" },
  sourceport: { sql: "source_port", type: "number" },
  destination_port: { sql: "destination_port", type: "number" },
  destinationport: { sql: "destination_port", type: "number" },
  protocol: { sql: "protocol", type: "string" },
  request_uri: { sql: "request_uri", type: "string" },
  requesturi: { sql: "request_uri", type: "string" },
  status_code: { sql: "status_code", type: "number" },
  statuscode: { sql: "status_code", type: "number" },
  message: { sql: "message", type: "string" },
  resource_name: { sql: "resource_name", type: "string" },
  resourcename: { sql: "resource_name", type: "string" },
};

const defaultProjection = ["timestamp", "component", "source", "action", "source_ip", "destination_ip", "destination_port", "protocol", "request_uri", "status_code", "message"];
const allowedTables = new Set(["gatewaylogs", "monitoring_events"]);

function getField(name: string): FieldInfo {
  const field = queryFields[name.toLowerCase()];
  if (!field) invalidQuery(`Unknown log field "${name}".`);
  return field;
}

function parseLiteral(value: string, field: FieldInfo): { value: string | number | Date; relative?: string } {
  const ago = value.match(/^ago\(\s*(\d+)\s*([mhd])\s*\)$/i);
  if (ago) {
    if (field.type !== "timestamp") invalidQuery("ago() can only be used with timestamp.");
    const units: Record<string, number> = { m: 60_000, h: 3_600_000, d: 86_400_000 };
    const milliseconds = Number(ago[1]) * units[ago[2].toLowerCase()];
    if (!Number.isSafeInteger(milliseconds) || milliseconds <= 0 || milliseconds > 30 * 86_400_000) {
      invalidQuery("ago() supports ranges up to 30 days.");
    }
    return { value: new Date(Date.now() - milliseconds) };
  }

  if (/^-?\d+$/.test(value)) {
    if (field.type !== "number") invalidQuery("Numeric values can only be compared with numeric fields.");
    return { value: Number(value) };
  }
  if (value.startsWith('"') && value.endsWith('"')) {
    let parsedValue: unknown;
    try {
      parsedValue = JSON.parse(value);
    } catch {
      invalidQuery("String values must use valid double-quoted text.");
    }
    if (typeof parsedValue !== "string") invalidQuery("Invalid string value.");
    if (field.type === "number") invalidQuery("Numeric fields require an integer value.");
    if (field.type === "timestamp") {
      const timestamp = new Date(parsedValue);
      if (Number.isNaN(timestamp.getTime())) invalidQuery("Use a valid timestamp value.");
      return { value: timestamp };
    }
    return { value: parsedValue };
  }
  invalidQuery("Use a quoted string, integer, or timestamp expression such as ago(1h).");
}

function compileCondition(condition: string, parameters: (string | number | Date)[]): string {
  const match = condition.match(/^([a-zA-Z_][a-zA-Z0-9_]*)\s*(==|!=|>=|<=|>|<|contains|has|startswith|endswith)\s*(.*?)$/i);
  if (!match) invalidQuery(`Unsupported where condition "${condition}". Use one field comparison per where step.`);
  const [, fieldName, operatorText, literalText] = match;
  const field = getField(fieldName);
  const operator = operatorText.toLowerCase();
  const literal = parseLiteral(literalText, field);
  parameters.push(literal.value);
  const parameter = `$${parameters.length}`;

  if (["contains", "has", "startswith", "endswith"].includes(operator)) {
    if (field.type !== "string" || typeof literal.value !== "string") {
      invalidQuery(`${operator} can only be used with string fields.`);
    }
    if (operator === "startswith") return `left(lower(${field.sql}), length($${parameters.length})) = lower($${parameters.length})`;
    if (operator === "endswith") return `right(lower(${field.sql}), length($${parameters.length})) = lower($${parameters.length})`;
    return `position(lower(${parameter}) in lower(${field.sql})) > 0`;
  }

  const sqlOperator = operator === "==" ? "=" : operator;
  if (field.type === "string" && (sqlOperator === "=" || sqlOperator === "!=")) {
    return `lower(${field.sql}) ${sqlOperator} lower(${parameter})`;
  }
  return `${field.sql} ${sqlOperator} ${parameter}`;
}

export function compileLocalLogQuery(query: string): { sql: string; values: (string | number | Date)[]; columns: string[] } {
  if (query.length > 4000) invalidQuery("Queries are limited to 4,000 characters.");
  if (/[;]|--|\/\*|\*\//.test(query)) invalidQuery("Multi-statement queries and comments are not allowed.");

  const steps = query.split("|").map((step) => step.trim()).filter(Boolean);
  const table = steps.shift()?.toLowerCase();
  if (!table || !allowedTables.has(table)) {
    invalidQuery("Start with GatewayLogs (or monitoring_events) and use only supported query steps.");
  }

  const values: (string | number | Date)[] = [];
  const conditions = ["occurred_at >= now() - interval '30 days'"];
  let projection = defaultProjection;
  let orderBy = "occurred_at DESC";
  let limit = 100;

  for (const step of steps) {
    if (/^where\s+/i.test(step)) {
      conditions.push(compileCondition(step.replace(/^where\s+/i, ""), values));
      continue;
    }
    const project = step.match(/^project\s+(.+)$/i);
    if (project) {
      const fields = project[1].split(",").map((name) => name.trim());
      if (!fields.length || fields.length > 14 || fields.some((name) => !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name))) {
        invalidQuery("project requires a comma-separated list of supported fields.");
      }
      fields.forEach((name) => getField(name));
      if (new Set(fields.map((name) => name.toLowerCase())).size !== fields.length) {
        invalidQuery("project cannot contain duplicate fields.");
      }
      projection = fields;
      continue;
    }
    const order = step.match(/^order\s+by\s+([a-zA-Z_][a-zA-Z0-9_]*)(?:\s+(asc|desc))?$/i);
    if (order) {
      orderBy = `${getField(order[1]).sql} ${(order[2] ?? "asc").toUpperCase()}`;
      continue;
    }
    const take = step.match(/^(?:take|limit)\s+(\d+)$/i);
    if (take) {
      limit = Number(take[1]);
      if (!Number.isInteger(limit) || limit < 1 || limit > 200) invalidQuery("take/limit must be between 1 and 200.");
      continue;
    }
    invalidQuery(`Unsupported query step "${step}". Use where, project, order by, or take.`);
  }

  const selectedFields = projection.map((name) => `${getField(name).sql} AS "${name}"`);
  const sql = `SELECT ${selectedFields.join(", ")}
    FROM monitoring_events
    WHERE ${conditions.join(" AND ")}
    ORDER BY ${orderBy}
    LIMIT ${limit}`;
  return { sql, values, columns: projection };
}

export function emptyMonitoringSummary(): MonitoringSummary {
  return emptySummary();
}
