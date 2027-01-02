import { timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import http, { type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import { AppliedNsgPolicy, evaluateNsgPolicies, validateNsgPolicySnapshot } from "./nsgPolicy.js";
import { LiveLoadBalancerRuntime, type LiveLoadBalancer, type LiveLoadBalancerRule } from "./liveLoadBalancer.js";
import { LOAD_BALANCER_PORT_END, LOAD_BALANCER_PORT_START } from "./loadBalancerPorts.js";

const port = Number(process.env.PORT ?? 3002);
const upstreamUrl = new URL(process.env.UPSTREAM_URL ?? "http://frontend:8080");
const sourceUrl = process.env.NSG_POLICY_SOURCE_URL;
const loadBalancerSourceUrl = process.env.LB_CONFIG_SOURCE_URL ?? sourceUrl?.replace(/\/internal\/nsg-policies\/?$/, "/internal/load-balancers");
const internalToken = process.env.NSG_ENFORCER_TOKEN;
if (!sourceUrl || !loadBalancerSourceUrl || !internalToken || internalToken.length < 32) {
  throw new Error("NSG and load balancer policy source URLs and a 32-character NSG_ENFORCER_TOKEN are required");
}

let activePolicies = new Map<string, AppliedNsgPolicy>();
let lastDeploymentIds = new Map<string, string>();
const liveLoadBalancerRuntime = new LiveLoadBalancerRuntime();

function isAuthorized(headers: IncomingHttpHeaders): boolean {
  const authorization = headers.authorization;
  if (typeof authorization !== "string" || !authorization.startsWith("Bearer ")) return false;
  const supplied = Buffer.from(authorization.slice(7));
  const expected = Buffer.from(internalToken!);
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

async function readJsonBody(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of request) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += data.length;
    if (length > 32 * 1024 * 1024) throw new Error("Request body exceeds the allowed size");
    chunks.push(data);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch {
    throw new Error("Request body must be valid JSON");
  }
}

function sendJson(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
}

async function restorePolicies(): Promise<void> {
  const [response, loadBalancerResponse] = await Promise.all([
    fetch(sourceUrl!, {
      headers: { authorization: `Bearer ${internalToken}` },
      signal: AbortSignal.timeout(10_000),
    }),
    fetch(loadBalancerSourceUrl!, {
      headers: { authorization: `Bearer ${internalToken}` },
      signal: AbortSignal.timeout(10_000),
    }),
  ]);
  if (!response.ok) throw new Error(`Could not restore saved NSG policies (HTTP ${response.status})`);
  if (!loadBalancerResponse.ok) throw new Error(`Could not restore saved load balancers (HTTP ${loadBalancerResponse.status})`);
  const result = await response.json() as { policies?: AppliedNsgPolicy[] };
  const loadBalancerResult = await loadBalancerResponse.json() as { loadBalancers?: LiveLoadBalancer[]; rules?: LiveLoadBalancerRule[] };
  if (!Array.isArray(result.policies)) throw new Error("Saved NSG policy response is malformed");
  if (!Array.isArray(loadBalancerResult.loadBalancers) || !Array.isArray(loadBalancerResult.rules)) {
    throw new Error("Saved load balancer response is malformed");
  }
  const restored = new Map<string, AppliedNsgPolicy>();
  const deployments = new Map<string, string>();
  for (const policy of result.policies) {
    const validated = validateNsgPolicySnapshot(policy?.snapshot);
    if (!validated.snapshot || typeof policy.deploymentId !== "string") {
      throw new Error(`Saved NSG policy could not be restored: ${validated.errors.join(" ")}`);
    }
    restored.set(validated.snapshot.id, { deploymentId: policy.deploymentId, snapshot: validated.snapshot });
    deployments.set(validated.snapshot.id, policy.deploymentId);
  }
  activePolicies = restored;
  lastDeploymentIds = deployments;
  restoreRuntimeLoadBalancers(loadBalancerResult.loadBalancers, loadBalancerResult.rules);
}

async function restoreLoadBalancersPeriodically(): Promise<void> {
  try {
    const response = await fetch(loadBalancerSourceUrl!, {
      headers: { authorization: `Bearer ${internalToken}` },
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json() as { loadBalancers?: LiveLoadBalancer[]; rules?: LiveLoadBalancerRule[] };
    if (!Array.isArray(result.loadBalancers) || !Array.isArray(result.rules)) {
      throw new Error("Malformed load balancer response");
    }
    restoreRuntimeLoadBalancers(result.loadBalancers, result.rules);
  } catch (error) {
    console.error("Could not refresh load balancer configurations; retaining last loaded configuration", error);
  }
}

function restoreRuntimeLoadBalancers(loadBalancers: LiveLoadBalancer[], rules: LiveLoadBalancerRule[]): void {
  const validLoadBalancers = loadBalancers.filter((item) => {
    const valid = item && typeof item.id === "string"
      && ["round_robin", "least_connections", "weighted_round_robin"].includes(item.algorithm)
      && Number.isInteger(item.runtimePorts?.http)
      && item.runtimePorts.http >= LOAD_BALANCER_PORT_START && item.runtimePorts.http <= LOAD_BALANCER_PORT_END
      && Number.isInteger(item.runtimePorts?.https)
      && item.runtimePorts.https >= LOAD_BALANCER_PORT_START && item.runtimePorts.https <= LOAD_BALANCER_PORT_END
      && Array.isArray(item.targets) && item.targets.every((target) => target && typeof target.host === "string"
        && Number.isInteger(target.port) && target.port >= 1 && target.port <= 65535
        && ["http", "https", "tcp"].includes(target.protocol) && Number.isInteger(target.weight)
        && target.weight >= 1 && target.weight <= 100);
    if (!valid) console.error("Skipping malformed load balancer configuration", item?.id);
    return valid;
  });
  const validIds = new Set(validLoadBalancers.map((item) => item.id));
  const validRules = rules.filter((rule) => {
    const valid = rule && typeof rule.id === "string" && typeof rule.name === "string"
      && validIds.has(rule.loadBalancerId) && ["tcp", "udp"].includes(rule.protocol)
      && Number.isInteger(rule.backendPort) && rule.backendPort >= 1 && rule.backendPort <= 65535
      && Number.isInteger(rule.runtimePort) && rule.runtimePort >= LOAD_BALANCER_PORT_START && rule.runtimePort <= LOAD_BALANCER_PORT_END;
    if (!valid) console.error("Skipping malformed load balancer rule", rule?.id);
    return valid;
  });
  liveLoadBalancerRuntime.sync(validLoadBalancers, validRules);
}

async function handleManagementRequest(request: IncomingMessage, response: ServerResponse, url: URL): Promise<boolean> {
  if (url.pathname === "/healthz" && request.method === "GET") {
    sendJson(response, 200, { status: "healthy" });
    return true;
  }
  if (!url.pathname.startsWith("/_internal/nsg/")) return false;
  if (!isAuthorized(request.headers)) {
    sendJson(response, 404, { error: "Not found" });
    return true;
  }

  if (url.pathname === "/_internal/nsg/status" && request.method === "GET") {
    sendJson(response, 200, {
      deployments: Object.fromEntries(lastDeploymentIds),
    });
    return true;
  }
  if (url.pathname === "/_internal/nsg/load-balancer-status" && request.method === "GET") {
    sendJson(response, 200, liveLoadBalancerRuntime.getStatus());
    return true;
  }
  if (url.pathname !== "/_internal/nsg/apply" || request.method !== "POST") {
    sendJson(response, 404, { error: "Not found" });
    return true;
  }

  let body: { deploymentId?: unknown; action?: unknown; groupId?: unknown; snapshot?: unknown };
  try {
    body = await readJsonBody(request) as typeof body;
  } catch (error) {
    sendJson(response, 400, { error: error instanceof Error ? error.message : "Invalid request body" });
    return true;
  }
  if (typeof body.deploymentId !== "string" || typeof body.groupId !== "string"
    || !["apply", "deactivate"].includes(String(body.action))) {
    sendJson(response, 400, { error: "Invalid NSG deployment request" });
    return true;
  }
  if (lastDeploymentIds.get(body.groupId) === body.deploymentId) {
    sendJson(response, 200, { status: "applied", deploymentId: body.deploymentId });
    return true;
  }

  const nextPolicies = new Map(activePolicies);
  if (body.action === "deactivate") {
    nextPolicies.delete(body.groupId);
  } else {
    const validated = validateNsgPolicySnapshot(body.snapshot);
    if (!validated.snapshot) {
      sendJson(response, 422, { error: "NSG policy failed enforcement validation", details: validated.errors });
      return true;
    }
    if (validated.snapshot.id !== body.groupId) {
      sendJson(response, 400, { error: "The policy group does not match the deployment target" });
      return true;
    }
    nextPolicies.set(body.groupId, { deploymentId: body.deploymentId, snapshot: validated.snapshot });
  }

  const nextDeploymentIds = new Map(lastDeploymentIds);
  nextDeploymentIds.set(body.groupId, body.deploymentId);
  activePolicies = nextPolicies;
  lastDeploymentIds = nextDeploymentIds;
  sendJson(response, 200, { status: "applied", deploymentId: body.deploymentId });
  return true;
}

function requestHeader(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  if (typeof value !== "string") return undefined;
  return value.split(",").at(-1)?.trim();
}

function clientIp(request: IncomingMessage): string {
  const realIp = requestHeader(request, "x-real-ip");
  if (realIp && isIP(realIp) !== 0) return realIp;
  const forwardedIp = requestHeader(request, "x-forwarded-for");
  if (forwardedIp && isIP(forwardedIp) !== 0) return forwardedIp;
  const remoteAddress = request.socket.remoteAddress ?? "";
  return remoteAddress.startsWith("::ffff:") ? remoteAddress.slice(7) : remoteAddress;
}

function hasActiveSourceRules(): boolean {
  for (const policy of activePolicies.values()) {
    if (policy.snapshot.ipRules.some((rule) => rule.config.enabled === true)) return true;
  }
  return false;
}

function proxyRequest(request: IncomingMessage, response: ServerResponse): void {
  const rawUrl = request.url ?? "/";
  const requestUrl = new URL(rawUrl, "http://gateway.invalid");
  const sourceIp = clientIp(request);
  if (hasActiveSourceRules() && isIP(sourceIp) === 0) {
    sendJson(response, 503, { error: "The gateway did not provide a valid client IP; NSG policy was not bypassed." });
    return;
  }
  const scheme = requestHeader(request, "x-forwarded-proto")?.toLowerCase() === "http" ? "http" : "https";
  const host = requestHeader(request, "x-forwarded-host") ?? request.headers.host ?? "";
  const decision = evaluateNsgPolicies(activePolicies, {
    sourceIp,
    destinationPort: scheme === "https" ? 443 : 80,
    host,
    path: requestUrl.pathname,
    query: requestUrl.search,
    scheme,
  });
  if (!decision.allowed) {
    console.info("NSG request denied", {
      networkSecurityGroup: decision.networkSecurityGroupName,
      rule: decision.ruleName,
      sourceIp,
      path: requestUrl.pathname,
    });
    sendJson(response, 403, { error: "Request denied by the active network security group policy." });
    return;
  }

  const headers: IncomingHttpHeaders = { ...request.headers, host: upstreamUrl.host };
  for (const header of ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]) {
    delete headers[header];
  }
  const upstreamRequest = http.request({
    hostname: upstreamUrl.hostname,
    port: upstreamUrl.port || 80,
    method: request.method,
    path: rawUrl,
    headers,
  }, (upstreamResponse) => {
    response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers);
    upstreamResponse.pipe(response);
  });
  upstreamRequest.on("error", (error: Error) => {
    console.error("NSG proxy upstream request failed", error.message);
    if (!response.headersSent) sendJson(response, 502, { error: "The gateway upstream is unavailable." });
    else response.destroy(error);
  });
  request.pipe(upstreamRequest);
}

const server = http.createServer((request, response) => {
  const requestUrl = new URL(request.url ?? "/", "http://nsg-enforcer.local");
  void handleManagementRequest(request, response, requestUrl)
    .then((handled) => { if (!handled) proxyRequest(request, response); })
    .catch((error: unknown) => {
      console.error("NSG enforcement request failed", error);
      if (!response.headersSent) sendJson(response, 500, { error: "The NSG enforcement request failed." });
      else response.destroy(error instanceof Error ? error : undefined);
    });
});

server.requestTimeout = 120_000;
void restorePolicies().then(() => {
  server.listen(port, "0.0.0.0", () => console.log(`NSG request enforcement proxy listening on port ${port}`));
  const refreshTimer = setInterval(() => void restoreLoadBalancersPeriodically(), 5_000);
  refreshTimer.unref();
}).catch((error: unknown) => {
  console.error("NSG policy restore failed; the enforcement gateway will not start", error);
  process.exitCode = 1;
});

function shutdown() {
  liveLoadBalancerRuntime.close();
  server.close(() => process.exit(0));
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
