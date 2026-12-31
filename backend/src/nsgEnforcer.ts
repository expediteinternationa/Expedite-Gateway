import { timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import http, { type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import { AppliedNsgPolicy, evaluateNsgPolicies, validateNsgPolicySnapshot } from "./nsgPolicy.js";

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
type LoadBalancerTarget = { host: string; port: number; protocol: "http" | "https"; weight: number; basePath?: string };
type RuntimeLoadBalancer = { id: string; name: string; algorithm: "round_robin" | "least_connections" | "weighted_round_robin"; targets: LoadBalancerTarget[] };
let activeLoadBalancers = new Map<string, RuntimeLoadBalancer>();
const nextBackendIndex = new Map<string, number>();
const backendConnections = new Map<string, number>();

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
  const loadBalancerResult = await loadBalancerResponse.json() as { loadBalancers?: RuntimeLoadBalancer[] };
  if (!Array.isArray(result.policies)) throw new Error("Saved NSG policy response is malformed");
  if (!Array.isArray(loadBalancerResult.loadBalancers)) throw new Error("Saved load balancer response is malformed");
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
  const loadBalancers = new Map<string, RuntimeLoadBalancer>();
  for (const item of loadBalancerResult.loadBalancers) {
    if (!item || typeof item.id !== "string" || !["round_robin", "least_connections", "weighted_round_robin"].includes(item.algorithm)
      || !Array.isArray(item.targets) || !item.targets.length
      || item.targets.some((target) => !target || typeof target.host !== "string" || !Number.isInteger(target.port)
        || target.port < 1 || target.port > 65535 || !["http", "https"].includes(target.protocol)
        || !Number.isInteger(target.weight) || target.weight < 1 || target.weight > 100)) {
      console.error("Skipping malformed load balancer configuration", item?.id);
      continue;
    }
    loadBalancers.set(item.id, item);
  }
  activePolicies = restored;
  lastDeploymentIds = deployments;
  activeLoadBalancers = loadBalancers;
}

async function restoreLoadBalancersPeriodically(): Promise<void> {
  try {
    const response = await fetch(loadBalancerSourceUrl!, {
      headers: { authorization: `Bearer ${internalToken}` },
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json() as { loadBalancers?: RuntimeLoadBalancer[] };
    if (!Array.isArray(result.loadBalancers)) throw new Error("Malformed load balancer response");
    const restored = new Map<string, RuntimeLoadBalancer>();
    for (const item of result.loadBalancers) {
      if (item && typeof item.id === "string" && Array.isArray(item.targets) && item.targets.length
        && ["round_robin", "least_connections", "weighted_round_robin"].includes(item.algorithm)
        && item.targets.every((target) => target && typeof target.host === "string"
          && Number.isInteger(target.port) && target.port >= 1 && target.port <= 65535
          && ["http", "https"].includes(target.protocol) && Number.isInteger(target.weight)
          && target.weight >= 1 && target.weight <= 100)) {
        restored.set(item.id, item);
      }
    }
    activeLoadBalancers = restored;
  } catch (error) {
    console.error("Could not refresh load balancer configurations; retaining last loaded configuration", error);
  }
}

function chooseBackend(loadBalancer: RuntimeLoadBalancer): LoadBalancerTarget {
  if (loadBalancer.algorithm === "least_connections") {
    return [...loadBalancer.targets].sort((left, right) =>
      (backendConnections.get(`${loadBalancer.id}:${left.host}:${left.port}`) ?? 0)
      - (backendConnections.get(`${loadBalancer.id}:${right.host}:${right.port}`) ?? 0))[0];
  }
  if (loadBalancer.algorithm === "weighted_round_robin") {
    const totalWeight = loadBalancer.targets.reduce((total, target) => total + target.weight, 0);
    let ticket = Math.floor(Math.random() * totalWeight);
    for (const target of loadBalancer.targets) {
      ticket -= target.weight;
      if (ticket < 0) return target;
    }
  }
  const index = nextBackendIndex.get(loadBalancer.id) ?? 0;
  nextBackendIndex.set(loadBalancer.id, (index + 1) % loadBalancer.targets.length);
  return loadBalancer.targets[index % loadBalancer.targets.length];
}

function loadBalancerPath(pathname: string): { id: string; suffix: string } | undefined {
  const match = pathname.match(/^\/lb\/([0-9a-f]{8}-[0-9a-f-]{27})(\/.*)?$/i);
  if (!match) return undefined;
  return { id: match[1], suffix: match[2] ?? "/" };
}

function proxyToLoadBalancer(
  request: IncomingMessage,
  response: ServerResponse,
  rawUrl: string,
  route: { id: string; suffix: string },
): boolean {
  const loadBalancer = activeLoadBalancers.get(route.id);
  if (!loadBalancer) return false;
  const target = chooseBackend(loadBalancer);
  const backendKey = `${loadBalancer.id}:${target.host}:${target.port}`;
  const upstream = new URL(`${target.protocol}://${target.host}:${target.port}`);
  const basePath = target.basePath && target.basePath !== "/" ? target.basePath.replace(/\/+$/, "") : "";
  const suffix = route.suffix.startsWith("/") ? route.suffix : `/${route.suffix}`;
  const path = `${basePath}${suffix}` || "/";
  const requestUrl = new URL(rawUrl, "http://gateway.invalid");
  const headers: IncomingHttpHeaders = { ...request.headers, host: upstream.host };
  const sourceIp = clientIp(request);
  headers["x-forwarded-for"] = requestHeader(request, "x-forwarded-for")
    ? `${requestHeader(request, "x-forwarded-for")}, ${sourceIp}`
    : sourceIp;
  for (const header of ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]) {
    delete headers[header];
  }

  backendConnections.set(backendKey, (backendConnections.get(backendKey) ?? 0) + 1);
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    backendConnections.set(backendKey, Math.max(0, (backendConnections.get(backendKey) ?? 1) - 1));
  };
  const transport = target.protocol === "https" ? https : http;
  const upstreamRequest = transport.request({
    hostname: upstream.hostname,
    port: upstream.port,
    method: request.method,
    path: `${path}${requestUrl.search}`,
    headers,
  }, (upstreamResponse) => {
    response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers);
    upstreamResponse.pipe(response);
    upstreamResponse.on("close", release);
  });
  upstreamRequest.on("error", (error: Error) => {
    release();
    console.error("Load balancer backend request failed", { loadBalancer: loadBalancer.name, backend: `${target.host}:${target.port}`, error: error.message });
    if (!response.headersSent) sendJson(response, 502, { error: "No configured load balancer backend could serve this request." });
    else response.destroy(error);
  });
  response.on("close", () => {
    if (!response.writableEnded) upstreamRequest.destroy();
    release();
  });
  upstreamRequest.end();
  request.pipe(upstreamRequest);
  return true;
}

async function restorePoliciesLegacy(): Promise<void> {
  const response = await fetch(sourceUrl!, {
    headers: { authorization: `Bearer ${internalToken}` },
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`Could not restore saved NSG policies (HTTP ${response.status})`);
  const result = await response.json() as { policies?: AppliedNsgPolicy[] };
  if (!Array.isArray(result.policies)) throw new Error("Saved NSG policy response is malformed");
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
}).catch((error: unknown) => {
  console.error("NSG policy restore failed; the enforcement gateway will not start", error);
  process.exitCode = 1;
});

function shutdown() {
  server.close(() => process.exit(0));
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
