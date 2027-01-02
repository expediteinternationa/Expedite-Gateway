import { existsSync, readFileSync } from "node:fs";
import dgram from "node:dgram";
import http, { type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import net from "node:net";
import { LOAD_BALANCER_PORT_END, LOAD_BALANCER_PORT_START } from "./loadBalancerPorts.js";

export type LiveLoadBalancerTarget = {
  host: string;
  port: number;
  protocol: "http" | "https" | "tcp";
  weight: number;
  basePath?: string;
};

export type LiveLoadBalancer = {
  id: string;
  name: string;
  algorithm: "round_robin" | "least_connections" | "weighted_round_robin";
  targets: LiveLoadBalancerTarget[];
  runtimePorts: { http: number; https: number };
};

export type LiveLoadBalancerRule = {
  id: string;
  name: string;
  loadBalancerId: string;
  protocol: "tcp" | "udp";
  frontendPort: number;
  backendPort: number;
  runtimePort: number;
};

type Listener = { ownerId: string; close: () => void };
type ListenerStatus = "starting" | "active" | "error";
type LoadBalancerStatus = {
  id: string;
  status: "active" | "starting" | "error" | "no_targets" | "no_listener";
  httpPort?: number;
  httpStatus?: ListenerStatus;
  httpsPort?: number;
  httpsStatus?: ListenerStatus;
};
type RuleStatus = { id: string; status: "active" | "starting" | "error" | "no_targets" };
type UdpSession = {
  socket: dgram.Socket;
  backendKey: string;
  backendHost: string;
  backendPort: number;
  timeout: NodeJS.Timeout;
};

const SESSION_IDLE_TIMEOUT_MS = 60_000;
const MAX_UDP_SESSIONS_PER_LISTENER = 1000;
const certPath = process.env.LB_TLS_CERT_PATH ?? "/waf-certificates/server.crt";
const keyPath = process.env.LB_TLS_KEY_PATH ?? "/waf-certificates/server.key";

export class LiveLoadBalancerRuntime {
  private loadBalancers = new Map<string, LiveLoadBalancer>();
  private rules = new Map<string, LiveLoadBalancerRule>();
  private listeners = new Map<string, Listener>();
  private listenerStatuses = new Map<string, ListenerStatus>();
  private roundRobinIndexes = new Map<string, number>();
  private weightedCurrent = new Map<string, number>();
  private backendConnections = new Map<string, number>();
  private warnedMissingCertificate = false;

  sync(loadBalancers: LiveLoadBalancer[], rules: LiveLoadBalancerRule[]): void {
    this.loadBalancers = new Map(loadBalancers.map((loadBalancer) => [loadBalancer.id, loadBalancer]));
    this.rules = new Map(rules.map((rule) => [rule.id, rule]));

    const desired = new Map<string, { type: "http" | "https" | "tcp" | "udp"; port: number; ownerId: string }>();
    for (const loadBalancer of loadBalancers) {
      if (!loadBalancer.targets.some((target) => target.protocol === "http" || target.protocol === "https")) continue;
      if (isRuntimePort(loadBalancer.runtimePorts?.http)) {
        desired.set(listenerKey("http", loadBalancer.runtimePorts.http), {
          type: "http",
          port: loadBalancer.runtimePorts.http,
          ownerId: loadBalancer.id,
        });
      }
      if (isRuntimePort(loadBalancer.runtimePorts?.https)) {
        desired.set(listenerKey("https", loadBalancer.runtimePorts.https), {
          type: "https",
          port: loadBalancer.runtimePorts.https,
          ownerId: loadBalancer.id,
        });
      }
    }

    for (const rule of rules) {
      if (!isRuntimePort(rule.runtimePort) || !this.loadBalancers.get(rule.loadBalancerId)?.targets.length) continue;
      desired.set(listenerKey(rule.protocol, rule.runtimePort), {
        type: rule.protocol,
        port: rule.runtimePort,
        ownerId: rule.id,
      });
    }

    for (const [key, listener] of this.listeners) {
      const next = desired.get(key);
      if (next && next.ownerId === listener.ownerId) continue;
      listener.close();
      this.listeners.delete(key);
      this.listenerStatuses.delete(key);
    }
    for (const key of this.listenerStatuses.keys()) {
      if (!desired.has(key)) this.listenerStatuses.delete(key);
    }

    for (const [key, definition] of desired) {
      if (this.listeners.has(key)) continue;
      if (definition.type === "https" && (!existsSync(certPath) || !existsSync(keyPath))) {
        this.listenerStatuses.set(key, "starting");
        if (!this.warnedMissingCertificate) {
          console.warn("HTTPS load-balancer listeners are waiting for the WAF test certificate");
          this.warnedMissingCertificate = true;
        }
        continue;
      }
      this.startListener(key, definition);
    }
  }

  close(): void {
    for (const listener of this.listeners.values()) listener.close();
    this.listeners.clear();
  }

  getStatus(): {
    loadBalancers: {
      id: string;
      status: "active" | "starting" | "error" | "no_targets" | "no_listener";
      httpPort?: number;
      httpStatus?: ListenerStatus;
      httpsPort?: number;
      httpsStatus?: ListenerStatus;
    }[];
    rules: { id: string; status: "active" | "starting" | "error" | "no_targets" }[];
  } {
    const ruleStatuses: RuleStatus[] = [...this.rules.values()].map((rule) => {
      const status: RuleStatus["status"] = this.loadBalancers.get(rule.loadBalancerId)?.targets.length
        ? this.listenerStatuses.get(listenerKey(rule.protocol, rule.runtimePort)) ?? "starting"
        : "no_targets";
      return { id: rule.id, status };
    });
    const loadBalancerStatuses: LoadBalancerStatus[] = [...this.loadBalancers.values()].map((loadBalancer) => {
      const endpoints: { key: string; port: number }[] = [];
      if (loadBalancer.targets.some((target) => target.protocol === "http" || target.protocol === "https")) {
        endpoints.push(
          { key: listenerKey("http", loadBalancer.runtimePorts.http), port: loadBalancer.runtimePorts.http },
          { key: listenerKey("https", loadBalancer.runtimePorts.https), port: loadBalancer.runtimePorts.https },
        );
      }
      const loadBalancerRules = [...this.rules.values()].filter((rule) => rule.loadBalancerId === loadBalancer.id);
      const statuses = [
        ...endpoints.map((endpoint) => this.listenerStatuses.get(endpoint.key) ?? "starting"),
        ...loadBalancerRules.map((rule) => this.listenerStatuses.get(listenerKey(rule.protocol, rule.runtimePort)) ?? "starting"),
      ];
      const status: LoadBalancerStatus["status"] = !loadBalancer.targets.length
        ? "no_targets"
        : !statuses.length
          ? "no_listener"
        : statuses.includes("active")
          ? "active"
          : statuses.includes("error")
            ? "error"
            : "starting";
      return {
        id: loadBalancer.id,
        status,
        ...(endpoints.length ? {
          httpPort: loadBalancer.runtimePorts.http,
          httpStatus: this.listenerStatuses.get(listenerKey("http", loadBalancer.runtimePorts.http)) ?? "starting",
          httpsPort: loadBalancer.runtimePorts.https,
          httpsStatus: this.listenerStatuses.get(listenerKey("https", loadBalancer.runtimePorts.https)) ?? "starting",
        } : {}),
      };
    });
    return { loadBalancers: loadBalancerStatuses, rules: ruleStatuses };
  }

  private startListener(key: string, definition: { type: "http" | "https" | "tcp" | "udp"; port: number; ownerId: string }): void {
    if (definition.type === "http") {
      const server = http.createServer((request, response) => {
        this.proxyHttpRequest(definition.ownerId, "http", request, response);
      });
      this.trackServer(key, definition.ownerId, definition.port, server);
      server.listen(definition.port, "0.0.0.0");
      return;
    }

    if (definition.type === "https") {
      try {
        const server = https.createServer({ cert: readFileSync(certPath), key: readFileSync(keyPath) }, (request, response) => {
          this.proxyHttpRequest(definition.ownerId, "https", request, response);
        });
        this.trackServer(key, definition.ownerId, definition.port, server);
        this.listenerStatuses.set(key, "starting");
        server.listen(definition.port, "0.0.0.0");
      } catch (error) {
        this.listenerStatuses.set(key, "error");
        console.error("Could not start HTTPS load-balancer listener", {
          port: definition.port,
          error: error instanceof Error ? error.message : String(error),
        });
      }
      return;
    }

    if (definition.type === "tcp") {
      const server = net.createServer((client) => this.proxyTcpConnection(definition.ownerId, client));
      this.trackServer(key, definition.ownerId, definition.port, server);
      server.listen(definition.port, "0.0.0.0");
      return;
    }

    const server = dgram.createSocket("udp4");
    this.listenerStatuses.set(key, "starting");
    const sessions = new Map<string, UdpSession>();
    let warnedSessionLimit = false;
    const closeSession = (sessionKey: string) => {
      const session = sessions.get(sessionKey);
      if (!session) return;
      clearTimeout(session.timeout);
      session.socket.close();
      this.adjustConnections(session.backendKey, -1);
      sessions.delete(sessionKey);
    };
    server.on("message", (message, clientInfo) => {
      const rule = this.rules.get(definition.ownerId);
      const loadBalancer = rule && this.loadBalancers.get(rule.loadBalancerId);
      if (!rule || !loadBalancer || !loadBalancer.targets.length) return;

      const sessionKey = `${clientInfo.address}:${clientInfo.port}`;
      let session = sessions.get(sessionKey);
      if (!session) {
        if (sessions.size >= MAX_UDP_SESSIONS_PER_LISTENER) {
          if (!warnedSessionLimit) {
            console.warn("Dropping UDP load-balancer packets because the listener session limit was reached", { port: definition.port });
            warnedSessionLimit = true;
          }
          return;
        }
        const target = this.chooseTarget(loadBalancer, loadBalancer.targets, rule.id, rule.backendPort);
        if (!target) return;
        const backendKey = this.backendKey(loadBalancer.id, target.host, rule.backendPort);
        const upstream = dgram.createSocket(net.isIP(target.host) === 6 ? "udp6" : "udp4");
        upstream.on("message", (reply) => {
          server.send(reply, clientInfo.port, clientInfo.address, (error) => {
            if (error) console.error("Could not return UDP load-balancer response", error.message);
          });
        });
        upstream.on("error", (error) => {
          console.error("UDP load-balancer backend socket failed", {
            rule: rule.name,
            backend: `${target.host}:${rule.backendPort}`,
            error: error.message,
          });
          closeSession(sessionKey);
        });
        session = {
          socket: upstream,
          backendKey,
          backendHost: target.host,
          backendPort: rule.backendPort,
          timeout: setTimeout(() => closeSession(sessionKey), SESSION_IDLE_TIMEOUT_MS),
        };
        session.timeout.unref();
        sessions.set(sessionKey, session);
        this.adjustConnections(backendKey, 1);
      } else {
        clearTimeout(session.timeout);
        session.timeout = setTimeout(() => closeSession(sessionKey), SESSION_IDLE_TIMEOUT_MS);
        session.timeout.unref();
      }
      session.socket.send(message, session.backendPort, session.backendHost, (error) => {
        if (error) console.error("Could not forward UDP load-balancer packet", error.message);
      });
    });
    server.on("error", (error) => {
      console.error("Could not start UDP load-balancer listener", { port: definition.port, error: error.message });
      this.listenerStatuses.set(key, "error");
      this.listeners.delete(key);
    });
    server.on("listening", () => this.listenerStatuses.set(key, "active"));
    server.bind(definition.port, "0.0.0.0");
    this.listeners.set(key, {
      ownerId: definition.ownerId,
      close: () => {
        for (const sessionKey of sessions.keys()) closeSession(sessionKey);
        server.close();
      },
    });
  }

  private trackServer(key: string, ownerId: string, port: number, server: http.Server | https.Server | net.Server): void {
    this.listenerStatuses.set(key, "starting");
    server.on("error", (error) => {
      console.error("Could not start load-balancer listener", { port, error: error.message });
      this.listenerStatuses.set(key, "error");
      this.listeners.delete(key);
    });
    server.on("listening", () => this.listenerStatuses.set(key, "active"));
    this.listeners.set(key, { ownerId, close: () => server.close() });
  }

  private proxyHttpRequest(
    loadBalancerId: string,
    frontendProtocol: "http" | "https",
    request: IncomingMessage,
    response: ServerResponse,
  ): void {
    const loadBalancer = this.loadBalancers.get(loadBalancerId);
    const webTargets = loadBalancer?.targets.filter((target) => target.protocol === "http" || target.protocol === "https") ?? [];
    if (!loadBalancer || !webTargets.length) {
      sendJson(response, 503, { error: "No HTTP(S) backend targets are configured for this load balancer." });
      return;
    }
    const target = this.chooseTarget(loadBalancer, webTargets, loadBalancer.id);
    if (!target) {
      sendJson(response, 503, { error: "No HTTP(S) backend target is available." });
      return;
    }

    const upstreamHost = target.host.includes(":") && !target.host.startsWith("[") ? `[${target.host}]` : target.host;
    const upstream = new URL(`${target.protocol}://${upstreamHost}:${target.port}`);
    const requestUrl = new URL(request.url ?? "/", "http://lb.invalid");
    const basePath = target.basePath && target.basePath !== "/" ? target.basePath.replace(/\/+$/, "") : "";
    const path = `${basePath}${requestUrl.pathname}${requestUrl.search}` || "/";
    const headers: IncomingHttpHeaders = {
      ...request.headers,
      host: upstream.host,
      "x-forwarded-for": clientAddress(request),
      "x-forwarded-host": request.headers.host,
      "x-forwarded-proto": frontendProtocol,
    };
    for (const header of ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]) {
      delete headers[header];
    }

    const backendKey = this.backendKey(loadBalancer.id, target.host, target.port);
    this.adjustConnections(backendKey, 1);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      this.adjustConnections(backendKey, -1);
    };
    const transport = target.protocol === "https" ? https : http;
    const upstreamRequest = transport.request({
      hostname: upstream.hostname.replace(/^\[|\]$/g, ""),
      port: upstream.port,
      method: request.method,
      path,
      headers,
    }, (upstreamResponse) => {
      const responseHeaders = { ...upstreamResponse.headers };
      for (const header of ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]) {
        delete responseHeaders[header];
      }
      response.writeHead(upstreamResponse.statusCode ?? 502, responseHeaders);
      upstreamResponse.pipe(response);
      upstreamResponse.on("end", release);
    });
    upstreamRequest.on("error", (error: Error) => {
      release();
      console.error("Load balancer backend request failed", {
        loadBalancer: loadBalancer.name,
        backend: `${target.host}:${target.port}`,
        error: error.message,
      });
      if (!response.headersSent) sendJson(response, 502, { error: "No configured load balancer backend could serve this request." });
      else response.destroy(error);
    });
    response.on("close", () => {
      if (!response.writableEnded) upstreamRequest.destroy();
      release();
    });
    request.pipe(upstreamRequest);
  }

  private proxyTcpConnection(ruleId: string, client: net.Socket): void {
    const rule = this.rules.get(ruleId);
    const loadBalancer = rule && this.loadBalancers.get(rule.loadBalancerId);
    const target = loadBalancer && this.chooseTarget(loadBalancer, loadBalancer.targets, rule.id, rule.backendPort);
    if (!rule || !loadBalancer || !target) {
      client.destroy();
      return;
    }
    const backendKey = this.backendKey(loadBalancer.id, target.host, rule.backendPort);
    this.adjustConnections(backendKey, 1);
    const upstream = net.createConnection({ host: target.host, port: rule.backendPort });
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      this.adjustConnections(backendKey, -1);
    };
    upstream.on("connect", () => {
      client.pipe(upstream);
      upstream.pipe(client);
    });
    upstream.on("error", (error) => {
      console.error("TCP load-balancer backend connection failed", {
        rule: rule.name,
        backend: `${target.host}:${rule.backendPort}`,
        error: error.message,
      });
      client.destroy();
      release();
    });
    client.on("error", (error) => {
      console.error("TCP load-balancer client connection failed", { rule: rule.name, error: error.message });
      upstream.destroy();
      release();
    });
    client.on("close", () => {
      upstream.destroy();
      release();
    });
    upstream.on("close", () => {
      client.destroy();
      release();
    });
  }

  private chooseTarget(
    loadBalancer: LiveLoadBalancer,
    targets: LiveLoadBalancerTarget[],
    selectionKey: string,
    portOverride?: number,
  ): LiveLoadBalancerTarget | undefined {
    if (!targets.length) return undefined;
    if (loadBalancer.algorithm === "least_connections") {
      return [...targets].sort((left, right) =>
        (this.backendConnections.get(this.backendKey(loadBalancer.id, left.host, portOverride ?? left.port)) ?? 0)
        - (this.backendConnections.get(this.backendKey(loadBalancer.id, right.host, portOverride ?? right.port)) ?? 0))[0];
    }

    if (loadBalancer.algorithm === "weighted_round_robin") {
      const totalWeight = targets.reduce((total, target) => total + target.weight, 0);
      let chosen: LiveLoadBalancerTarget | undefined;
      let highest = Number.NEGATIVE_INFINITY;
      for (const target of targets) {
        const key = `${selectionKey}:${target.host}:${portOverride ?? target.port}`;
        const current = (this.weightedCurrent.get(key) ?? 0) + target.weight;
        this.weightedCurrent.set(key, current);
        if (current > highest) {
          chosen = target;
          highest = current;
        }
      }
      if (chosen) {
        const key = `${selectionKey}:${chosen.host}:${portOverride ?? chosen.port}`;
        this.weightedCurrent.set(key, (this.weightedCurrent.get(key) ?? 0) - totalWeight);
      }
      return chosen;
    }

    const index = this.roundRobinIndexes.get(selectionKey) ?? 0;
    this.roundRobinIndexes.set(selectionKey, (index + 1) % targets.length);
    return targets[index % targets.length];
  }

  private backendKey(loadBalancerId: string, host: string, port: number): string {
    return `${loadBalancerId}:${host}:${port}`;
  }

  private adjustConnections(backendKey: string, delta: number): void {
    const current = this.backendConnections.get(backendKey) ?? 0;
    const next = Math.max(0, current + delta);
    if (next === 0) this.backendConnections.delete(backendKey);
    else this.backendConnections.set(backendKey, next);
  }
}

function listenerKey(type: "http" | "https" | "tcp" | "udp", port: number): string {
  return `${type}:${port}`;
}

function isRuntimePort(port: unknown): port is number {
  return typeof port === "number" && Number.isInteger(port)
    && port >= LOAD_BALANCER_PORT_START && port <= LOAD_BALANCER_PORT_END;
}

function clientAddress(request: IncomingMessage): string {
  const address = request.socket.remoteAddress ?? "";
  return address.startsWith("::ffff:") ? address.slice(7) : address;
}

function sendJson(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
}
