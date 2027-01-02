export const LOAD_BALANCER_PORT_START = 20000;
export const LOAD_BALANCER_PORT_END = 20199;

export type LoadBalancerConfigKind = "load_balancer" | "load_balancer_rule";

export class NoRuntimePortsError extends Error {
  constructor() {
    super(`No load balancer listener ports remain in ${LOAD_BALANCER_PORT_START}-${LOAD_BALANCER_PORT_END}`);
    this.name = "NoRuntimePortsError";
  }
}

export function collectRuntimePorts(kind: LoadBalancerConfigKind, config: Record<string, unknown>): number[] {
  if (kind === "load_balancer_rule") {
    return isPort(config.runtimePort) ? [config.runtimePort] : [];
  }
  const runtimePorts = config.runtimePorts;
  if (!runtimePorts || typeof runtimePorts !== "object" || Array.isArray(runtimePorts)) return [];
  const ports = runtimePorts as Record<string, unknown>;
  return [ports.http, ports.https].filter(isPort);
}

export function withRuntimePorts(
  kind: LoadBalancerConfigKind,
  config: Record<string, unknown>,
  usedPorts: Set<number>,
): Record<string, unknown> {
  const updated = { ...config };
  if (kind === "load_balancer_rule") {
    const port = isPort(updated.runtimePort) && !usedPorts.has(updated.runtimePort)
      ? updated.runtimePort
      : allocatePort(usedPorts);
    updated.runtimePort = port;
    usedPorts.add(port);
    return updated;
  }

  const current = updated.runtimePorts && typeof updated.runtimePorts === "object" && !Array.isArray(updated.runtimePorts)
    ? updated.runtimePorts as Record<string, unknown>
    : {};
  const http = isPort(current.http) && !usedPorts.has(current.http) ? current.http : allocatePort(usedPorts);
  usedPorts.add(http);
  const https = isPort(current.https) && !usedPorts.has(current.https) ? current.https : allocatePort(usedPorts);
  usedPorts.add(https);
  updated.runtimePorts = { http, https };
  return updated;
}

function isPort(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value)
    && value >= LOAD_BALANCER_PORT_START && value <= LOAD_BALANCER_PORT_END;
}

function allocatePort(usedPorts: Set<number>): number {
  for (let port = LOAD_BALANCER_PORT_START; port <= LOAD_BALANCER_PORT_END; port += 1) {
    if (!usedPorts.has(port)) return port;
  }
  throw new NoRuntimePortsError();
}
