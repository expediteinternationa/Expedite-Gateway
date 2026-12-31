import { createConnection } from "node:net";
import { performance } from "node:perf_hooks";
import { z } from "zod";
import { pool } from "./db.js";

const targetSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  host: z.string().min(1).max(253),
  port: z.number().int().min(1).max(65535),
  protocol: z.enum(["http", "https", "tcp"]),
  basePath: z.string().max(2048).optional(),
});

const backendPoolSchema = z.object({ targets: z.array(targetSchema).max(32) });
const healthProbeSchema = z.object({
  backendPoolName: z.string().min(1),
  protocol: z.enum(["http", "https", "tcp"]),
  path: z.string(),
  intervalSeconds: z.number().int().min(5).max(300),
  timeoutSeconds: z.number().int().min(1).max(120),
  unhealthyThreshold: z.number().int().min(1).max(10),
  healthyThreshold: z.number().int().min(1).max(10).default(2),
  expectedStatusCode: z.number().int().min(200).max(599).default(200),
});

type Target = z.infer<typeof targetSchema>;
type Probe = z.infer<typeof healthProbeSchema>;
type Status = "healthy" | "unhealthy" | "unknown";
type HealthState = {
  status: Status;
  result: string;
  latencyMs?: number;
  lastCheckedAt?: string;
  successes: number;
  failures: number;
  nextCheckAt: number;
};
type ProbeResult = { healthy: boolean; result: string; latencyMs: number };
type BackendRow = {
  poolName: string;
  name: string;
  host: string;
  port: number;
  protocol: Target["protocol"];
  status: Status;
  result: string;
  latencyMs?: number;
  lastCheckedAt?: string;
  intervalSeconds?: number;
};

const states = new Map<string, HealthState>();
const inFlight = new Set<string>();
let refreshInProgress = false;

function stateKey(poolName: string, target: Target): string {
  return `${poolName.toLowerCase()}\u0000${target.host.toLowerCase()}\u0000${target.port}\u0000${target.protocol}`;
}

async function loadConfigurations() {
  const result = await pool.query(
    `SELECT kind, name, config, created_at
     FROM gateway_configs
     WHERE kind IN ('backend_pool', 'health_probe')
     ORDER BY created_at DESC`,
  );

  const pools = new Map<string, { name: string; targets: Target[] }>();
  const probes = new Map<string, Probe>();
  for (const row of result.rows) {
    if (row.kind === "backend_pool") {
      const parsed = backendPoolSchema.safeParse(row.config);
      if (!parsed.success) {
        console.error(`Skipping invalid saved backend pool "${row.name}" during health checks`);
        continue;
      }
      pools.set(row.name.toLowerCase(), { name: row.name, targets: parsed.data.targets });
    } else if (row.kind === "health_probe") {
      const parsed = healthProbeSchema.safeParse(row.config);
      if (!parsed.success) {
        console.error(`Skipping invalid saved health probe "${row.name}" during health checks`);
        continue;
      }
      const key = parsed.data.backendPoolName.toLowerCase();
      if (!probes.has(key)) probes.set(key, parsed.data);
    }
  }
  return { pools, probes };
}

function probeTcp(target: Target, timeoutSeconds: number): Promise<{ healthy: boolean; result: string }> {
  return new Promise((resolve) => {
    const socket = createConnection({ host: target.host, port: target.port });
    let settled = false;
    const timer = setTimeout(() => finish(false, "Timeout"), timeoutSeconds * 1000);
    const finish = (healthy: boolean, result: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve({ healthy, result });
    };
    timer.unref();
    socket.once("connect", () => finish(true, "TCP connected"));
    socket.once("timeout", () => finish(false, "Timeout"));
    socket.once("error", (error: NodeJS.ErrnoException) => finish(false, error.code ?? "Connection failed"));
  });
}

async function checkTarget(target: Target, probe: Probe): Promise<ProbeResult> {
  const startedAt = performance.now();
  try {
    let result: { healthy: boolean; result: string };
    if (probe.protocol === "tcp") {
      result = await probeTcp(target, probe.timeoutSeconds);
    } else {
      const host = target.host.includes(":") ? `[${target.host}]` : target.host;
      const response = await fetch(`${probe.protocol}://${host}:${target.port}${probe.path}`, {
        method: "GET",
        redirect: "manual",
        signal: AbortSignal.timeout(probe.timeoutSeconds * 1000),
        headers: { "User-Agent": "Expedite-Gateway-Health-Check/1.0" },
      });
      await response.body?.cancel();
      result = response.status === probe.expectedStatusCode
        ? { healthy: true, result: `HTTP ${response.status}` }
        : { healthy: false, result: `HTTP ${response.status} (expected ${probe.expectedStatusCode})` };
    }
    return { ...result, latencyMs: Math.round(performance.now() - startedAt) };
  } catch (error) {
    const timedOut = error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
    const result = timedOut
      ? "Timeout"
      : error instanceof Error
        ? error.message.slice(0, 120)
        : "Connection failed";
    return { healthy: false, result, latencyMs: Math.round(performance.now() - startedAt) };
  }
}

async function updateTarget(poolName: string, target: Target, probe: Probe) {
  const key = stateKey(poolName, target);
  const result = await checkTarget(target, probe);
  const previous = states.get(key);
  const successes = result.healthy ? (previous?.successes ?? 0) + 1 : 0;
  const failures = result.healthy ? 0 : (previous?.failures ?? 0) + 1;
  let status = previous?.status ?? "unknown";
  if (result.healthy && successes >= probe.healthyThreshold) status = "healthy";
  if (!result.healthy && failures >= probe.unhealthyThreshold) status = "unhealthy";
  states.set(key, {
    status,
    result: result.result,
    latencyMs: result.latencyMs,
    lastCheckedAt: new Date().toISOString(),
    successes,
    failures,
    nextCheckAt: Date.now() + probe.intervalSeconds * 1000,
  });
}

export async function refreshBackendHealth(): Promise<void> {
  if (refreshInProgress) return;
  refreshInProgress = true;
  try {
    const { pools, probes } = await loadConfigurations();
    const activeKeys = new Set<string>();
    const due: { poolName: string; target: Target; probe: Probe; key: string }[] = [];

    for (const { name, targets } of pools.values()) {
      const probe = probes.get(name.toLowerCase());
      for (const target of targets) {
        const key = stateKey(name, target);
        activeKeys.add(key);
        if (!probe) continue;
        const state = states.get(key);
        if (!inFlight.has(key) && (!state || Date.now() >= state.nextCheckAt)) {
          inFlight.add(key);
          due.push({ poolName: name, target, probe, key });
        }
      }
    }
    for (const key of states.keys()) {
      if (!activeKeys.has(key)) states.delete(key);
    }

    let next = 0;
    const workers = Array.from({ length: Math.min(8, due.length) }, async () => {
      while (next < due.length) {
        const item = due[next++];
        try {
          await updateTarget(item.poolName, item.target, item.probe);
        } finally {
          inFlight.delete(item.key);
        }
      }
    });
    await Promise.all(workers);
  } finally {
    refreshInProgress = false;
  }
}

export async function getBackendHealthSnapshot(): Promise<{
  backends: BackendRow[];
  lastHealthCheckAt: string | null;
}> {
  const { pools, probes } = await loadConfigurations();
  const backends: BackendRow[] = [];
  for (const { name, targets } of pools.values()) {
    const probe = probes.get(name.toLowerCase());
    for (const target of targets) {
      const state = states.get(stateKey(name, target));
      backends.push({
        poolName: name,
        name: target.name ?? `${target.host}:${target.port}`,
        host: target.host,
        port: target.port,
        protocol: target.protocol,
        status: probe ? state?.status ?? "unknown" : "unknown",
        result: probe ? state?.result ?? "Not checked yet" : "No probe configured",
        ...(state?.latencyMs === undefined ? {} : { latencyMs: state.latencyMs }),
        ...(state?.lastCheckedAt ? { lastCheckedAt: state.lastCheckedAt } : {}),
        ...(probe ? { intervalSeconds: probe.intervalSeconds } : {}),
      });
    }
  }
  const lastHealthCheckAt = backends
    .map((backend) => backend.lastCheckedAt)
    .filter((value): value is string => value !== undefined)
    .sort()
    .at(-1) ?? null;
  return { backends, lastHealthCheckAt };
}
