import { readdir, readFile, stat, unlink } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { normalizeWafAuditRecord } from "./wafAudit.js";

const auditDirectory = process.env.WAF_AUDIT_STORAGE_DIR ?? "/waf-audit";
const ingestUrl = process.env.LOG_INGEST_URL ?? "http://backend:3001/api/monitoring/ingest";
const ingestToken = process.env.LOG_INGEST_TOKEN ?? "";
const batchSize = 50;
const stableFileAgeMs = 500;
const maxAuditFileBytes = 2 * 1024 * 1024;
const externalPorts = {
  httpExternalPort: Number(process.env.GATEWAY_HTTP_PORT ?? 80),
  httpsExternalPort: Number(process.env.GATEWAY_HTTPS_PORT ?? 443),
};

type PendingEvent = {
  path: string;
  event: NonNullable<ReturnType<typeof normalizeWafAuditRecord>>;
};

async function findAuditFiles(directory: string, depth = 0): Promise<string[]> {
  if (depth > 8) return [];
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return [];
    throw error;
  }

  const nested = await Promise.all(entries.map(async (entry) => {
    if (entry.isSymbolicLink() || entry.name.startsWith(".")) return [];
    const entryPath = join(directory, entry.name);
    if (entry.isDirectory()) return findAuditFiles(entryPath, depth + 1);
    return entry.isFile() ? [entryPath] : [];
  }));
  return nested.flat().sort();
}

async function readPendingEvents(): Promise<PendingEvent[]> {
  const files = (await findAuditFiles(auditDirectory)).slice(0, batchSize);
  const pending: PendingEvent[] = [];
  for (const path of files) {
    const fileStat = await stat(path);
    if (Date.now() - fileStat.mtimeMs < stableFileAgeMs) continue;
    if (fileStat.size > maxAuditFileBytes) {
      console.error(`[waf-log-shipper] Skipping oversized audit record ${path}`);
      await unlink(path);
      continue;
    }

    let auditRecord: unknown;
    try {
      auditRecord = JSON.parse(await readFile(path, "utf8"));
    } catch (error) {
      console.error(`[waf-log-shipper] Discarding invalid audit record ${path}: ${error instanceof Error ? error.message : "invalid JSON"}`);
      await unlink(path);
      continue;
    }
    const event = normalizeWafAuditRecord(auditRecord, externalPorts);
    if (!event) {
      console.error(`[waf-log-shipper] Discarding unsupported audit record ${path}`);
      await unlink(path);
      continue;
    }
    pending.push({ path, event });
  }
  return pending;
}

async function sendBatch(pending: PendingEvent[]): Promise<void> {
  if (!pending.length) return;
  const response = await fetch(ingestUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Log-Ingest-Token": ingestToken,
    },
    body: JSON.stringify(pending.map(({ event }) => event)),
    signal: AbortSignal.timeout(10_000),
  });
  if (response.status !== 202) {
    throw new Error(`Monitoring ingestion returned HTTP ${response.status}`);
  }
  await Promise.all(pending.map(({ path }) => unlink(path)));
  console.log(`[waf-log-shipper] Forwarded ${pending.length} sanitized WAF event(s)`);
}

async function run(): Promise<never> {
  if (ingestToken.length < 32) {
    console.error("[waf-log-shipper] Set LOG_INGEST_TOKEN to a random value of at least 32 characters; audit events remain queued.");
  }

  while (true) {
    if (ingestToken.length >= 32) {
      try {
        await sendBatch(await readPendingEvents());
      } catch (error) {
        console.error(`[waf-log-shipper] ${error instanceof Error ? error.message : "Could not forward audit events"}`);
      }
    }
    await delay(2_000);
  }
}

void run();
