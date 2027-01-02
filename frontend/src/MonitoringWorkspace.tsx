import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, Clock3, Database, RefreshCw, Search, ShieldAlert, ShieldCheck, TerminalSquare } from "lucide-react";
import { ApiError, apiRequest, type SessionUser } from "./api";
import { hasModulePermission } from "./permissions";

type MonitoringComponent = "application_gateway" | "nsg" | "waf" | "front_door";
type MonitoringEvent = {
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
type MonitoringSummary = {
  total: number;
  blocked: number;
  allowed: number;
  errors: number;
  uniqueSourceIps: number;
  components: Record<MonitoringComponent, number>;
};
type LogSourceStatus = { status: "configured" | "not_configured"; message: string };
type MonitoringResponse = {
  events: MonitoringEvent[];
  summary: MonitoringSummary;
  sources: { selfHosted: LogSourceStatus };
};
type QueryResult = { columns: { name: string; type?: string }[]; rows: unknown[][] };

const componentLabels: Record<MonitoringComponent, string> = {
  application_gateway: "Application Gateway",
  nsg: "NSG",
  waf: "WAF",
  front_door: "Front Door",
};

const defaultKql = `GatewayLogs
| where timestamp > ago(1h)
| project timestamp, component, source, action, source_ip, destination_ip, destination_port, request_uri, status_code
| order by timestamp desc
| take 100`;

const emptySummary: MonitoringSummary = {
  total: 0,
  blocked: 0,
  allowed: 0,
  errors: 0,
  uniqueSourceIps: 0,
  components: { application_gateway: 0, nsg: 0, waf: 0, front_door: 0 },
};

export function MonitoringWorkspace({
  user,
  onSignIn,
  onSessionExpired,
}: {
  user: SessionUser | null;
  onSignIn: () => void;
  onSessionExpired: () => void;
}) {
  const [minutes, setMinutes] = useState(60);
  const [component, setComponent] = useState("all");
  const [source, setSource] = useState("all");
  const [search, setSearch] = useState("");
  const [data, setData] = useState<MonitoringResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [showKql, setShowKql] = useState(false);
  const [kql, setKql] = useState(defaultKql);
  const [queryLoading, setQueryLoading] = useState(false);
  const [queryError, setQueryError] = useState("");
  const [queryResult, setQueryResult] = useState<QueryResult | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<MonitoringEvent | null>(null);
  const [relatedEvents, setRelatedEvents] = useState<MonitoringEvent[]>([]);
  const [relatedLoading, setRelatedLoading] = useState(false);
  const [relatedError, setRelatedError] = useState("");

  const loadEvents = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    const params = new URLSearchParams({ minutes: String(minutes), source });
    if (component !== "all") params.set("component", component);
    try {
      const result = await apiRequest<MonitoringResponse>(`/api/monitoring/events?${params.toString()}`);
      setData(result);
      setLastUpdated(new Date());
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        onSessionExpired();
      } else {
        setError(cause instanceof Error ? cause.message : "Could not load monitoring events.");
      }
    } finally {
      setLoading(false);
    }
  }, [component, minutes, onSessionExpired, source, user]);

  useEffect(() => {
    void loadEvents();
    const interval = window.setInterval(() => { void loadEvents(); }, 60_000);
    return () => window.clearInterval(interval);
  }, [loadEvents]);

  const selectedEventId = selectedEvent?.id;
  const selectedEventIp = selectedEvent?.sourceIp;
  const selectedEventComponent = selectedEvent?.component;
  useEffect(() => {
    let cancelled = false;
    if (!user || !selectedEventId || !selectedEventIp || selectedEventComponent !== "waf") {
      setRelatedEvents([]);
      setRelatedError("");
      return () => { cancelled = true; };
    }

    setRelatedLoading(true);
    setRelatedError("");
    const params = new URLSearchParams({
      minutes: String(minutes),
      component: "waf",
      source: "all",
      sourceIp: selectedEventIp,
    });
    void apiRequest<MonitoringResponse>(`/api/monitoring/events?${params.toString()}`)
      .then((result) => {
        if (!cancelled) setRelatedEvents(result.events.filter((event) => event.id !== selectedEventId));
      })
      .catch((cause) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onSessionExpired();
        } else {
          setRelatedError(cause instanceof Error ? cause.message : "Could not load related events.");
        }
      })
      .finally(() => {
        if (!cancelled) setRelatedLoading(false);
      });
    return () => { cancelled = true; };
  }, [minutes, onSessionExpired, selectedEventComponent, selectedEventId, selectedEventIp, user]);

  const visibleEvents = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return data?.events ?? [];
    return (data?.events ?? []).filter((event) =>
      [event.source, componentLabels[event.component], event.action, event.sourceIp, event.destinationIp,
        event.destinationPort, event.protocol, event.requestUri, event.requestMethod, event.statusCode,
        event.message, event.resourceName, event.ruleId, event.attackCategory, event.severity,
        event.engineVersion, event.crsVersion, event.transactionId]
        .some((value) => String(value ?? "").toLowerCase().includes(needle)),
    );
  }, [data?.events, search]);

  const summary = data?.summary ?? emptySummary;
  const ingestionReady = data?.sources.selfHosted.status === "configured";
  const canRunKql = hasModulePermission(user, "monitoring", "operate");
  const showingWaf = component === "waf";

  const runQuery = async () => {
    setQueryLoading(true);
    setQueryError("");
    setQueryResult(null);
    try {
      const result = await apiRequest<QueryResult>("/api/monitoring/query", {
        method: "POST",
        body: JSON.stringify({ query: kql }),
      });
      setQueryResult(result);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        onSessionExpired();
      } else {
        setQueryError(cause instanceof Error ? cause.message : "The local log query failed.");
      }
    } finally {
      setQueryLoading(false);
    }
  };

  return (
    <section className="monitoring-workspace">
      {!user ? (
        <div className="panel monitoring-signin">
          <Activity size={24} />
          <strong>Sign in to view monitoring data</strong>
          <span>Monitoring requires an authorized workspace account.</span>
          <button className="button button-primary" onClick={onSignIn}>Sign in</button>
        </div>
      ) : (
        <>
          <div className="monitoring-sources">
            <SourceCard title="Self-hosted log ingestion" icon={Activity} status={data?.sources.selfHosted} />
          </div>
          <div className="monitoring-setup-note">
            <AlertTriangle size={16} />
            <p><strong>No Azure sign-in or connection is used.</strong> This workspace stores logs locally. Configure a self-hosted log shipper to send events here; saved gateway policies do not generate or enforce traffic logs by themselves.</p>
          </div>

          <div className="monitoring-toolbar">
            <div className="monitoring-filters">
              <label>Time range
                <select value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
                  <option value={60}>Last hour</option>
                  <option value={1440}>Last 24 hours</option>
                  <option value={10080}>Last 7 days</option>
                </select>
              </label>
              <label>Component
                <select value={component} onChange={(event) => setComponent(event.target.value)}>
                  <option value="all">All components</option>
                  <option value="application_gateway">Application Gateway</option>
                  <option value="nsg">NSG</option>
                  <option value="waf">WAF</option>
                  <option value="front_door">Front Door</option>
                </select>
              </label>
              <label>Source
                <select value={source} onChange={(event) => setSource(event.target.value)}>
                  <option value="all">All sources</option>
                  <option value="nginx">NGINX</option>
                  <option value="haproxy">HAProxy</option>
                  <option value="bunkerweb">BunkerWeb</option>
                  <option value="other">Other</option>
                </select>
              </label>
            </div>
            <div className="monitoring-actions">
              {lastUpdated && <span className="monitoring-updated"><Clock3 size={13} /> Updated {lastUpdated.toLocaleTimeString()}</span>}
              <button className="button button-secondary" onClick={() => void loadEvents()} disabled={loading}><RefreshCw size={14} />{loading ? "Refreshing…" : "Refresh"}</button>
            </div>
          </div>

          {error && <div role="alert" className="policy-error">{error}</div>}
          <div className="metric-grid monitoring-metrics">
            <article className="metric-card"><div className="monitoring-card-icon teal"><Activity size={17} /></div><div className="metric-title">{showingWaf ? "WAF requests" : "Traffic events"}</div><div className="metric-value">{summary.total.toLocaleString()}</div><div className="metric-bottom"><span>Selected time range</span></div></article>
            <article className="metric-card"><div className="monitoring-card-icon orange"><ShieldAlert size={17} /></div><div className="metric-title">{showingWaf ? "Blocked requests" : "Blocked / denied"}</div><div className="metric-value">{summary.blocked.toLocaleString()}</div><div className="metric-bottom"><span>From returned log sources</span></div></article>
            <article className="metric-card"><div className="monitoring-card-icon blue"><ShieldCheck size={17} /></div><div className="metric-title">{showingWaf ? "Allowed requests" : "HTTP errors"}</div><div className="metric-value">{(showingWaf ? summary.allowed : summary.errors).toLocaleString()}</div><div className="metric-bottom"><span>{showingWaf ? "Includes non-blocking detections" : "Response status 400+"}</span></div></article>
            <article className="metric-card"><div className="monitoring-card-icon purple"><Database size={17} /></div><div className="metric-title">{showingWaf ? "Unique source IPs" : "Events shown"}</div><div className="metric-value">{(showingWaf ? summary.uniqueSourceIps : visibleEvents.length).toLocaleString()}</div><div className="metric-bottom"><span>{showingWaf ? "Selected time range" : "Maximum 200 recent events"}</span></div></article>
          </div>

          <div className="panel monitoring-component-panel">
            <div className="panel-heading"><div><h2>Traffic by component</h2><p>Events in the selected time range and filters</p></div></div>
            <div className="monitoring-component-bars">
              {(Object.keys(componentLabels) as MonitoringComponent[]).map((key) => {
                const count = summary.components[key] ?? 0;
                const largest = Math.max(1, ...Object.values(summary.components));
                return <div className="monitoring-component-row" key={key}>
                  <span>{componentLabels[key]}</span>
                  <div className="progress-track"><div className="progress-fill monitoring-bar" style={{ width: `${Math.min(100, count / largest * 100)}%` }} /></div>
                  <strong>{count.toLocaleString()}</strong>
                </div>;
              })}
            </div>
          </div>

          <div className="panel monitoring-log-panel">
            <div className="monitoring-log-heading">
              <div><h2>Recent logs</h2><p>Locally ingested events from your configured log sources</p></div>
              <label className="search-field monitoring-search"><Search size={15} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search events..." aria-label="Search monitoring events" /></label>
            </div>
            <div className="table-scroll">
              <table className="monitoring-table">
                <thead><tr><th>TIME</th>{showingWaf
                  ? <><th>CLIENT IP</th><th>ATTACK</th><th>RULE / SEVERITY</th><th>RESULT</th></>
                  : <><th>COMPONENT</th><th>SOURCE</th><th>ACTION</th><th>CLIENT / DESTINATION</th></>}
                  <th>DETAILS</th></tr></thead>
                <tbody>
                  {visibleEvents.map((event) => (
                    <tr key={event.id}>
                      <td>{new Date(event.timestamp).toLocaleString()}</td>
                      {showingWaf ? (
                        <>
                          <td>{event.sourceIp ?? "—"}</td>
                          <td>{event.message ?? event.attackCategory ?? "WAF event"}{event.attackCategory ? ` · ${event.attackCategory}` : ""}</td>
                          <td>{event.ruleId ? `CRS ${event.ruleId}` : "—"}{event.severity !== null ? ` · severity ${event.severity}` : ""}</td>
                          <td><span className={`monitoring-action ${isBlocked(event.action) ? "blocked" : ""}`}>{event.action}</span>{event.statusCode ? ` · HTTP ${event.statusCode}` : ""}</td>
                        </>
                      ) : (
                        <>
                          <td>{componentLabels[event.component]}</td>
                          <td>{event.source}</td>
                          <td><span className={`monitoring-action ${isBlocked(event.action) ? "blocked" : ""}`}>{event.action}</span></td>
                          <td>{event.sourceIp ?? "—"}{event.destinationIp ? ` → ${event.destinationIp}` : ""}{event.destinationPort ? `:${event.destinationPort}` : ""}</td>
                        </>
                      )}
                      <td><button className="monitoring-detail-button" onClick={() => setSelectedEvent(event)}>View details</button></td>
                    </tr>
                  ))}
                  {visibleEvents.length === 0 && <tr><td className="monitoring-empty" colSpan={6}>{loading ? "Loading monitoring events…" : error ? "Events could not be loaded." : search ? "No logs match this search." : "No local events found for these filters. Configure a self-hosted log shipper to start collecting traffic."}</td></tr>}
                </tbody>
              </table>
            </div>
          </div>

          <div className="monitoring-kql-header">
            <div><h2>Local log query</h2><p>Run a limited, read-only KQL-style query against locally stored events.</p></div>
            {canRunKql && <button className="button button-secondary" onClick={() => setShowKql((shown) => !shown)}><TerminalSquare size={15} />{showKql ? "Hide query editor" : "Open query editor"}</button>}
          </div>
          {!canRunKql && <div className="policy-guidance"><Activity size={14} /><span>Local queries are available to Super, Network, and Security Administrators. Other monitoring roles can view filtered events.</span></div>}
          {showKql && canRunKql && <div className="panel monitoring-kql-panel">
            <div className="monitoring-kql-info">Table: GatewayLogs. Supported steps: where, project, order by, and take (maximum 200 rows, last 30 days). This is a safe local KQL-like subset, not a connection to Azure or full KQL.</div>
            <textarea value={kql} onChange={(event) => setKql(event.target.value)} maxLength={4000} rows={7} aria-label="Local log query" spellCheck={false} />
            <div className="monitoring-kql-actions">
              <span>{ingestionReady ? "Authenticated self-hosted ingestion is configured." : data?.sources.selfHosted.message ?? "Checking local log ingestion configuration…"}</span>
              <button className="button button-primary" onClick={() => void runQuery()} disabled={queryLoading}>{queryLoading ? "Running…" : "Run query"}</button>
            </div>
            {queryError && <div role="alert" className="policy-error">{queryError}</div>}
            {queryResult && <div className="table-scroll monitoring-query-results">
              <table className="monitoring-table">
                <thead><tr>{queryResult.columns.map((column, index) => <th key={`${column.name}-${index}`}>{column.name}</th>)}</tr></thead>
                <tbody>
                  {queryResult.rows.map((row, rowIndex) => <tr key={rowIndex}>{queryResult.columns.map((column, columnIndex) => <td key={`${column.name}-${columnIndex}`}>{String(row[columnIndex] ?? "")}</td>)}</tr>)}
                  {queryResult.rows.length === 0 && <tr><td className="monitoring-empty" colSpan={Math.max(1, queryResult.columns.length)}>The query returned no rows.</td></tr>}
                </tbody>
              </table>
            </div>}
          </div>}
          {selectedEvent && <div className="monitoring-detail-backdrop" onClick={() => setSelectedEvent(null)}>
            <section className="monitoring-detail-dialog" role="dialog" aria-modal="true" aria-labelledby="monitoring-detail-title" onClick={(event) => event.stopPropagation()}>
              <header><div><h2 id="monitoring-detail-title">WAF event details</h2><p>{selectedEvent.ruleDescription ?? selectedEvent.message ?? "Normalized security event"}</p></div><button className="button button-secondary" onClick={() => setSelectedEvent(null)}>Close</button></header>
              <dl className="monitoring-detail-grid">
                <Detail label="Action" value={selectedEvent.action} />
                <Detail label="Client IP" value={selectedEvent.sourceIp} />
                <Detail label="HTTP method" value={selectedEvent.requestMethod} />
                <Detail label="Request URI" value={selectedEvent.requestUri} />
                <Detail label="Matched attack pattern" value={selectedEvent.matchedPattern} />
                <Detail label="OWASP rule description" value={selectedEvent.ruleDescription} />
                <Detail label="HTTP status" value={selectedEvent.statusCode} />
                <Detail label="Rule ID" value={selectedEvent.ruleId} />
                <Detail label="Attack category" value={selectedEvent.attackCategory} />
                <Detail label="Severity" value={selectedEvent.severity} />
                <Detail label="Engine" value={selectedEvent.engineVersion} />
                <Detail label="CRS version" value={selectedEvent.crsVersion} />
                <Detail label="User agent" value={selectedEvent.userAgent} />
                <Detail label="Hostname" value={selectedEvent.resourceName} />
                <Detail label="Destination" value={[selectedEvent.destinationIp, selectedEvent.destinationPort].filter(Boolean).join(":") || null} />
                <Detail label="Unique ID" value={selectedEvent.transactionId} />
                <Detail label="Time" value={new Date(selectedEvent.timestamp).toLocaleString()} />
              </dl>
              <div className="monitoring-related-events">
                <h3>Related WAF events from this IP</h3>
                {relatedLoading ? <p>Loading related events…</p>
                  : relatedError ? <p role="alert">{relatedError}</p>
                    : relatedEvents.length === 0 ? <p>No other recent WAF events from this IP in the selected time range.</p>
                      : <ul>{relatedEvents.map((event) => <li key={event.id}>
                        <span>{new Date(event.timestamp).toLocaleString()} · {event.action} · {event.ruleId ? `CRS ${event.ruleId}` : event.attackCategory ?? "WAF event"} · {event.requestUri ?? "—"}</span>
                        <button className="monitoring-detail-button" onClick={() => setSelectedEvent(event)}>Open</button>
                      </li>)}</ul>}
                <small>Showing up to 200 recent WAF events for this IP and time range.</small>
              </div>
              <div className="monitoring-event-json">
                <h3>Normalized event JSON</h3>
                <pre>{JSON.stringify(selectedEvent, null, 2)}</pre>
              </div>
              <p className="monitoring-detail-privacy">This event is normalized and redacted. Raw headers, cookies, request/response bodies, and query values are not displayed.</p>
            </section>
          </div>}
        </>
      )}
    </section>
  );
}

function Detail({ label, value }: { label: string; value: string | number | null }) {
  return <div><dt>{label}</dt><dd>{value ?? "—"}</dd></div>;
}

function SourceCard({ title, icon: Icon, status }: { title: string; icon: typeof Database; status?: LogSourceStatus }) {
  const state = status?.status ?? "not_configured";
  return (
    <article className="panel monitoring-source-card">
      <div className={`monitoring-source-icon ${state === "configured" ? "ready" : ""}`}><Icon size={16} /></div>
      <div className="monitoring-source-copy">
        <div><strong>{title}</strong><span className={`monitoring-source-badge ${state}`}>{state.replace(/_/g, " ")}</span></div>
        <p>{status?.message ?? "Checking source configuration…"}</p>
      </div>
    </article>
  );
}

function isBlocked(action: string): boolean {
  return /block|deny/i.test(action);
}
