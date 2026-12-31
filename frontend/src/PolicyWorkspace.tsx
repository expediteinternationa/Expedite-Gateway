import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Clock3, LockKeyhole, Plus, Search, ShieldCheck, Trash2 } from "lucide-react";
import { ApiError, apiRequest, type PermissionModule, type SessionUser } from "./api";
import { hasModulePermission } from "./permissions";

type PolicyKind = "ip" | "domain" | "port";
type RuleRecord = {
  id: string;
  action: "allow" | "block";
  direction: "inbound" | "outbound";
  note: string;
  created_at: string;
  address_cidr?: string;
  expires_at?: string | null;
  domain?: string;
  port?: number;
  protocol?: "tcp" | "udp" | "both";
};

const policyConfig: Record<PolicyKind, {
  endpoint: string;
  title: string;
  description: string;
  valueHeading: string;
  module: PermissionModule;
}> = {
  ip: {
    endpoint: "/api/ip-rules",
    title: "IP rules",
    description: "Save address and CIDR allow/block rules for inbound and outbound traffic.",
    valueHeading: "IP ADDRESS / CIDR",
    module: "ip_management",
  },
  domain: {
    endpoint: "/api/domain-rules",
    title: "Website rules",
    description: "Save domain allow/block rules for visitors reaching hosted sites or users browsing out.",
    valueHeading: "DOMAIN",
    module: "ip_management",
  },
  port: {
    endpoint: "/api/port-policies",
    title: "Port policies",
    description: "Record inbound and outbound TCP/UDP port allow/block policies.",
    valueHeading: "PORT / PROTOCOL",
    module: "port_management",
  },
};

const roleNames: Record<SessionUser["role"], string> = {
  super_admin: "Super Administrator",
  network_admin: "Network Administrator",
  security_admin: "Security Administrator",
  application_admin: "Application Administrator",
  monitoring_user: "Monitoring User",
  custom_user: "Custom user",
};

export function PolicyWorkspace({
  kind,
  user,
  onSignIn,
  onSessionExpired,
  apiError,
}: {
  kind: PolicyKind;
  user: SessionUser | null;
  onSignIn: () => void;
  onSessionExpired: () => void;
  apiError: string;
}) {
  const config = policyConfig[kind];
  const [rules, setRules] = useState<RuleRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [modalOpen, setModalOpen] = useState(false);
  const canRead = hasModulePermission(user, config.module, "read");
  const canWrite = hasModulePermission(user, config.module, "operate");
  const canDelete = hasModulePermission(user, config.module, "admin");

  useEffect(() => {
    if (!user) {
      setRules([]);
      setError("");
      return;
    }

    let active = true;
    setLoading(true);
    setError("");
    apiRequest<{ rules: RuleRecord[] }>(config.endpoint)
      .then(({ rules: savedRules }) => { if (active) setRules(savedRules); })
      .catch((cause: unknown) => {
        if (!active) return;
        if (cause instanceof ApiError && cause.status === 401) {
          setError("Your session expired. Sign in again to load these policies.");
          onSessionExpired();
        } else {
          setError(cause instanceof Error ? cause.message : "Could not load policy rules.");
        }
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [config.endpoint, user, onSessionExpired]);

  const filteredRules = useMemo(() => rules.filter((rule) => {
    const text = [rule.address_cidr, rule.domain, rule.port, rule.protocol, rule.direction, rule.action, rule.note]
      .filter(Boolean).join(" ").toLowerCase();
    return text.includes(search.toLowerCase());
  }), [rules, search]);

  const createRule = async (formData: FormData) => {
    const payload: Record<string, unknown> = {
      direction: String(formData.get("direction")),
      action: String(formData.get("action")),
      note: String(formData.get("note") ?? ""),
    };
    if (kind === "ip") {
      payload.address = String(formData.get("address") ?? "").trim();
      const expiry = String(formData.get("expiresAt") ?? "");
      if (expiry) payload.expiresAt = new Date(expiry).toISOString();
    } else if (kind === "domain") {
      payload.domain = String(formData.get("domain") ?? "").trim();
    } else {
      payload.port = Number(formData.get("port"));
      payload.protocol = String(formData.get("protocol"));
    }

    setSaving(true);
    setError("");
    try {
      const result = await apiRequest<{ rule: RuleRecord }>(config.endpoint, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setRules((current) => [result.rule, ...current]);
      setModalOpen(false);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not save this rule.");
    } finally {
      setSaving(false);
    }
  };

  const deleteRule = async (rule: RuleRecord) => {
    setError("");
    try {
      await apiRequest<{ rule: RuleRecord }>(`${config.endpoint}/${encodeURIComponent(rule.id)}`, { method: "DELETE" });
      setRules((current) => current.filter((saved) => saved.id !== rule.id));
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not delete this rule.");
    }
  };

  return (
    <>
      <section className="policy-page">
        <div className="policy-disclaimer"><AlertTriangle size={17} /><div><strong>Rules are stored only; they are not enforced.</strong><span>Saving a rule here does not change firewall, DNS, proxy, or gateway traffic. Enforcement is a separate phase.</span></div></div>
        <div className="panel policy-panel">
          <div className="policy-toolbar">
            <div className="policy-title"><div className="policy-heading-icon"><LockKeyhole size={17} /></div><div><h2>{config.title}</h2><p>{config.description}</p></div></div>
            <div className="policy-actions">
              <label className="search-field policy-search"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search rules..." aria-label="Search rules" /></label>
              {canWrite && <button className="button button-primary" onClick={() => setModalOpen(true)}><Plus size={15} /> Add rule</button>}
              {!user && <button className="button button-primary" onClick={onSignIn}>Sign in to manage</button>}
            </div>
          </div>
          {error && <div role="alert" className="policy-error">{error}</div>}
          {!user ? (
            <div className="policy-empty"><LockKeyhole size={22} /><strong>Sign in to view saved policies</strong><span>{apiError || "Policy data is available to authorized administrators."}</span><button className="button button-secondary" onClick={onSignIn}>Sign in</button></div>
          ) : loading ? (
            <div className="policy-empty"><span>Loading saved policies…</span></div>
          ) : (
            <div className="table-scroll">
              <table className="policy-table">
                <thead><tr><th>{config.valueHeading}</th><th>DIRECTION</th><th>ACTION</th>{kind === "ip" && <th>EXPIRES</th>}<th>NOTE</th><th>CREATED</th><th /></tr></thead>
                <tbody>
                  {filteredRules.map((rule) => (
                    <tr key={rule.id}>
                      <td><strong className="policy-value">{kind === "ip" ? rule.address_cidr : kind === "domain" ? rule.domain : `${rule.port} / ${rule.protocol?.toUpperCase()}`}</strong></td>
                      <td><span className={`direction-tag ${rule.direction}`}>{rule.direction === "inbound" ? "Inbound" : "Outbound"}</span></td>
                      <td><span className={`policy-action ${rule.action}`}><i />{rule.action}</span></td>
                      {kind === "ip" && <td className="policy-muted">{rule.expires_at ? (Date.parse(rule.expires_at) <= Date.now() ? "Expired · " : "") + new Date(rule.expires_at).toLocaleString() : "Never"}</td>}
                      <td className="policy-muted">{rule.note || "—"}</td>
                      <td className="policy-muted">{new Date(rule.created_at).toLocaleDateString()}</td>
                      <td>{canDelete && <button className="plain-icon-button delete-rule" aria-label={`Delete rule ${kind === "ip" ? rule.address_cidr : kind === "domain" ? rule.domain : rule.port}`} onClick={() => void deleteRule(rule)}><Trash2 size={15} /></button>}</td>
                    </tr>
                  ))}
                  {filteredRules.length === 0 && <tr><td className="policy-no-rules" colSpan={kind === "ip" ? 7 : 6}>{search ? "No rules match that search." : "No saved rules yet."}</td></tr>}
                </tbody>
              </table>
            </div>
          )}
          {user && <div className="policy-footer"><span><ShieldCheck size={14} /> Signed in as {user.email} · {roleNames[user.role]}</span><span>{filteredRules.length} saved rule{filteredRules.length === 1 ? "" : "s"}</span></div>}
          {user && canRead && !canWrite && <div className="policy-guidance"><LockKeyhole size={14} /> Your access to this module is read-only.</div>}
          {user && !canRead && <div className="policy-guidance"><LockKeyhole size={14} /> You do not have read access to this module.</div>}
        </div>
        <div className="policy-guidance"><Clock3 size={15} /><span>Stored rules are audit logged. Network enforcement is intentionally not enabled in this phase.</span></div>
      </section>
      {modalOpen && <PolicyModal kind={kind} saving={saving} error={error} onClose={() => setModalOpen(false)} onSubmit={createRule} />}
    </>
  );
}

function PolicyModal({ kind, saving, error, onClose, onSubmit }: {
  kind: PolicyKind;
  saving: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (data: FormData) => Promise<void>;
}) {
  const heading = kind === "ip" ? "Add IP rule" : kind === "domain" ? "Add website rule" : "Add port policy";
  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="modal-card" role="dialog" aria-modal="true" aria-labelledby="policy-modal-title">
        <div className="modal-heading"><div><div className="modal-icon"><Plus size={17} /></div><h2 id="policy-modal-title">{heading}</h2><p>Save a policy record. It will not be applied to network traffic.</p></div><button className="plain-icon-button" aria-label="Close" onClick={onClose}>×</button></div>
        <form onSubmit={(event) => { event.preventDefault(); void onSubmit(new FormData(event.currentTarget)); }}>
          {kind === "ip" && <label className="form-label">IP address or CIDR<input required name="address" placeholder="203.0.113.8 or 203.0.113.0/24" autoFocus /></label>}
          {kind === "domain" && <label className="form-label">Domain name<input required name="domain" placeholder="example.com" autoFocus /></label>}
          {kind === "port" && <div className="form-grid">
            <label className="form-label">Port number<input required name="port" type="number" min="1" max="65535" placeholder="443" autoFocus /></label>
            <label className="form-label">Protocol<select name="protocol" defaultValue="tcp"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">Both</option></select></label>
          </div>}
          <div className="form-grid">
            <label className="form-label">Traffic direction<select name="direction" defaultValue="inbound"><option value="inbound">Inbound</option><option value="outbound">Outbound</option></select></label>
            <label className="form-label">Decision<select name="action" defaultValue="block"><option value="block">Block</option><option value="allow">Allow</option></select></label>
          </div>
          {kind === "ip" && <label className="form-label">Expires (optional)<input name="expiresAt" type="datetime-local" /></label>}
          <label className="form-label">Note (optional)<input name="note" maxLength={200} placeholder="Why is this rule needed?" /></label>
          {error && <div role="alert" className="policy-error">{error}</div>}
          <div className="form-note"><AlertTriangle size={15} /><span>Saving creates an audited database record only. <strong>No firewall or filtering change will be made.</strong></span></div>
          <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose}>Cancel</button><button type="submit" className="button button-primary" disabled={saving}>{saving ? "Saving…" : "Save rule"}</button></div>
        </form>
      </section>
    </div>
  );
}
