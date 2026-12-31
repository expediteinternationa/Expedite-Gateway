import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Bell,
  Blocks,
  Box,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  Clock3,
  Cloud,
  Command,
  Download,
  Ellipsis,
  ExternalLink,
  FileClock,
  Filter,
  Globe2,
  HardDrive,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  Network,
  Plus,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Users,
  X,
  Zap,
} from "lucide-react";
import { ApiError, apiRequest, type SessionUser } from "./api";
import { GatewayWorkspace } from "./GatewayWorkspace";
import { MonitoringWorkspace } from "./MonitoringWorkspace";
import { PolicyWorkspace } from "./PolicyWorkspace";
import { SignInModal } from "./SignInModal";

type AppRecord = {
  id: string;
  name: string;
  domain: string;
  access: "Internet + Intranet" | "Intranet Only" | "Internet Only";
  isEnabled: boolean;
  initials: string;
  color: string;
};

type ApplicationApiRecord = {
  id: string;
  name: string;
  domain: string;
  access_mode: "internet_intranet" | "intranet_only" | "internet_only";
  is_enabled: boolean;
};

const accessLabels: Record<ApplicationApiRecord["access_mode"], AppRecord["access"]> = {
  internet_intranet: "Internet + Intranet",
  intranet_only: "Intranet Only",
  internet_only: "Internet Only",
};

function toAppRecord(record: ApplicationApiRecord): AppRecord {
  return {
    id: record.id,
    name: record.name,
    domain: record.domain,
    access: accessLabels[record.access_mode],
    isEnabled: record.is_enabled,
    initials: record.name.slice(0, 2).toUpperCase(),
    color: "blue",
  };
}

const navigation = [
  { label: "Overview", items: [{ label: "Dashboard", icon: LayoutDashboard }, { label: "Applications", icon: Blocks, count: "12" }, { label: "Application Gateway", icon: Network }, { label: "Edge Delivery", icon: Globe2 }, { label: "Traffic Manager", icon: Globe2 }, { label: "Load Balancers", icon: SlidersHorizontal }, { label: "Backend Servers", icon: Server, count: "24" }] },
  { label: "SECURITY", items: [{ label: "WAF Security", icon: Shield }, { label: "IP Management", icon: Globe2 }, { label: "Network Policies", icon: LockKeyhole }, { label: "Network Security Groups", icon: Shield }, { label: "Port Management", icon: SlidersHorizontal }, { label: "SSL Certificates", icon: ShieldCheck, count: "2" }] },
  { label: "INFRASTRUCTURE", items: [{ label: "Docker Infrastructure", icon: Box }, { label: "VM Infrastructure", icon: HardDrive }] },
  { label: "OPERATIONS", items: [{ label: "Monitoring", icon: Activity }, { label: "Audit Logs", icon: FileClock }, { label: "User Management", icon: Users }, { label: "System Settings", icon: Settings }] },
];

const securityEvents = [
  { icon: ShieldAlert, tone: "red", title: "SQL injection attempt blocked", detail: "203.0.113.42 · Public Website", time: "2 min ago" },
  { icon: LockKeyhole, tone: "amber", title: "New IP added to blocklist", detail: "198.51.100.27 · CrowdSec", time: "18 min ago" },
  { icon: ShieldCheck, tone: "green", title: "TLS certificate renewed", detail: "*.expediteintl.in · Let's Encrypt", time: "1 hour ago" },
  { icon: Activity, tone: "blue", title: "Backend recovered", detail: "10.10.1.22:8080 · Public Website", time: "3 hours ago" },
];

function LogoSlot() {
  return (
    <div className="brand-lockup">
      <img className="brand-logo-image" src="/Expedite-mark.png" alt="Expedite International India" />
      <div className="brand-copy">
        <strong>Expedite <span>Gateway</span></strong>
        <small>EXPEDITE INTERNATIONAL INDIA</small>
      </div>
    </div>
  );
}

function Sparkline({ color, points }: { color: string; points: string }) {
  return (
    <svg className="sparkline" viewBox="0 0 120 38" preserveAspectRatio="none" aria-hidden="true">
      <polyline points={points} fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function TrafficChart() {
  return (
    <div className="traffic-chart">
      <div className="chart-axis"><span>8k</span><span>6k</span><span>4k</span><span>2k</span><span>0</span></div>
      <div className="chart-plot">
        <div className="chart-grid"><i /><i /><i /><i /><i /></div>
        <svg viewBox="0 0 720 210" preserveAspectRatio="none" className="traffic-svg" role="img" aria-label="Incoming and blocked request traffic over the past 24 hours">
          <defs>
            <linearGradient id="incomingFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#0d9b8a" stopOpacity=".18" /><stop offset="100%" stopColor="#0d9b8a" stopOpacity="0" /></linearGradient>
            <linearGradient id="blockedFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#ef8a63" stopOpacity=".12" /><stop offset="100%" stopColor="#ef8a63" stopOpacity="0" /></linearGradient>
          </defs>
          <path d="M0 148 C35 142 47 153 72 130 S119 112 144 123 S191 88 216 101 S263 116 288 90 S335 75 360 94 S407 105 432 68 S479 59 504 77 S551 94 576 58 S623 49 648 67 S695 42 720 31 L720 210 L0 210 Z" fill="url(#incomingFill)" />
          <path d="M0 148 C35 142 47 153 72 130 S119 112 144 123 S191 88 216 101 S263 116 288 90 S335 75 360 94 S407 105 432 68 S479 59 504 77 S551 94 576 58 S623 49 648 67 S695 42 720 31" fill="none" stroke="#0d9b8a" strokeWidth="3" vectorEffect="non-scaling-stroke" />
          <path d="M0 187 C37 184 48 190 72 177 S121 171 144 181 S192 158 216 168 S264 183 288 162 S336 156 360 170 S408 176 432 150 S480 145 504 158 S552 168 576 145 S624 140 648 153 S696 135 720 128 L720 210 L0 210 Z" fill="url(#blockedFill)" />
          <path d="M0 187 C37 184 48 190 72 177 S121 171 144 181 S192 158 216 168 S264 183 288 162 S336 156 360 170 S408 176 432 150 S480 145 504 158 S552 168 576 145 S624 140 648 153 S696 135 720 128" fill="none" stroke="#ef8a63" strokeWidth="2" strokeDasharray="5 6" vectorEffect="non-scaling-stroke" />
        </svg>
        <div className="chart-ticks"><span>12 AM</span><span>4 AM</span><span>8 AM</span><span>12 PM</span><span>4 PM</span><span>8 PM</span><span>Now</span></div>
      </div>
    </div>
  );
}

function App() {
  const [activePage, setActivePage] = useState("Dashboard");
  const [apps, setApps] = useState<AppRecord[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [appsError, setAppsError] = useState("");
  const [search, setSearch] = useState("");
  const [showAddModal, setShowAddModal] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [toast, setToast] = useState("");
  const [user, setUser] = useState<SessionUser | null>(null);
  const [showSignIn, setShowSignIn] = useState(false);
  const [apiError, setApiError] = useState("");

  const loadApplications = useCallback(async () => {
    setAppsLoading(true);
    try {
      const result = await apiRequest<{ applications: ApplicationApiRecord[] }>("/api/applications");
      setApps(result.applications.map(toAppRecord));
      setAppsError("");
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        setApps([]);
        setAppsError("Sign in to view applications.");
        return;
      }
      setAppsError(cause instanceof Error ? cause.message : "Could not load applications.");
    } finally {
      setAppsLoading(false);
    }
  }, []);

  useEffect(() => {
    apiRequest<{ user: SessionUser }>("/api/auth/me")
      .then(async ({ user: sessionUser }) => {
        setUser(sessionUser);
        setApiError("");
        await loadApplications();
      })
      .catch((cause: unknown) => {
        if (cause instanceof ApiError && cause.status === 401) return;
        setApiError(cause instanceof Error ? cause.message : "The API is unavailable.");
      });
  }, [loadApplications]);

  const handleSessionExpired = useCallback(() => {
    setUser(null);
    setShowSignIn(true);
  }, []);

  const filteredApps = useMemo(
    () => apps.filter((app) => `${app.name} ${app.domain} ${app.access}`.toLowerCase().includes(search.toLowerCase())),
    [apps, search],
  );

  const notify = (message: string) => {
    setToast(message);
    window.setTimeout(() => setToast(""), 2800);
  };

  const canManageApplications = user?.role === "super_admin" || user?.role === "application_admin";

  const openAddApplication = () => {
    if (!user) {
      setShowSignIn(true);
      return;
    }
    if (!canManageApplications) {
      notify("Your role cannot manage applications.");
      return;
    }
    setActivePage("Applications");
    setShowAddModal(true);
  };

  const addApplication = async (formData: FormData) => {
    const name = String(formData.get("name") ?? "").trim();
    const domain = String(formData.get("domain") ?? "").trim();
    if (!name || !domain) return;
    try {
      const result = await apiRequest<{ application: ApplicationApiRecord }>("/api/applications", {
        method: "POST",
        body: JSON.stringify({ name, domain, access: "intranet_only" }),
      });
      setApps((current) => [toAppRecord(result.application), ...current]);
      setAppsError("");
      setShowAddModal(false);
      setActivePage("Applications");
      notify("Application added");
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        setShowAddModal(false);
        setShowSignIn(true);
      }
      notify(cause instanceof Error ? cause.message : "Could not add the application.");
    }
  };

  const removeApplication = async (app: AppRecord) => {
    if (!window.confirm(`Remove ${app.name}? This permanently deletes the saved application.`)) return;
    try {
      await apiRequest<void>(`/api/applications/${encodeURIComponent(app.id)}`, { method: "DELETE" });
      setApps((current) => current.filter((entry) => entry.id !== app.id));
      notify("Application removed");
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) setShowSignIn(true);
      notify(cause instanceof Error ? cause.message : "Could not remove the application.");
    }
  };

  const signOut = async () => {
    try {
      await apiRequest<void>("/api/auth/logout", { method: "POST" });
      setUser(null);
      notify("Signed out");
    } catch (cause) {
      notify(cause instanceof Error ? cause.message : "Could not sign out.");
    }
  };

  const roleLabel = user?.role.replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase()) ?? "Not signed in";
  const initials = user?.email.slice(0, 2).toUpperCase() ?? "—";
  const pageTitle = activePage;
  const pageDescription = activePage === "Dashboard"
    ? "Here's what's happening across your gateway today."
    : activePage === "Applications"
      ? "Manage the applications protected and delivered by your gateway."
      : activePage === "IP Management"
        ? "Manage saved IP address and CIDR policies."
        : activePage === "Network Policies"
          ? "Manage saved inbound and outbound website rules."
          : activePage === "Port Management"
            ? "Manage saved inbound and outbound port policies."
            : activePage === "Network Security Groups"
              ? "Manage saved NSG port, protocol, priority, direction, and IP/CIDR rules."
              : activePage === "Application Gateway"
                ? "Configure listeners, backend pools, routes, probes, TLS, and WAF policies."
                : activePage === "Load Balancers"
                  ? "Configure and review load-balancing policies separately from the Application Gateway."
                  : activePage === "Edge Delivery"
                    ? "Configure saved edge endpoints, origin groups, routing, caching, custom domains, TLS, and WAF."
                    : activePage === "Traffic Manager"
                      ? "Configure saved DNS traffic profiles, routing methods, health monitors, and endpoints."
                      : activePage === "Monitoring"
                        ? "Monitor locally collected traffic and security events without connecting to Azure."
                      : `Review and manage ${activePage.toLowerCase()} across your gateway.`;

  return (
    <div className="app-shell">
      {mobileNavOpen && <button className="mobile-backdrop" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)} />}
      <aside className={`sidebar ${mobileNavOpen ? "sidebar-open" : ""}`}>
        <LogoSlot />
        <div className="workspace-picker">
          <span className="workspace-avatar"><img src="/Expedite-mark.png" alt="" /></span>
          <span className="workspace-label"><strong>Expedite International India</strong><small>Enterprise workspace</small></span>
          <ChevronDown size={15} />
        </div>
        <nav className="side-nav" aria-label="Main navigation">
          {navigation.map((group) => (
            <div className="nav-group" key={group.label}>
              {group.label !== "Overview" && <div className="nav-heading">{group.label}</div>}
              {group.items.map(({ label, icon: Icon, count }) => (
                <button key={label} className={`nav-item ${activePage === label ? "active" : ""}`} onClick={() => { setActivePage(label); setMobileNavOpen(false); }}>
                  <Icon size={17} strokeWidth={1.8} /><span>{label}</span>{label === "Applications" ? <small>{apps.length}</small> : count && <small>{count}</small>}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="plan-card">
            <div className="plan-card-icon"><Zap size={15} /></div>
            <div><strong>Gateway status</strong><span>All systems operational</span></div>
            <i className="live-dot" />
          </div>
          <button className="nav-item support-item" onClick={() => notify("Support resources are coming soon")}><CircleHelp size={17} /><span>Help & support</span><ExternalLink size={13} /></button>
          <div className="profile-row">
            <div className="profile-avatar">{initials}</div>
            <div className="profile-copy"><strong>{user?.email ?? "Not signed in"}</strong><small>{roleLabel}</small></div>
            <Ellipsis size={18} />
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <button className="mobile-menu" aria-label="Open navigation" onClick={() => setMobileNavOpen(true)}><Menu size={20} /></button>
          <div className="breadcrumbs"><span>Expedite Gateway</span><ChevronRight size={14} /><strong>{activePage}</strong></div>
          <div className="topbar-actions">
            <div className="system-state"><i className="live-dot" /> Gateway healthy</div>
            <button className="icon-button notification-button" aria-label="Notifications" onClick={() => notify("You're all caught up")}><Bell size={18} /><i /></button>
            <div className="topbar-divider" />
            {user
              ? <button className="button button-secondary signin-button" onClick={() => void signOut()}>Sign out</button>
              : <button className="button button-secondary signin-button" onClick={() => setShowSignIn(true)}>Sign in</button>}
          </div>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-mark" />EXPEDITE GATEWAY <span>/</span> {activePage.toUpperCase()}</div>
              <h1>{pageTitle}</h1>
              <p>{pageDescription}</p>
            </div>
            {["Dashboard", "Applications"].includes(activePage) && <div className="heading-actions">
              <button className="button button-secondary" onClick={() => notify("Report export is being prepared")}><Download size={15} /> Export report</button>
              <button className="button button-primary" onClick={openAddApplication}><Plus size={16} /> Add application</button>
            </div>}
          </div>

          {activePage === "Dashboard" ? (
            <>
              <section className="metric-grid" aria-label="Gateway metrics">
                <MetricCard title="Total applications" value={user ? String(apps.length) : "—"} change="+2 this month" positive icon={Blocks} iconClass="teal" spark="0,28 18,22 32,26 47,14 63,20 78,10 94,15 120,4" />
                <MetricCard title="Healthy backends" value="21" detail="of 24 servers" change="87.5% uptime" positive icon={Server} iconClass="blue" spark="0,22 14,18 29,22 44,10 59,16 75,13 91,7 108,12 120,4" />
                <MetricCard title="Requests today" value="284.6k" change="+12.8% vs yesterday" positive icon={Activity} iconClass="purple" spark="0,31 14,25 28,28 43,16 59,21 74,12 90,17 105,6 120,10" />
                <MetricCard title="Threats blocked" value="1,248" change="−8.2% vs yesterday" positive icon={ShieldCheck} iconClass="orange" spark="0,12 15,8 30,18 45,11 60,23 75,17 90,26 105,19 120,29" />
              </section>

              <section className="overview-grid">
                <div className="panel traffic-panel">
                  <div className="panel-heading">
                    <div><h2>Traffic overview</h2><p>Requests processed across all applications</p></div>
                    <button className="select-button" onClick={() => notify("Showing the last 24 hours")}>Last 24 hours <ChevronDown size={14} /></button>
                  </div>
                  <div className="traffic-summary">
                    <div className="traffic-total">284,620 <span>requests</span></div>
                    <div className="legend"><span><i className="legend-incoming" /> Incoming</span><span><i className="legend-blocked" /> Blocked</span></div>
                  </div>
                  <TrafficChart />
                </div>
                <div className="panel security-panel">
                  <div className="panel-heading">
                    <div><h2>Security events</h2><p>Latest activity from your gateway</p></div>
                    <button className="text-button" onClick={() => setActivePage("Audit Logs")}>View all <ArrowRight size={14} /></button>
                  </div>
                  <div className="event-list">
                    {securityEvents.map(({ icon: Icon, tone, title, detail, time }) => (
                      <div className="event-row" key={title}>
                        <div className={`event-icon ${tone}`}><Icon size={16} /></div>
                        <div className="event-copy"><strong>{title}</strong><span>{detail}</span></div>
                        <time>{time}</time>
                      </div>
                    ))}
                  </div>
                  <div className="security-footer"><span><i className="live-dot" /> Live monitoring active</span><button aria-label="More security options" className="plain-icon-button" onClick={() => notify("Security event options")}><Ellipsis size={18} /></button></div>
                </div>
              </section>

              <section className="bottom-grid">
                <div className="panel apps-panel">
                  <div className="panel-heading">
                    <div><h2>Applications</h2><p>Health and traffic across your services</p></div>
                    <button className="text-button" onClick={() => setActivePage("Applications")}>View all <ArrowRight size={14} /></button>
                  </div>
                  <ApplicationTable
                    apps={apps.slice(0, 4)}
                    compact
                    totalCount={apps.length}
                    isLoading={appsLoading}
                    emptyMessage={appsError || "No applications have been added."}
                  />
                </div>
                <div className="panel health-panel">
                  <div className="panel-heading"><div><h2>Gateway health</h2><p>Infrastructure performance</p></div><button className="plain-icon-button" aria-label="Gateway health options" onClick={() => notify("Health options")}><Ellipsis size={18} /></button></div>
                  <div className="health-stat">
                    <div className="health-label"><span>CPU usage</span><strong>34<span>%</span></strong></div>
                    <div className="progress-track"><div className="progress-fill cpu-fill" style={{ width: "34%" }} /></div>
                    <small><span>Normal</span><span>8 vCPU</span></small>
                  </div>
                  <div className="health-stat">
                    <div className="health-label"><span>Memory usage</span><strong>62<span>%</span></strong></div>
                    <div className="progress-track"><div className="progress-fill memory-fill" style={{ width: "62%" }} /></div>
                    <small><span>Healthy</span><span>9.9 / 16 GB</span></small>
                  </div>
                  <div className="health-stat">
                    <div className="health-label"><span>Network traffic</span><strong>1.8<span> GB/s</span></strong></div>
                    <Sparkline color="#5368dc" points="0,24 15,20 30,26 45,14 60,18 75,8 90,15 105,5 120,10" />
                    <small><span>Inbound + outbound</span><span><ArrowUpRight size={12} /> 8.4%</span></small>
                  </div>
                  <button className="health-link" onClick={() => setActivePage("Monitoring")}>Open monitoring <ArrowRight size={14} /></button>
                </div>
              </section>
              <footer className="page-footer"><span><Clock3 size={13} /> Last updated just now</span><span>Expedite Gateway <b>·</b> v0.1.0</span></footer>
            </>
          ) : activePage === "Applications" ? (
            <section className="panel applications-page-panel">
              <div className="apps-toolbar">
                <div className="apps-count"><strong>Applications</strong><span className="count-pill">{apps.length}</span></div>
                <div className="apps-controls">
                  <label className="search-field"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search applications..." aria-label="Search applications" />{search && <button onClick={() => setSearch("")} aria-label="Clear search"><X size={14} /></button>}<kbd><Command size={10} /> K</kbd></label>
                  <button className="button button-secondary filter-button" onClick={() => notify("Filters: all access modes")}><Filter size={15} /> Filters <span className="filter-dot" /></button>
                  <button className="button button-primary" onClick={openAddApplication}><Plus size={16} /> Add application</button>
                </div>
              </div>
              <ApplicationTable
                apps={filteredApps}
                isLoading={appsLoading}
                emptyMessage={appsError || (search ? "No applications match your search." : "No applications have been added.")}
                canManage={Boolean(canManageApplications)}
                onRemove={removeApplication}
              />
              <div className="table-pagination"><span>Showing <strong>{filteredApps.length ? 1 : 0}–{filteredApps.length}</strong> of <strong>{filteredApps.length}</strong> applications</span><div><button aria-label="Previous page" disabled><ChevronLeft size={16} /></button><button className="page-number">1</button><button aria-label="Next page" disabled><ChevronRight size={16} /></button></div></div>
            </section>
          ) : ["IP Management", "Network Policies", "Port Management"].includes(activePage) ? (
            <PolicyWorkspace
              kind={activePage === "IP Management" ? "ip" : activePage === "Network Policies" ? "domain" : "port"}
              user={user}
              onSignIn={() => setShowSignIn(true)}
              onSessionExpired={handleSessionExpired}
              apiError={apiError}
            />
          ) : activePage === "Application Gateway" || activePage === "Load Balancers" || activePage === "WAF Security" || activePage === "Edge Delivery" || activePage === "Traffic Manager" || activePage === "Network Security Groups" ? (
            <GatewayWorkspace
              scope={activePage === "Load Balancers" ? "load-balancer" : activePage === "Edge Delivery" ? "edge-delivery" : activePage === "Traffic Manager" ? "traffic-manager" : activePage === "Network Security Groups" ? "network-security-group" : "application-gateway"}
              initialKind={activePage === "WAF Security" ? "waf_policy" : undefined}
              user={user}
              onSignIn={() => setShowSignIn(true)}
              onSessionExpired={handleSessionExpired}
              apiError={apiError}
            />
          ) : activePage === "Monitoring" ? (
            <MonitoringWorkspace
              user={user}
              onSignIn={() => setShowSignIn(true)}
              onSessionExpired={handleSessionExpired}
            />
          ) : (
            <section className="panel module-placeholder">
              <div className="module-icon"><Cloud size={24} /></div>
              <span className="module-eyebrow">PHASE 1 FOUNDATION</span>
              <h2>{activePage} workspace</h2>
              <p>This area is reserved for the {activePage.toLowerCase()} controls in your Expedite Gateway rollout. The dashboard and application inventory are available now; this module will be enabled as its services are implemented.</p>
              <button className="button button-secondary" onClick={() => setActivePage("Dashboard")}><LayoutDashboard size={15} /> Back to dashboard</button>
              <div className="module-checklist"><span><i /> Workspace navigation is ready</span><span><i /> API integration planned</span><span><i /> Access will follow your role permissions</span></div>
            </section>
          )}
        </div>
      </main>
      {showAddModal && <AddApplicationModal onClose={() => setShowAddModal(false)} onSubmit={addApplication} />}
      {showSignIn && <SignInModal onClose={() => setShowSignIn(false)} onSuccess={(sessionUser) => { setUser(sessionUser); setApiError(""); setShowSignIn(false); void loadApplications(); notify("Signed in"); }} />}
      {toast && <div role="status" className="toast"><ShieldCheck size={16} />{toast}</div>}
    </div>
  );
}

function MetricCard({ title, value, change, positive, icon: Icon, iconClass, spark, detail }: {
  title: string; value: string; change: string; positive: boolean; icon: typeof Blocks; iconClass: string; spark: string; detail?: string;
}) {
  return (
    <article className="metric-card">
      <div className="metric-top"><div className={`metric-icon ${iconClass}`}><Icon size={17} strokeWidth={1.9} /></div><button className="plain-icon-button metric-more" aria-label={`${title} options`}><Ellipsis size={18} /></button></div>
      <div className="metric-title">{title}</div>
      <div className="metric-value">{value}{detail && <span className="metric-detail">{detail}</span>}</div>
      <div className="metric-bottom"><span className={`metric-change ${positive ? "positive" : "negative"}`}>{positive ? <ArrowUpRight size={13} /> : <ArrowDownRight size={13} />}{change}</span><Sparkline color={iconClass === "orange" ? "#e78a64" : "#10a18f"} points={spark} /></div>
    </article>
  );
}

function ApplicationTable({
  apps,
  compact = false,
  totalCount = apps.length,
  isLoading = false,
  emptyMessage,
  canManage = false,
  onRemove,
}: {
  apps: AppRecord[];
  compact?: boolean;
  totalCount?: number;
  isLoading?: boolean;
  emptyMessage: string;
  canManage?: boolean;
  onRemove?: (app: AppRecord) => void;
}) {
  return (
    <div className="table-scroll">
      <table className="app-table">
        <thead><tr><th>APPLICATION</th><th>ACCESS</th><th>BACKENDS</th><th>REQUESTS</th><th>STATUS</th><th /></tr></thead>
        <tbody>
          {apps.map((app) => (
            <tr key={app.id}>
              <td><div className="app-name-cell"><div className={`app-mark ${app.color}`}>{app.initials}</div><div><strong>{app.name}</strong><span>{app.domain}</span></div></div></td>
              <td><span className={`access-label ${app.access === "Intranet Only" ? "intranet" : ""}`}><i />{app.access}</span></td>
              <td><span className="backend-count">Not linked</span></td>
              <td className="request-number">—</td>
              <td><span className={`status-badge ${app.isEnabled ? "enabled" : "disabled"}`}><i />{app.isEnabled ? "Enabled" : "Disabled"}</span></td>
              <td>{!compact && canManage && onRemove && <button className="plain-icon-button row-remove" aria-label={`Remove ${app.name}`} title="Remove application" onClick={() => onRemove(app)}><Trash2 size={16} /></button>}</td>
            </tr>
          ))}
          {!isLoading && apps.length === 0 && <tr><td className="empty-row" colSpan={6}><Search size={18} /><strong>{emptyMessage}</strong></td></tr>}
          {isLoading && <tr><td className="empty-row" colSpan={6}>Loading applications...</td></tr>}
        </tbody>
      </table>
      {compact && <div className="table-view-all"><span>Showing {apps.length} of {totalCount} applications</span></div>}
    </div>
  );
}

function AddApplicationModal({ onClose, onSubmit }: { onClose: () => void; onSubmit: (data: FormData) => void }) {
  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="modal-card" role="dialog" aria-modal="true" aria-labelledby="modal-title">
        <div className="modal-heading"><div><div className="modal-icon"><Plus size={17} /></div><h2 id="modal-title">Add an application</h2><p>Start by adding its name and public or internal domain.</p></div><button className="plain-icon-button" aria-label="Close" onClick={onClose}><X size={19} /></button></div>
        <form onSubmit={(event) => { event.preventDefault(); onSubmit(new FormData(event.currentTarget)); }}>
          <label className="form-label">Application name<input required name="name" autoFocus placeholder="e.g. Customer Portal" /></label>
          <label className="form-label">Domain name<div className="input-prefix"><Globe2 size={15} /><input required name="domain" placeholder="portal.example.com" /></div></label>
          <div className="form-note"><Shield size={15} /><span>New applications are added as <strong>disabled</strong>. Configure a backend and review access policies before enabling.</span></div>
          <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose}>Cancel</button><button type="submit" className="button button-primary"><Plus size={15} /> Add application</button></div>
        </form>
      </section>
    </div>
  );
}

export default App;
