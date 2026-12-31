import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  Bell,
  Blocks,
  Box,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  Cloud,
  Command,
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
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Users,
  X,
  Zap,
  KeyRound,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { ApiError, apiRequest, type PermissionModule, type SessionUser } from "./api";
import { ChangePasswordModal } from "./ChangePasswordModal";
import { GatewayWorkspace } from "./GatewayWorkspace";
import { MonitoringWorkspace } from "./MonitoringWorkspace";
import { PolicyWorkspace } from "./PolicyWorkspace";
import { SignInModal } from "./SignInModal";
import { UserManagementWorkspace } from "./UserManagementWorkspace";
import { hasModulePermission, permissionForPage } from "./permissions";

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
  { label: "Overview", items: [{ label: "Dashboard", icon: LayoutDashboard }, { label: "Applications", icon: Blocks }, { label: "Application Gateway", icon: Network }, { label: "API Management", icon: KeyRound }, { label: "Edge Delivery", icon: Globe2 }, { label: "Traffic Manager", icon: Globe2 }, { label: "Load Balancers", icon: SlidersHorizontal }, { label: "Backend Servers", icon: Server }] },
  { label: "SECURITY", items: [{ label: "WAF Security", icon: Shield }, { label: "IP Management", icon: Globe2 }, { label: "Network Policies", icon: LockKeyhole }, { label: "Network Security Groups", icon: Shield }, { label: "Port Management", icon: SlidersHorizontal }, { label: "SSL Certificates", icon: ShieldCheck }] },
  { label: "INFRASTRUCTURE", items: [{ label: "Docker Infrastructure", icon: Box }, { label: "VM Infrastructure", icon: HardDrive }] },
  { label: "OPERATIONS", items: [{ label: "Monitoring", icon: Activity }, { label: "Audit Logs", icon: FileClock }, { label: "User Management", icon: Users }, { label: "System Settings", icon: Settings }] },
];

const platformModules: {
  title: string;
  description: string;
  status: string;
  tone: "teal" | "amber" | "slate" | "blue";
  icon: LucideIcon;
  page?: string;
  module?: PermissionModule;
}[] = [
  {
    title: "Application Gateway",
    description: "Manage listeners, routes, backend pools and probes. Health checks run against configured backends; saved routing does not change live traffic.",
    status: "Backend probes",
    tone: "teal",
    icon: Network,
    page: "Application Gateway",
    module: "application_gateway",
  },
  {
    title: "Network Security",
    description: "Manage saved IP/CIDR Allow/Deny and URL Allow/Block rules. Rules are preview-only and are not enforced.",
    status: "Preview only",
    tone: "amber",
    icon: LockKeyhole,
    page: "Network Security Groups",
    module: "network_security",
  },
  {
    title: "Web Application Firewall",
    description: "The integrated Docker Compose deployment places OWASP CRS in front of the UI. The direct dev preview bypasses WAF; saved policies do not reconfigure the runtime.",
    status: "Compose runtime",
    tone: "blue",
    icon: ShieldCheck,
    page: "WAF Security",
    module: "waf",
  },
  {
    title: "Load Balancer",
    description: "Select a balancing algorithm and add backend targets directly. Saved policies do not distribute live traffic yet.",
    status: "Saved config",
    tone: "slate",
    icon: SlidersHorizontal,
    page: "Load Balancers",
    module: "load_balancer",
  },
  {
    title: "API Management",
    description: "Manage APIs, operations, backends, products, subscriptions and request-policy settings. Nothing is enforced on live traffic.",
    status: "Saved config",
    tone: "slate",
    icon: KeyRound,
    page: "API Management",
    module: "api_management",
  },
  {
    title: "Monitoring",
    description: "Review local event data and backend probe results. Log collection depends on a configured source.",
    status: "Probes + logs",
    tone: "blue",
    icon: Activity,
    page: "Monitoring",
    module: "monitoring",
  },
] as const;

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
        if (!sessionUser.mustChangePassword) await loadApplications();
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

  const canManageApplications = hasModulePermission(user, "applications", "operate");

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
    ? "Your self-hosted gateway capabilities, configuration and live checks."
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
                : activePage === "API Management"
                  ? "Manage saved API definitions, operations, backends, products, subscriptions, and request policies."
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
              {group.items
                .filter(({ label }) => label === "User Management"
                  ? !user || user.role === "super_admin"
                  : !user || !permissionForPage(label) || hasModulePermission(user, permissionForPage(label)!, "read"))
                .map(({ label, icon: Icon }) => (
                <button key={label} className={`nav-item ${activePage === label ? "active" : ""}`} onClick={() => { setActivePage(label); setMobileNavOpen(false); }}>
                  <Icon size={17} strokeWidth={1.8} /><span>{label}</span>{label === "Applications" && user && !appsLoading && hasModulePermission(user, "applications", "read") && <small>{apps.length}</small>}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="plan-card">
            <div className="plan-card-icon"><Zap size={15} /></div>
            <div><strong>Deployment</strong><span>Self-hosted workspace</span></div>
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
            <div className="system-state">Self-hosted workspace</div>
            <button className="icon-button notification-button" aria-label="Notifications" onClick={() => notify("Notifications are not configured yet.")}><Bell size={18} /></button>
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
            {activePage === "Applications" && canManageApplications && <div className="heading-actions">
              <button className="button button-primary" onClick={openAddApplication}><Plus size={16} /> Add application</button>
            </div>}
          </div>

          {activePage === "Dashboard" ? (
            <PlatformOverview
              apps={apps}
              appsLoading={appsLoading}
              appsError={appsError}
              user={user}
              signedIn={Boolean(user)}
              onOpenPage={setActivePage}
              onAddApplication={openAddApplication}
              onSignIn={() => setShowSignIn(true)}
            />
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
                canManage={hasModulePermission(user, "applications", "admin")}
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
          ) : activePage === "Application Gateway" || activePage === "API Management" || activePage === "Load Balancers" || activePage === "WAF Security" || activePage === "Edge Delivery" || activePage === "Traffic Manager" || activePage === "Network Security Groups" ? (
            <GatewayWorkspace
              scope={activePage === "Load Balancers" ? "load-balancer" : activePage === "API Management" ? "api-management" : activePage === "Edge Delivery" ? "edge-delivery" : activePage === "Traffic Manager" ? "traffic-manager" : activePage === "Network Security Groups" ? "network-security-group" : "application-gateway"}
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
          ) : activePage === "User Management" ? (
            <UserManagementWorkspace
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
      {user?.mustChangePassword && <ChangePasswordModal onComplete={() => {
        setUser((current) => current ? { ...current, mustChangePassword: false } : current);
        void loadApplications();
        notify("Password changed");
      }} />}
      {showSignIn && <SignInModal onClose={() => setShowSignIn(false)} onSuccess={(sessionUser) => { setUser(sessionUser); setApiError(""); setShowSignIn(false); if (!sessionUser.mustChangePassword) void loadApplications(); notify("Signed in"); }} />}
      {toast && <div role="status" className="toast"><ShieldCheck size={16} />{toast}</div>}
    </div>
  );
}

function PlatformOverview({
  apps,
  appsLoading,
  appsError,
  user,
  signedIn,
  onOpenPage,
  onAddApplication,
  onSignIn,
}: {
  apps: AppRecord[];
  appsLoading: boolean;
  appsError: string;
  user: SessionUser | null;
  signedIn: boolean;
  onOpenPage: (page: string) => void;
  onAddApplication: () => void;
  onSignIn: () => void;
}) {
  return (
    <div className="platform-overview">
      <section className="platform-hero">
        <div className="platform-hero-copy">
          <span className="platform-hero-eyebrow"><i /> SELF-HOSTED SECURITY WORKSPACE</span>
          <h2>One control plane.<br /><span>Built for your gateway.</span></h2>
          <p>Manage application delivery and security from one place, with a clear view of what is live and what is still configuration.</p>
          <div className="platform-hero-actions">
            {(!user || hasModulePermission(user, "application_gateway", "read"))
              ? <button className="button button-hero-primary" onClick={() => onOpenPage("Application Gateway")}>Explore gateway <ArrowRight size={15} /></button>
              : <span className="button button-hero-secondary" aria-disabled="true">Gateway access not assigned</span>}
            <button className="button button-hero-secondary" onClick={onAddApplication}><Plus size={15} /> Add application</button>
          </div>
        </div>
        <div className="platform-hero-art" aria-hidden="true">
          <div className="hero-orbit hero-orbit-one" />
          <div className="hero-orbit hero-orbit-two" />
          <div className="hero-logo"><img src="/Expedite-mark.png" alt="" /></div>
          <span className="hero-art-label">EXPEDITE<br />GATEWAY</span>
        </div>
      </section>

      <section className="platform-modules" aria-labelledby="platform-modules-title">
        <div className="overview-section-heading">
          <div><span className="overview-section-eyebrow">YOUR PLATFORM</span><h2 id="platform-modules-title">Gateway workspaces</h2></div>
          <p>Open a module to manage its settings and activity.</p>
        </div>
        <div className="module-card-grid">
          {platformModules.map(({ title, description, status, tone, icon: Icon, page, module }) => (
            <article className="module-card" key={title}>
              <div className="module-card-top">
                <div className={`module-card-icon ${tone}`}><Icon size={19} strokeWidth={1.8} /></div>
                <span className={`module-card-status ${tone}`}><i />{status}</span>
              </div>
              <h3>{title}</h3>
              <p>{description}</p>
              {page && (!user || (module && hasModulePermission(user, module, "read")))
                ? <button className="module-card-link" onClick={() => onOpenPage(page)}>Open workspace <ArrowRight size={14} /></button>
                : page
                  ? <span className="module-card-roadmap">Access not assigned</span>
                : <span className="module-card-roadmap">Planned for a future release</span>}
            </article>
          ))}
        </div>
      </section>

      <section className="overview-lower-grid">
        <div className="panel overview-apps-panel">
          <div className="panel-heading">
            <div><h2>Application inventory</h2><p>Applications saved in this workspace</p></div>
            {(!user || hasModulePermission(user, "applications", "read")) && <button className="text-button" onClick={() => onOpenPage("Applications")}>Manage applications <ArrowRight size={14} /></button>}
          </div>
          <ApplicationTable
            apps={apps.slice(0, 4)}
            compact
            totalCount={apps.length}
            isLoading={appsLoading}
            emptyMessage={appsError || (signedIn ? "No applications have been added." : "Sign in to view saved applications.")}
          />
          {!signedIn && !appsLoading && <button className="overview-sign-in" onClick={onSignIn}>Sign in to your workspace <ArrowRight size={13} /></button>}
        </div>
        <aside className="panel overview-notes-panel">
          <div className="overview-notes-heading"><div className="overview-notes-icon"><ShieldCheck size={17} /></div><div><h2>Runtime clarity</h2><p>Know what is live</p></div></div>
          <div className="overview-note-row"><span className="overview-note-dot active" /><p><strong>Compose WAF test origin</strong><span>OWASP CRS protects the UI only through the integrated Compose gateway; the direct dev preview bypasses it.</span></p></div>
          <div className="overview-note-row"><span className="overview-note-dot preview" /><p><strong>NSG and load-balancer policies</strong><span>Saved settings are not applied to live traffic.</span></p></div>
          <div className="overview-note-row"><span className="overview-note-dot preview" /><p><strong>API Management</strong><span>In-house API and policy configuration is saved locally; no API proxy or live enforcement is enabled.</span></p></div>
          <button className="overview-monitoring-link" onClick={() => onOpenPage("Monitoring")}>View backend health and logs <ArrowRight size={14} /></button>
        </aside>
      </section>
    </div>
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
