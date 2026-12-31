import { useCallback, useEffect, useState, type FormEvent } from "react";
import { KeyRound, LockKeyhole, Pencil, RefreshCw, ShieldCheck, UserRoundPlus, Users } from "lucide-react";
import { ApiError, apiRequest, type ModulePermissions, type PermissionLevel, type SessionUser } from "./api";
import { permissionLevelLabels, permissionModules } from "./permissions";

type ManagedUser = {
  id: string;
  email: string;
  role: SessionUser["role"];
  permissions: ModulePermissions;
  isActive: boolean;
  mustChangePassword: boolean;
  createdAt: string;
};

type TemporaryCredential = { email: string; password: string; purpose: "created" | "reset" };

function emptyPermissions(): ModulePermissions {
  return Object.fromEntries(permissionModules.map(({ key }) => [key, "none"])) as ModulePermissions;
}

function permissionSummary(permissions: ModulePermissions): string {
  const counts = { admin: 0, operate: 0, read: 0 };
  for (const level of Object.values(permissions)) {
    if (level !== "none") counts[level] += 1;
  }
  const parts = [
    counts.admin && `${counts.admin} admin`,
    counts.operate && `${counts.operate} operator`,
    counts.read && `${counts.read} read-only`,
  ].filter(Boolean);
  return parts.length ? parts.join(" · ") : "No module access";
}

export function UserManagementWorkspace({
  user,
  onSignIn,
  onSessionExpired,
}: {
  user: SessionUser | null;
  onSignIn: () => void;
  onSessionExpired: () => void;
}) {
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [formMode, setFormMode] = useState<"create" | "edit" | null>(null);
  const [email, setEmail] = useState("");
  const [permissions, setPermissions] = useState<ModulePermissions>(emptyPermissions);
  const [isActive, setIsActive] = useState(true);
  const [editingUser, setEditingUser] = useState<ManagedUser | null>(null);
  const [temporaryCredential, setTemporaryCredential] = useState<TemporaryCredential | null>(null);
  const [copyMessage, setCopyMessage] = useState("");

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const result = await apiRequest<{ users: ManagedUser[] }>("/api/users");
      setUsers(result.users);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not load user accounts.");
    } finally {
      setLoading(false);
    }
  }, [onSessionExpired]);

  useEffect(() => {
    if (user?.role === "super_admin") void loadUsers();
  }, [loadUsers, user]);

  const startCreate = () => {
    setError("");
    setEmail("");
    setPermissions(emptyPermissions());
    setIsActive(true);
    setEditingUser(null);
    setFormMode("create");
  };

  const startEdit = (managedUser: ManagedUser) => {
    setError("");
    setEmail(managedUser.email);
    setPermissions(managedUser.permissions);
    setIsActive(managedUser.isActive);
    setEditingUser(managedUser);
    setFormMode("edit");
  };

  const saveUser = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSaving(true);
    setError("");
    try {
      if (formMode === "create") {
        const result = await apiRequest<{ user: ManagedUser; temporaryPassword: string }>("/api/users", {
          method: "POST",
          body: JSON.stringify({ email, permissions }),
        });
        setUsers((current) => [result.user, ...current]);
        setTemporaryCredential({ email: result.user.email, password: result.temporaryPassword, purpose: "created" });
      } else if (formMode === "edit" && editingUser) {
        const result = await apiRequest<{ user: ManagedUser }>(`/api/users/${encodeURIComponent(editingUser.id)}`, {
          method: "PUT",
          body: JSON.stringify({ permissions, isActive }),
        });
        setUsers((current) => current.map((entry) => entry.id === result.user.id ? result.user : entry));
        setFormMode(null);
      }
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not save the user.");
    } finally {
      setSaving(false);
    }
  };

  const resetPassword = async (managedUser: ManagedUser) => {
    if (!window.confirm(`Generate a temporary password for ${managedUser.email}? They must change it at their next sign-in.`)) return;
    setError("");
    try {
      const result = await apiRequest<{ temporaryPassword: string }>(
        `/api/users/${encodeURIComponent(managedUser.id)}/reset-password`,
        { method: "POST" },
      );
      setUsers((current) => current.map((entry) => entry.id === managedUser.id ? { ...entry, mustChangePassword: true } : entry));
      setTemporaryCredential({ email: managedUser.email, password: result.temporaryPassword, purpose: "reset" });
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionExpired();
      setError(cause instanceof Error ? cause.message : "Could not reset the password.");
    }
  };

  const copyTemporaryPassword = async () => {
    try {
      await navigator.clipboard.writeText(temporaryCredential?.password ?? "");
      setCopyMessage("Copied to clipboard.");
    } catch {
      setCopyMessage("Clipboard unavailable; select and copy the password manually.");
    }
  };

  if (!user) {
    return <section className="panel user-access-empty"><LockKeyhole size={22} /><h2>Sign in to manage users</h2><p>User access is restricted to the Super Administrator.</p><button className="button button-primary" onClick={onSignIn}>Sign in</button></section>;
  }
  if (user.role !== "super_admin") {
    return <section className="panel user-access-empty"><LockKeyhole size={22} /><h2>Super Administrator access required</h2><p>Only a Super Administrator can create users, reset passwords, or change permissions.</p></section>;
  }

  return (
    <>
      <section className="user-management-page">
        <div className="user-management-banner">
          <div className="user-management-banner-icon"><ShieldCheck size={18} /></div>
          <div><strong>Access is enforced by the API</strong><p>Read-only can view. Operator can create and update. Admin can also delete. User management stays Super Administrator-only.</p></div>
        </div>
        <div className="panel user-management-panel">
          <div className="user-management-toolbar">
            <div className="user-management-title"><div className="user-management-icon"><Users size={18} /></div><div><h2>Users and permissions</h2><p>Add individual email accounts and assign access by module.</p></div></div>
            <div className="user-management-actions">
              <button className="button button-secondary" onClick={() => void loadUsers()} disabled={loading}><RefreshCw size={14} /> Refresh</button>
              <button className="button button-primary" onClick={startCreate}><UserRoundPlus size={15} /> Add user</button>
            </div>
          </div>
          <div className="user-management-policy"><LockKeyhole size={14} /><span>Accounts are added one email at a time. Domain-based auto-registration and email delivery are not configured. Temporary passwords are shown once; share them through an approved secure channel.</span></div>
          {error && <div role="alert" className="policy-error">{error}</div>}
          {loading ? <div className="policy-empty">Loading users…</div> : (
            <div className="table-scroll">
              <table className="user-management-table">
                <thead><tr><th>EMAIL</th><th>MODULE ACCESS</th><th>ACCOUNT</th><th>PASSWORD</th><th /></tr></thead>
                <tbody>
                  {users.map((managedUser) => (
                    <tr key={managedUser.id}>
                      <td><strong>{managedUser.email}</strong><span>{managedUser.role === "super_admin" ? "Super Administrator" : "Individual account"}</span></td>
                      <td>{managedUser.role === "super_admin" ? <span className="user-global-admin">Full system access</span> : permissionSummary(managedUser.permissions)}</td>
                      <td><span className={`user-state ${managedUser.isActive ? "active" : "inactive"}`}><i />{managedUser.isActive ? "Active" : "Disabled"}</span></td>
                      <td>{managedUser.mustChangePassword ? <span className="user-password-state">Change required</span> : <span className="user-password-state clear">No expiry</span>}</td>
                      <td><div className="user-row-actions">
                        {managedUser.role !== "super_admin" && <button className="plain-icon-button" aria-label={`Edit access for ${managedUser.email}`} title="Edit access" onClick={() => startEdit(managedUser)}><Pencil size={15} /></button>}
                        <button className="plain-icon-button" aria-label={`Reset password for ${managedUser.email}`} title={managedUser.id === user.id ? "Use your current password to change your own password" : "Reset password"} disabled={managedUser.id === user.id} onClick={() => void resetPassword(managedUser)}><KeyRound size={15} /></button>
                      </div></td>
                    </tr>
                  ))}
                  {!users.length && <tr><td className="user-management-empty" colSpan={5}>No user accounts found.</td></tr>}
                </tbody>
              </table>
            </div>
          )}
          <div className="user-management-footer"><span><Users size={14} /> {users.length} account{users.length === 1 ? "" : "s"}</span><span>Passwords do not expire automatically. Sessions expire after 8 hours.</span></div>
        </div>
      </section>

      {formMode && (
        <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setFormMode(null); }}>
          <section className="modal-card user-access-modal" role="dialog" aria-modal="true" aria-labelledby="user-access-title">
            <div className="modal-heading"><div><div className="modal-icon"><Users size={17} /></div><h2 id="user-access-title">{formMode === "create" ? "Add user" : "Edit user access"}</h2><p>{formMode === "create" ? "Create an account for one email address." : `Update permissions for ${email}.`}</p></div><button className="plain-icon-button" aria-label="Close" onClick={() => setFormMode(null)}>×</button></div>
            <form onSubmit={(event) => void saveUser(event)}>
              {formMode === "create"
                ? <label className="form-label">Email address<input type="email" required maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} placeholder="person@company.com" autoFocus /></label>
                : <label className="form-label">Email address<input type="email" value={email} readOnly /></label>}
              <div className="permission-editor-heading"><strong>Module permissions</strong><span>Each level includes the permissions below it.</span></div>
              <div className="permission-editor">
                {permissionModules.map(({ key, label }) => (
                  <label className="permission-editor-row" key={key}>
                    <span>{label}</span>
                    <select value={permissions[key]} onChange={(event) => setPermissions((current) => ({ ...current, [key]: event.target.value as PermissionLevel }))}>
                      {(["none", "read", "operate", "admin"] as PermissionLevel[]).map((level) => <option key={level} value={level}>{permissionLevelLabels[level]}</option>)}
                    </select>
                  </label>
                ))}
              </div>
              {formMode === "edit" && <label className="user-active-toggle"><input type="checkbox" checked={isActive} onChange={(event) => setIsActive(event.target.checked)} /> Account active</label>}
              {formMode === "create" && <p className="user-temporary-note">A strong temporary password will be generated and shown once. The user must change it at first sign-in.</p>}
              {error && <div role="alert" className="policy-error">{error}</div>}
              <div className="modal-actions"><button type="button" className="button button-secondary" onClick={() => setFormMode(null)}>Cancel</button><button className="button button-primary" disabled={saving}>{saving ? "Saving…" : formMode === "create" ? "Create user" : "Save permissions"}</button></div>
            </form>
          </section>
        </div>
      )}

      {temporaryCredential && (
        <div className="modal-backdrop" role="presentation">
          <section className="modal-card temporary-password-modal" role="dialog" aria-modal="true" aria-labelledby="temporary-password-title">
            <div className="modal-heading"><div><div className="modal-icon"><KeyRound size={17} /></div><h2 id="temporary-password-title">{temporaryCredential.purpose === "created" ? "User created" : "Password reset"}</h2><p>Temporary password for {temporaryCredential.email}. It is displayed only once.</p></div></div>
            <label className="form-label">Temporary password<input readOnly value={temporaryCredential.password} /></label>
            <p className="user-temporary-note">Share this through an approved secure channel. The user must set a new password at next sign-in; passwords do not expire automatically.</p>
            {copyMessage && <div role="status" className="user-copy-message">{copyMessage}</div>}
            <div className="modal-actions"><button className="button button-secondary" onClick={() => { setTemporaryCredential(null); setCopyMessage(""); setFormMode(null); }}>Done</button><button className="button button-primary" onClick={() => void copyTemporaryPassword()}>Copy password</button></div>
          </section>
        </div>
      )}
    </>
  );
}
