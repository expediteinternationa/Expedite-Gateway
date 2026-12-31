import { useState, type FormEvent } from "react";
import { KeyRound } from "lucide-react";
import { apiRequest } from "./api";

export function ChangePasswordModal({ onComplete }: { onComplete: () => void }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError("");
    if (newPassword !== confirmPassword) {
      setError("The new passwords do not match.");
      return;
    }
    setSaving(true);
    try {
      await apiRequest("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      onComplete();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not change the password.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop password-change-backdrop">
      <section className="modal-card" role="dialog" aria-modal="true" aria-labelledby="change-password-title">
        <div className="modal-heading"><div><div className="modal-icon"><KeyRound size={17} /></div><h2 id="change-password-title">Set a new password</h2><p>This temporary password must be changed before you can continue.</p></div></div>
        <form onSubmit={(event) => void submit(event)}>
          <label className="form-label">Temporary password<input required type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} /></label>
          <label className="form-label">New password<input required type="password" minLength={14} maxLength={200} autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} /><small>Use at least 14 characters. Passwords do not expire automatically.</small></label>
          <label className="form-label">Confirm new password<input required type="password" minLength={14} maxLength={200} autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} /></label>
          {error && <div role="alert" className="policy-error">{error}</div>}
          <div className="modal-actions"><button className="button button-primary" disabled={saving}>{saving ? "Saving…" : "Change password"}</button></div>
        </form>
      </section>
    </div>
  );
}
