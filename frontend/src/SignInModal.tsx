import { useState } from "react";
import { LogIn, X } from "lucide-react";
import { apiRequest, type SessionUser } from "./api";

export function SignInModal({ onClose, onSuccess }: {
  onClose: () => void;
  onSuccess: (user: SessionUser) => void;
}) {
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const submit = async (data: FormData) => {
    setLoading(true);
    setError("");
    try {
      const result = await apiRequest<{ user: SessionUser }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email: data.get("email"), password: data.get("password") }),
      });
      onSuccess(result.user);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Sign-in failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="modal-card" role="dialog" aria-modal="true" aria-labelledby="signin-title">
        <div className="modal-heading"><div><div className="modal-icon"><LogIn size={17} /></div><h2 id="signin-title">Administrator sign in</h2><p>Sign in to manage saved gateway policies.</p></div><button className="plain-icon-button" aria-label="Close" onClick={onClose}><X size={19} /></button></div>
        <form onSubmit={(event) => { event.preventDefault(); void submit(new FormData(event.currentTarget)); }}>
          <label className="form-label">Email<input required name="email" type="email" autoComplete="username" placeholder="admin@example.com" autoFocus /></label>
          <label className="form-label">Password<input required name="password" type="password" autoComplete="current-password" /></label>
          {error && <div role="alert" className="policy-error">{error}</div>}
          <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose}>Cancel</button><button type="submit" className="button button-primary" disabled={loading}>{loading ? "Signing in…" : "Sign in"}</button></div>
        </form>
      </section>
    </div>
  );
}
