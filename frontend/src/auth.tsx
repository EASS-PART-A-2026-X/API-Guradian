import { useEffect, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { ApiError, request } from "./api";

export interface User {
  id: number;
  username: string;
}

interface AuthGateProps {
  children: (user: User, signOut: () => Promise<void>) => ReactNode;
}

export function AuthGate({ children }: AuthGateProps) {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(true);
  const [registering, setRegistering] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function checkSession() {
    setChecking(true);
    setError("");
    try {
      setUser(await request<User>("/auth/me"));
    } catch (failure) {
      if (!(failure instanceof ApiError && failure.status === 401)) {
        setError(
          failure instanceof Error
            ? failure.message
            : "Unable to check your session.",
        );
      }
    } finally {
      setChecking(false);
    }
  }

  useEffect(() => {
    checkSession();
    function expired() {
      setUser(null);
      setPassword("");
      setError("Your session has expired. Please sign in again.");
    }
    window.addEventListener("session-expired", expired);
    return () => window.removeEventListener("session-expired", expired);
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const result = await request<User>(
        registering ? "/auth/register" : "/auth/login",
        {
          method: "POST",
          body: JSON.stringify({ username, password }),
        },
      );
      setPassword("");
      setUser(result);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Unable to sign in. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function signOut() {
    setBusy(true);
    setError("");
    try {
      await request("/auth/logout", { method: "POST" });
      window.location.hash = "";
      setUser(null);
      setPassword("");
      setRegistering(false);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Unable to confirm sign-out. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  if (checking)
    return (
      <div className="auth-page">
        <div className="state" role="status">
          <span className="spinner" />
          Checking your session…
        </div>
      </div>
    );
  if (user)
    return (
      <>
        <div aria-busy={busy}>{children(user, signOut)}</div>
        {error && (
          <div className="auth-notice error" role="alert">
            {error}
          </div>
        )}
      </>
    );
  return (
    <main className="auth-page">
      <section className="auth-card" aria-labelledby="auth-title">
        <div className="auth-brand">
          API Guardian<span>YOUR API WORKSPACE</span>
        </div>
        <p className="eyebrow">BUILT AROUND YOUR APIS</p>
        <h1 id="auth-title">
          {registering ? "Create your account" : "Welcome back"}
        </h1>
        <p className="subtitle">
          {registering
            ? "A personal workspace for your API projects."
            : "Sign in to manage your API projects."}
        </p>
        <form onSubmit={submit}>
          <label>
            Username
            <input
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              required
              minLength={3}
              maxLength={40}
              pattern="[a-zA-Z0-9_]{3,40}"
              disabled={busy}
            />
          </label>
          <p className="field-hint">
            3–40 letters, numbers, or underscores. Usernames are
            case-insensitive.
          </p>
          <label>
            Password
            <input
              type="password"
              autoComplete={registering ? "new-password" : "current-password"}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
              minLength={12}
              maxLength={128}
              disabled={busy}
            />
          </label>
          {registering && <p className="field-hint">Use 12–128 characters.</p>}
          {error && (
            <div className="error" role="alert">
              {error}
              <button
                type="button"
                className="text-button"
                disabled={busy}
                onClick={checkSession}
              >
                Check connection and session
              </button>
            </div>
          )}
          <button className="primary auth-submit" disabled={busy}>
            {busy ? "Please wait…" : registering ? "Create account" : "Sign in"}
          </button>
        </form>
        <p className="auth-switch">
          {registering ? "Already have an account?" : "New to API Guardian?"}{" "}
          <button
            type="button"
            className="text-button"
            disabled={busy}
            onClick={() => {
              setRegistering(!registering);
              setError("");
            }}
          >
            {registering ? "Sign in" : "Create account"}
          </button>
        </p>
      </section>
    </main>
  );
}
