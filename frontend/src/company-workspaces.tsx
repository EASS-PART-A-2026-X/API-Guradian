import { createContext, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ApiError, request, setRequestCompany } from "./api";

interface Company {
  id: number;
  name: string;
  role: "owner" | "admin" | "member";
}
interface Invitation {
  company_id: number;
  company_name: string;
  invited_by: string;
  expires_at: number;
}
interface Member {
  user_id: number;
  username: string;
  role: string;
}
interface CompanyDetail extends Company {
  members: Member[];
  invitations: { user_id: number; username: string; expires_at: number }[];
}
interface CompanyContextValue {
  companies: Company[];
  active: Company | null;
  invitations: Invitation[];
  select: (id: number | null) => void;
  reload: () => Promise<void>;
}
const CompanyContext = createContext<CompanyContextValue | null>(null);
export function useCompanies() {
  const value = useContext(CompanyContext);
  if (!value) throw new Error("Company context is missing");
  return value;
}
const message = (e: unknown) =>
  e instanceof Error ? e.message : "Unable to complete this change.";

export function CompanyProvider({
  userId,
  children,
}: {
  userId: number;
  children: ReactNode;
}) {
  const [companies, setCompanies] = useState<Company[]>([]);
  const [invitations, setInvitations] = useState<Invitation[]>([]);
  const [activeId, setActiveId] = useState<number | null>(null);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState("");
  const storageKey = `guardian-company-${userId}`;
  const alive = useRef(true);
  function select(id: number | null) {
    setRequestCompany(id);
    sessionStorage.setItem(storageKey, id === null ? "" : String(id));
    setActiveId(id);
  }
  async function reload() {
    const [memberships, incoming] = await Promise.all([
      request<Company[]>("/companies"),
      request<Invitation[]>("/company-invitations"),
    ]);
    if (!alive.current) return;
    setCompanies(memberships);
    setInvitations(incoming);
    const stored = Number(sessionStorage.getItem(storageKey));
    select(memberships.some((c) => c.id === stored) ? stored : null);
  }
  useEffect(() => {
    let live = true;
    alive.current = true;
    setRequestCompany(null);
    reload()
      .then(() => {
        if (live) setReady(true);
      })
      .catch((e) => {
        if (live) setError(message(e));
      });
    return () => {
      live = false;
      alive.current = false;
      setRequestCompany(null);
    };
  }, [userId]);
  if (!ready)
    return (
      <div className="state">
        {error ? (
          <>
            <p role="alert">{error}</p>
            <button
              onClick={() => {
                setError("");
                void reload()
                  .then(() => setReady(true))
                  .catch((e) => setError(message(e)));
              }}
            >
              Retry workspaces
            </button>
          </>
        ) : (
          "Loading your workspaces…"
        )}
      </div>
    );
  return (
    <CompanyContext.Provider
      value={{
        companies,
        active: companies.find((c) => c.id === activeId) || null,
        invitations,
        select,
        reload,
      }}
    >
      {children}
    </CompanyContext.Provider>
  );
}

export function WorkspaceSwitcher() {
  const { companies, active, select, invitations } = useCompanies();
  return (
    <div className="company-switcher">
      <label>
        Workspace
        <select
          aria-label="Active workspace"
          value={active?.id || "personal"}
          onChange={(e) => {
            select(
              e.target.value === "personal" ? null : Number(e.target.value),
            );
            window.location.hash = "overview";
          }}
        >
          <option value="personal">Personal workspace</option>
          {companies.map((c) => (
            <option key={c.id} value={c.id}>
              {c.name}
            </option>
          ))}
        </select>
      </label>
      {invitations.length > 0 && (
        <a href="#settings">
          {invitations.length} company invitation
          {invitations.length === 1 ? "" : "s"}
        </a>
      )}
    </div>
  );
}

export function CompanySettings({
  userId,
  managementOnly = false,
}: {
  userId: number;
  managementOnly?: boolean;
}) {
  const { companies, active, invitations, reload, select } = useCompanies();
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [detail, setDetail] = useState<CompanyDetail | null>(null);
  const [working, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const busy = working || uncertain;
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [tab, setTab] = useState(managementOnly ? "members" : "general");
  async function refreshDetail() {
    setDetail(
      active ? await request<CompanyDetail>(`/companies/${active.id}`) : null,
    );
  }
  useEffect(() => {
    setDetail(null);
    setError("");
    void refreshDetail().catch((e) => setError(message(e)));
  }, [active?.id]);
  async function act(
    action: () => Promise<unknown>,
    text: string,
    reconcile = false,
  ) {
    if (working || (uncertain && !reconcile)) return;
    setBusy(true);
    setError("");
    setSuccess("");
    try {
      await action();
      await reload();
      await refreshDetail().catch((e) => {
        if (e instanceof ApiError && e.status === 404) setDetail(null);
        else throw e;
      });
      if (reconcile) {
        setUncertain(false);
        setCreating(false);
        setName("");
      }
      setSuccess(text);
    } catch (e) {
      if (e instanceof ApiError && e.uncertain) setUncertain(true);
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  const manage = detail?.role === "owner" || detail?.role === "admin";
  return (
    <section
      className="ws-panel company-settings"
      aria-label={
        managementOnly ? "Company workspace management" : "Company association"
      }
    >
      {managementOnly && uncertain && (
        <button
          className="secondary"
          disabled={working}
          onClick={() =>
            void act(async () => {}, "Company access refreshed.", true)
          }
        >
          Refresh company access
        </button>
      )}
      {!managementOnly && (
        <>
          <div className="ws-panel-heading">
            <div>
              <p className="eyebrow">PRIVATE TEAM WORKSPACES</p>
              <h2>Company association</h2>
            </div>
            <button
              className="secondary"
              disabled={busy}
              onClick={() => setCreating(!creating)}
            >
              Create company
            </button>
            <button
              className="secondary"
              disabled={working}
              onClick={() =>
                void act(async () => {}, "Company access refreshed.", true)
              }
            >
              Refresh company access
            </button>
          </div>
          <p className="muted">
            Your personal projects stay private. Companies appear here only
            after you create one or accept a direct username invitation.
          </p>
          {creating && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void act(async () => {
                  const created = await request<Company>("/companies", {
                    method: "POST",
                    body: JSON.stringify({ name }),
                  });
                  select(created.id);
                  setCreating(false);
                  setName("");
                }, "Company created.");
              }}
            >
              <label>
                Company name
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                  maxLength={100}
                />
              </label>
              <button className="primary" disabled={busy}>
                Create private company
              </button>
            </form>
          )}
          <section aria-label="Your company invitations">
            <h3>Invitations for you</h3>
            {!invitations.length && (
              <p className="muted">No pending invitations.</p>
            )}
            {invitations.map((i) => (
              <div className="company-member" key={i.company_id}>
                <div>
                  <strong>{i.company_name}</strong>
                  <small>
                    Invited by @{i.invited_by} · expires{" "}
                    {new Date(i.expires_at * 1000).toLocaleDateString()}
                  </small>
                </div>
                <div className="company-actions">
                  <button
                    className="primary"
                    disabled={busy}
                    onClick={() =>
                      void act(
                        () =>
                          request(
                            `/company-invitations/${i.company_id}/accept`,
                            {
                              method: "POST",
                            },
                          ),
                        "Invitation accepted. Select the company in the workspace switcher.",
                      )
                    }
                  >
                    Accept
                  </button>
                  <button
                    className="secondary"
                    disabled={busy}
                    onClick={() =>
                      void act(
                        () =>
                          request(
                            `/company-invitations/${i.company_id}/decline`,
                            {
                              method: "POST",
                            },
                          ),
                        "Invitation declined.",
                      )
                    }
                  >
                    Decline
                  </button>
                </div>
              </div>
            ))}
          </section>
          <h3>Your memberships</h3>
          {!companies.length && (
            <p className="muted">You have no company memberships yet.</p>
          )}
          {companies.map((c) => (
            <div className="company-member" key={c.id}>
              <div>
                <strong>{c.name}</strong>
                <small>{c.role}</small>
              </div>
              <button
                className="secondary"
                onClick={() => {
                  select(c.id);
                  setTab("general");
                }}
              >
                Manage workspace
              </button>
            </div>
          ))}
        </>
      )}
      {managementOnly && !detail && !error && (
        <p role="status">Loading company members…</p>
      )}
      {active && detail && (
        <section aria-label="Company management">
          <h3>{detail.name}</h3>
          <div className="company-tabs" aria-label="Company settings sections">
            {["general", "members", "invitations"]
              .filter((t) => t !== "invitations" || manage)
              .map((t) => (
                <button
                  key={t}
                  className={tab === t ? "primary" : "secondary"}
                  onClick={() => setTab(t)}
                >
                  {t[0].toUpperCase() + t.slice(1)}
                </button>
              ))}
          </div>
          {tab === "general" && (
            <>
              <p>
                Your role: <strong>{detail.role}</strong>. Company projects,
                findings and reports are shared with every current member.
              </p>
              <p className="muted">
                Owners appoint admins. Admins invite users and remove regular
                members. Members import code and participate in reviews.
              </p>
              {detail.role !== "owner" && (
                <button
                  className="secondary"
                  disabled={busy}
                  onClick={() => {
                    if (
                      confirm(
                        `Leave ${detail.name}? You will lose access to its projects.`,
                      )
                    )
                      void act(
                        () =>
                          request(`/companies/${detail.id}/members/${userId}`, {
                            method: "DELETE",
                          }),
                        "You left the company.",
                      );
                  }}
                >
                  Leave company
                </button>
              )}
              {detail.role === "owner" && (
                <>
                  <p className="muted">
                    Transfer ownership to another member before leaving. Delete
                    all company projects before deleting the company.
                  </p>
                  <button
                    className="secondary danger"
                    disabled={busy}
                    onClick={() => {
                      if (
                        confirm(
                          `Delete ${detail.name}? Memberships, invitations and company reports will be removed.`,
                        )
                      )
                        void act(
                          () =>
                            request(`/companies/${detail.id}`, {
                              method: "DELETE",
                            }),
                          "Company deleted.",
                        );
                    }}
                  >
                    Delete company
                  </button>
                </>
              )}
            </>
          )}
          {tab === "members" &&
            detail.members.map((m) => (
              <div className="company-member" key={m.user_id}>
                <div>
                  <strong>@{m.username}</strong>
                  <small>
                    {m.role}
                    {m.user_id === userId ? " · you" : ""}
                  </small>
                </div>
                <div className="company-actions">
                  {detail.role === "owner" && m.role !== "owner" && (
                    <>
                      <select
                        aria-label={`Role for ${m.username}`}
                        value={m.role}
                        disabled={busy}
                        onChange={(e) =>
                          void act(
                            () =>
                              request(
                                `/companies/${detail.id}/members/${m.user_id}`,
                                {
                                  method: "PUT",
                                  body: JSON.stringify({
                                    role: e.target.value,
                                  }),
                                },
                              ),
                            "Role updated.",
                          )
                        }
                      >
                        <option value="member">Member</option>
                        <option value="admin">Admin</option>
                      </select>
                      <button
                        className="secondary"
                        disabled={busy}
                        onClick={() => {
                          if (
                            confirm(
                              `Transfer company ownership to @${m.username}? You will become an admin.`,
                            )
                          )
                            void act(
                              () =>
                                request(
                                  `/companies/${detail.id}/transfer/${m.user_id}`,
                                  { method: "POST" },
                                ),
                              "Ownership transferred.",
                            );
                        }}
                      >
                        Make owner
                      </button>
                    </>
                  )}
                  {manage &&
                    m.role !== "owner" &&
                    m.user_id !== userId &&
                    (detail.role === "owner" || m.role === "member") && (
                      <button
                        className="secondary danger"
                        disabled={busy}
                        onClick={() => {
                          if (
                            confirm(
                              `Remove @${m.username} from ${detail.name}?`,
                            )
                          )
                            void act(
                              () =>
                                request(
                                  `/companies/${detail.id}/members/${m.user_id}`,
                                  { method: "DELETE" },
                                ),
                              "Member removed.",
                            );
                        }}
                      >
                        Remove
                      </button>
                    )}
                </div>
              </div>
            ))}
          {tab === "invitations" && manage && (
            <>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void act(async () => {
                    await request(`/companies/${detail.id}/invitations`, {
                      method: "POST",
                      body: JSON.stringify({ username }),
                    });
                    setUsername("");
                  }, "Invitation sent to this user's account.");
                }}
              >
                <label>
                  Invite by username
                  <input
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    required
                    minLength={3}
                    maxLength={40}
                    pattern="[a-zA-Z0-9_]+"
                    placeholder="Exact registered username"
                  />
                </label>
                <p className="muted">
                  The user must already have an account. Invitations expire
                  after 7 days and grant the Member role when accepted.
                </p>
                <button className="primary" disabled={busy}>
                  Send invitation
                </button>
              </form>
              <h4>Pending invitations</h4>
              {!detail.invitations.length && <p>No pending invitations.</p>}
              {detail.invitations.map((i) => (
                <div className="company-member" key={i.user_id}>
                  <strong>@{i.username}</strong>
                  <button
                    className="secondary"
                    disabled={busy}
                    onClick={() =>
                      void act(
                        () =>
                          request(
                            `/companies/${detail.id}/invitations/${i.user_id}`,
                            { method: "DELETE" },
                          ),
                        "Invitation revoked.",
                      )
                    }
                  >
                    Revoke
                  </button>
                </div>
              ))}
            </>
          )}
        </section>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {success && (
        <p className="success" role="status">
          {success}
        </p>
      )}
    </section>
  );
}
