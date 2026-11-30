import { useEffect, useRef, useState } from "react";
import type { ChangeEvent, FormEvent, ReactNode, SVGProps } from "react";
import { createRoot } from "react-dom/client";
import { ApiError, request } from "./api";
import type { ApiProject } from "./api";
import { AuthGate } from "./auth";
import type { User } from "./auth";
import { ProjectWorkspace } from "./source-workspace";
import { LandingPage } from "./landing";
import {
  CompanyProvider,
  WorkspaceSwitcher,
  useCompanies,
} from "./company-workspaces";
import {
  WorkspaceView,
  defaultPreferences,
  pageLabels,
  workspacePages,
  projectCounts,
  date,
} from "./workspace-views";
import type {
  WorkspacePage,
  WorkspaceData,
  Preferences,
} from "./workspace-views";
import "./style.css";
import "./workspace.css";

type IconKind =
  | "shield"
  | "grid"
  | "plus"
  | "search"
  | "arrow"
  | "refresh"
  | "overview"
  | "findings"
  | "entry-points"
  | "dependencies"
  | "history"
  | "reports"
  | "settings";

function Icon({
  kind,
  ...props
}: SVGProps<SVGSVGElement> & { kind: IconKind }) {
  const paths = {
    shield: "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M8 12l3 3 5-6",
    grid: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    plus: "M12 5v14 M5 12h14",
    search: "M21 21l-5-5 M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0",
    arrow: "M7 17 17 7 M7 7h10v10",
    refresh: "M20 7v5h-5 M4 17v-5h5 M6 6a8 8 0 0 1 14 6 M18 18A8 8 0 0 1 4 12",
    overview: "M3 13h7v8H3z M14 3h7v18h-7z M3 3h7v6H3z",
    findings: "M12 3 2 21h20L12 3Z M12 9v5 M12 17v.1",
    "entry-points": "M3 5h6v6H3z M15 13h6v6h-6z M9 8h8v5 M6 11v7h9",
    dependencies: "m12 2 9 5-9 5-9-5 9-5Z M3 7v10l9 5 9-5V7 M12 12v10",
    history: "M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v5l3 2",
    reports: "M5 3h10l4 4v14H5V3Z M14 3v5h5 M8 12h8 M8 16h6",
    settings: "M4 6h16 M4 12h16 M4 18h16 M8 3v6 M16 9v6 M10 15v6",
  };
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d={paths[kind]} />
    </svg>
  );
}

interface ModalProps {
  title: string;
  children: ReactNode;
  onClose: () => void;
  busy: boolean;
}

function Modal({ title, children, onClose, busy }: ModalProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    const previous = document.activeElement;
    element.showModal();
    return () => {
      element.close();
      if (previous instanceof HTMLElement) previous.focus();
    };
  }, []);
  return (
    <dialog
      ref={dialog}
      aria-labelledby="dialog-title"
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onClose();
      }}
    >
      <div className="modal-heading">
        <h2 id="dialog-title">{title}</h2>
        <button
          className="icon-button"
          aria-label="Close dialog"
          disabled={busy}
          onClick={onClose}
        >
          ×
        </button>
      </div>
      {children}
    </dialog>
  );
}

interface ProjectFormProps {
  project?: ApiProject;
  onClose: () => void;
  onSaved: (project: ApiProject) => void;
  onReconcile: () => void;
}

function ProjectForm({
  project,
  onClose,
  onSaved,
  onReconcile,
}: ProjectFormProps) {
  const { companies, active } = useCompanies();
  const [draft, setDraft] = useState<Omit<ApiProject, "id">>(
    project || {
      name: "",
      base_url: "",
      description: "",
      company_id: active?.id || null,
    },
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uncertain, setUncertain] = useState(false);
  function change(event: ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) {
    setDraft({ ...draft, [event.target.name]: event.target.value });
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const saved = await request<ApiProject>(
        project ? `/projects/${project.id}` : "/projects",
        {
          method: project ? "PUT" : "POST",
          body: JSON.stringify({
            name: draft.name.trim(),
            base_url: draft.base_url?.trim() || null,
            description: draft.description?.trim() || null,
            company_id: draft.company_id || null,
          }),
        },
      );
      onSaved(saved);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Unable to save the project. Refresh and try again.",
      );
      setUncertain(failure instanceof ApiError && failure.uncertain);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      title={project ? "Edit project" : "Create a project"}
      onClose={onClose}
      busy={busy}
    >
      <p className="muted">
        Create your project, then upload Python source or import from GitHub to
        analyze entry points.
      </p>
      <form onSubmit={submit}>
        <label>
          Project workspace
          <select
            value={draft.company_id || "personal"}
            disabled={busy || Boolean(project?.company_id)}
            onChange={(e) =>
              setDraft({
                ...draft,
                company_id:
                  e.target.value === "personal" ? null : Number(e.target.value),
              })
            }
          >
            <option value="personal">Personal — only you</option>
            {companies.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} — company members
              </option>
            ))}
          </select>
          <small>
            {draft.company_id
              ? "All current company members can access this project's source, findings and reviews. Company projects stay in their company workspace."
              : "Only you can access this project."}
          </small>
        </label>
        <label>
          Project name
          <input
            autoFocus
            name="name"
            value={draft.name}
            onChange={change}
            required
            maxLength={100}
            pattern=".*\S.*"
            placeholder="e.g. Payments API"
            disabled={busy}
          />
        </label>
        <label>
          Description <span className="optional">optional</span>
          <textarea
            name="description"
            value={draft.description || ""}
            onChange={change}
            maxLength={1000}
            rows={4}
            placeholder="What does this API do?"
            disabled={busy}
          />
        </label>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {uncertain && (
          <button type="button" className="secondary" onClick={onReconcile}>
            Close and refresh project list
          </button>
        )}
        <div className="modal-actions">
          <button
            type="button"
            className="secondary"
            disabled={busy}
            onClick={onClose}
          >
            Cancel
          </button>
          <button className="primary" disabled={busy || uncertain}>
            {busy ? "Saving…" : project ? "Save changes" : "Create project"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

interface DeleteProjectProps {
  project: ApiProject;
  onClose: () => void;
  onDeleted: (project: ApiProject) => void;
  onReconcile: () => void;
}

function DeleteProject({
  project,
  onClose,
  onDeleted,
  onReconcile,
}: DeleteProjectProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uncertain, setUncertain] = useState(false);
  async function remove() {
    setBusy(true);
    try {
      await request(`/projects/${project.id}`, { method: "DELETE" });
      onDeleted(project);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Unable to delete the project. Refresh and try again.",
      );
      setUncertain(failure instanceof ApiError && failure.uncertain);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Delete project?" onClose={onClose} busy={busy}>
      <p>
        Remove <strong>{project.name}</strong> from your workspace? This
        permanently deletes its saved project details.
      </p>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {uncertain && (
        <button className="secondary" onClick={onReconcile}>
          Close and refresh project list
        </button>
      )}
      <div className="modal-actions">
        <button className="secondary" onClick={onClose} disabled={busy}>
          Cancel
        </button>
        <button
          className="danger"
          onClick={remove}
          disabled={busy || uncertain}
        >
          {busy ? "Deleting…" : "Delete project"}
        </button>
      </div>
    </Modal>
  );
}

type ProjectModal =
  { type: "create" } | { type: "edit" | "delete"; project: ApiProject };

function App({ user, signOut }: { user: User; signOut: () => Promise<void> }) {
  const { active, select } = useCompanies();
  const [section, setSection] = useState<WorkspacePage>(() => {
    const key = window.location.hash.slice(1).split(/[/?]/)[0];
    return workspacePages.includes(key as WorkspacePage)
      ? (key as WorkspacePage)
      : "projects";
  });
  const [navigation, setNavigation] = useState(window.location.hash);
  const [navigationOpen, setNavigationOpen] = useState(false);
  const [workspace, setWorkspace] = useState<WorkspaceData>({
    projects: [],
    generated_at: "",
  });
  const [workspaceError, setWorkspaceError] = useState("");
  const [workspaceLoading, setWorkspaceLoading] = useState(true);
  const [preferences, setPreferences] =
    useState<Preferences>(defaultPreferences);
  const [preferencesReady, setPreferencesReady] = useState(false);
  const workspaceNumber = useRef(0);
  async function loadWorkspace() {
    const number = ++workspaceNumber.current;
    setWorkspaceLoading(true);
    setWorkspaceError("");
    try {
      const result = await request<WorkspaceData>("/workspace");
      if (number === workspaceNumber.current) setWorkspace(result);
    } catch (e) {
      if (number === workspaceNumber.current)
        setWorkspaceError(
          e instanceof Error ? e.message : "Unable to load workspace.",
        );
    } finally {
      if (number === workspaceNumber.current) setWorkspaceLoading(false);
    }
  }
  useEffect(() => {
    let live = true;
    const initialHash = window.location.hash;
    request<Preferences>("/workspace/preferences")
      .then((p) => {
        if (!live) return;
        setPreferences(p);
        if (
          !initialHash &&
          window.location.hash === initialHash &&
          p.default_page === "overview"
        )
          window.location.hash = "overview";
      })
      .catch((e) => {
        if (live)
          setWorkspaceError(
            e instanceof Error ? e.message : "Unable to load preferences.",
          );
      })
      .finally(() => {
        if (live) setPreferencesReady(true);
      });
    return () => {
      live = false;
    };
  }, []);
  useEffect(() => {
    function close(event: KeyboardEvent) {
      if (event.key === "Escape") setNavigationOpen(false);
    }
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, []);
  useEffect(() => {
    void loadWorkspace();
    return () => {
      workspaceNumber.current += 1;
    };
  }, [navigation]);
  const [selectedId, setSelectedId] = useState<number | null>(() => {
    const match = window.location.hash.match(/^#projects\/(\d+)(?:\?.*)?$/);
    return match ? Number(match[1]) : null;
  });
  useEffect(() => {
    function navigate() {
      const match = window.location.hash.match(/^#projects\/(\d+)(?:\?.*)?$/);
      setSelectedId(match ? Number(match[1]) : null);
      const key = window.location.hash.slice(1).split(/[/?]/)[0];
      setSection(
        workspacePages.includes(key as WorkspacePage)
          ? (key as WorkspacePage)
          : "projects",
      );
      setNavigation(window.location.hash);
      setNavigationOpen(false);
      window.scrollTo({ top: 0 });
    }
    window.addEventListener("hashchange", navigate);
    return () => window.removeEventListener("hashchange", navigate);
  }, []);
  const [projects, setProjects] = useState<ApiProject[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [modal, setModal] = useState<ProjectModal | null>(null);
  const [notice, setNotice] = useState("");
  const loadNumber = useRef(0);
  async function load() {
    void loadWorkspace();
    const current = ++loadNumber.current;
    setLoading(true);
    setError(null);
    try {
      const result = await request<ApiProject[]>("/projects");
      if (current === loadNumber.current) setProjects(result);
    } catch (failure) {
      if (current === loadNumber.current)
        setError(
          failure instanceof Error
            ? failure.message
            : "Unable to load projects. Choose Refresh to try again.",
        );
    } finally {
      if (current === loadNumber.current) setLoading(false);
    }
  }
  useEffect(() => {
    load();
    return () => {
      loadNumber.current += 1;
    };
  }, []);
  function saved(project: ApiProject) {
    if ((project.company_id || null) !== (active?.id || null)) {
      select(project.company_id || null);
      window.location.hash = "projects";
      return;
    }
    setProjects((existing) =>
      [...existing.filter((item) => item.id !== project.id), project].sort(
        (a, b) => a.id - b.id,
      ),
    );
    setNotice(
      modal?.type === "edit" ? "Project updated." : "Project registered.",
    );
    setQuery("");
    setModal(null);
    load();
  }
  function deleted(project: ApiProject) {
    setProjects((existing) =>
      existing.filter((item) => item.id !== project.id),
    );
    setNotice("Project deleted.");
    setModal(null);
    load();
  }
  function reconcile() {
    setModal(null);
    load();
  }
  const filtered = projects.filter((project) =>
    `${project.name} ${project.description || ""}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  const selectedProject = projects.find((project) => project.id === selectedId);
  return (
    <div className="shell">
      <aside
        className={`sidebar${navigationOpen ? " sidebar-open" : ""}`}
        id="workspace-navigation"
      >
        <a className="brand" href="/" aria-label="API Guardian home">
          <span className="brand-icon">
            <Icon kind="shield" />
          </span>
          <span>
            API Guardian<small>YOUR API WORKSPACE</small>
          </span>
        </a>
        <WorkspaceSwitcher />
        <nav className="workspace-navigation" aria-label="Workspace navigation">
          {(
            [
              ["WORKSPACE", ["overview", "projects"]],
              [
                "SECURITY",
                [
                  "findings",
                  "entry-points",
                  "dependencies",
                  "history",
                  "reports",
                ],
              ],
              ["ACCOUNT", ["settings"]],
            ] as [string, WorkspacePage[]][]
          ).map(([group, pages]) => (
            <div key={group}>
              <div className="workspace-label">{group}</div>
              {pages.map((page) => (
                <a
                  key={page}
                  className={`workspace-nav-link${section === page ? " nav-active" : ""}`}
                  href={`#${page}`}
                  aria-label={pageLabels[page]}
                  aria-current={section === page ? "page" : undefined}
                  onClick={() => setNavigationOpen(false)}
                >
                  <Icon kind={page === "projects" ? "grid" : page} />
                  <span className="nav-text">{pageLabels[page]}</span>
                  {page === "projects" && (
                    <span className="nav-count">{projects.length}</span>
                  )}
                </a>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-note">
          <Icon kind="shield" />
          <strong>A clearer view of your APIs</strong>
          <p>
            Upload source code. Discover entry points and inspect authentication
            evidence.
          </p>
        </div>
        <div className="sidebar-footer">
          <span className="avatar">AG</span>
          <div>
            {preferences.display_name || user.username}
            <small>
              {active
                ? `${active.name} · ${active.role}`
                : "Your personal workspace"}
            </small>
          </div>
        </div>
      </aside>
      <div className="main-area">
        <header className="topbar">
          <span>
            <button
              className="mobile-nav-toggle secondary"
              aria-label="Toggle workspace navigation"
              aria-expanded={navigationOpen}
              aria-controls="workspace-navigation"
              onClick={() => setNavigationOpen(!navigationOpen)}
            >
              ☰
            </button>
            Workspace <span className="slash">/</span>{" "}
            <strong>{pageLabels[section]}</strong>
          </span>
          <div className="account-controls">
            <span className="topbar-label">{user.username}</span>
            <button className="secondary" onClick={signOut}>
              Sign out
            </button>
          </div>
        </header>
        <main>
          {selectedId !== null ? (
            selectedProject ? (
              <ProjectWorkspace
                key={`${selectedProject.id}:${navigation}`}
                project={selectedProject}
                initialEntryId={
                  new URLSearchParams(navigation.split("?")[1]).get("entry") ||
                  ""
                }
              />
            ) : (
              <div className="state">
                <h2>{loading ? "Loading project…" : "Project unavailable"}</h2>
                <a className="back-link" href="#">
                  Back to your projects
                </a>
              </div>
            )
          ) : section !== "projects" ? (
            <>
              {workspaceError && (
                <div className="error" role="alert">
                  {workspaceError}
                  <button
                    className="secondary"
                    onClick={() => void loadWorkspace()}
                  >
                    Retry workspace
                  </button>
                </div>
              )}
              {(workspaceLoading && !workspace.generated_at) ||
              !preferencesReady ? (
                <div className="state" role="status">
                  Loading workspace…
                </div>
              ) : (
                <WorkspaceView
                  key={navigation}
                  page={section}
                  data={workspace}
                  preferences={preferences}
                  username={user.username}
                  userId={user.id}
                  onReload={loadWorkspace}
                  onPreferences={setPreferences}
                />
              )}
            </>
          ) : (
            <>
              <div className="page-heading">
                <div>
                  <p className="eyebrow">YOUR WORKSPACE, ORGANIZED</p>
                  <h1>
                    API projects<span>.</span>
                  </h1>
                  <p className="subtitle">
                    Your source, entry points and security reviews in one place.
                  </p>
                </div>
                <button
                  className="primary"
                  onClick={() => {
                    setNotice("");
                    setModal({ type: "create" });
                  }}
                >
                  <Icon kind="plus" />
                  New project
                </button>
              </div>
              <section className="stats" aria-label="Project overview">
                <div>
                  <span>Total projects</span>
                  <strong>{projects.length.toString().padStart(2, "0")}</strong>
                  <small>Registered in your workspace</small>
                </div>
                <div>
                  <span>Entry points discovered</span>
                  <strong>
                    {workspaceLoading && !workspace.generated_at
                      ? "…"
                      : workspaceError
                        ? "—"
                        : workspace.projects.reduce(
                            (n, p) => n + projectCounts(p).endpoints,
                            0,
                          )}
                  </strong>
                  <small>
                    <a href="#entry-points">
                      Explore the workspace inventory →
                    </a>
                  </small>
                </div>
                <div className="inventory-note">
                  <span className="mini-icon">
                    <Icon kind="shield" />
                  </span>
                  <h2>Review priorities</h2>
                  <p>
                    {workspaceError
                      ? "Workspace summaries are unavailable. Refresh to retry."
                      : `${workspace.projects.reduce((n, p) => n + projectCounts(p).pending, 0)} source signals awaiting review.`}{" "}
                    <a href="#findings">Open findings →</a>
                  </p>
                </div>
              </section>
              <section
                className="project-section"
                aria-labelledby="projects-title"
                aria-busy={loading}
              >
                <div className="section-heading">
                  <h2 id="projects-title">
                    All projects <span>{projects.length}</span>
                  </h2>
                  <div className="tools">
                    <label className="search">
                      <Icon kind="search" />
                      <input
                        aria-label="Search projects"
                        type="search"
                        placeholder="Search projects…"
                        value={query}
                        onChange={(event) => setQuery(event.target.value)}
                      />
                    </label>
                    <button
                      className="secondary refresh"
                      onClick={load}
                      disabled={loading}
                    >
                      <Icon kind="refresh" />
                      Refresh
                    </button>
                  </div>
                </div>
                {notice && (
                  <p className="success" role="status">
                    {notice}
                  </p>
                )}
                {loading && (
                  <div className="state" role="status">
                    <span className="spinner" />
                    Loading projects…
                  </div>
                )}
                {error && (
                  <div className="error" role="alert">
                    {error}
                    <p>Previously loaded details may be out of date.</p>
                  </div>
                )}
                {!loading && !error && projects.length === 0 && (
                  <div className="state empty">
                    <span className="empty-icon">
                      <Icon kind="grid" width="30" height="30" />
                    </span>
                    <h3>Make room for your first API</h3>
                    <p>
                      Register a project to start building your API inventory.
                    </p>
                    <button
                      className="primary"
                      onClick={() => setModal({ type: "create" })}
                    >
                      <Icon kind="plus" />
                      Register your first project
                    </button>
                  </div>
                )}
                {!loading &&
                  !error &&
                  projects.length > 0 &&
                  filtered.length === 0 && (
                    <div className="state">
                      <h3>No matching projects</h3>
                      <p>Try another name or description.</p>
                      <button
                        className="secondary"
                        onClick={() => setQuery("")}
                      >
                        Clear search
                      </button>
                    </div>
                  )}
                {!loading && (
                  <div className="project-grid">
                    {filtered.map((project) => {
                      const item = workspace.projects.find(
                        (p) => p.project.id === project.id,
                      );
                      return (
                        <article
                          className="project-card"
                          key={project.id}
                          aria-label={project.name}
                        >
                          <div className="card-top">
                            <span className="project-icon">
                              {project.name.slice(0, 2).toUpperCase()}
                            </span>
                            <span className="project-id">
                              PROJECT {String(project.id).padStart(3, "0")}
                            </span>
                          </div>
                          <h3>
                            <a
                              className="project-title-link"
                              href={`#projects/${project.id}`}
                            >
                              {project.name}
                            </a>
                          </h3>
                          <p className="base-url">
                            {item?.analysis?.frameworks?.join(" · ") ||
                              "Python"}{" "}
                            ·{" "}
                            {item?.analysis?.github
                              ? "GitHub"
                              : item?.analysis
                                ? "ZIP upload"
                                : "Source analysis"}
                          </p>
                          <p className="description">
                            {project.description ||
                              (item?.analysis
                                ? `Last analyzed ${date(item.analysis.analyzed_at)}`
                                : "Import source to discover routes and review your code.")}
                          </p>
                          <div className="project-analysis-summary">
                            {item?.analysis ? (
                              <>
                                <span>
                                  <strong>
                                    {projectCounts(item).endpoints}
                                  </strong>{" "}
                                  entry points
                                </span>
                                <span>
                                  <strong>{projectCounts(item).pending}</strong>{" "}
                                  awaiting review
                                </span>
                                <div className="project-severities">
                                  {["high", "medium", "low"].map((severity) => (
                                    <span
                                      key={severity}
                                      className={`ws-badge ${severity}`}
                                    >
                                      {
                                        item.findings.filter(
                                          (f) => f.severity === severity,
                                        ).length
                                      }{" "}
                                      {severity}
                                    </span>
                                  ))}
                                </div>
                              </>
                            ) : (
                              <span className="muted">
                                {workspaceError
                                  ? "Summary unavailable"
                                  : workspaceLoading
                                    ? "Loading analysis summary…"
                                    : "Not analyzed yet"}
                              </span>
                            )}
                          </div>
                          <div className="card-footer">
                            <a
                              className="workspace-link"
                              href={`#projects/${project.id}`}
                            >
                              Open analysis →
                            </a>
                            <button
                              className="text-button"
                              disabled={Boolean(
                                active && active.role === "member",
                              )}
                              title={
                                active?.role === "member"
                                  ? "Only company owners and admins can edit projects"
                                  : undefined
                              }
                              onClick={() =>
                                setModal({ type: "edit", project })
                              }
                            >
                              Edit project{" "}
                              <Icon kind="arrow" width="16" height="16" />
                            </button>
                            <button
                              className="delete-button"
                              disabled={Boolean(
                                active && active.role === "member",
                              )}
                              title={
                                active?.role === "member"
                                  ? "Only company owners and admins can delete projects"
                                  : undefined
                              }
                              onClick={() =>
                                setModal({ type: "delete", project })
                              }
                            >
                              Delete
                            </button>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>
              <footer className="main-footer">
                <Icon kind="shield" width="14" height="14" /> API Guardian{" "}
                <span>Built for a more organized API workflow.</span>
              </footer>
            </>
          )}
        </main>
      </div>
      {modal?.type === "create" && (
        <ProjectForm
          onClose={() => setModal(null)}
          onSaved={saved}
          onReconcile={reconcile}
        />
      )}
      {modal?.type === "edit" && (
        <ProjectForm
          project={modal.project}
          onClose={() => setModal(null)}
          onSaved={saved}
          onReconcile={reconcile}
        />
      )}
      {modal?.type === "delete" && (
        <DeleteProject
          project={modal.project}
          onClose={() => setModal(null)}
          onDeleted={deleted}
          onReconcile={reconcile}
        />
      )}
    </div>
  );
}

const root = document.getElementById("root");
if (!root) throw new Error("The app root element is missing.");

function workspaceRoute() {
  // Also handle an old project hash opened while the homepage is already loaded.
  if (
    window.location.pathname === "/" &&
    /^#projects\/\d+(?:\?.*)?$/.test(window.location.hash)
  ) {
    window.history.replaceState(
      window.history.state,
      "",
      `/app${window.location.hash}`,
    );
  }
  return /^\/app\/?$/.test(window.location.pathname);
}

function ProductEntry() {
  const [workspaceRequested, setWorkspaceRequested] = useState(workspaceRoute);
  useEffect(() => {
    const navigate = () => setWorkspaceRequested(workspaceRoute());
    window.addEventListener("hashchange", navigate);
    window.addEventListener("popstate", navigate);
    return () => {
      window.removeEventListener("hashchange", navigate);
      window.removeEventListener("popstate", navigate);
    };
  }, []);
  useEffect(() => {
    document.title = workspaceRequested
      ? "API Guardian · Projects"
      : "API Guardian · Understand your API security";
  }, [workspaceRequested]);
  return workspaceRequested ? (
    <AuthGate>
      {(user, signOut) => (
        <CompanyProvider key={user.id} userId={user.id}>
          <CompanyApp user={user} signOut={signOut} />
        </CompanyProvider>
      )}
    </AuthGate>
  ) : (
    <LandingPage />
  );
}

function CompanyApp({
  user,
  signOut,
}: {
  user: User;
  signOut: () => Promise<void>;
}) {
  const { active } = useCompanies();
  return (
    <App
      key={`${user.id}:${active?.id || "personal"}`}
      user={user}
      signOut={signOut}
    />
  );
}

createRoot(root).render(<ProductEntry />);
