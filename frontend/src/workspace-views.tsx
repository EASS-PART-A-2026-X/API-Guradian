import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { request } from "./api";
import type { ApiProject } from "./api";
import type { Analysis } from "./source-workspace";
import type { CodeFinding } from "./code-findings";
import { CodeFindingCards } from "./code-findings";
import { SourceViewer } from "./source-investigation";
import { DependencyPanel } from "./dependency-panel";
import { AIReviewPanel } from "./ai-review";
import { CompanySettings, useCompanies } from "./company-workspaces";
import { FindingDiscussion } from "./finding-discussion";

export const workspacePages = [
  "overview",
  "projects",
  "findings",
  "entry-points",
  "dependencies",
  "history",
  "reports",
  "settings",
] as const;
export type WorkspacePage = (typeof workspacePages)[number];
export const pageLabels: Record<WorkspacePage, string> = {
  overview: "Overview",
  projects: "Projects",
  findings: "Findings",
  "entry-points": "Entry points",
  dependencies: "Dependencies",
  history: "Scan history",
  reports: "Reports",
  settings: "Settings",
};
export interface Preferences {
  display_name: string;
  default_page: "overview" | "projects";
  finding_severity: string;
}
export const defaultPreferences: Preferences = {
  display_name: "",
  default_page: "projects",
  finding_severity: "all",
};
export interface WorkspaceFinding extends Omit<CodeFinding, "level"> {
  level: number;
  endpoint_ids: string[];
  review: { status: string; note: string; updated_at: string | null };
}
export interface WorkspaceProject {
  project: ApiProject;
  analysis: Analysis | null;
  findings: WorkspaceFinding[];
}
export interface WorkspaceData {
  projects: WorkspaceProject[];
  generated_at: string;
}
interface History {
  id: number;
  project_id: number;
  project_name: string;
  kind: string;
  created_at: string;
  snapshot: {
    sha256: string;
    analyzed_at: string;
    filename: string;
    frameworks: string[];
    github?: { commit: string; repository: string } | null;
    endpoints: string[];
    findings: {
      key: string;
      title: string;
      severity: string;
      files: string[];
    }[];
  };
  changes: {
    entry_points_added: string[];
    entry_points_removed: string[];
    findings_added: number;
    findings_no_longer_detected: number;
  } | null;
}
interface Report {
  id: number;
  title: string;
  created_at: string;
}
interface ReportDetail extends Report {
  data: WorkspaceData;
}

export function date(value?: string | null) {
  return value ? new Date(value).toLocaleString() : "Not analyzed yet";
}
function failure(error: unknown) {
  return error instanceof Error
    ? error.message
    : "Unable to load workspace data.";
}
export function entryLink(project: number, entry?: string) {
  return `#projects/${project}${entry ? `?entry=${encodeURIComponent(entry)}` : ""}`;
}
const pending = (f: WorkspaceFinding) =>
  ["open", "reviewing"].includes(f.review.status);
export function projectCounts(item: WorkspaceProject) {
  return {
    endpoints: item.analysis?.endpoints.length || 0,
    findings: item.findings.length,
    pending: item.findings.filter(pending).length,
  };
}
function Empty({ children }: { children: React.ReactNode }) {
  return <div className="ws-empty">{children}</div>;
}
function ProjectFilter({
  data,
  value,
  onChange,
}: {
  data: WorkspaceData;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <label>
      Project
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="all">All projects</option>
        {data.projects.map((p) => (
          <option key={p.project.id} value={p.project.id}>
            {p.project.name}
          </option>
        ))}
      </select>
    </label>
  );
}

export function WorkspaceView({
  page,
  data,
  preferences,
  username,
  userId,
  onReload,
  onPreferences,
}: {
  page: Exclude<WorkspacePage, "projects">;
  data: WorkspaceData;
  preferences: Preferences;
  username: string;
  userId: number;
  onReload: () => Promise<void>;
  onPreferences: (p: Preferences) => void;
}) {
  const { active } = useCompanies();
  const findingParams = new URLSearchParams(window.location.hash.split("?")[1]);
  if (
    page === "overview" &&
    active &&
    findingParams.get("manage") === "company"
  ) {
    return (
      <section className="workspace-view" aria-label="Manage company">
        <a className="ws-back-link" href="#overview">
          ← Back to overview
        </a>
        <div className="page-heading">
          <div>
            <p className="eyebrow">COMPANY WORKSPACE</p>
            <h1>
              {active.name}
              <span>.</span>
            </h1>
            <p className="subtitle">
              Members, roles and invitations for your company.
            </p>
          </div>
        </div>
        <CompanySettings userId={userId} managementOnly />
      </section>
    );
  }
  if (page === "findings" && findingParams.has("finding")) {
    const project = data.projects.find(
      (p) => String(p.project.id) === findingParams.get("project"),
    );
    const finding = project?.findings.find(
      (f) => f.id === findingParams.get("finding"),
    );
    findingParams.delete("finding");
    if (findingParams.has("listProject")) {
      findingParams.set("project", findingParams.get("listProject")!);
      findingParams.delete("listProject");
    }
    const back = `#findings${findingParams.size ? `?${findingParams}` : ""}`;
    return (
      <section className="workspace-view" aria-label="Finding details">
        <a className="ws-back-link" href={back}>
          ← Back to findings
        </a>
        <div className="page-heading">
          <div>
            <p className="eyebrow">API GUARDIAN · FINDING REVIEW</p>
            <h1>
              Finding details<span>.</span>
            </h1>
            <p className="subtitle">
              {project?.project.name || "Workspace finding"}
            </p>
          </div>
        </div>
        {project && finding ? (
          <FindingDetail
            key={`${project.project.id}:${finding.id}:${project.analysis?.sha256}`}
            item={project}
            finding={finding}
            onReload={onReload}
          />
        ) : (
          <Empty>
            This finding is no longer available. Return to findings to view the
            current analysis.
          </Empty>
        )}
      </section>
    );
  }
  const description = {
    overview:
      "Your projects, review priorities and recent analyses in one place.",
    findings:
      "Triage static signals and inspect the source behind each finding.",
    "entry-points":
      "Explore routes and authentication evidence across your projects.",
    dependencies:
      "Review declared packages, published advisories and fixed versions.",
    history: "Compare saved source analyses and track changes between imports.",
    reports: "Save a point-in-time review and download it for sharing.",
    settings: "Personalize your profile and workspace defaults.",
  };
  return (
    <section className="workspace-view" aria-label={pageLabels[page]}>
      <div className="page-heading">
        <div>
          <p className="eyebrow">API GUARDIAN · WORKSPACE</p>
          <h1>
            {pageLabels[page]}
            <span>.</span>
          </h1>
          <p className="subtitle">{description[page]}</p>
        </div>
        <div className="company-actions">
          {page === "overview" && active && (
            <a className="primary" href="#overview?manage=company">
              {active.role === "member"
                ? "View company members"
                : "Manage company"}
            </a>
          )}
          <button className="secondary" onClick={() => void onReload()}>
            Refresh workspace
          </button>
        </div>
      </div>
      {page === "overview" && <Overview data={data} />}
      {page === "findings" && (
        <Findings
          data={data}
          initialSeverity={preferences.finding_severity}
          onReload={onReload}
        />
      )}
      {page === "entry-points" && <Entries data={data} />}
      {page === "dependencies" && (
        <Dependencies data={data} onReload={onReload} />
      )}
      {page === "history" && <ScanHistory data={data} />}
      {page === "reports" && <Reports data={data} />}
      {page === "settings" && (
        <>
          <Settings
            preferences={preferences}
            username={username}
            onSaved={onPreferences}
          />
          <CompanySettings userId={userId} />
        </>
      )}
    </section>
  );
}

function Overview({ data }: { data: WorkspaceData }) {
  const [recent, setRecent] = useState<History[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let live = true;
    setLoading(true);
    setError("");
    request<History[]>("/workspace/history")
      .then((r) => {
        if (live) setRecent(r.slice(0, 5));
      })
      .catch((e) => {
        if (live) setError(failure(e));
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [data]);
  const all = data.projects.flatMap((p) => p.findings.map((f) => ({ p, f })));
  const priority = all
    .filter(({ f }) => pending(f))
    .sort(
      (a, b) =>
        ["high", "medium", "low"].indexOf(a.f.severity) -
        ["high", "medium", "low"].indexOf(b.f.severity),
    )
    .slice(0, 5);
  return (
    <>
      <div className="ws-metrics">
        {[
          [
            "Projects analyzed",
            data.projects.filter((p) => p.analysis).length,
            "#projects",
            "Source reports available",
          ],
          [
            "Entry points",
            data.projects.reduce((n, p) => n + projectCounts(p).endpoints, 0),
            "#entry-points",
            "Discovered in current source",
          ],
          [
            "Awaiting review",
            all.filter(({ f }) => pending(f)).length,
            "#findings",
            "Open and in-review signals",
          ],
          [
            "Without analysis",
            data.projects.filter((p) => !p.analysis).length,
            "#projects",
            "Ready for ZIP or GitHub import",
          ],
        ].map(([label, count, href, caption]) => (
          <a href={String(href)} key={String(label)}>
            <span>{label}</span>
            <strong>{count}</strong>
            <small>{caption} →</small>
          </a>
        ))}
      </div>
      <div className="ws-columns">
        <section className="ws-panel">
          <div className="ws-panel-heading">
            <h2>Needs your review</h2>
            <a href="#findings">All findings →</a>
          </div>
          {priority.length ? (
            <ul className="ws-activity">
              {priority.map(({ p, f }) => (
                <li key={`${p.project.id}-${f.id}`}>
                  <span className={`ws-badge ${f.severity}`}>{f.severity}</span>
                  <div>
                    <a
                      href={`#findings?project=${p.project.id}&finding=${encodeURIComponent(f.id)}`}
                    >
                      {f.title}
                    </a>
                    <small>
                      {p.project.name} · {f.evidence[0]?.file}:
                      {f.evidence[0]?.line}
                    </small>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>
              No findings awaiting review.{" "}
              {data.projects.some((p) => p.analysis)
                ? "Reviewed signals remain available under Findings."
                : "Open a project and import source to begin."}
            </Empty>
          )}
        </section>
        <section className="ws-panel">
          <h2>Recent activity</h2>
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          {recent.length ? (
            <ul className="ws-activity">
              {recent.map((r) => (
                <li key={r.id}>
                  <span className="ws-activity-dot" />
                  <div>
                    <a href="#history">{r.project_name}</a>
                    <small>
                      {r.kind === "dependencies"
                        ? "Dependency lookup"
                        : r.kind === "baseline"
                          ? "Existing analysis baseline"
                          : "Source analyzed"}{" "}
                      · {date(r.created_at)}
                    </small>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>
              {loading
                ? "Loading analysis activity…"
                : error
                  ? "Activity could not be loaded. Refresh to retry."
                  : "No analysis activity yet."}
            </Empty>
          )}
        </section>
      </div>
      {data.projects.some((p) => !p.analysis) && (
        <section className="ws-panel">
          <h2>Ready for a first analysis</h2>
          <div className="ws-quick-projects">
            {data.projects
              .filter((p) => !p.analysis)
              .map((p) => (
                <a href={entryLink(p.project.id)} key={p.project.id}>
                  <strong>{p.project.name}</strong>
                  <span>Upload ZIP or import GitHub →</span>
                </a>
              ))}
          </div>
        </section>
      )}
      <p className="ws-footnote">
        Static findings are review signals. Recognized authentication and an
        empty findings list do not establish runtime security.
      </p>
    </>
  );
}

function Findings({
  data,
  initialSeverity,
  onReload,
}: {
  data: WorkspaceData;
  initialSeverity: string;
  onReload: () => Promise<void>;
}) {
  const params = new URLSearchParams(window.location.hash.split("?")[1]);
  const [project, setProject] = useState(params.get("project") || "all");
  const [query, setQuery] = useState(params.get("q") || "");
  const [severity, setSeverity] = useState(
    params.get("severity") || initialSeverity,
  );
  const [level, setLevel] = useState(params.get("level") || "all");
  const [status, setStatus] = useState(params.get("status") || "all");
  function findingLink(projectId: number, findingId: string) {
    const target = new URLSearchParams({
      project: String(projectId),
      finding: findingId,
      q: query,
      severity,
      level,
      status,
      listProject: project,
    });
    return `#findings?${target}`;
  }
  const rows = data.projects
    .flatMap((p) => p.findings.map((f) => ({ p, f })))
    .filter(
      ({ p, f }) =>
        (project === "all" || String(p.project.id) === project) &&
        (severity === "all" || f.severity === severity) &&
        (level === "all" || String(f.level) === level) &&
        (status === "all" || f.review.status === status) &&
        `${f.title} ${f.rule} ${f.evidence.map((e) => e.file).join(" ")} ${p.project.name}`
          .toLowerCase()
          .includes(query.toLowerCase()),
    );
  return (
    <>
      <div className="ws-filters">
        <label>
          Search findings
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Title, rule or file path…"
          />
        </label>
        <ProjectFilter data={data} value={project} onChange={setProject} />
        <label>
          Severity
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="all">All severities</option>
            {["high", "medium", "low"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label>
          Category
          <select value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="all">All categories</option>
            <option value="1">Authentication signals</option>
            <option value="2">Authentication code</option>
            <option value="3">Access control</option>
            <option value="4">Unsafe code</option>
          </select>
        </label>
        <label>
          Review status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="all">All statuses</option>
            {["open", "reviewing", "reviewed", "dismissed"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
      </div>
      <p className="ws-result-count">
        {rows.length} matching findings · Review status records your triage, not
        a verified fix.
      </p>
      <div className="ws-table-wrap">
        <table className="ws-table">
          <thead>
            <tr>
              <th>Finding</th>
              <th>Project / location</th>
              <th>Severity</th>
              <th>Review</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ p, f }) => (
              <tr key={`${p.project.id}:${f.id}`}>
                <td>
                  <a
                    className="ws-link-button"
                    href={findingLink(p.project.id, f.id)}
                  >
                    {f.title}
                  </a>
                  <small>
                    Level {f.level} · {f.rule}
                  </small>
                </td>
                <td>
                  {p.project.name}
                  <small>
                    {f.evidence[0]?.file}:{f.evidence[0]?.line}
                  </small>
                </td>
                <td>
                  <span className={`ws-badge ${f.severity}`}>{f.severity}</span>
                </td>
                <td>{f.review.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && (
          <Empty>
            No findings match these filters. Import source or adjust your
            filters.
          </Empty>
        )}
      </div>
    </>
  );
}

function FindingDetail({
  item,
  finding,
  onReload,
}: {
  item: WorkspaceProject;
  finding: WorkspaceFinding;
  onReload: () => Promise<void>;
}) {
  const [status, setStatus] = useState(finding.review.status);
  const [note, setNote] = useState(finding.review.note);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [focus, setFocus] = useState(finding.evidence[0]);
  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await request(
        `/workspace/projects/${item.project.id}/findings/${encodeURIComponent(finding.id)}`,
        {
          method: "PUT",
          body: JSON.stringify({
            source_sha256: item.analysis!.sha256,
            status,
            note,
          }),
        },
      );
      setMessage("Review saved for this source version.");
      await onReload();
    } catch (e) {
      setError(failure(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="ws-panel ws-finding-detail" aria-label="Finding review">
      <div className="ws-panel-heading">
        <h2>{finding.title}</h2>
        <a href={entryLink(item.project.id, finding.endpoint_ids[0])}>
          Open project analysis →
        </a>
      </div>
      <p>{finding.summary}</p>
      <p className="muted">{finding.impact}</p>
      {item.analysis && (
        <AIReviewPanel
          projectId={item.project.id}
          sha256={item.analysis.sha256}
          findingId={finding.id}
          onNavigate={setFocus}
        />
      )}
      {finding.level > 1 && (
        <CodeFindingCards
          findings={[finding as CodeFinding]}
          onNavigate={(e) => setFocus(e)}
        />
      )}
      <div className="ws-evidence-links">
        {finding.evidence.map((e, i) => (
          <button key={i} className="secondary" onClick={() => setFocus(e)}>
            View {e.file}:{e.line}
          </button>
        ))}
      </div>
      {focus && item.analysis && (
        <SourceViewer
          projectId={item.project.id}
          sha256={item.analysis.sha256}
          available={Boolean(item.analysis.source_available)}
          focus={focus}
          evidence={finding.evidence}
        />
      )}
      {finding.level === 1 && (
        <p className="ws-footnote">{finding.limitations.join(" ")}</p>
      )}
      <form className="ws-review-form" onSubmit={save}>
        <label>
          Review status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            {["open", "reviewing", "reviewed", "dismissed"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label>
          Review note
          <textarea
            maxLength={2000}
            rows={3}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Record context or why this signal is intentional…"
          />
        </label>
        <button className="primary" disabled={busy}>
          {busy ? "Saving…" : "Save review"}
        </button>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {message && (
          <p className="success" role="status">
            {message}
          </p>
        )}
      </form>
      {item.analysis && (
        <FindingDiscussion
          projectId={item.project.id}
          findingId={finding.id}
          sha256={item.analysis.sha256}
          refreshedAt={finding.review.updated_at}
        />
      )}
    </section>
  );
}

function Entries({ data }: { data: WorkspaceData }) {
  const [query, setQuery] = useState("");
  const [project, setProject] = useState("all");
  const [method, setMethod] = useState("all");
  const [auth, setAuth] = useState("all");
  const rows = data.projects
    .flatMap((p) => (p.analysis?.endpoints || []).map((e) => ({ p, e })))
    .filter(
      ({ p, e }) =>
        (project === "all" || String(p.project.id) === project) &&
        (method === "all" || e.method === method) &&
        (auth === "all" || e.status === auth) &&
        `${e.path} ${e.file} ${e.function} ${p.project.name}`
          .toLowerCase()
          .includes(query.toLowerCase()),
    );
  return (
    <>
      <div className="ws-filters">
        <label>
          Search entry points
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Route, function or file…"
            type="search"
          />
        </label>
        <ProjectFilter data={data} value={project} onChange={setProject} />
        <label>
          HTTP method
          <select value={method} onChange={(e) => setMethod(e.target.value)}>
            <option value="all">All methods</option>
            {[
              ...new Set(
                data.projects.flatMap(
                  (p) => p.analysis?.endpoints.map((e) => e.method) || [],
                ),
              ),
            ]
              .sort()
              .map((m) => (
                <option key={m}>{m}</option>
              ))}
          </select>
        </label>
        <label>
          Authentication evidence
          <select value={auth} onChange={(e) => setAuth(e.target.value)}>
            <option value="all">All evidence</option>
            <option value="auth_signals">Signals found</option>
            <option value="no_auth_detected">No signal detected</option>
            <option value="manual_review">Manual review</option>
          </select>
        </label>
      </div>
      <p className="ws-result-count">{rows.length} matching entry points</p>
      <div className="ws-table-wrap">
        <table className="ws-table">
          <thead>
            <tr>
              <th>Entry point</th>
              <th>Project</th>
              <th>Source location</th>
              <th>Authentication</th>
              <th>Code findings</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ p, e }) => (
              <tr key={`${p.project.id}:${e.id}`}>
                <td>
                  <span className="ws-method">{e.method}</span>
                  <a href={entryLink(p.project.id, e.id)}>{e.path}</a>
                  <small>
                    {e.framework} · {e.function}
                  </small>
                </td>
                <td>{p.project.name}</td>
                <td>
                  <code>
                    {e.file}:{e.line}
                  </code>
                </td>
                <td>
                  {e.status === "auth_signals"
                    ? "Signals found"
                    : e.status === "no_auth_detected"
                      ? "No signal detected"
                      : "Manual review"}
                </td>
                <td>{e.finding_ids?.length || 0}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && (
          <Empty>
            No entry points match. Import a supported Python project or adjust
            your filters.
          </Empty>
        )}
      </div>
      <p className="ws-footnote">
        Authentication signals describe recognized source patterns. They do not
        certify that an endpoint is secure.
      </p>
    </>
  );
}

function Dependencies({
  data,
  onReload,
}: {
  data: WorkspaceData;
  onReload: () => Promise<void>;
}) {
  const [project, setProject] = useState("all");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [manage, setManage] = useState("");
  const rows = data.projects
    .flatMap((p) =>
      (p.analysis?.dependencies?.packages || []).map((pkg) => ({
        p,
        pkg,
        advisories: (p.analysis?.dependency_scan?.advisories || []).filter(
          (a) => a.package_id === pkg.id,
        ),
      })),
    )
    .filter(
      ({ p, pkg, advisories }) =>
        (project === "all" || String(p.project.id) === project) &&
        `${pkg.name} ${p.project.name}`
          .toLowerCase()
          .includes(query.toLowerCase()) &&
        (filter === "all" ||
          (filter === "advisories"
            ? advisories.length > 0
            : filter === "unresolved"
              ? !pkg.version
              : !p.analysis?.dependency_scan)),
    );
  const active = data.projects.find((p) => String(p.project.id) === manage);
  return (
    <>
      <div className="ws-filters">
        <label>
          Search packages
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Package or project…"
          />
        </label>
        <ProjectFilter data={data} value={project} onChange={setProject} />
        <label>
          Package state
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="all">All packages</option>
            <option value="advisories">With advisories</option>
            <option value="unresolved">Unresolved versions</option>
            <option value="unscanned">Not checked with OSV</option>
          </select>
        </label>
      </div>
      <p className="ws-result-count">
        {rows.length} package declarations across projects
      </p>
      <div className="ws-table-wrap">
        <table className="ws-table">
          <thead>
            <tr>
              <th>Package / version</th>
              <th>Project / manifest</th>
              <th>Advisories</th>
              <th>Published fixed versions</th>
              <th>Lookup</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ p, pkg, advisories }) => (
              <tr key={`${p.project.id}:${pkg.id}`}>
                <td>
                  <strong>{pkg.name}</strong>
                  <small>
                    {pkg.ecosystem} · {pkg.version || "Unresolved version"}
                  </small>
                </td>
                <td>
                  {p.project.name}
                  {pkg.locations.map((l) => (
                    <small key={`${l.file}:${l.line}`}>
                      {l.file}:{l.line}
                    </small>
                  ))}
                </td>
                <td>
                  {advisories.length
                    ? advisories.map((a) => (
                        <details key={a.id}>
                          <summary>
                            {a.id} · {a.severity}
                          </summary>
                          <p>{a.summary}</p>
                        </details>
                      ))
                    : p.analysis?.dependency_scan
                      ? "No advisories returned"
                      : "Not checked"}
                </td>
                <td>
                  {[
                    ...new Set(advisories.flatMap((a) => a.fixed_versions)),
                  ].join(", ") || "—"}
                </td>
                <td>
                  <button
                    className="ws-link-button"
                    onClick={() => setManage(String(p.project.id))}
                  >
                    Review lookup
                  </button>
                  <small>
                    {p.analysis?.dependency_scan
                      ? date(p.analysis.dependency_scan.checked_at)
                      : "Not checked"}
                  </small>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && (
          <Empty>
            No matching packages. Import supported dependency manifests with
            your project.
          </Empty>
        )}
      </div>
      <section className="ws-panel">
        <h2>Review or refresh a project’s dependencies</h2>
        <label>
          Project to inspect
          <select value={manage} onChange={(e) => setManage(e.target.value)}>
            <option value="">Choose an analyzed project</option>
            {data.projects
              .filter((p) => p.analysis)
              .map((p) => (
                <option key={p.project.id} value={p.project.id}>
                  {p.project.name}
                </option>
              ))}
          </select>
        </label>
        {active?.analysis && (
          <DependencyPanel
            key={`${active.project.id}:${active.analysis.sha256}`}
            projectId={active.project.id}
            sha256={active.analysis.sha256}
            inventory={active.analysis.dependencies || null}
            scan={active.analysis.dependency_scan || null}
            sourceAvailable={Boolean(active.analysis.source_available)}
            onReload={onReload}
          />
        )}
      </section>
      <p className="ws-footnote">
        Advisories concern declared versions; reachability and upgrade
        compatibility require review. Package lookups use the existing explicit
        OSV permission control.
      </p>
    </>
  );
}

function ScanHistory({ data }: { data: WorkspaceData }) {
  const [records, setRecords] = useState<History[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [project, setProject] = useState("all");
  useEffect(() => {
    let live = true;
    setLoading(true);
    request<History[]>("/workspace/history")
      .then((r) => {
        if (live) setRecords(r);
      })
      .catch((e) => {
        if (live) setError(failure(e));
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [data]);
  const visible = records.filter(
    (r) => project === "all" || String(r.project_id) === project,
  );
  return (
    <>
      <div className="ws-filters">
        <ProjectFilter data={data} value={project} onChange={setProject} />
      </div>
      <p className="ws-footnote">
        Existing analyses form a baseline. New imports and dependency lookups
        are recorded from now on. Comparisons match route identities and finding
        categories/files; they are approximate and do not prove fixes.
      </p>
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {loading && <p role="status">Loading history…</p>}
      {!loading && !visible.length && <Empty>No analyses recorded yet.</Empty>}
      <div className="ws-history">
        {visible.map((r) => (
          <article className="ws-panel" key={r.id}>
            <div className="ws-panel-heading">
              <div>
                <h2>{r.project_name}</h2>
                <p className="muted">
                  {r.kind === "baseline"
                    ? "Existing analysis baseline"
                    : r.kind === "dependencies"
                      ? "Dependency lookup"
                      : "Source analysis"}{" "}
                  · {date(r.created_at)}
                </p>
              </div>
              <a href={entryLink(r.project_id)}>Current project →</a>
            </div>
            <div className="ws-history-stats">
              <span>{r.snapshot.endpoints.length} entry points</span>
              <span>{r.snapshot.findings.length} source signals</span>
              <span>{r.snapshot.frameworks.join(", ") || "Python"}</span>
            </div>
            <p>
              <code>SHA256 {r.snapshot.sha256}</code>
            </p>
            {r.snapshot.github && (
              <p className="muted">
                GitHub commit <code>{r.snapshot.github.commit}</code>
              </p>
            )}
            {r.changes ? (
              <div className="ws-diff">
                <strong>Compared with the previous source analysis</strong>
                <p>
                  {r.changes.entry_points_added.length} routes added ·{" "}
                  {r.changes.entry_points_removed.length} removed ·{" "}
                  {r.changes.findings_added} new signals ·{" "}
                  {r.changes.findings_no_longer_detected} no longer detected
                </p>
                <details>
                  <summary>View route changes</summary>
                  <h3>Added</h3>
                  {r.changes.entry_points_added.length ? (
                    r.changes.entry_points_added.map((e) => (
                      <p key={e}>
                        <code>+ {e}</code>
                      </p>
                    ))
                  ) : (
                    <p>None</p>
                  )}
                  <h3>Removed</h3>
                  {r.changes.entry_points_removed.length ? (
                    r.changes.entry_points_removed.map((e) => (
                      <p key={e}>
                        <code>− {e}</code>
                      </p>
                    ))
                  ) : (
                    <p>None</p>
                  )}
                </details>
              </div>
            ) : (
              <p className="muted">
                {r.kind === "dependencies"
                  ? "Dependency refresh; source comparison is unchanged."
                  : "Baseline; no earlier source analysis is available for comparison."}
              </p>
            )}
            <details>
              <summary>Snapshot inventory</summary>
              {r.snapshot.endpoints.map((e) => (
                <p key={e}>
                  <code>{e}</code>
                </p>
              ))}
              {r.snapshot.findings.map((f, i) => (
                <p key={i}>
                  {f.severity} · {f.title} · {f.files.join(", ")}
                </p>
              ))}
            </details>
          </article>
        ))}
      </div>
    </>
  );
}

function download(filename: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function markdown(report: ReportDetail) {
  const text = (value: unknown) =>
    String(value ?? "")
      .replace(/[\\`*_{}\[\]()<>#+!|]/g, "\\$&")
      .replace(/\r?\n/g, " ");
  const lines = [
    `# ${text(report.title)}`,
    `Saved: ${text(report.created_at)}`,
    "",
    "Static review signals are not proof of exploitation or of security. Review statuses record human triage. This is a saved snapshot and can differ from current source.",
    "",
  ];
  for (const item of report.data.projects) {
    const a = item.analysis;
    lines.push(
      `## ${text(item.project.name)}`,
      a
        ? `Source SHA256: ${a.sha256}\n\nAnalyzed: ${text(a.analyzed_at)}`
        : "Not analyzed",
      "",
    );
    for (const f of item.findings) {
      lines.push(
        `### ${text(f.severity)} · ${text(f.title)}`,
        `Review: ${text(f.review.status)} · ${text(f.review.note)}`,
        text(f.summary),
        ...f.evidence.map(
          (e) => `${text(e.file)}:${e.line} — ${text(e.message)}`,
        ),
        "",
      );
    }
    if (a) {
      lines.push(
        "### Entry points",
        ...a.endpoints.map(
          (e) =>
            `${text(e.method)} ${text(e.path)} — ${text(e.file)}:${e.line} — ${text(e.status)}`,
        ),
        "### Dependency advisories",
        ...(a.dependency_scan?.advisories || []).map(
          (v) =>
            `${text(v.id)} — ${text(v.summary)} — Fixed versions: ${text(v.fixed_versions.join(", "))}`,
        ),
        a.dependency_scan
          ? `Lookup: ${text(a.dependency_scan.checked_at)}`
          : "Dependencies not checked with OSV.",
        "",
      );
    }
  }
  return lines.join("\n\n");
}
function Reports({ data }: { data: WorkspaceData }) {
  const { active } = useCompanies();
  const [reports, setReports] = useState<Report[]>([]);
  const [detail, setDetail] = useState<ReportDetail | null>(null);
  const [title, setTitle] = useState("");
  const [project, setProject] = useState("all");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  async function load() {
    setLoading(true);
    try {
      setReports(await request<Report[]>("/workspace/reports"));
    } catch (e) {
      setError(failure(e));
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    void load();
  }, []);
  async function open(id: number) {
    setBusy(true);
    setError("");
    try {
      setDetail(await request<ReportDetail>(`/workspace/reports/${id}`));
    } catch (e) {
      setError(failure(e));
    } finally {
      setBusy(false);
    }
  }
  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const saved = await request<Report>("/workspace/reports", {
        method: "POST",
        body: JSON.stringify({
          title: title.trim(),
          project_id: project === "all" ? null : Number(project),
        }),
      });
      setTitle("");
      await load();
      await open(saved.id);
    } catch (e) {
      setError(failure(e));
    } finally {
      setBusy(false);
    }
  }
  async function remove(r: Report) {
    if (!window.confirm(`Delete saved report “${r.title}”?`)) return;
    setBusy(true);
    setError("");
    try {
      await request(`/workspace/reports/${r.id}`, { method: "DELETE" });
      if (detail?.id === r.id) setDetail(null);
      await load();
    } catch (e) {
      setError(failure(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <form className="ws-panel ws-report-form" onSubmit={save}>
        <h2>Save a review snapshot</h2>
        <p className="muted">
          Capture current findings, review notes, routes and dependency results.
          Saved reports stay unchanged after later imports or project deletion;
          delete them here when no longer needed.
        </p>
        <div className="ws-filters">
          <label>
            Report title
            <input
              required
              maxLength={120}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Release review — payments API"
            />
          </label>
          <ProjectFilter data={data} value={project} onChange={setProject} />
          <button className="primary" disabled={busy || !title.trim()}>
            Save report
          </button>
        </div>
      </form>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {loading && <p role="status">Loading saved reports…</p>}
      <div className="ws-table-wrap">
        <table className="ws-table">
          <thead>
            <tr>
              <th>Saved report</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {reports.map((r) => (
              <tr key={r.id}>
                <td>
                  <button
                    className="ws-link-button"
                    disabled={busy}
                    onClick={() => void open(r.id)}
                  >
                    {r.title}
                  </button>
                </td>
                <td>{date(r.created_at)}</td>
                <td>
                  <button
                    className="delete-button"
                    disabled={busy || active?.role === "member"}
                    onClick={() => void remove(r)}
                  >
                    Delete report
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!loading && !reports.length && <Empty>No saved reports yet.</Empty>}
      </div>
      {detail && (
        <section className="ws-panel" aria-label="Saved report">
          <div className="ws-panel-heading">
            <div>
              <h2>{detail.title}</h2>
              <p className="muted">
                Immutable snapshot · {date(detail.created_at)}
              </p>
            </div>
            <div className="ws-actions">
              <button
                className="secondary"
                onClick={() =>
                  download(
                    `api-guardian-report-${detail.id}.md`,
                    markdown(detail),
                    "text/markdown;charset=utf-8",
                  )
                }
              >
                Download Markdown
              </button>
              <button
                className="secondary"
                onClick={() =>
                  download(
                    `api-guardian-report-${detail.id}.json`,
                    JSON.stringify(detail, null, 2),
                    "application/json",
                  )
                }
              >
                Download JSON
              </button>
            </div>
          </div>
          {detail.data.projects.map((p) => (
            <div className="ws-report-project" key={p.project.id}>
              <h3>{p.project.name}</h3>
              <p>
                {p.analysis?.endpoints.length || 0} entry points ·{" "}
                {p.findings.length} source findings ·{" "}
                {p.analysis?.dependency_scan?.advisories.length || 0} dependency
                advisories
              </p>
              {p.analysis && (
                <p className="ws-footnote">
                  Source SHA256: {p.analysis.sha256}
                </p>
              )}
              <details>
                <summary>View saved findings and notes</summary>
                {p.findings.map((f) => (
                  <div key={f.id}>
                    <h4>
                      {f.severity} · {f.title}
                    </h4>
                    <p>{f.summary}</p>
                    <p>
                      {f.review.status} · {f.review.note || "No review note"}
                    </p>
                    {f.evidence.map((e, i) => (
                      <p key={i}>
                        <code>
                          {e.file}:{e.line}
                        </code>
                      </p>
                    ))}
                  </div>
                ))}
              </details>
            </div>
          ))}
        </section>
      )}
    </>
  );
}

function Settings({
  preferences,
  username,
  onSaved,
}: {
  preferences: Preferences;
  username: string;
  onSaved: (p: Preferences) => void;
}) {
  const [draft, setDraft] = useState(preferences);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setSaved(false);
    try {
      const p = await request<Preferences>("/workspace/preferences", {
        method: "PUT",
        body: JSON.stringify(draft),
      });
      onSaved(p);
      setSaved(true);
    } catch (e) {
      setError(failure(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="ws-panel ws-settings" onSubmit={submit}>
      <h2>Profile & account</h2>
      <label>
        Username
        <input value={username} readOnly />
        <small>Your sign-in username</small>
      </label>
      <label>
        Display name
        <input
          maxLength={80}
          value={draft.display_name}
          onChange={(e) => {
            setDraft({ ...draft, display_name: e.target.value });
            setSaved(false);
          }}
          placeholder={username}
        />
      </label>
      <h2>Workspace preferences</h2>
      <label>
        Default workspace page
        <select
          value={draft.default_page}
          onChange={(e) => {
            setDraft({
              ...draft,
              default_page: e.target.value as Preferences["default_page"],
            });
            setSaved(false);
          }}
        >
          <option value="projects">Projects</option>
          <option value="overview">Overview</option>
        </select>
        <small>
          Used when you next open Get started or /app without a section link.
        </small>
      </label>
      <label>
        Default findings severity
        <select
          value={draft.finding_severity}
          onChange={(e) => {
            setDraft({ ...draft, finding_severity: e.target.value });
            setSaved(false);
          }}
        >
          <option value="all">All severities</option>
          {["high", "medium", "low"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <small>
          Sets the initial filter on Findings. It does not disable analysis
          checks.
        </small>
      </label>
      <button className="primary" disabled={busy}>
        {busy ? "Saving…" : "Save preferences"}
      </button>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {saved && (
        <p role="status" className="success">
          Preferences saved.
        </p>
      )}
    </form>
  );
}
