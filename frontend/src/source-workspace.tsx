import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { ApiError, request } from "./api";
import type { ApiProject } from "./api";
import { EndpointInvestigation, SourceViewer } from "./source-investigation";
import type { EntryPoint } from "./source-investigation";
import { CodeFindingCards } from "./code-findings";
import type { CodeEvidence, CodeFinding } from "./code-findings";
import { SecurityDashboard } from "./security-dashboard";
import { DependencyPanel } from "./dependency-panel";
import type { DependencyInventory, DependencyScan } from "./dependency-panel";

export interface Analysis {
  filename: string;
  sha256: string;
  analyzed_at: string;
  python_files: number;
  endpoints: EntryPoint[];
  notices: string[];
  source_available?: boolean;
  github?: { repository: string; ref: string; commit: string } | null;
  frameworks?: string[];
  code_findings?: CodeFinding[];
  code_analysis_version?: number;
  dependencies?: DependencyInventory | null;
  dependency_scan?: DependencyScan | null;
}
const labels = {
  no_auth_detected: "No authentication detected",
  auth_signals: "Authentication signals found",
  manual_review: "Manual review needed",
};

export function ProjectWorkspace({
  project,
  initialEntryId = "",
}: {
  project: ApiProject;
  initialEntryId?: string;
}) {
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [sourceMode, setSourceMode] = useState<"zip" | "github">("zip");
  const [repository, setRepository] = useState("");
  const [revision, setRevision] = useState("");
  const [selected, setSelected] = useState(initialEntryId);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [codeFilter, setCodeFilter] = useState("all");
  const [projectFocus, setProjectFocus] = useState<CodeEvidence | null>(null);
  async function load() {
    setLoading(true);
    setError("");
    try {
      setAnalysis(
        await request<Analysis | null>(
          `/projects/${project.id}/source-analysis`,
        ),
      );
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : "Unable to load analysis.",
      );
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    void load();
  }, [project.id]);
  async function upload(event: FormEvent) {
    event.preventDefault();
    if (busy || (sourceMode === "zip" ? !file : !repository.trim())) return;
    setError("");
    if (
      sourceMode === "zip" &&
      file &&
      (!file.name.toLowerCase().endsWith(".zip") ||
        file.size > 10 * 1024 * 1024)
    ) {
      setError("Choose a source ZIP no larger than 10 MB.");
      return;
    }
    setBusy(true);
    try {
      const result =
        sourceMode === "zip"
          ? await request<Analysis>(`/projects/${project.id}/source-analysis`, {
              method: "PUT",
              body: file,
            })
          : await request<Analysis>(`/projects/${project.id}/github-import`, {
              method: "POST",
              body: JSON.stringify({
                repository: repository.trim(),
                ref: revision.trim() || null,
              }),
              timeoutMs: 60000,
            });
      setAnalysis(result);
      setSelected("");
      setQuery("");
      setFilter("all");
      setCodeFilter("all");
      setProjectFocus(null);
    } catch (failure) {
      setError(
        failure instanceof ApiError && failure.uncertain
          ? "The server did not confirm this analysis. Choose Reload analysis to check the saved report before trying again."
          : failure instanceof Error
            ? failure.message
            : "Unable to analyze source.",
      );
    } finally {
      setBusy(false);
    }
  }
  const entries = analysis?.endpoints || [];
  const codeFindings = analysis?.code_findings || [];
  const findingsById = new Map(
    codeFindings.map((finding) => [finding.id, finding]),
  );
  const endpointFindings = (entry: EntryPoint) =>
    (entry.finding_ids || [])
      .map((id) => findingsById.get(id))
      .filter((finding): finding is CodeFinding => Boolean(finding));
  const linkedIds = new Set(
    entries.flatMap((entry) => entry.finding_ids || []),
  );
  const projectFindings = codeFindings.filter(
    (finding) => !linkedIds.has(finding.id),
  );
  const visible = entries.filter(
    (entry) =>
      (filter === "all" || entry.status === filter) &&
      (codeFilter === "all" ||
        endpointFindings(entry).some(
          (finding) =>
            codeFilter === "findings" || String(finding.level) === codeFilter,
        )) &&
      `${entry.path} ${entry.function} ${entry.file} ${entry.method}`
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  const active = visible.find((entry) => entry.id === selected) || visible[0];
  function inspectEndpoint(id: string) {
    setFilter("all");
    setCodeFilter("all");
    setQuery("");
    setSelected(id);
    setTimeout(
      () =>
        document
          .querySelector(".investigation")
          ?.scrollIntoView({ block: "start", behavior: "smooth" }),
      0,
    );
  }
  function inspectFinding(finding: CodeFinding) {
    const entry = entries.find((e) => e.finding_ids?.includes(finding.id));
    if (entry) inspectEndpoint(entry.id);
    else {
      setProjectFocus(finding.evidence[0] || null);
    }
    setTimeout(
      () =>
        document
          .getElementById(`finding-${finding.id}`)
          ?.scrollIntoView({ block: "start", behavior: "smooth" }),
      30,
    );
  }
  return (
    <section className="source-workspace" aria-label="Source analysis">
      <a className="back-link" href="#">
        ← All projects
      </a>
      <div className="page-heading">
        <div>
          <p className="eyebrow">API GUARDIAN · SOURCE ANALYSIS</p>
          <h1>{project.name}</h1>
          <p className="subtitle">
            Discover entry points, trace code risks, and review security
            evidence.
          </p>
        </div>
        <button className="secondary" disabled={loading || busy} onClick={load}>
          Reload analysis
        </button>
      </div>
      {project.description && <p className="muted">{project.description}</p>}
      {analysis && (analysis.code_analysis_version || 0) < 4 && (
        <p className="state" role="status">
          This saved scan predates expanded Connexion and helper coverage.
          Re-import your source to run the current checks.
        </p>
      )}
      <form
        className="source-upload source-import"
        onSubmit={upload}
        aria-label="Upload project source"
      >
        <div>
          <h2>{analysis ? "Analyze a new version" : "Upload your project"}</h2>
          <p>
            Choose a source ZIP or import a public GitHub repository. Both
            analyze FastAPI, Flask, Django/DRF and supported Connexion source
            without running it.
          </p>
          <small>
            Up to 10 MB compressed, 25 MB expanded, 400 Python files. Exclude
            virtual environments and dependencies.
          </small>
          <small className="source-retention-note">
            Python source, referenced API specifications and supported
            dependency manifests are saved privately with your report for
            review. Deleting the project removes its saved source.
          </small>
        </div>
        <div
          className="source-mode-options"
          role="group"
          aria-label="Project source method"
        >
          <button
            type="button"
            aria-pressed={sourceMode === "zip"}
            disabled={busy || loading}
            onClick={() => {
              setSourceMode("zip");
              setError("");
            }}
          >
            Upload ZIP
          </button>
          <button
            type="button"
            aria-pressed={sourceMode === "github"}
            disabled={busy || loading}
            onClick={() => {
              setSourceMode("github");
              setError("");
            }}
          >
            Import from GitHub
          </button>
        </div>
        <div className="source-import-fields">
          {sourceMode === "zip" ? (
            <label>
              Project source ZIP
              <input
                type="file"
                accept=".zip,application/zip"
                disabled={busy || loading}
                onChange={(event) => setFile(event.target.files?.[0] || null)}
              />
            </label>
          ) : (
            <>
              <label>
                GitHub repository
                <input
                  type="text"
                  placeholder="https://github.com/owner/repository"
                  value={repository}
                  onChange={(event) => setRepository(event.target.value)}
                  maxLength={300}
                  required
                  disabled={busy || loading}
                  spellCheck={false}
                />
              </label>
              <label>
                Branch, tag, or commit{" "}
                <span className="optional">optional</span>
                <input
                  type="text"
                  placeholder="Default branch"
                  value={revision}
                  onChange={(event) => setRevision(event.target.value)}
                  maxLength={200}
                  disabled={busy || loading}
                  spellCheck={false}
                />
              </label>
            </>
          )}
          <button
            className="primary"
            disabled={
              (sourceMode === "zip" ? !file : !repository.trim()) ||
              busy ||
              loading
            }
          >
            {busy
              ? sourceMode === "zip"
                ? "Analyzing source…"
                : "Importing and analyzing…"
              : sourceMode === "zip"
                ? "Analyze source"
                : "Import and analyze"}
          </button>
        </div>
        {sourceMode === "github" && (
          <p className="source-import-hint">
            Public repositories only. Leave the revision blank to use the
            default branch; the report records the exact commit. For private
            source, use ZIP upload.
          </p>
        )}
      </form>
      {error && (
        <div className="error" role="alert">
          {error}
          {analysis && <p>The last successful analysis is still shown.</p>}
        </div>
      )}
      {loading && <p role="status">Loading source analysis…</p>}
      {!loading && !analysis && !error && (
        <div className="state">
          <h2>Your code is the starting point</h2>
          <p>
            Upload a ZIP or import from GitHub to see discovered routes,
            authentication findings, and file and line evidence.
          </p>
        </div>
      )}
      {analysis && (
        <>
          <section className="source-stats" aria-label="Analysis overview">
            <div>
              <span>Entry points</span>
              <strong>{entries.length}</strong>
            </div>
            <div className="status-no_auth_detected">
              <span>No authentication detected</span>
              <strong>
                {entries.filter((e) => e.status === "no_auth_detected").length}
              </strong>
              <small>Potential gaps to review</small>
            </div>
            <div>
              <span>Authentication signals found</span>
              <strong>
                {entries.filter((e) => e.status === "auth_signals").length}
              </strong>
              <small>Enforcement has not been verified</small>
            </div>
            <div>
              <span>Manual review needed</span>
              <strong>
                {entries.filter((e) => e.status === "manual_review").length}
              </strong>
            </div>
          </section>
          <p className="source-provenance">
            {analysis.python_files} Python files · Analyzed{" "}
            {new Date(analysis.analyzed_at).toLocaleString()}
          </p>
          <SecurityDashboard
            projectId={project.id}
            sha256={analysis.sha256}
            dependencyStatus={analysis.dependency_scan?.status || null}
            findings={codeFindings}
            entries={entries}
            advisoryCount={
              analysis.dependency_scan?.status !== "not_checked" &&
              analysis.dependency_scan?.source_sha256 === analysis.sha256
                ? analysis.dependency_scan.advisories.length
                : null
            }
            onFinding={inspectFinding}
            onEndpoint={inspectEndpoint}
          />
          <DependencyPanel
            key={analysis.sha256}
            projectId={project.id}
            sha256={analysis.sha256}
            inventory={analysis.dependencies || null}
            scan={analysis.dependency_scan || null}
            sourceAvailable={Boolean(analysis.source_available)}
            onReload={load}
          />
          <section
            className="code-security-summary"
            aria-label="Code security overview"
          >
            <div>
              <h2>Code security · levels 2–4</h2>
              <p>
                Potential weaknesses in authentication implementation and
                authorization, and unsafe input handling. Findings are static
                evidence, not demonstrated bypasses.
              </p>
            </div>
            {analysis.code_analysis_version ? (
              <div className="code-security-counts">
                <span>
                  <strong>
                    {
                      codeFindings.filter((finding) => finding.level === 2)
                        .length
                    }
                  </strong>{" "}
                  Authentication code findings
                </span>
                <span>
                  <strong>
                    {
                      codeFindings.filter((finding) => finding.level === 3)
                        .length
                    }
                  </strong>{" "}
                  Access-control findings
                </span>
                <span>
                  <strong>
                    {
                      codeFindings.filter((finding) => finding.level === 4)
                        .length
                    }
                  </strong>{" "}
                  Unsafe-code findings
                </span>
              </div>
            ) : (
              <p>
                Re-import this project to run implementation and authorization
                checks on this older report.
              </p>
            )}
          </section>
          {(analysis.code_analysis_version || 0) < 2 && (
            <p className="route-coverage-note">
              Re-import or upload again to include the new level 4 unsafe-code
              rules in this older report.
            </p>
          )}
          {projectFindings.length > 0 && (
            <details
              className="project-code-findings"
              open={projectFocus ? true : undefined}
            >
              <summary>
                Additional project code findings ({projectFindings.length})
              </summary>
              <CodeFindingCards
                findings={projectFindings}
                onNavigate={setProjectFocus}
                aiContext={{ projectId: project.id, sha256: analysis.sha256 }}
              />
              {projectFocus && (
                <SourceViewer
                  projectId={project.id}
                  sha256={analysis.sha256}
                  available={Boolean(analysis.source_available)}
                  focus={projectFocus}
                  evidence={projectFindings.flatMap(
                    (finding) => finding.evidence,
                  )}
                />
              )}
            </details>
          )}
          {Boolean(analysis.frameworks?.length) && (
            <p className="detected-frameworks">
              Detected frameworks:{" "}
              <strong>{analysis.frameworks?.join(" · ")}</strong>
            </p>
          )}
          {analysis.github && (
            <div
              className="github-provenance"
              role="region"
              aria-label="Imported GitHub revision"
            >
              <span>GITHUB SOURCE</span>
              <a
                href={`https://github.com/${analysis.github.repository}`}
                target="_blank"
                rel="noreferrer"
              >
                {analysis.github.repository}
              </a>
              <span>
                Revision: <strong>{analysis.github.ref}</strong>
              </span>
              <a
                href={`https://github.com/${analysis.github.repository}/commit/${analysis.github.commit}`}
                target="_blank"
                rel="noreferrer"
                title={analysis.github.commit}
              >
                Commit {analysis.github.commit.slice(0, 12)}
              </a>
            </div>
          )}
          <div className="source-tools">
            <label>
              Code security
              <select
                aria-label="Code security filter"
                value={codeFilter}
                onChange={(event) => setCodeFilter(event.target.value)}
              >
                <option value="all">All entry points</option>
                <option value="findings">With code findings</option>
                <option value="2">Level 2: authentication code</option>
                <option value="3">Level 3: access control</option>
                <option value="4">Level 4: unsafe code</option>
              </select>
            </label>
            <label>
              Search entry points
              <input
                type="search"
                placeholder="Path, function, or source file…"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
            </label>
            <label>
              Finding
              <select
                aria-label="Finding"
                value={filter}
                onChange={(event) => setFilter(event.target.value)}
              >
                <option value="all">All findings</option>
                {Object.entries(labels).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {active ? (
            <div className="source-layout">
              <nav
                className="source-routes"
                aria-label="Discovered entry points"
              >
                {visible.map((entry) => (
                  <button
                    className={active.id === entry.id ? "selected" : ""}
                    key={entry.id}
                    onClick={() => setSelected(entry.id)}
                  >
                    <span
                      className={`method method-${entry.method.toLowerCase()}`}
                    >
                      {entry.method}
                    </span>
                    <code>{entry.path}</code>
                    <small className={`finding-label status-${entry.status}`}>
                      {labels[entry.status]}
                    </small>
                    {Boolean(entry.finding_ids?.length) && (
                      <small className="entry-code-risk">
                        {entry.finding_ids?.length} potential code finding
                        {entry.finding_ids?.length === 1 ? "" : "s"}
                      </small>
                    )}
                    <small>
                      {entry.file}:{entry.line}
                    </small>
                  </button>
                ))}
              </nav>
              <EndpointInvestigation
                key={`${active.id}:${analysis.sha256}`}
                entry={active}
                projectId={project.id}
                sha256={analysis.sha256}
                sourceAvailable={Boolean(analysis.source_available)}
                codeFindings={endpointFindings(active)}
              />
            </div>
          ) : (
            <div className="state">
              <h2>
                {entries.length
                  ? "No matching entry points"
                  : analysis.frameworks?.length
                    ? `${analysis.frameworks.join(" / ")} detected: no supported routes resolved`
                    : "No supported entry points found"}
              </h2>
              <p>
                {entries.length
                  ? "Change the search or finding filter."
                  : "This does not mean there are no API routes. Routing may be dynamic, external, or unsupported. Review the coverage notices below."}
              </p>
            </div>
          )}
          <details
            className="source-coverage"
            open={entries.length === 0 ? true : undefined}
          >
            <summary>Analysis coverage and limitations</summary>
            {analysis.notices.map((notice) => (
              <p key={notice}>{notice}</p>
            ))}
            <p>
              Source SHA-256: <code>{analysis.sha256}</code>
            </p>
            <p>
              The ZIP is discarded after analysis. Python source and supported
              dependency manifests are retained privately with this report for
              investigation, and replaced or deleted with it.
            </p>
          </details>
        </>
      )}
    </section>
  );
}
