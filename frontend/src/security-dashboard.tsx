import { useEffect, useState } from "react";
import { request } from "./api";
import type { CodeFinding } from "./code-findings";
import type { EntryPoint } from "./source-investigation";

interface RuntimeResult {
  id: string;
  endpoint_id: string;
  status: string;
  started_at: string;
}
export function SecurityDashboard({
  projectId,
  sha256,
  findings,
  entries,
  advisoryCount,
  dependencyStatus,
  onFinding,
  onEndpoint,
}: {
  projectId: number;
  sha256: string;
  findings: CodeFinding[];
  entries: EntryPoint[];
  advisoryCount: number | null;
  dependencyStatus: string | null;
  onFinding: (finding: CodeFinding) => void;
  onEndpoint: (id: string) => void;
}) {
  const [runtime, setRuntime] = useState<RuntimeResult[] | null>(null);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [severity, setSeverity] = useState("all");
  useEffect(() => {
    const update = () => setRefresh((n) => n + 1);
    window.addEventListener("verification-saved", update);
    return () => window.removeEventListener("verification-saved", update);
  }, []);
  useEffect(() => {
    let active = true;
    setRuntime(null);
    setError("");
    request<RuntimeResult[]>(`/projects/${projectId}/verifications`)
      .then((rows) => {
        if (active) setRuntime(rows);
      })
      .catch((failure) => {
        if (active) setError(failure.message);
      });
    return () => {
      active = false;
    };
  }, [projectId, sha256, refresh]);
  const latest = new Map<string, RuntimeResult>();
  for (const run of runtime || [])
    if (!latest.has(run.endpoint_id)) latest.set(run.endpoint_id, run);
  const exposures = [...latest.values()].filter(
    (run) => run.status === "demonstrated",
  );
  const rank = { high: 3, medium: 2, low: 1 };
  const affected = (finding: CodeFinding) =>
    entries.filter((entry) => entry.finding_ids?.includes(finding.id));
  const prioritized = [...findings]
    .filter((f) => severity === "all" || f.severity === severity)
    .sort(
      (a, b) =>
        rank[b.severity] - rank[a.severity] ||
        Number(b.confidence === "high") - Number(a.confidence === "high") ||
        affected(b).length - affected(a).length ||
        a.id.localeCompare(b.id),
    );
  return (
    <section className="security-dashboard" aria-label="Security dashboard">
      <div className="dashboard-heading">
        <div>
          <span className="eyebrow">SECURITY OVERVIEW</span>
          <h2>What needs attention</h2>
          <p>
            Current source · {sha256.slice(0, 12)} · Prioritize evidence, then
            investigate.
          </p>
        </div>
      </div>
      <div className="dashboard-metrics">
        <div>
          <span>High-severity code findings</span>
          <strong>
            {findings.filter((f) => f.severity === "high").length}
          </strong>
          <small>Static patterns · exploitability unverified</small>
        </div>
        <div>
          <span>Endpoints with code findings</span>
          <strong>{entries.filter((e) => e.finding_ids?.length).length}</strong>
          <small>Of {entries.length} discovered entry points</small>
        </div>
        <div className="runtime-metric">
          <span>Demonstrated access exposure</span>
          <strong>{runtime === null ? "—" : exposures.length}</strong>
          <small>
            Endpoints with a demonstrated latest run in recent history
          </small>
        </div>
        <div>
          <span>Dependency advisory matches</span>
          <strong>
            {advisoryCount === null ? "Not scanned" : advisoryCount}
          </strong>
          <small>
            {dependencyStatus === "partial"
              ? "Partial lookup · review unchecked coverage"
              : "Package-version matches · runtime reachability unverified"}
          </small>
        </div>
      </div>
      <div className="dashboard-columns">
        <div>
          <div className="priority-heading">
            <h3>Prioritized code findings</h3>
            <label>
              Priority severity
              <select
                aria-label="Priority severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
              >
                <option value="all">All severities</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
          </div>
          <p className="muted">
            Up to eight unique findings, ordered by severity, pattern
            confidence, then affected endpoint count.
          </p>
          {prioritized.length ? (
            <ol className="priority-list">
              {prioritized.slice(0, 8).map((finding) => (
                <li key={finding.id}>
                  <button onClick={() => onFinding(finding)}>
                    <span
                      className={`priority-severity severity-${finding.severity}`}
                    >
                      {finding.severity}
                    </span>
                    <span>
                      <strong>{finding.title}</strong>
                      <small>
                        Level {finding.level} · {finding.confidence} pattern
                        confidence · {affected(finding).length} linked endpoint
                        {affected(finding).length === 1 ? "" : "s"}
                      </small>
                    </span>
                    <span aria-hidden="true">↗</span>
                  </button>
                </li>
              ))}
            </ol>
          ) : (
            <p>
              No matching supported static findings. Review coverage and
              unresolved patterns before drawing conclusions.
            </p>
          )}
        </div>
        <div className="dashboard-runtime">
          <h3>Runtime evidence</h3>
          <p>
            Separate from suspected code issues. A canary test proves only the
            specific access behavior it observed.
          </p>
          {error && <p role="alert">Runtime history unavailable: {error}</p>}
          {runtime !== null && runtime.length === 0 && (
            <p>No runtime verifications for this source version.</p>
          )}
          {[...latest.values()].slice(0, 5).map((run) => {
            const entry = entries.find((e) => e.id === run.endpoint_id);
            return (
              <button
                key={run.id}
                className={`runtime-summary runtime-${run.status}`}
                onClick={() => onEndpoint(run.endpoint_id)}
              >
                <strong>
                  {run.status === "demonstrated"
                    ? "Unauthorized access demonstrated"
                    : run.status === "not_reproduced"
                      ? "Not reproduced in this test"
                      : run.status === "running"
                        ? "Run pending"
                        : "Inconclusive"}
                </strong>
                <code>
                  {entry?.method} {entry?.path || "Unresolved endpoint"}
                </code>
                <small>{new Date(run.started_at).toLocaleString()}</small>
              </button>
            );
          })}
          <button
            className="secondary"
            onClick={() => setRefresh((n) => n + 1)}
          >
            Refresh runtime evidence
          </button>
          <p className="muted">
            Based on at most 20 recent runs for the current source. Missing
            tests and rejected requests do not establish safety.
          </p>
        </div>
      </div>
    </section>
  );
}
