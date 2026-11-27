import { useState } from "react";
import type { FormEvent } from "react";
import { ApiError, request } from "./api";
import type { ApiProject } from "./api";
import type { Endpoint } from "./workspace";

export interface CheckResult {
  id: string;
  method: string;
  path: string;
  target_url: string;
  source_sha256: string;
  started_at: string;
  completed_at: string | null;
  status:
    | "running"
    | "risk_found"
    | "review_needed"
    | "checks_passed"
    | "inconclusive";
  checks: {
    rule: string;
    title: string;
    outcome: string;
    evidence: string;
    explanation: string;
  }[];
  requests: {
    label: string;
    method: string;
    url: string;
    status_code: number | null;
    elapsed_ms: number;
    response_headers: Record<string, string>;
    body_bytes_inspected: number;
    truncated: boolean;
    error: string | null;
  }[];
}

const labels = {
  running: "Running",
  risk_found: "Potential risk observed",
  review_needed: "Review needed",
  checks_passed: "Checks passed",
  inconclusive: "Inconclusive",
};

export function CheckBadge({ result }: { result?: CheckResult }) {
  return (
    <span className={`check-badge check-${result?.status || "untested"}`}>
      {result ? labels[result.status] : "Untested"}
    </span>
  );
}

interface Props {
  project: ApiProject;
  endpoint: Endpoint;
  result?: CheckResult;
  onResult: (result: CheckResult) => void;
  onReload: () => Promise<void>;
}

export function SecurityChecks({
  project,
  endpoint,
  result,
  onResult,
  onReload,
}: Props) {
  const [authorized, setAuthorized] = useState(false);
  const [values, setValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState<{
    id: string;
    signature: string;
  } | null>(null);
  const readOnly = ["GET", "HEAD"].includes(endpoint.method);
  const inputs = endpoint.parameters.filter((parameter) =>
    ["path", "query"].includes(parameter.in),
  );

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    const signature = JSON.stringify(values);
    const id =
      attempt?.signature === signature ? attempt.id : crypto.randomUUID();
    setAttempt({ id, signature });
    try {
      const saved = await request<CheckResult>(
        `/projects/${project.id}/checks`,
        {
          method: "POST",
          body: JSON.stringify({
            request_id: id,
            method: endpoint.method,
            path: endpoint.path,
            authorized,
            values,
          }),
        },
      );
      onResult(saved);
      if (saved.status !== "running") setAttempt(null);
      else setError("This check is still in progress. Reload results shortly.");
    } catch (failure) {
      setError(
        failure instanceof ApiError && failure.uncertain
          ? "Could not confirm the check result. Reload results before trying again. Retrying the same request reuses its ID."
          : failure instanceof Error
            ? failure.message
            : "Unable to run checks. Try reloading the results.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function reload() {
    setBusy(true);
    setError("");
    try {
      await onReload();
      setAttempt(null);
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Unable to reload results.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="live-checks" aria-label="Live security checks">
      <div className="live-check-heading">
        <div>
          <p className="eyebrow">API GUARDIAN · LIVE CHECKS</p>
          <h3>Test this entry point</h3>
        </div>
        <CheckBadge result={result} />
      </div>
      <p>
        Python checks make real requests to your local lab and evaluate
        anonymous access, sensitive-looking JSON fields, credentialed CORS, and
        content-type hardening.
      </p>
      <p className="check-limits">
        One operation per run · up to 3 requests · 2 seconds per request ·
        redirects disabled · no credentials sent
      </p>
      {readOnly ? (
        <form onSubmit={run}>
          {inputs.map((parameter) => (
            <label key={`${parameter.in}:${parameter.name}`}>
              {parameter.name}{" "}
              <span className="optional">
                {parameter.in} · {parameter.required ? "required" : "optional"}
              </span>
              <input
                value={values[`${parameter.in}:${parameter.name}`] || ""}
                onChange={(event) =>
                  setValues({
                    ...values,
                    [`${parameter.in}:${parameter.name}`]: event.target.value,
                  })
                }
                required={parameter.required}
                maxLength={300}
                disabled={busy}
              />
            </label>
          ))}
          <label className="authorization">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(event) => setAuthorized(event.target.checked)}
              disabled={busy}
            />
            I own this local lab and authorize read-only requests to this
            endpoint.
          </label>
          <div className="check-actions">
            <button className="primary" disabled={busy || !authorized}>
              {busy ? "Checking endpoint…" : "Run security checks"}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={reload}
            >
              Reload results
            </button>
          </div>
        </form>
      ) : (
        <div className="check-unavailable">
          This suite checks GET and HEAD operations. Tests for {endpoint.method}{" "}
          require a controlled write workflow.
        </div>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {result ? (
        <div className="check-results">
          <p className="check-time">Last tested URL</p>
          <code className="last-tested-url">{result.target_url}</code>
          <p className="check-time">
            {result.completed_at
              ? `Completed ${new Date(result.completed_at).toLocaleString()}`
              : `Started ${new Date(result.started_at).toLocaleString()}`}{" "}
            · {result.requests.length} HTTP requests
          </p>
          {result.checks.map((check) => (
            <article
              className={`check-observation outcome-${check.outcome}`}
              key={check.rule}
            >
              <div>
                <h4>{check.title}</h4>
                <span>
                  {
                    (
                      {
                        passed: "Passed",
                        risk: "Potential risk",
                        review: "Review",
                        inconclusive: "Inconclusive",
                        not_applicable: "Not applicable",
                      } as Record<string, string>
                    )[check.outcome]
                  }
                </span>
              </div>
              <p>{check.explanation}</p>
              <details>
                <summary>View code-check evidence</summary>
                <code>{check.evidence}</code>
                <small>Rule {check.rule}</small>
              </details>
            </article>
          ))}
          <details className="request-evidence">
            <summary>HTTP request evidence ({result.requests.length})</summary>
            {result.requests.map((evidence, index) => (
              <div key={index}>
                <strong>{evidence.label}</strong>
                <code>
                  {evidence.method} {evidence.url}
                </code>
                <p>
                  HTTP {evidence.status_code ?? "no response"} ·{" "}
                  {evidence.elapsed_ms} ms · {evidence.body_bytes_inspected}{" "}
                  body bytes inspected{evidence.truncated ? " · truncated" : ""}
                </p>
                {evidence.error && <p>{evidence.error}</p>}
                <pre>{JSON.stringify(evidence.response_headers, null, 2)}</pre>
              </div>
            ))}
          </details>
          <p className="scope-note">
            Results apply to these checks, this request, and this time. Passing
            results do not establish the security of an entire endpoint.
            Object-level authorization and injection testing need additional
            controlled scenarios.
          </p>
        </div>
      ) : (
        <div className="untested-message">
          No live result yet. Importing a contract describes this operation; use
          Run security checks to collect runtime evidence.
        </div>
      )}
    </section>
  );
}
