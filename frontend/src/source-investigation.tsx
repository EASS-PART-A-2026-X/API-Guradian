import { useEffect, useRef, useState } from "react";
import { request } from "./api";
import { CodeFindingCards } from "./code-findings";
import type { CodeFinding } from "./code-findings";
import { VerificationPanel } from "./verification-panel";

interface Location {
  file: string;
  line: number;
}
interface Evidence extends Location {
  message: string;
  authentication_signal?: boolean;
  kind?: string;
}
export interface EntryPoint extends Location {
  id: string;
  method: string;
  path: string;
  framework: string;
  path_kind?: "path" | "regex";
  finding_ids?: string[];
  code_checks?: {
    level: 2 | 3 | 4;
    outcome: "findings" | "no_findings" | "manual_review";
    detail: string;
  }[];
  function: string;
  status: "no_auth_detected" | "auth_signals" | "manual_review";
  evidence: Evidence[];
  route_line?: number | null;
  end_line?: number | null;
  assessment?: {
    title: string;
    summary: string;
    impact: string;
    checks: {
      title: string;
      outcome: "found" | "not_found" | "unresolved";
      detail: string;
    }[];
  } | null;
}
interface SourceFile {
  file: string;
  sha256: string;
  content: string;
}
const titles = {
  no_auth_detected: "Potential authentication gap",
  auth_signals: "Authentication evidence detected",
  manual_review: "Authentication needs manual review",
};
const kindLabels: Record<string, string> = {
  route: "Route registration",
  permission: "Permission policy",
  authentication_config: "Credential configuration",
  dependency: "Dependency declaration",
  reference: "Resolved definition",
  authentication: "Authentication signal",
  scope: "Inherited scope",
  request_hook: "Request hook",
  decorator: "Handler decorator",
  review: "Review boundary",
};

function PythonLine({ text }: { text: string }) {
  const tokens = text.split(
    /(#.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:async|await|def|class|return|if|else|elif|raise|try|except|finally|from|import|as|with|for|in|not|and|or|is|None|True|False|pass|yield|lambda)\b|\b\d+(?:\.\d+)?\b)/g,
  );
  return (
    <>
      {tokens.map((token, index) => (
        <span
          key={index}
          className={
            index % 2
              ? token.startsWith("#")
                ? "py-comment"
                : /^["']/.test(token)
                  ? "py-string"
                  : /^\d/.test(token)
                    ? "py-number"
                    : "py-keyword"
              : undefined
          }
        >
          {token}
        </span>
      ))}
    </>
  );
}

export function SourceViewer({
  projectId,
  sha256,
  available,
  focus,
  evidence,
}: {
  projectId: number;
  sha256: string;
  available: boolean;
  focus: Location;
  evidence: Evidence[];
}) {
  const [source, setSource] = useState<SourceFile | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    let cancelled = false;
    if (!available) return;
    setLoading(true);
    setError("");
    const query = new URLSearchParams({ file: focus.file, sha256 });
    request<SourceFile>(`/projects/${projectId}/source-file?${query}`)
      .then((result) => {
        if (!cancelled) setSource(result);
      })
      .catch((failure) => {
        if (!cancelled)
          setError(
            failure instanceof Error
              ? failure.message
              : "Unable to load source.",
          );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [projectId, sha256, available, focus.file, retry]);
  const current =
    source?.file === focus.file && source.sha256 === sha256 ? source : null;
  const lines = current?.content.split(/\r\n|\n|\r/) || [];
  const start = Math.max(1, focus.line - (expanded ? 40 : 5));
  const end = Math.min(lines.length, focus.line + (expanded ? 80 : 14));
  return (
    <section className="investigation-code" aria-label="Source code viewer">
      <div className="code-caption">
        <div>
          <span>FILE PATH IN UPLOADED PROJECT</span>
          <code>{focus.file}</code>
        </div>
        <strong>Line {focus.line}</strong>
      </div>
      {!available ? (
        <p className="source-unavailable">
          Source was not retained for this older report. Upload the project ZIP
          again to inspect its code.
        </p>
      ) : error ? (
        <div className="error" role="alert">
          {error}
          <button
            className="secondary"
            onClick={() => setRetry((value) => value + 1)}
          >
            Retry source
          </button>
        </div>
      ) : loading || !current ? (
        <p role="status">Loading source file…</p>
      ) : (
        <>
          <div className="code-toolbar">
            <span>
              Lines {start}–{end} · Highlighted line {focus.line}
            </span>
            <button
              className="secondary"
              onClick={() => setExpanded((value) => !value)}
            >
              {expanded ? "Less context" : "More context"}
            </button>
          </div>
          <pre
            className="source-code"
            aria-label={`Code from ${focus.file}`}
            tabIndex={0}
          >
            <code>
              {lines.slice(start - 1, end).map((line, index) => {
                const number = start + index;
                const relevant = evidence.some(
                  (item) => item.file === focus.file && item.line === number,
                );
                return (
                  <span
                    key={number}
                    className={`source-code-line ${number === focus.line ? "line-focused" : relevant ? "line-evidence" : ""}`}
                    aria-current={
                      number === focus.line ? "location" : undefined
                    }
                    aria-label={`${focus.file}, line ${number}`}
                  >
                    <span className="code-line-number" aria-hidden="true">
                      {number}
                    </span>
                    <span className="code-line-text">
                      <PythonLine text={line || " "} />
                    </span>
                    {number === focus.line && (
                      <span className="line-marker" aria-hidden="true">
                        ← selected evidence
                      </span>
                    )}
                  </span>
                );
              })}
            </code>
          </pre>
        </>
      )}
      <p className="code-footnote">
        Code is shown from this saved upload. Authentication enforcement has not
        been verified by executing it.
      </p>
    </section>
  );
}

export function EndpointInvestigation({
  entry,
  projectId,
  sha256,
  sourceAvailable,
  codeFindings = [],
}: {
  entry: EntryPoint;
  projectId: number;
  sha256: string;
  sourceAvailable: boolean;
  codeFindings?: CodeFinding[];
}) {
  const [focus, setFocus] = useState<Location>({
    file: entry.file,
    line: entry.route_line || entry.line,
  });
  const sourceHeading = useRef<HTMLHeadingElement>(null);
  const [tab, setTab] = useState<"overview" | "trace">("overview");
  function jump(location: Location) {
    setFocus(location);
    sourceHeading.current?.scrollIntoView({
      block: "start",
      behavior: "smooth",
    });
  }
  const finding = entry.assessment;
  return (
    <article
      className={`source-detail investigation status-panel-${entry.status}`}
      aria-label="Entry point analysis"
    >
      <div className="investigation-heading">
        <span className="eyebrow">ENTRY POINT INVESTIGATION</span>
        <span className="investigation-framework">{entry.framework}</span>
      </div>
      <h2>
        <span className={`method method-${entry.method.toLowerCase()}`}>
          {entry.method}
        </span>{" "}
        <code>{entry.path}</code>
      </h2>
      <p className="handler-location">
        {entry.path_kind === "regex" && (
          <span className="route-coverage-note">
            Regex URL pattern; this is not a fully resolved request URL.
          </span>
        )}
        {entry.method === "UNKNOWN" && (
          <span className="route-coverage-note">
            HTTP methods are unresolved. No method-specific protection is
            claimed.
          </span>
        )}
        {entry.method === "ANY" && (
          <span className="route-coverage-note">
            No method restriction was resolved. ANY describes routing
            availability, not verified behavior for every method.
          </span>
        )}
        <code>{entry.function}()</code>
        <button
          className="source-jump"
          onClick={() => jump({ file: entry.file, line: entry.line })}
        >
          {entry.file}:{entry.line}
        </button>
      </p>
      <section
        className="implementation-review"
        aria-label="Code security findings"
      >
        <h3>Implementation and access-control review</h3>
        {entry.code_checks?.length ? (
          <div className="code-review-checks">
            {entry.code_checks.map((check) => (
              <div key={check.level}>
                <strong>
                  Level {check.level}:{" "}
                  {check.level === 2
                    ? "Authentication implementation"
                    : check.level === 3
                      ? "Authorization enforcement"
                      : "Unsafe code and input handling"}
                </strong>
                <span>
                  {check.outcome === "findings"
                    ? "Potential weakness found"
                    : "Further review required"}
                </span>
                <p>{check.detail}</p>
              </div>
            ))}
          </div>
        ) : (
          <p className="muted">
            Re-import or upload this project again to run the level 2–4 code
            checks.
          </p>
        )}
        <CodeFindingCards
          findings={codeFindings}
          onNavigate={jump}
          aiContext={{ projectId, sha256 }}
        />
      </section>
      <VerificationPanel
        key={`${sha256}:${entry.id}`}
        projectId={projectId}
        sha256={sha256}
        entry={entry}
      />
      <div className={`investigation-finding finding-${entry.status}`}>
        <span className="finding-kicker">
          LEVEL 1 · AUTHENTICATION DECLARATIONS
        </span>
        <h3>{finding?.title || titles[entry.status]}</h3>
        <p>
          {finding?.summary ||
            "This report contains authentication evidence from an earlier analysis. Upload the source ZIP again for the full investigation breakdown."}
        </p>
      </div>
      <h3 className="source-heading" ref={sourceHeading}>
        Source code <span>File path + original line numbers</span>
      </h3>
      <SourceViewer
        projectId={projectId}
        sha256={sha256}
        available={sourceAvailable}
        focus={focus}
        evidence={[
          ...entry.evidence,
          ...codeFindings.flatMap((finding) => [
            ...finding.evidence,
            ...(finding.trace_paths || []).flat(),
          ]),
        ]}
      />
      <div
        className="investigation-tabs"
        role="tablist"
        aria-label="Investigation sections"
      >
        <button
          id="overview-tab"
          role="tab"
          aria-selected={tab === "overview"}
          aria-controls="overview-panel"
          onClick={() => setTab("overview")}
          onKeyDown={(event) => {
            if (event.key === "ArrowRight") {
              setTab("trace");
              document.getElementById("trace-tab")?.focus();
            }
          }}
        >
          Finding breakdown
        </button>
        <button
          id="trace-tab"
          role="tab"
          aria-selected={tab === "trace"}
          aria-controls="trace-panel"
          onClick={() => setTab("trace")}
          onKeyDown={(event) => {
            if (event.key === "ArrowLeft") {
              setTab("overview");
              document.getElementById("overview-tab")?.focus();
            }
          }}
        >
          Authentication trace <span>{entry.evidence.length}</span>
        </button>
      </div>
      {tab === "overview" ? (
        <section
          id="overview-panel"
          role="tabpanel"
          aria-labelledby="overview-tab"
        >
          <h3>How we reached this finding</h3>
          {finding ? (
            <ol className="investigation-checks">
              {finding.checks.map((check) => (
                <li key={check.title}>
                  <span
                    className={`check-dot check-${check.outcome}`}
                    aria-hidden="true"
                  />
                  <div>
                    <strong>{check.title}</strong>
                    <span className={`check-outcome check-${check.outcome}`}>
                      {check.outcome === "found"
                        ? "Evidence found"
                        : check.outcome === "not_found"
                          ? "No signal found"
                          : "Needs review"}
                    </span>
                    <p>{check.detail}</p>
                  </div>
                </li>
              ))}
            </ol>
          ) : (
            <p className="muted">
              Re-upload this project to generate the breakdown.
            </p>
          )}
          {finding && (
            <div className="finding-impact">
              <h3>Why it matters</h3>
              <p>{finding.impact}</p>
            </div>
          )}
          <button className="secondary" onClick={() => setTab("trace")}>
            Inspect authentication evidence →
          </button>
        </section>
      ) : (
        <section id="trace-panel" role="tabpanel" aria-labelledby="trace-tab">
          <h3>Authentication evidence and scope</h3>
          <p className="muted">
            Follow the source references inspected for this handler. Scope and
            dependency references describe connections; they do not prove
            authentication is enforced.
          </p>
          <ol className="authentication-trace">
            {entry.evidence.map((evidence, index) => (
              <li key={`${evidence.file}:${evidence.line}:${index}`}>
                <span
                  className={`trace-number ${evidence.authentication_signal ? "trace-signal" : ""}`}
                >
                  {index + 1}
                </span>
                <div>
                  <span className="trace-kind">
                    {kindLabels[evidence.kind || "review"] || "Code evidence"}
                  </span>
                  <p>{evidence.message}</p>
                  <button
                    className={`source-jump ${focus.file === evidence.file && focus.line === evidence.line ? "source-jump-active" : ""}`}
                    onClick={() => jump(evidence)}
                    aria-label={`View ${evidence.file} line ${evidence.line}`}
                  >
                    {evidence.file}:{evidence.line}{" "}
                    <span aria-hidden="true">↗</span>
                  </button>
                </div>
              </li>
            ))}
          </ol>
        </section>
      )}
    </article>
  );
}
