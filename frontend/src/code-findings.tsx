import { AIReviewPanel } from "./ai-review";

export interface CodeEvidence {
  file: string;
  line: number;
  message: string;
  kind?: string;
}
export interface CodeFinding {
  id: string;
  rule: string;
  level: 2 | 3 | 4;
  title: string;
  severity: "high" | "medium" | "low";
  confidence: "high" | "medium";
  summary: string;
  impact: string;
  evidence: CodeEvidence[];
  limitations: string[];
  trace_paths?: CodeEvidence[][];
  remediation?: {
    title: string;
    steps: string[];
    example: string;
    assumptions: string;
    validation: string[];
    kind: string;
  } | null;
}

export function CodeFindingCards({
  findings,
  onNavigate,
  aiContext,
}: {
  findings: CodeFinding[];
  onNavigate: (location: CodeEvidence) => void;
  aiContext?: { projectId: number; sha256: string };
}) {
  return (
    <div className="code-finding-list">
      {findings.map((finding) => (
        <article
          className={`code-finding severity-${finding.severity}`}
          key={finding.id}
          id={`finding-${finding.id}`}
          aria-label={finding.title}
        >
          <div className="code-finding-labels">
            <span>
              LEVEL {finding.level} ·{" "}
              {finding.level === 2
                ? "AUTHENTICATION CODE"
                : finding.level === 3
                  ? "ACCESS CONTROL"
                  : "UNSAFE CODE"}
            </span>
            <strong>{finding.severity} severity</strong>
          </div>
          <h3>{finding.title}</h3>
          {aiContext && (
            <AIReviewPanel
              {...aiContext}
              findingId={finding.id}
              onNavigate={onNavigate}
            />
          )}
          <p>{finding.summary}</p>
          <p className="pattern-confidence">
            {finding.confidence === "high" ? "High" : "Medium"} confidence in
            the static pattern · Exploitability unverified
          </p>
          {!finding.remediation && (
            <p className="muted">
              Re-import this project to include the current trace and
              fix-suggestion catalog.
            </p>
          )}
          <details>
            <summary>Why it matters and analysis boundaries</summary>
            <p>{finding.impact}</p>
            {finding.limitations.map((limit) => (
              <p key={limit}>{limit}</p>
            ))}
            <code>Rule: {finding.rule}</code>
          </details>
          {Boolean(finding.trace_paths?.length) && (
            <details className="data-traces" open>
              <summary>
                Input-to-operation trace ({finding.trace_paths!.length} path
                {finding.trace_paths!.length === 1 ? "" : "s"})
              </summary>
              <p className="muted">
                Supported data-flow evidence, not a recording of runtime
                execution. Each step opens its original file and line below.
              </p>
              {finding.trace_paths!.map((path, pathIndex) => (
                <div className="data-trace" key={pathIndex}>
                  <h4>Evidence path {pathIndex + 1}</h4>
                  <ol>
                    {path.map((step, index) => (
                      <li key={`${step.file}:${step.line}:${index}`}>
                        <span className={`trace-kind trace-${step.kind}`}>
                          {step.kind === "input"
                            ? "Untrusted input"
                            : step.kind === "call"
                              ? "Local helper call"
                              : step.kind === "operation"
                                ? "Flagged operation"
                                : "Code evidence"}
                        </span>
                        <button
                          className="source-jump"
                          onClick={() => onNavigate(step)}
                          aria-label={`Open trace path ${pathIndex + 1} step ${index + 1}: ${step.file} line ${step.line}`}
                        >
                          {step.file}:{step.line} ↗
                        </button>
                        <p>{step.message}</p>
                        {index < path.length - 1 && (
                          <span className="trace-arrow" aria-hidden="true">
                            ↓
                          </span>
                        )}
                      </li>
                    ))}
                  </ol>
                </div>
              ))}
            </details>
          )}
          {finding.remediation && (
            <details className="remediation">
              <summary>Review fix suggestion</summary>
              <h4>{finding.remediation.title}</h4>
              <p className="muted">
                Rule-specific guidance · Illustrative example, not an applied or
                tested project patch.
              </p>
              <ol>
                {finding.remediation.steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              <h4>Suggested safer pattern</h4>
              <pre>
                <code>{finding.remediation.example}</code>
              </pre>
              <p>{finding.remediation.assumptions}</p>
              <h4>Review at the flagged operation</h4>
              {finding.evidence
                .filter((e) => e.kind === "operation")
                .map((e, index) => (
                  <button
                    className="source-jump"
                    key={index}
                    onClick={() => onNavigate(e)}
                  >
                    {e.file}:{e.line} ↗
                  </button>
                ))}
              <h4>Validate the change</h4>
              <ul>
                {finding.remediation.validation.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
              <p className="muted">
                Suggestions do not modify uploaded files. Adapt the pattern to
                your code and authorization policy before using it.
              </p>
            </details>
          )}
          <h4>Supporting input and operation evidence</h4>
          <ol className="finding-flow">
            {finding.evidence.map((evidence, index) => (
              <li key={`${evidence.file}:${evidence.line}:${index}`}>
                <span>{index + 1}</span>
                <div>
                  <p>{evidence.message}</p>
                  <button
                    className="source-jump"
                    onClick={() => onNavigate(evidence)}
                    aria-label={`Inspect finding ${finding.rule} at ${evidence.file} line ${evidence.line}`}
                  >
                    {evidence.file}:{evidence.line} ↗
                  </button>
                </div>
              </li>
            ))}
          </ol>
        </article>
      ))}
    </div>
  );
}
