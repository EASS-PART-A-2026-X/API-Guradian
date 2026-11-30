import { useEffect, useState } from "react";
import { request } from "./api";
import type { CodeEvidence } from "./code-findings";

interface Reference {
  file: string;
  line: number;
  explanation: string;
}
interface SavedReview {
  created_at: string;
  source_sha256: string;
  context_sha256: string;
  response: {
    provider: string;
    model: string;
    input_tokens: number;
    output_tokens: number;
    content: {
      summary: string;
      assessment: "likely_issue" | "needs_context" | "likely_intentional";
      explanation: string;
      walkthrough: Reference[];
      risk: string;
      suggestions: (Reference & {
        title: string;
        steps: string[];
        illustrative_code: string;
      })[];
      verification_steps: string[];
      limitations: string[];
    };
  };
}
interface Preview {
  target: { provider: "gemini" | "ollama"; model: string };
  context_sha256: string;
  saved_review: SavedReview | null;
  context: {
    title: string;
    snippets: { file: string; lines: { number: number; text: string }[] }[];
  };
}

export function AIReviewPanel({
  projectId,
  sha256,
  findingId,
  onNavigate,
}: {
  projectId: number;
  sha256: string;
  findingId: string;
  onNavigate: (evidence: CodeEvidence) => void;
}) {
  const [opened, setOpened] = useState(false);
  return (
    <section className="ai-review" aria-label="AI review">
      <div className="ai-review-heading">
        <div>
          <span className="eyebrow">AI REVIEW · SECOND PERSPECTIVE</span>
          <h3>Understand this finding with AI</h3>
          <p>
            A plain-language explanation, source walkthrough and suggested next
            steps from the configured AI provider.
          </p>
        </div>
        <button
          className="secondary"
          aria-expanded={opened}
          onClick={() => setOpened(!opened)}
        >
          {opened ? "Hide AI review" : "Open AI review"}
        </button>
      </div>
      {opened && (
        <ReviewBody
          key={`${projectId}:${sha256}:${findingId}`}
          projectId={projectId}
          sha256={sha256}
          findingId={findingId}
          onNavigate={onNavigate}
        />
      )}
    </section>
  );
}

function ReviewBody({
  projectId,
  sha256,
  findingId,
  onNavigate,
}: {
  projectId: number;
  sha256: string;
  findingId: string;
  onNavigate: (evidence: CodeEvidence) => void;
}) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [review, setReview] = useState<SavedReview | null>(null);
  const [ready, setReady] = useState(false);
  const [connectionDetail, setConnectionDetail] = useState("");
  const [consent, setConsent] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    let live = true;
    setLoading(true);
    setError("");
    setConsent(false);
    setPreview(null);
    setReview(null);
    const params = new URLSearchParams({
      finding_id: findingId,
      source_sha256: sha256,
    });
    Promise.all([
      request<Preview>(`/projects/${projectId}/ai-context?${params}`),
      request<{ ready: boolean; detail?: string }>("/ai/status"),
    ])
      .then(([p, status]) => {
        if (!live) return;
        setPreview(p);
        setReview(p.saved_review);
        setReady(status.ready);
        setConnectionDetail(status.detail || "");
      })
      .catch((e) => {
        if (live)
          setError(
            e instanceof Error
              ? e.message
              : "Unable to load AI review context.",
          );
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [projectId, sha256, findingId, retry]);
  async function generate() {
    if (!preview || !consent || busy) return;
    setBusy(true);
    setError("");
    try {
      const result = await request<SavedReview>(
        `/projects/${projectId}/ai-review`,
        {
          method: "POST",
          timeoutMs: 185000,
          body: JSON.stringify({
            source_sha256: sha256,
            context_sha256: preview.context_sha256,
            finding_id: findingId,
            allow_source_review: true,
            regenerate: Boolean(review),
          }),
        },
      );
      setReview(result);
    } catch (e) {
      setError(
        e instanceof Error ? e.message : "Unable to generate an AI review.",
      );
    } finally {
      setBusy(false);
    }
  }
  const jump = (reference: Reference) =>
    onNavigate({
      file: reference.file,
      line: reference.line,
      message: reference.explanation,
    });
  const content = review?.response.content;
  const cloud = preview?.target?.provider === "gemini";
  return (
    <div className="ai-review-body">
      {loading && (
        <p role="status">Loading source context and checking the AI service…</p>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {!loading && !ready && (
        <div className="ai-setup-note">
          <strong>AI is not ready</strong>
          <p>
            {connectionDetail ||
              "Start the AI service and configure its provider using the project README."}
          </p>
          <button className="secondary" onClick={() => setRetry(retry + 1)}>
            Check AI connection
          </button>
        </div>
      )}
      {preview && (
        <>
          <details className="ai-source-preview">
            <summary>
              Preview source sent to {cloud ? "Google Gemini" : "local Ollama"}{" "}
              ({preview.context.snippets.length} excerpts)
            </summary>
            <p>
              Only this finding’s metadata and the excerpts below are sent to
              {cloud
                ? "Google Gemini through our AI service"
                : "the local Ollama model"}
              . Common secret patterns are masked; review the preview for
              anything else sensitive.
            </p>
            {preview.context.snippets.map((s, i) => (
              <div key={i}>
                <h4>{s.file}</h4>
                <pre>
                  {s.lines.map((l) => `${l.number}  ${l.text}`).join("\n")}
                </pre>
              </div>
            ))}
          </details>
          {cloud && (
            <p className="ai-cloud-notice">
              Google’s free tier may use submitted content to improve its
              products. Only send code you are permitted to share.{" "}
              <a
                href="https://ai.google.dev/gemini-api/terms"
                target="_blank"
                rel="noreferrer"
              >
                Google data-use terms
              </a>
            </p>
          )}
          <label className="ai-consent">
            <input
              type="checkbox"
              checked={consent}
              onChange={(e) => setConsent(e.target.checked)}
              disabled={busy}
            />
            <span>
              Allow this finding and the previewed source excerpts to be
              {cloud
                ? "sent to Google Gemini for AI review"
                : "reviewed by local Ollama"}
              .
            </span>
          </label>
          <div className="ai-review-actions">
            <button
              className="primary"
              disabled={!ready || !consent || busy}
              onClick={() => void generate()}
            >
              {busy
                ? "Generating AI review…"
                : review
                  ? "Generate a new AI review"
                  : "Generate AI review"}
            </button>
            {busy && (
              <span role="status">
                The review may take a moment. You can keep inspecting the static
                evidence.
              </span>
            )}
          </div>
        </>
      )}
      {content && review && (
        <article
          className="ai-review-result"
          aria-label="AI-generated explanation"
        >
          <div className="ai-result-meta">
            <span className="ws-badge">AI-generated · unverified</span>
            <span>
              {review.response.provider === "gemini"
                ? "Google Gemini"
                : "Local Ollama"}{" "}
              · {review.response.model} ·{" "}
              {new Date(review.created_at).toLocaleString()}
            </span>
          </div>
          <h3>{content.summary}</h3>
          <p className="ai-assessment">
            AI assessment: {content.assessment.replaceAll("_", " ")}
          </p>
          <p>{content.explanation}</p>
          <h4>Walk through the code</h4>
          <ol>
            {content.walkthrough.map((r, i) => (
              <li key={i}>
                <button className="source-jump" onClick={() => jump(r)}>
                  {r.file}:{r.line} ↗
                </button>
                <p>{r.explanation}</p>
              </li>
            ))}
          </ol>
          <h4>Why it matters</h4>
          <p>{content.risk}</p>
          <h4>Suggested changes</h4>
          {content.suggestions.map((s, i) => (
            <section className="ai-suggestion" key={i}>
              <h4>{s.title}</h4>
              <button className="source-jump" onClick={() => jump(s)}>
                {s.file}:{s.line} ↗
              </button>
              <p>{s.explanation}</p>
              <ol>
                {s.steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ol>
              {s.illustrative_code && (
                <>
                  <small>Illustrative code · not applied or tested</small>
                  <pre>
                    <code>{s.illustrative_code}</code>
                  </pre>
                </>
              )}
            </section>
          ))}
          <h4>How to validate a change</h4>
          <ul>
            {content.verification_steps.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ul>
          <details>
            <summary>AI limitations and missing context</summary>
            <ul>
              {content.limitations.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
          </details>
          <p className="ws-footnote">
            This review explains a static finding. It does not establish
            exploitability, certify security, change your code or change the
            scanner’s severity or your review status.
          </p>
        </article>
      )}
    </div>
  );
}
