import { useState } from "react";
import "./landing.css";

const iconPaths: Record<string, string[]> = {
  "shield-check": ["M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z", "m8 12 3 3 5-6"],
  "folder-git-2": ["M3 7V5h6l2 2h10v13H3Z", "M8 12v4h7", "M15 12v4"],
  route: [
    "M6 5h10a3 3 0 0 1 0 6H8a3 3 0 0 0 0 6h10",
    "m15 14 3 3-3 3",
    "M4 3v4h4V3Z",
  ],
  "code-xml": ["m8 7-5 5 5 5", "m16 7 5 5-5 5", "m14 4-4 16"],
  "folder-up": ["M3 7V5h6l2 2h10v13H3Z", "M12 17V10m-3 3 3-3 3 3"],
  fingerprint: [
    "M5 11a7 7 0 0 1 14 0v4",
    "M8 12a4 4 0 0 1 8 0v4c0 3 1 4 2 5",
    "M11 13v3c0 3-1 5-3 6",
    "M5 15c0 2-1 4-2 5",
    "M14 19c0 2 1 3 2 4",
  ],
  "package-search": [
    "m12 3 9 5-9 5-9-5Z",
    "M3 8v10l9 5 3-2",
    "M12 13v10",
    "M17 14a3 3 0 1 0 0 6 3 3 0 0 0 0-6m2 5 3 3",
  ],
  "brain-circuit": [
    "M10 4C7 2 4 5 5 8c-4 1-3 7 0 8-1 4 3 6 5 4Z",
    "M14 4c3-2 6 1 5 4 4 1 3 7 0 8 1 4-3 6-5 4Z",
    "M7 9h3m4 6h4M7 15h3m4-6h3M12 7v10",
  ],
};

function LandingIcon({ name }: { name: string }) {
  return (
    <svg
      className="landing-icon"
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {(iconPaths[name] || iconPaths["shield-check"]).map((d, index) => (
        <path key={index} d={d} />
      ))}
    </svg>
  );
}

export function LandingPage() {
  const [step, setStep] = useState<"import" | "trace" | "review">("import");
  return (
    <div className="guardian-landing">
      <div className="ag-page sentinel">
        <a className="ag-skip" href="#landing-content">
          Skip to content
        </a>
        <header className="ag-public-header">
          <nav className="ag-nav" aria-label="Main navigation">
            <div className="ag-brand">
              <span className="ag-brand-mark">
                <LandingIcon name="shield-check" />
              </span>
              API Guardian
            </div>
            <div className="ag-nav-links">
              <a className="" href="#security-coverage">
                The product
              </a>
              <a className="" href="#how-it-works">
                How it works
              </a>
              <a className="" href="#ai-vision">
                AI review
              </a>
              <a className="" href="#questions">
                FAQ
              </a>
            </div>
            <a className="ag-cta" href="/app">
              Get started <span aria-hidden="true">↗</span>
            </a>
          </nav>
        </header>
        <main className="ag-public-content" id="landing-content">
          <div className="ag-hero ag-grid">
            <div>
              <div className="ag-tag">
                <span className="ag-dot"></span>Security starts in your source
              </div>
              <h1>
                Know what’s
                <br />
                exposed.
                <br />
                <span>Before they do.</span>
              </h1>
              <p className="ag-copy">
                Your API has a story. Follow its entry points, uncover potential
                weaknesses, and see the code behind every finding.
              </p>
              <div className="ag-actions">
                <a className="ag-cta" href="/app">
                  Get started <span aria-hidden="true">→</span>
                </a>
                <a className="ag-cta ag-ghost" href="#product-overview">
                  Explore the workflow
                </a>
              </div>
              <p className="ag-fine">
                Upload a ZIP or connect a public GitHub repository.
              </p>
            </div>
            <div>
              <div className="ag-window">
                <div className="ag-window-top">
                  <span className="ag-dots">
                    <b></b>
                    <b></b>
                    <b></b>
                  </span>
                  <span>sample/api/reports.py</span>
                  <span>Illustrative finding</span>
                </div>
                <div className="ag-code">
                  <em>@app.get</em>
                  {
                    "('/reports/{report_id}')\ndef get_report(report_id: int):\n"
                  }
                  <span className="ag-line">
                    {" "}
                    report = db.get(Report, report_id)
                  </span>{" "}
                  return report
                </div>
                <div className="ag-finding">
                  <strong>Ownership check unresolved</strong>
                  <p>
                    Follow the request value to the lookup. Review who may
                    access this record.
                  </p>
                </div>
              </div>
              <div className="ag-path">
                <span>Request input</span>→<span>Source trace</span>→
                <span>Evidence</span>
              </div>
            </div>
          </div>
          <div className="ag-frameworks">
            <span>Built for your Python APIs</span>
            <strong>FastAPI</strong>
            <strong>Flask</strong>
            <strong>Django / DRF</strong>
          </div>
          <section className="ag-section" id="product-overview">
            <div className="ag-tag">From question to evidence</div>
            <h2 style={{ marginTop: "12px" }}>
              Less guesswork. More understanding.
            </h2>
            <div className="ag-three">
              <div>
                <LandingIcon name="folder-git-2" />
                <h3>Bring your project</h3>
                <p>
                  Start with a source ZIP or a public GitHub repository. Keep
                  your workspace private to your account.
                </p>
              </div>
              <div>
                <LandingIcon name="route" />
                <h3>Follow the weak point</h3>
                <p>
                  Trace caller input through helper functions to the operation
                  that deserves your attention.
                </p>
              </div>
              <div>
                <LandingIcon name="code-xml" />
                <h3>Review a better approach</h3>
                <p>
                  Understand the finding, inspect original lines, and review a
                  safer code pattern.
                </p>
              </div>
            </div>
          </section>
          <section
            className="ag-walkthrough"
            aria-label="Product walkthrough"
            id="how-it-works"
          >
            <div className="ag-wide-heading">
              <div className="ag-tag">A review that follows your thinking</div>
              <h2>
                From your repository
                <br />
                to the line that matters.
              </h2>
              <p>
                Go from a project full of files to a finding you can understand.
                Keep the source, the trace and the next step in one place.
              </p>
            </div>
            <div className="ag-walk-grid">
              <div
                className="ag-walk-steps"
                role="group"
                aria-label="Explore the review workflow"
              >
                <button
                  className="ag-step"
                  aria-controls="sentinel-work-import"
                  type="button"
                  aria-pressed={step === "import"}
                  onClick={() => setStep("import")}
                >
                  <span className="ag-step-no">01</span>
                  <span>
                    <strong>Bring the source you have.</strong>
                    <small>
                      Upload a ZIP or import a public GitHub repository. Start a
                      static review without setting up a running API.
                    </small>
                  </span>
                </button>
                <button
                  className="ag-step"
                  aria-controls="sentinel-work-trace"
                  type="button"
                  aria-pressed={step === "trace"}
                  onClick={() => setStep("trace")}
                >
                  <span className="ag-step-no">02</span>
                  <span>
                    <strong>Follow the evidence.</strong>
                    <small>
                      Open an entry point and trace supported request values
                      through helpers to the flagged operation.
                    </small>
                  </span>
                </button>
                <button
                  className="ag-step"
                  aria-controls="sentinel-work-review"
                  type="button"
                  aria-pressed={step === "review"}
                  onClick={() => setStep("review")}
                >
                  <span className="ag-step-no">03</span>
                  <span>
                    <strong>Make your next change count.</strong>
                    <small>
                      Read the explanation, inspect the original lines and
                      review a safer pattern before changing your project.
                    </small>
                  </span>
                </button>
              </div>
              <div className="ag-window ag-work-preview">
                <div className="ag-window-top">
                  <span>guardian / review workflow</span>
                  <span>Illustrative example</span>
                </div>
                <div
                  className="ag-work-pane"
                  id="sentinel-work-import"
                  hidden={step !== "import"}
                >
                  <div className="ag-import-modes">
                    <strong>Upload ZIP</strong>
                    <span>Import from GitHub</span>
                  </div>
                  <div className="ag-dropzone">
                    <LandingIcon name="folder-up" />
                    <strong>Your next review starts here.</strong>
                    <small>Source ZIP · FastAPI / Flask / Django / DRF</small>
                  </div>
                  <p className="ag-work-caption">
                    Source is analyzed without installing dependencies or
                    executing your application.
                  </p>
                </div>
                <div
                  className="ag-work-pane"
                  id="sentinel-work-trace"
                  hidden={step !== "trace"}
                >
                  <div className="ag-request-tag">
                    {"GET /reports/{report_id}"}
                  </div>
                  <div className="ag-mini-trace">
                    <div>
                      <span>
                        <code>api/reports.py:18</code>
                        <small>Request input · report_id</small>
                      </span>
                    </div>
                    <div>
                      <span>
                        <code>api/reports.py:19</code>
                        <small>Local call · load_report(report_id)</small>
                      </span>
                    </div>
                    <div>
                      <span>
                        <code>services/reports.py:34</code>
                        <small>Record lookup · owner scope unresolved</small>
                      </span>
                    </div>
                  </div>
                  <p className="ag-work-caption">
                    A source trace you can inspect. Exploitability remains
                    unverified.
                  </p>
                </div>
                <div
                  className="ag-work-pane"
                  id="sentinel-work-review"
                  hidden={step !== "review"}
                >
                  <div className="ag-kicker">Review fix suggestion</div>
                  <p className="ag-guidance">
                    Scope the record lookup to the authenticated actor.
                  </p>
                  <pre className="ag-pattern">
                    {
                      "# Illustrative Django pattern\nreport = get_object_or_404(\n    Report,\n    pk=report_id,\n    owner=request.user,\n)"
                    }
                  </pre>
                  <p className="ag-work-caption">
                    Adapt the example to your authorization policy. Suggestions
                    never edit your uploaded source.
                  </p>
                </div>
              </div>
            </div>
          </section>
          <section
            className="ag-depth"
            aria-label="Security review coverage"
            id="security-coverage"
          >
            <div className="ag-depth-grid">
              <div>
                <div className="ag-wide-heading">
                  <div className="ag-tag">Go beyond the route list</div>
                  <h2>
                    Login is only
                    <br />
                    the first question.
                  </h2>
                  <p>
                    A route can declare authentication and still deserve a
                    closer look. Review the implementation, access boundaries
                    and unsafe code behind it.
                  </p>
                </div>
                <div className="ag-depth-visual">
                  <LandingIcon name="fingerprint" />
                  <strong>
                    Security is a chain.
                    <br />
                    Follow every link.
                  </strong>
                  <p>
                    From a declaration in your source to an observed result in
                    an authorized local lab.
                  </p>
                </div>
              </div>
              <div className="ag-layer-list">
                <div className="ag-layer">
                  <span className="ag-layer-no">01</span>
                  <div>
                    <h3>What protection is declared?</h3>
                    <p>
                      Discover supported routes, dependencies, decorators and
                      permission signals.
                    </p>
                  </div>
                </div>
                <div className="ag-layer">
                  <span className="ag-layer-no">02</span>
                  <div>
                    <h3>How is authentication implemented?</h3>
                    <p>
                      Review supported JWT validation, password handling and
                      suspicious failure paths.
                    </p>
                  </div>
                </div>
                <div className="ag-layer">
                  <span className="ag-layer-no">03</span>
                  <div>
                    <h3>Who can reach this record?</h3>
                    <p>
                      Inspect supported ownership lookups and caller-controlled
                      privilege assignments.
                    </p>
                  </div>
                </div>
                <div className="ag-layer">
                  <span className="ag-layer-no">04</span>
                  <div>
                    <h3>Where does untrusted input go?</h3>
                    <p>
                      Follow potential SQL, command, file-access and
                      outbound-request weaknesses back to their source.
                    </p>
                  </div>
                </div>
                <div className="ag-layer">
                  <span className="ag-layer-no">05</span>
                  <div>
                    <h3>What can a controlled test demonstrate?</h3>
                    <p>
                      Check specific anonymous, cross-account and invalid-token
                      access in an explicitly authorized read-only local lab.
                    </p>
                    <span className="ag-layer-badge">
                      Optional runtime verification
                    </span>
                  </div>
                </div>
              </div>
            </div>
            <div className="ag-dependencies">
              <LandingIcon name="package-search" />
              <div>
                <h3>Look at what your code depends on, too.</h3>
                <p>
                  Check supported exact package versions against OSV advisories.
                  Review manifest locations and published fixed releases, with
                  unresolved versions clearly marked.
                </p>
              </div>
            </div>
          </section>
          <section
            className="ag-ai"
            aria-label="AI-assisted security review"
            id="ai-vision"
          >
            <div>
              <div className="ag-tag">
                <span className="ag-dot"></span>Code + intelligence ·
                AI-assisted security review
              </div>
              <h2>
                Code evidence.
                <br />
                <span>AI perspective.</span>
                <br />A clearer next move.
              </h2>
              <p className="ag-ai-copy">
                Bring your code, security context and AI reasoning together.
                Understand the finding, follow the evidence and make your next
                change with a clearer perspective.
              </p>
              <div className="ag-ai-points">
                <span>Code + context</span>
                <span>Deeper understanding</span>
                <span>Human judgment</span>
              </div>
            </div>
            <div className="ag-ai-emblem" aria-hidden="true">
              <div className="ag-ai-ring">
                <div className="ag-ai-core">
                  <LandingIcon name="brain-circuit" />
                </div>
              </div>
              <span className="ag-ai-chip">{"</> Source"}</span>
              <span className="ag-ai-chip">✧ Perspective</span>
              <span className="ag-ai-chip">↗ Clarity</span>
            </div>
          </section>
          <section
            className="ag-questions"
            aria-label="Frequently asked questions"
            id="questions"
          >
            <div>
              <div className="ag-tag">Before your first review</div>
              <h2>
                A clearer picture.
                <br />
                Honest boundaries.
              </h2>
            </div>
            <div>
              <details>
                <summary className="">
                  Do I need to run or deploy my API?
                </summary>
                <p>
                  No. Static analysis starts with source from a ZIP or public
                  GitHub import. The optional controlled runtime checks require
                  a separate authorized local lab.
                </p>
              </details>
              <details>
                <summary className="">Does Guardian change my code?</summary>
                <p>
                  No. Fix suggestions are illustrative patterns for you to
                  review and adapt. Your uploaded application is not executed or
                  automatically modified.
                </p>
              </details>
              <details>
                <summary className="">
                  Does a clean report mean my API is secure?
                </summary>
                <p>
                  No. Supported patterns and coverage limits are made explicit.
                  Static findings are potential weaknesses; runtime results
                  apply only to the specific access behavior tested.
                </p>
              </details>
            </div>
          </section>
          <div className="ag-end">
            <h2>
              Your next security review
              <br />
              starts with your source.
            </h2>
            <a className="ag-cta" href="/app">
              Get started <span aria-hidden="true">→</span>
            </a>
          </div>
        </main>
        <footer className="ag-footer">
          <span>API Guardian · See the code. Understand the risk.</span>
          <span>Static evidence. Clear boundaries.</span>
        </footer>
      </div>
    </div>
  );
}
