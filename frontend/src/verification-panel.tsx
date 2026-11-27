import { useEffect, useState } from "react";
import { request } from "./api";
import type { EntryPoint } from "./source-investigation";

interface Result {
  id: string;
  source_sha256: string;
  target_origin: string;
  status: "running" | "demonstrated" | "not_reproduced" | "inconclusive";
  started_at: string;
  controls_passed: boolean;
  scope: string;
  observations: { test: string; outcome: string; detail: string }[];
  requests: {
    label: string;
    url: string;
    status_code: number | null;
    bytes_inspected: number;
    elapsed_ms: number;
    error: string | null;
  }[];
}

const names = {
  running: "Running",
  demonstrated: "Unauthorized access demonstrated",
  not_reproduced: "Bypass not reproduced in this test",
  inconclusive: "Inconclusive",
};

export function VerificationPanel({
  projectId,
  sha256,
  entry,
}: {
  projectId: number;
  sha256: string;
  entry: EntryPoint;
}) {
  const [origin, setOrigin] = useState("http://127.0.0.1:8013");
  const [identityPath, setIdentityPath] = useState("/me");
  const [owner, setOwner] = useState("");
  const [other, setOther] = useState("");
  const [marker, setMarker] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [selectors, setSelectors] = useState({
    identity_field: "id",
    owner_field: "owner_id",
    marker_field: "guardian_canary",
  });
  const [query, setQuery] = useState("{}");
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [history, setHistory] = useState<Result[]>([]);
  const [refresh, setRefresh] = useState(0);
  const supported = entry.method === "GET" && entry.path_kind !== "regex";
  const parameters = [
    ...entry.path.matchAll(
      /\{([A-Za-z_]\w*)(?::[^}]+)?\}|<(?:(?:int|str|slug|uuid|path):)?([A-Za-z_]\w*)>/g,
    ),
  ].map((m) => m[1] || m[2]);
  const endpoint = `/projects/${projectId}/verifications`;
  useEffect(() => {
    let active = true;
    request<Result[]>(`${endpoint}?endpoint_id=${entry.id}`)
      .then((rows) => {
        if (active) setHistory(rows);
      })
      .catch((failure) => {
        if (active) setError(failure.message);
      });
    return () => {
      active = false;
    };
  }, [endpoint, sha256, entry.id, refresh]);
  async function run(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    let queryValues: unknown;
    try {
      queryValues = JSON.parse(query);
      if (
        !queryValues ||
        Array.isArray(queryValues) ||
        typeof queryValues !== "object" ||
        Object.values(queryValues).some((v) => typeof v !== "string")
      )
        throw new Error();
    } catch {
      setError(
        'Query test values must be a JSON object with string values, for example {"page":"1"}.',
      );
      return;
    }
    setBusy(true);
    try {
      const result = await request<Result>(endpoint, {
        method: "POST",
        timeoutMs: 45000,
        body: JSON.stringify({
          request_id: crypto.randomUUID(),
          source_sha256: sha256,
          endpoint_id: entry.id,
          target_origin: origin,
          identity_path: identityPath,
          owner_token: owner,
          other_token: other,
          private_marker: marker,
          path_values: Object.fromEntries(
            parameters.map((p) => [p, values[p] || ""]),
          ),
          query_values: queryValues,
          ...selectors,
          authorized: consent,
          isolated_read_only_lab: consent,
          expected_private: consent,
        }),
      });
      setHistory((rows) =>
        [result, ...rows.filter((row) => row.id !== result.id)].slice(0, 20),
      );
      window.dispatchEvent(new Event("verification-saved"));
    } catch (failure) {
      setError(
        `${failure instanceof Error ? failure.message : "Verification failed."} Refresh verification history before starting another run if completion is uncertain.`,
      );
    } finally {
      setBusy(false);
      setOwner("");
      setOther("");
      setMarker("");
    }
  }
  return (
    <details className="verification-panel">
      <summary>Level 5 · Controlled runtime verification</summary>
      <p>
        Check one synthetic private record in an isolated local lab. This
        optional step sends at most eight read-only requests after lab and
        identity controls. Static uploads remain available without a running
        application.
      </p>
      {!supported ? (
        <p>Runtime verification supports resolved GET entry points only.</p>
      ) : (
        <form onSubmit={run}>
          <details>
            <summary>Start the included demo lab</summary>
            <p>
              In a separate terminal inside <code>backend</code>, run:
            </p>
            <pre>
              <code>
                .\.venv\Scripts\python.exe -m uvicorn app.verification_lab:app
                --host 127.0.0.1 --port 8013
              </code>
            </pre>
            <p>
              Upload <code>backend/examples/verification-lab-source.zip</code>{" "}
              to a project, then select a records entry point. The protected
              route denies access; the vulnerable variants demonstrate gaps.
              Other labs must implement the documented attestation and identity
              controls and be enabled by the backend administrator.
            </p>
          </details>
          <div className="verification-fields">
            <label>
              Isolated lab origin
              <input
                required
                value={origin}
                onChange={(e) => setOrigin(e.target.value)}
                disabled={busy}
              />
            </label>
            <label>
              Identity endpoint path
              <input
                required
                value={identityPath}
                onChange={(e) => setIdentityPath(e.target.value)}
                disabled={busy}
              />
            </label>
            {parameters.map((p) => (
              <label key={p}>
                Synthetic path value: {p}
                <input
                  required
                  maxLength={128}
                  value={values[p] || ""}
                  onChange={(e) =>
                    setValues((v) => ({ ...v, [p]: e.target.value }))
                  }
                  disabled={busy}
                />
              </label>
            ))}
            <label>
              Owner bearer token
              <input
                required
                type="password"
                autoComplete="off"
                minLength={16}
                maxLength={4096}
                value={owner}
                onChange={(e) => setOwner(e.target.value)}
                disabled={busy}
              />
            </label>
            <label>
              Other account bearer token
              <input
                required
                type="password"
                autoComplete="off"
                minLength={16}
                maxLength={4096}
                value={other}
                onChange={(e) => setOther(e.target.value)}
                disabled={busy}
              />
            </label>
            <label>
              Private synthetic canary marker
              <input
                required
                type="password"
                autoComplete="off"
                minLength={16}
                maxLength={128}
                value={marker}
                onChange={(e) => setMarker(e.target.value)}
                disabled={busy}
              />
            </label>
          </div>
          <details>
            <summary>Response fields and query test values</summary>
            <p>
              Dot-separated JSON object keys. The owner response must match both
              its identity and your private marker.
            </p>
            {Object.entries(selectors).map(([key, value]) => (
              <label key={key}>
                {key.replaceAll("_", " ")}
                <input
                  required
                  value={value}
                  onChange={(e) =>
                    setSelectors((s) => ({ ...s, [key]: e.target.value }))
                  }
                  disabled={busy}
                />
              </label>
            ))}
            <label>
              Query test values
              <textarea
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                disabled={busy}
                maxLength={7000}
              />
            </label>
          </details>
          {/^\/(?:vulnerable\/|anonymous\/|broken-token\/)?records\/\{record_id\}$/.test(
            entry.path,
          ) && (
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={() => {
                setOrigin("http://127.0.0.1:8013");
                setValues({ record_id: "1" });
                setIdentityPath("/me");
                setOwner("guardian-demo-owner-token-2026");
                setOther("guardian-demo-other-token-2026");
                setMarker("guardian-demo-private-marker-2026");
                setQuery("{}");
                setSelectors({
                  identity_field: "id",
                  owner_field: "owner_id",
                  marker_field: "guardian_canary",
                });
              }}
            >
              Use included demo lab values
            </button>
          )}
          <label className="verification-consent">
            <input
              type="checkbox"
              required
              checked={consent}
              onChange={(e) => setConsent(e.target.checked)}
              disabled={busy}
            />
            I am authorized to test this isolated, read-only lab. This is a
            synthetic record private to the owner; the other account must not
            access it.
          </label>
          <p className="muted">
            Bearer tokens and marker are cleared after the run and are never
            saved in verification history. Use disposable lab credentials.
          </p>
          <button className="primary" disabled={busy || !consent}>
            {busy
              ? "Verifying controls and access…"
              : "Run controlled verification"}
          </button>
        </form>
      )}
      {error && <p role="alert">{error}</p>}
      <button
        type="button"
        className="secondary"
        disabled={busy}
        onClick={() => {
          setError("");
          setRefresh((n) => n + 1);
        }}
      >
        Refresh verification history
      </button>
      {history.map((result) => (
        <article
          className={`verification-result verification-${result.status}`}
          key={result.id}
        >
          <h3>{names[result.status]}</h3>
          <p>
            {new Date(result.started_at).toLocaleString()} ·{" "}
            {result.target_origin}
          </p>
          <p>
            Source SHA-256: <code>{result.source_sha256}</code>
          </p>
          <p>
            Identity and canary controls:{" "}
            {result.controls_passed ? "passed" : "not established"}
          </p>
          {result.observations.map((item) => (
            <div key={item.test}>
              <h4>
                {item.test.replaceAll("_", " ")} ·{" "}
                {item.outcome.replaceAll("_", " ")}
              </h4>
              <p>{item.detail}</p>
            </div>
          ))}
          <details>
            <summary>HTTP evidence ({result.requests.length} requests)</summary>
            <ul>
              {result.requests.map((item, index) => (
                <li key={index}>
                  {item.label}: HTTP {item.status_code ?? "unavailable"} ·{" "}
                  {item.elapsed_ms} ms · {item.bytes_inspected} bytes inspected
                  {item.error && ` · ${item.error}`}
                  <br />
                  <code>{item.url}</code>
                </li>
              ))}
            </ul>
          </details>
          <p className="muted">{result.scope}</p>
        </article>
      ))}
    </details>
  );
}
