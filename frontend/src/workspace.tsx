import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { request } from "./api";
import type { ApiProject } from "./api";
import { CheckBadge, SecurityChecks } from "./security-checks";
import type { CheckResult } from "./security-checks";

interface Parameter {
  name: string;
  in: string;
  required: boolean;
  description: string;
  schema: Record<string, unknown>;
  type: string;
}

interface Finding {
  rule: string;
  title: string;
  evidence: string;
  explanation: string;
  recommendation: string;
}

export interface Endpoint {
  method: string;
  path: string;
  summary: string;
  description: string;
  operation_id: string;
  tags: string[];
  deprecated: boolean;
  security: Record<string, string[]>[];
  allows_anonymous: boolean;
  parameters: Parameter[];
  request_body: Record<string, unknown> | null;
  responses: Record<string, Record<string, unknown>>;
  findings: Finding[];
}

interface Inventory {
  filename: string;
  title: string;
  version: string;
  imported_at: string;
  source_sha256: string;
  endpoints: Endpoint[];
  security_schemes: Record<string, Record<string, unknown>>;
  schemas: Record<string, unknown>;
}

function ContractNotes({ findings }: { findings: Finding[] }) {
  return (
    <div className="contract-notes">
      {findings.map((finding) => (
        <article className="contract-note" key={finding.rule}>
          <span className="review-badge">CONTRACT REVIEW</span>
          <h3>{finding.title}</h3>
          <p>{finding.explanation}</p>
          <details>
            <summary>View evidence and next steps</summary>
            <code>{finding.evidence}</code>
            <p>{finding.recommendation}</p>
          </details>
        </article>
      ))}
    </div>
  );
}

function EndpointDetail({
  endpoint,
  baseUrl,
  schemes,
  project,
  checkResult,
  onCheckResult,
  onReloadChecks,
}: {
  endpoint: Endpoint;
  baseUrl: string;
  schemes: Inventory["security_schemes"];
  project: ApiProject;
  checkResult?: CheckResult;
  onCheckResult: (result: CheckResult) => void;
  onReloadChecks: () => Promise<void>;
}) {
  const url = `${baseUrl.replace(/\/$/, "")}${endpoint.path}`;
  const [copied, setCopied] = useState(false);
  async function copyUrl() {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <section className="endpoint-detail" aria-label="Endpoint details">
      <div className="endpoint-title">
        <span className={`method method-${endpoint.method.toLowerCase()}`}>
          {endpoint.method}
        </span>
        <h2>{endpoint.path}</h2>
      </div>
      <p className="endpoint-summary">
        {endpoint.summary || endpoint.operation_id || "API operation"}
      </p>
      <SecurityChecks
        project={project}
        endpoint={endpoint}
        result={checkResult}
        onResult={onCheckResult}
        onReload={onReloadChecks}
      />
      {endpoint.description && (
        <p className="operation-description">{endpoint.description}</p>
      )}
      <div className="url-preview">
        <div>
          <span>URL PREVIEW · FROM YOUR BASE URL</span>
          <code>{url}</code>
        </div>
        <button className="secondary" onClick={copyUrl}>
          {copied ? "Copied" : "Copy URL"}
        </button>
      </div>
      <h3>Authentication</h3>
      <p>
        {endpoint.allows_anonymous
          ? "The contract permits anonymous access."
          : "The contract requires one of these authentication combinations."}
      </p>
      {endpoint.security
        .filter((requirement) => Object.keys(requirement).length > 0)
        .map((requirement, index) => (
          <div className="auth-requirement" key={index}>
            {Object.entries(requirement).map(([name, scopes]) => (
              <div key={name}>
                <strong>{name}</strong>
                <span>
                  {String(schemes[name]?.type || "")}{" "}
                  {String(schemes[name]?.scheme || "")}
                  {scopes.length > 0 && ` · scopes ${scopes.join(", ")}`}
                </span>
              </div>
            ))}
          </div>
        ))}
      <h3>
        Parameters <span className="count">{endpoint.parameters.length}</span>
      </h3>
      {endpoint.parameters.length === 0 ? (
        <p>No parameters are declared for this operation.</p>
      ) : (
        <div className="parameter-list">
          {endpoint.parameters.map((parameter) => (
            <div key={`${parameter.in}-${parameter.name}`}>
              <div>
                <code>{parameter.name}</code>
                <span className="parameter-location">{parameter.in}</span>
                <span>{parameter.required ? "Required" : "Optional"}</span>
              </div>
              <p>
                {parameter.description ||
                  String(
                    parameter.schema.type || parameter.type || "See schema",
                  )}
              </p>
              {Object.keys(parameter.schema).length > 0 && (
                <details>
                  <summary>Parameter schema</summary>
                  <pre>{JSON.stringify(parameter.schema, null, 2)}</pre>
                </details>
              )}
            </div>
          ))}
        </div>
      )}
      <h3>Request body</h3>
      {endpoint.request_body ? (
        <details>
          <summary>Inspect declared request body</summary>
          <pre>{JSON.stringify(endpoint.request_body, null, 2)}</pre>
        </details>
      ) : (
        <p>
          No OpenAPI 3 request body is declared. Swagger 2 body fields appear
          under Parameters.
        </p>
      )}
      <h3>Responses</h3>
      <div className="response-list">
        {Object.entries(endpoint.responses).map(([code, response]) => (
          <details key={code}>
            <summary>
              <code>{code}</code> {String(response.description || "Response")}
            </summary>
            <pre>{JSON.stringify(response, null, 2)}</pre>
          </details>
        ))}
      </div>
      <h3>
        Contract review notes{" "}
        <span className="count">{endpoint.findings.length}</span>
      </h3>
      {endpoint.findings.length > 0 ? (
        <ContractNotes findings={endpoint.findings} />
      ) : (
        <p>
          The current contract rules raised no review notes for this operation.
        </p>
      )}
    </section>
  );
}

export function ProjectWorkspace({ project }: { project: ApiProject }) {
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [checkResults, setCheckResults] = useState<CheckResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [importing, setImporting] = useState(false);
  const [content, setContent] = useState("");
  const [filename, setFilename] = useState("openapi.json");
  const [showImport, setShowImport] = useState(false);
  const [notice, setNotice] = useState("");
  const [query, setQuery] = useState("");
  const [method, setMethod] = useState("");
  const [reviewOnly, setReviewOnly] = useState(false);
  const [selected, setSelected] = useState("");
  const [schemaName, setSchemaName] = useState("");
  const generation = useRef(0);
  const currentSource = useRef<string | null>(null);

  async function reloadChecks() {
    setCheckResults(
      await request<CheckResult[]>(`/projects/${project.id}/checks`),
    );
  }

  function saveCheckResult(result: CheckResult) {
    if (result.source_sha256 !== currentSource.current) return;
    setCheckResults((existing) => [
      ...existing.filter(
        (item) => item.method !== result.method || item.path !== result.path,
      ),
      result,
    ]);
  }

  async function load() {
    const current = ++generation.current;
    setLoading(true);
    setError("");
    try {
      const [result, checks] = await Promise.all([
        request<Inventory | null>(`/projects/${project.id}/inventory`),
        request<CheckResult[]>(`/projects/${project.id}/checks`),
      ]);
      if (current === generation.current) {
        currentSource.current = result?.source_sha256 || null;
        setInventory(result);
        setCheckResults(checks);
      }
    } catch (failure) {
      if (current === generation.current)
        setError(
          failure instanceof Error
            ? failure.message
            : "Unable to load this workspace.",
        );
    } finally {
      if (current === generation.current) setLoading(false);
    }
  }
  useEffect(() => {
    load();
    return () => {
      generation.current += 1;
      currentSource.current = null;
    };
  }, [project.id]);

  async function importFile(file: File | undefined) {
    if (!file) return;
    setError("");
    if (file.size > 2_000_000) {
      setError("Choose a specification smaller than 2 MB.");
      return;
    }
    try {
      setContent(await file.text());
      setFilename(file.name);
    } catch {
      setError(
        "Unable to read that file. Select it again or paste the specification.",
      );
    }
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setImporting(true);
    setError("");
    try {
      const result = await request<Inventory>(
        `/projects/${project.id}/specification`,
        { method: "PUT", body: JSON.stringify({ filename, content }) },
      );
      generation.current += 1;
      currentSource.current = result.source_sha256;
      setLoading(false);
      setInventory(result);
      setCheckResults([]);
      setSelected("");
      setQuery("");
      setMethod("");
      setReviewOnly(false);
      setShowImport(false);
      setContent("");
      setNotice(
        `Imported ${result.endpoints.length} entry points from ${result.filename}.`,
      );
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Import failed. Check the specification and try again.",
      );
    } finally {
      setImporting(false);
    }
  }

  const endpoints = inventory?.endpoints || [];
  const visible = endpoints.filter(
    (endpoint) =>
      (!method || endpoint.method === method) &&
      (!reviewOnly || endpoint.findings.length > 0) &&
      `${endpoint.path} ${endpoint.summary} ${endpoint.tags.join(" ")}`
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  const selectedEndpoint =
    visible.find(
      (endpoint) => `${endpoint.method} ${endpoint.path}` === selected,
    ) ||
    visible.find((endpoint) =>
      checkResults.some(
        (result) =>
          result.method === endpoint.method &&
          result.path === endpoint.path &&
          result.status === "risk_found",
      ),
    ) ||
    visible[0];
  const reviewCount = endpoints.reduce(
    (count, endpoint) => count + endpoint.findings.length,
    0,
  );

  return (
    <div className="workspace-content">
      <a className="back-link" href="#" aria-label="All projects">
        ← All projects
      </a>
      <div className="page-heading">
        <div>
          <p className="eyebrow">API WORKSPACE</p>
          <h1>{project.name}</h1>
          <p className="subtitle">
            Explore the API’s entry points and declared security requirements.
          </p>
        </div>
        <button className="primary" onClick={() => setShowImport(!showImport)}>
          {showImport
            ? "Close import"
            : inventory
              ? "Replace specification"
              : "Import specification"}
        </button>
      </div>
      <div className="deployment-info">
        <span>DEPLOYMENT BASE URL</span>
        <code>{project.base_url}</code>
        <p>
          This is the API’s address. The imported contract provides the paths
          below.
        </p>
      </div>
      {notice && (
        <p className="success" role="status">
          {notice}
        </p>
      )}
      {error && (
        <div className="error" role="alert">
          {error}
          <button className="text-button" onClick={load}>
            Reload workspace
          </button>
        </div>
      )}
      {loading && (
        <div className="state" role="status">
          Loading API workspace…
        </div>
      )}
      {(showImport || (!loading && !inventory && !error)) && (
        <section className="import-panel" aria-labelledby="import-title">
          <div>
            <p className="eyebrow">START WITH THE CONTRACT</p>
            <h2 id="import-title">Discover your API’s entry points</h2>
            <p>
              Import an OpenAPI 3.x or Swagger 2.0 document. API Guardian reads
              its operations, parameters, responses, and authentication
              declarations.
            </p>
          </div>
          <form onSubmit={submit}>
            <label>
              OpenAPI or Swagger file
              <input
                type="file"
                accept=".json,.yaml,.yml"
                disabled={importing}
                onChange={(event) => importFile(event.target.files?.[0])}
              />
            </label>
            <label>
              Or paste JSON / YAML
              <textarea
                value={content}
                onChange={(event) => {
                  setContent(event.target.value);
                  setFilename("pasted-specification.yaml");
                }}
                rows={8}
                required
                disabled={importing}
                placeholder={
                  "openapi: 3.0.3\ninfo:\n  title: My API\n  version: 1.0.0\npaths: {}"
                }
              />
            </label>
            <p className="field-hint">
              Maximum 2 MB and 2,000 operations. Import replaces the saved
              inventory after parsing succeeds.
            </p>
            <button className="primary" disabled={importing || !content.trim()}>
              {importing ? "Reading contract…" : "Import and inspect"}
            </button>
          </form>
        </section>
      )}
      {inventory && !loading && (
        <>
          <section
            className="workspace-metrics"
            aria-label="API inventory summary"
          >
            <div>
              <strong>{endpoints.length}</strong>
              <span>Entry points</span>
            </div>
            <div>
              <strong>
                {
                  checkResults.filter((result) => result.status !== "running")
                    .length
                }
              </strong>
              <span>Entry points tested live</span>
            </div>
            <div>
              <strong>{reviewCount}</strong>
              <span>Contract review notes</span>
            </div>
            <div>
              <strong>
                {
                  checkResults.filter(
                    (result) => result.status === "risk_found",
                  ).length
                }
              </strong>
              <span>Entry points with potential live risks</span>
            </div>
          </section>
          <div className="source-strip">
            <div>
              <strong>{inventory.title}</strong>
              <span>
                OpenAPI / Swagger {inventory.version} · {inventory.filename} ·
                imported {new Date(inventory.imported_at).toLocaleString()}
              </span>
            </div>
            <button className="secondary" onClick={load}>
              Reload workspace
            </button>
          </div>
          <p className="analysis-scope">
            Select an entry point and use Run security checks to test your
            running local lab. Each result includes the checks performed and
            HTTP evidence. Contract notes describe the imported specification
            separately.
          </p>
          <div className="endpoint-toolbar">
            <input
              aria-label="Search entry points"
              type="search"
              placeholder="Search paths, summaries, or tags…"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
            <select
              aria-label="Filter by HTTP method"
              value={method}
              onChange={(event) => setMethod(event.target.value)}
            >
              <option value="">All methods</option>
              {[...new Set(endpoints.map((endpoint) => endpoint.method))]
                .sort()
                .map((item) => (
                  <option key={item}>{item}</option>
                ))}
            </select>
            <label>
              <input
                type="checkbox"
                checked={reviewOnly}
                onChange={(event) => setReviewOnly(event.target.checked)}
              />
              With review notes
            </label>
          </div>
          {visible.length > 0 && selectedEndpoint ? (
            <div className="endpoint-layout">
              <nav className="endpoint-list" aria-label="Entry points">
                {visible.map((endpoint) => (
                  <button
                    key={`${endpoint.method} ${endpoint.path}`}
                    className={endpoint === selectedEndpoint ? "selected" : ""}
                    aria-current={
                      endpoint === selectedEndpoint ? "true" : undefined
                    }
                    onClick={() =>
                      setSelected(`${endpoint.method} ${endpoint.path}`)
                    }
                  >
                    <span
                      className={`method method-${endpoint.method.toLowerCase()}`}
                    >
                      {endpoint.method}
                    </span>
                    <span>
                      <code>{endpoint.path}</code>
                      <small>
                        {endpoint.summary ||
                          endpoint.operation_id ||
                          "View operation"}
                      </small>
                      <CheckBadge
                        result={checkResults.find(
                          (result) =>
                            result.method === endpoint.method &&
                            result.path === endpoint.path,
                        )}
                      />
                    </span>
                    {endpoint.findings.length > 0 && (
                      <span
                        className="review-dot"
                        title={`${endpoint.findings.length} contract review notes`}
                      >
                        ●
                      </span>
                    )}
                  </button>
                ))}
              </nav>
              <EndpointDetail
                key={`${selectedEndpoint.method} ${selectedEndpoint.path}`}
                endpoint={selectedEndpoint}
                baseUrl={project.base_url || ""}
                schemes={inventory.security_schemes}
                project={project}
                checkResult={checkResults.find(
                  (result) =>
                    result.method === selectedEndpoint.method &&
                    result.path === selectedEndpoint.path,
                )}
                onCheckResult={saveCheckResult}
                onReloadChecks={reloadChecks}
              />
            </div>
          ) : (
            <div className="state">
              <h3>No matching entry points</h3>
              <p>
                {endpoints.length === 0
                  ? "This specification contains no HTTP operations."
                  : "Change the search or filters to explore another operation."}
              </p>
            </div>
          )}
          <details className="source-details">
            <summary>Import provenance</summary>
            <p>Source SHA-256</p>
            <code>{inventory.source_sha256}</code>
          </details>
          <details className="schema-explorer">
            <summary>
              Schema definitions ({Object.keys(inventory.schemas).length})
            </summary>
            <p>
              Look up request and response types referenced by the contract.
            </p>
            <select
              aria-label="Schema definition"
              value={schemaName}
              onChange={(event) => setSchemaName(event.target.value)}
            >
              <option value="">Choose a schema</option>
              {Object.keys(inventory.schemas)
                .sort()
                .map((name) => (
                  <option key={name}>{name}</option>
                ))}
            </select>
            {schemaName && (
              <pre>
                {JSON.stringify(inventory.schemas[schemaName], null, 2)}
              </pre>
            )}
          </details>
        </>
      )}
    </div>
  );
}
