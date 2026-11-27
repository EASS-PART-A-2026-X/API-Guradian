import { useState } from "react";
import { request } from "./api";
import { SourceViewer } from "./source-investigation";

interface Location {
  file: string;
  line: number;
}
interface Package {
  id: string;
  name: string;
  ecosystem: string;
  version: string | null;
  declaration: string;
  locations: Location[];
}
export interface DependencyInventory {
  packages: Package[];
  manifests: string[];
  notices: string[];
}
export interface DependencyScan {
  source_sha256: string;
  checked_at: string;
  status: string;
  queried_packages: number;
  unresolved_packages: number;
  advisories: {
    id: string;
    package_id: string;
    aliases: string[];
    summary: string;
    severity: string;
    fixed_versions: string[];
    details_available: boolean;
    modified: string | null;
  }[];
  notices: string[];
}

export function DependencyPanel({
  projectId,
  sha256,
  inventory,
  scan,
  sourceAvailable,
  onReload,
}: {
  projectId: number;
  sha256: string;
  inventory: DependencyInventory | null;
  scan: DependencyScan | null;
  sourceAvailable: boolean;
  onReload: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [focus, setFocus] = useState<Location | null>(null);
  const [query, setQuery] = useState("");
  async function lookup() {
    setError("");
    setBusy(true);
    try {
      await request(`/projects/${projectId}/dependency-scan`, {
        method: "POST",
        timeoutMs: 30000,
        body: JSON.stringify({
          source_sha256: sha256,
          allow_package_lookup: true,
        }),
      });
      await onReload();
    } catch (failure) {
      setError(
        failure instanceof Error
          ? failure.message
          : "Dependency lookup failed.",
      );
    } finally {
      setBusy(false);
    }
  }
  const current = scan?.source_sha256 === sha256 ? scan : null;
  const packages = inventory?.packages || [];
  const advisories = current?.advisories || [];
  const shown = packages.filter((p) =>
    `${p.name} ${p.version || ""} ${p.ecosystem}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  return (
    <section className="dependency-panel" aria-label="Dependency security">
      <div className="dashboard-heading">
        <div>
          <span className="eyebrow">SUPPLY CHAIN REVIEW</span>
          <h2>Dependency security</h2>
          <p>
            Inspect declared packages and check exact versions against known
            advisories.
          </p>
        </div>
        <button
          className="primary"
          disabled={busy || !inventory || !packages.some((p) => p.version)}
          onClick={lookup}
        >
          {busy ? "Checking OSV…" : "Scan dependencies with OSV"}
        </button>
      </div>
      <p className="muted">
        Scanning sends supported package names, ecosystems and exact versions to
        OSV. Source code, manifest contents, URLs and credentials are not sent.
        No packages are installed.
      </p>
      {!inventory ? (
        <p>
          Re-import this project to collect dependency manifests from the ZIP or
          GitHub archive.
        </p>
      ) : (
        <p>
          {inventory.manifests.length} manifests ·{" "}
          {packages.filter((p) => p.version).length} exact versions ·{" "}
          {packages.filter((p) => !p.version).length} unresolved declarations.
          Version ranges are not guessed.
        </p>
      )}
      {error && (
        <p role="alert">
          {error} Saved results remain available. Reload analysis if completion
          is uncertain.
        </p>
      )}
      {current ? (
        <div className={`dependency-scan-state scan-${current.status}`}>
          <h3>
            {current.status === "complete"
              ? "Lookup completed"
              : current.status === "not_checked"
                ? "No versions checked"
                : "Partial lookup — review coverage"}
          </h3>
          <p>
            {new Date(current.checked_at).toLocaleString()} ·{" "}
            {current.queried_packages} versions queried · {advisories.length}{" "}
            package/advisory matches
          </p>
          {!advisories.length && (
            <p>
              No advisory matches were returned for the queried versions.
              Unresolved packages and unsupported manifests remain unchecked.
            </p>
          )}
          {current.notices.map((notice) => (
            <p className="muted" key={notice}>
              {notice}
            </p>
          ))}
        </div>
      ) : (
        <p className="dependency-unscanned">
          Not scanned against OSV for this source version.
        </p>
      )}
      {advisories.length > 0 && (
        <div className="dependency-advisories">
          {advisories.map((advisory) => {
            const pkg = packages.find((p) => p.id === advisory.package_id);
            return (
              <article
                key={`${advisory.package_id}:${advisory.id}`}
                className="dependency-advisory"
              >
                <span className="finding-kicker">
                  KNOWN PACKAGE ADVISORY ·{" "}
                  {advisory.severity === "unknown"
                    ? "UNRATED"
                    : advisory.severity.toUpperCase()}
                </span>
                <h3>
                  {pkg?.name} {pkg?.version}
                </h3>
                <a
                  href={`https://osv.dev/vulnerability/${encodeURIComponent(advisory.id)}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {advisory.id} ↗
                </a>
                <p>{advisory.summary}</p>
                {advisory.aliases.length > 0 && (
                  <p>Aliases: {advisory.aliases.join(", ")}</p>
                )}
                <p>
                  {advisory.fixed_versions.length
                    ? `Advisory-listed fixed releases: ${advisory.fixed_versions.join(", ")}. Choose a compatible release and review all applicable advisories.`
                    : "No fixed release was supplied by the retrieved advisory details. Review the advisory before choosing a mitigation."}
                </p>
                <p className="muted">
                  This is a package-version match, not a demonstrated endpoint
                  vulnerability. Update the manifest/lockfile, test
                  compatibility, then upload and scan again.
                </p>
                {pkg?.locations.map((loc) => (
                  <button
                    key={`${loc.file}:${loc.line}`}
                    className="source-jump"
                    onClick={() => setFocus(loc)}
                  >
                    {loc.file}:{loc.line} ↗
                  </button>
                ))}
              </article>
            );
          })}
        </div>
      )}
      <details>
        <summary>Package inventory ({packages.length})</summary>
        <label>
          Search dependencies
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
        <div className="dependency-table">
          <table>
            <thead>
              <tr>
                <th>Package</th>
                <th>Declared version</th>
                <th>Manifest location</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((pkg) => (
                <tr key={pkg.id}>
                  <td>
                    {pkg.name}
                    <small>{pkg.ecosystem}</small>
                  </td>
                  <td>{pkg.version || "Unresolved"}</td>
                  <td>
                    {pkg.locations.map((loc) => (
                      <button
                        className="source-jump"
                        key={`${loc.file}:${loc.line}`}
                        onClick={() => setFocus(loc)}
                      >
                        {loc.file}:{loc.line}
                      </button>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
      {focus && (
        <SourceViewer
          projectId={projectId}
          sha256={sha256}
          available={sourceAvailable}
          focus={focus}
          evidence={[
            {
              ...focus,
              message: "Dependency declaration found in this manifest.",
            },
          ]}
        />
      )}
      {inventory && (
        <details>
          <summary>Manifest coverage and limitations</summary>
          {inventory.manifests.map((file) => (
            <p key={file}>
              <code>{file}</code>
            </p>
          ))}
          {inventory.notices.map((notice) => (
            <p key={notice}>{notice}</p>
          ))}
        </details>
      )}
    </section>
  );
}
