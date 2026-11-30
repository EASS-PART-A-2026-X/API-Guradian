import { useEffect, useState } from "react";
import { request } from "./api";

interface Comment {
  id: number;
  author: string;
  author_role: string;
  content: string;
  created_at: string;
  edited_at: string | null;
  source_sha256: string;
  previous_version: boolean;
  can_edit: boolean;
  can_delete: boolean;
}
interface Discussion {
  comments: Comment[];
  activity: {
    id: number;
    actor: string;
    description: string;
    created_at: string;
    source_sha256: string;
  }[];
}
export function FindingDiscussion({
  projectId,
  findingId,
  sha256,
  refreshedAt,
}: {
  projectId: number;
  findingId: string;
  sha256: string;
  refreshedAt?: string | null;
}) {
  const [data, setData] = useState<Discussion>({ comments: [], activity: [] });
  const [content, setContent] = useState("");
  const [editing, setEditing] = useState<Comment | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const url = `/projects/${projectId}/findings/${encodeURIComponent(findingId)}/discussion`;
  const failure = (e: unknown) =>
    setError(e instanceof Error ? e.message : "Unable to load discussion.");
  async function reload() {
    setData(await request<Discussion>(url));
  }
  useEffect(() => {
    let live = true;
    setLoading(true);
    request<Discussion>(url)
      .then((d) => {
        if (live) {
          setData(d);
          setError("");
        }
      })
      .catch((e) => {
        if (live) failure(e);
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [url, sha256, refreshedAt]);
  async function save() {
    setBusy(true);
    setError("");
    try {
      await request(
        editing
          ? `/projects/${projectId}/comments/${editing.id}`
          : `/projects/${projectId}/findings/${encodeURIComponent(findingId)}/comments`,
        {
          method: editing ? "PUT" : "POST",
          body: JSON.stringify({
            content,
            source_sha256: editing?.source_sha256 || sha256,
          }),
        },
      );
      setContent("");
      setEditing(null);
      await reload();
    } catch (e) {
      failure(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="finding-discussion" aria-label="Finding discussion">
      <div className="ws-panel-heading">
        <div>
          <p className="eyebrow">HUMAN REVIEW</p>
          <h3>
            Discussion <span className="ws-badge">{data.comments.length}</span>
          </h3>
        </div>
        <button
          className="secondary"
          disabled={busy}
          onClick={() =>
            void reload()
              .then(() => setError(""))
              .catch(failure)
          }
        >
          Refresh discussion
        </button>
      </div>
      <p className="muted">
        Keep context and decisions with this finding. Each comment records its
        author and source version.
      </p>
      {loading ? (
        <p>Loading discussion…</p>
      ) : (
        !data.comments.length && (
          <p className="muted">
            No comments yet. Add the first review note below.
          </p>
        )
      )}
      {data.comments.map((c) => (
        <article
          className="finding-comment"
          key={c.id}
          aria-label={`Comment by ${c.author}`}
        >
          <div className="ws-panel-heading">
            <strong>
              @{c.author} <small>{c.author_role}</small>
            </strong>
            <small>
              {new Date(c.created_at).toLocaleString()}
              {c.edited_at ? " · edited" : ""}
            </small>
          </div>
          <small className="muted">
            Source {c.source_sha256.slice(0, 12)}
            {c.previous_version
              ? " · earlier matching source version"
              : " · current source"}
          </small>
          <p className="comment-content">{c.content}</p>
          <div className="company-actions">
            {c.can_edit && (
              <button
                className="secondary"
                disabled={busy}
                onClick={() => {
                  setEditing(c);
                  setContent(c.content);
                }}
              >
                Edit comment
              </button>
            )}
            {c.can_delete && (
              <button
                className="secondary danger"
                disabled={busy}
                onClick={async () => {
                  if (!confirm("Delete this comment?")) return;
                  setBusy(true);
                  try {
                    await request(`/projects/${projectId}/comments/${c.id}`, {
                      method: "DELETE",
                    });
                    if (editing?.id === c.id) {
                      setEditing(null);
                      setContent("");
                    }
                    await reload();
                  } catch (e) {
                    failure(e);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Delete comment
              </button>
            )}
          </div>
        </article>
      ))}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <label>
          {editing ? "Edit your comment" : "Add a comment"}
          <textarea
            rows={3}
            maxLength={4000}
            required
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="What should the team know about this finding?"
            disabled={busy}
          />
        </label>
        <div className="company-actions">
          <button className="primary" disabled={busy || !content.trim()}>
            {busy ? "Saving…" : editing ? "Save comment" : "Post comment"}
          </button>
          {editing && (
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={() => {
                setEditing(null);
                setContent("");
              }}
            >
              Cancel edit
            </button>
          )}
        </div>
      </form>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <details className="finding-activity">
        <summary>Review activity ({data.activity.length})</summary>
        <ol>
          {data.activity.map((a) => (
            <li key={a.id}>
              <strong>@{a.actor}</strong> {a.description}
              <small>
                {new Date(a.created_at).toLocaleString()} · source{" "}
                {a.source_sha256.slice(0, 12)}
              </small>
            </li>
          ))}
        </ol>
        {!data.activity.length && <p>No review activity yet.</p>}
      </details>
    </section>
  );
}
