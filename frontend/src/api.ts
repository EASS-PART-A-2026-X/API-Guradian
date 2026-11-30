export class ApiError extends Error {
  uncertain: boolean;
  status?: number;

  constructor(message: string, uncertain = false, status?: number) {
    super(message);
    this.uncertain = uncertain;
    this.status = status;
  }
}

export interface ApiProject {
  id: number;
  name: string;
  base_url: string | null;
  description: string | null;
  company_id?: number | null;
}

let activeCompanyId: number | null = null;
export function setRequestCompany(id: number | null) {
  activeCompanyId = id;
}

interface ValidationError {
  loc?: (string | number)[];
  msg: string;
}
type RequestOptions = RequestInit & { timeoutMs?: number };

export function request(
  path: string,
  options: RequestOptions & { method: "DELETE" },
): Promise<null>;
export function request<T>(path: string, options?: RequestOptions): Promise<T>;
export async function request(
  path: string,
  options: RequestOptions = {},
): Promise<unknown> {
  const writing = Boolean(options.method && options.method !== "GET");
  const { timeoutMs = 10000, ...fetchOptions } = options;
  let response;
  try {
    response = await fetch(`/api${path}`, {
      ...fetchOptions,
      headers: {
        ...(activeCompanyId !== null && !path.startsWith("/auth")
          ? { "X-Company-ID": String(activeCompanyId) }
          : {}),
        "Content-Type":
          options.body instanceof Blob ? "application/zip" : "application/json",
        "X-API-Guardian": "1",
      },
      credentials: "same-origin",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw new ApiError(
      writing
        ? "The server did not confirm this change. Refresh the project list to check whether it was saved before trying again."
        : "Cannot reach the backend. Start it, then choose Refresh to reconnect.",
      writing,
    );
  }
  if (!response.ok) {
    if (response.status === 401) {
      if (!path.startsWith("/auth"))
        window.dispatchEvent(new Event("session-expired"));
      throw new ApiError(
        path === "/auth/login"
          ? "Incorrect username or password."
          : "Your session has expired. Please sign in again.",
        false,
        401,
      );
    }
    if (
      [403, 409, 429].includes(response.status) ||
      ((path.endsWith("/github-import") ||
        path.endsWith("/dependency-scan") ||
        path.endsWith("/ai-review") ||
        path.includes("/ai-context?")) &&
        [502, 503, 504].includes(response.status))
    ) {
      const body: { detail?: string } = await response.json();
      throw new ApiError(
        body.detail || "The request could not be completed.",
        false,
        response.status,
      );
    }
    if (response.status === 422) {
      const body: { detail?: ValidationError[] | string } =
        await response.json();
      if (typeof body.detail === "string") throw new ApiError(body.detail);
      const messages = (body.detail || []).map((error) => {
        const field = String(error.loc?.at(-1) || "Input").replaceAll("_", " ");
        return `${field}: ${error.msg.replace(/^Value error, /, "")}`;
      });
      throw new ApiError(
        messages.join(". ") || "Check the project fields and try again.",
      );
    }
    if (response.status === 404) {
      if (
        path.startsWith("/companies") ||
        path.startsWith("/company-invitations")
      ) {
        const body = await response.json();
        throw new ApiError(
          body.detail || "Company resource not found.",
          false,
          404,
        );
      }
      if (path.includes("/source-file?")) {
        const body: { detail?: string } = await response.json();
        throw new ApiError(
          body.detail || "Source file is unavailable.",
          false,
          404,
        );
      }
      throw new ApiError(
        "This project no longer exists. Refresh the list to see the latest projects.",
      );
    }
    throw new ApiError(
      writing
        ? "The server could not confirm this change. Refresh the list to check its outcome before trying again."
        : "The backend is unavailable. Start it, then choose Refresh to reconnect.",
      writing,
    );
  }
  if (response.status === 204) return null;
  try {
    return await response.json();
  } catch {
    throw new ApiError(
      "The server returned an unreadable reply. Refresh the list to check the latest state.",
      writing,
    );
  }
}
