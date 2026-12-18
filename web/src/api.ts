// SPDX-License-Identifier: Apache-2.0
// The portal's only way to the server: the public REST API under /api/v1.

/** CSRF guard the server requires on cookie-authenticated writes (see internal/auth). */
const csrfHeader = "X-Stashyard-Request";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** The request field the error is about, when the server names one (the error body's "field"), such as
     * "remote.url". Forms show the message next to that field. */
    readonly field?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** Called when a request finds the session gone, so the app can show the sign-in page. */
let onUnauthenticated: () => void = () => {};
export function setUnauthenticatedHandler(fn: () => void) {
  onUnauthenticated = fn;
}

/** The field a JSON error body names, if any. */
function errorField(data: unknown): string | undefined {
  if (data && typeof data === "object" && "field" in data) {
    const f = (data as { field: unknown }).field;
    if (typeof f === "string" && f) return f;
  }
  return undefined;
}

/** The server's error message from a JSON error body, or the HTTP status. */
function errorMessage(data: unknown, status: number, statusText: string): string {
  if (data && typeof data === "object" && "error" in data) return String((data as { error: unknown }).error);
  return `${status} ${statusText}`.trim();
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET" && method !== "HEAD") headers[csrfHeader] = "1";
  let payload: BodyInit | undefined;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch("/api/v1" + path, { method, headers, body: payload, credentials: "same-origin" });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = undefined;
    }
  }
  if (!res.ok) {
    const msg = errorMessage(data, res.status, res.statusText);
    if (res.status === 401 && !path.startsWith("/auth/")) onUnauthenticated();
    throw new ApiError(res.status, msg, errorField(data));
  }
  return data as T;
}

/** The page size the portal asks list endpoints for (search, blocked downloads, trash); a full page means there may
 * be more. */
export const listLimit = 200;

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body),
  del: <T = void>(path: string) => request<T>("DELETE", path),
};

/** Builds a query string from the defined, non-empty values. */
/**
 * Builds an API path, encoding every interpolated value as one path segment: apiPath`/repositories/${name}`. Route
 * parameters come from the address bar, so a value like "../users/bob?" must not reach other API paths.
 */
export function apiPath(strings: TemplateStringsArray, ...values: (string | number)[]): string {
  return strings.reduce(
    (out, s, i) => out + s + (i < values.length ? encodeURIComponent(String(values[i])) : ""),
    "",
  );
}

export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? "?" + s : "";
}

/** The URL clients use to download (and upload) an artifact. */
export function artifactURL(format: string, repo: string, path: string): string {
  return `/${format}/${encodeURIComponent(repo)}/${path.split("/").map(encodeURIComponent).join("/")}`;
}

/**
 * Uploads a file as the request body, reporting progress: with PUT to a repository path, or with POST to a format's
 * publish endpoint. Resolves with the response body.
 */
export function upload(
  url: string,
  file: Blob,
  onProgress: (fraction: number) => void,
  signal?: AbortSignal,
  method: "PUT" | "POST" = "PUT",
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url);
    xhr.setRequestHeader(csrfHeader, "1");
    xhr.setRequestHeader("Content-Type", file.type || "application/octet-stream");
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      let data: unknown;
      try {
        data = JSON.parse(xhr.responseText);
      } catch {
        data = undefined;
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
      else {
        const msg = errorMessage(data, xhr.status, xhr.statusText);
        reject(new ApiError(xhr.status, msg));
      }
    };
    xhr.onerror = () => reject(new ApiError(0, "network error"));
    xhr.onabort = () => reject(new ApiError(0, "upload cancelled"));
    signal?.addEventListener("abort", () => xhr.abort());
    xhr.send(file);
  });
}
