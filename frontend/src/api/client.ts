export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

// Only in memory: a script injected into the page finds nothing in localStorage.
// After a reload, the httpOnly refresh cookie gets us a new one.
let accessToken: string | null = null;
let refreshing: Promise<boolean> | null = null;

const listeners = {
  signedOut: () => {},
  proveIdentity: async () => false,
};

// Signing out in one tab signs out the others.
const channel = "BroadcastChannel" in globalThis ? new BroadcastChannel("auth") : null;
if (channel) {
  channel.onmessage = () => {
    accessToken = null;
    listeners.signedOut();
  };
}

export function setListeners(next: Partial<typeof listeners>) {
  Object.assign(listeners, next);
}

export function setAccessToken(token: string | null) {
  accessToken = token;
}

export function signOutHere() {
  accessToken = null;
  channel?.postMessage("signed-out");
  listeners.signedOut();
}

async function send(method: Method, path: string, body?: unknown) {
  const headers: Record<string, string> = {};
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  try {
    return await fetch(`/api${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "offline", "Cannot reach the server. Check your connection");
  }
}

async function toError(response: Response) {
  const data = await response.json().catch(() => null);
  return new ApiError(
    response.status,
    data?.code ?? "unknown",
    data?.message ?? "Something went wrong. Try again",
  );
}

async function callRefresh(): Promise<boolean> {
  const response = await send("POST", "/auth/refresh");
  if (response.status === 401) return false;
  if (!response.ok) throw await toError(response);
  accessToken = (await response.json()).access_token;
  return true;
}

/** Get a new access token. Many requests can fail at once, but only one refresh runs. */
export function refresh(): Promise<boolean> {
  // The lock is shared by all tabs. They hold the same cookie, and each token works once.
  refreshing ??= (
    navigator.locks
      ? (navigator.locks.request("auth-refresh", callRefresh) as Promise<boolean>)
      : callRefresh()
  ).finally(() => {
    refreshing = null;
  });
  return refreshing;
}

const EXPIRED = ["invalid_token", "session_ended", "not_signed_in"];

export async function api<T = void>(method: Method, path: string, body?: unknown): Promise<T> {
  let response = await send(method, path, body);
  if (response.status === 401) {
    const error = await toError(response);
    if (!EXPIRED.includes(error.code)) throw error;
    if (!(await refresh())) {
      signOutHere();
      throw error;
    }
    response = await send(method, path, body);
  }
  if (response.status === 403) {
    const error = await toError(response);
    // Sensitive action: ask who it is, then repeat the request.
    if (error.code !== "reauth_required" || !(await listeners.proveIdentity())) throw error;
    response = await send(method, path, body);
  }
  if (!response.ok) throw await toError(response);
  const text = await response.text();
  return (text ? JSON.parse(text) : undefined) as T;
}
