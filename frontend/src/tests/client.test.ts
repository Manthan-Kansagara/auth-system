import { beforeEach, expect, test, vi } from "vitest";
import { api, setAccessToken, setListeners } from "../api/client";

type Answer = [status: number, body?: unknown];

/** A pretend server: answers are given in order for each path. */
function server(answers: Record<string, Answer[]>) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const path = url.replace("/api", "");
    calls.push(`${path} ${(init.headers as Record<string, string>).Authorization ?? "-"}`);
    const queue = answers[path];
    const [status, body] = queue.length > 1 ? queue.shift()! : queue[0];
    return new Response(body === undefined ? null : JSON.stringify(body), { status });
  });
  return calls;
}

const ended: Answer = [401, { code: "session_ended", message: "ended" }];
const signedOut = vi.fn();
const proveIdentity = vi.fn(async () => true);

beforeEach(() => {
  vi.clearAllMocks();
  setAccessToken("old");
  setListeners({ signedOut, proveIdentity });
});

test("an expired token is refreshed once for many requests", async () => {
  const calls = server({
    "/a": [ended, [200, "a"]],
    "/b": [ended, [200, "b"]],
    "/auth/refresh": [[200, { access_token: "new" }]],
  });
  expect(await Promise.all([api("GET", "/a"), api("GET", "/b")])).toEqual(["a", "b"]);
  expect(calls.filter((c) => c.startsWith("/auth/refresh"))).toHaveLength(1);
  expect(calls).toContain("/a Bearer new");
});

test("a failed refresh signs out", async () => {
  server({ "/a": [ended], "/auth/refresh": [ended] });
  await expect(api("GET", "/a")).rejects.toThrow("ended");
  expect(signedOut).toHaveBeenCalledOnce();
});

test("a wrong password is not treated as an expired session", async () => {
  const calls = server({
    "/auth/login": [[401, { code: "invalid_credentials", message: "Wrong" }]],
  });
  await expect(api("POST", "/auth/login", {})).rejects.toThrow("Wrong");
  expect(calls).toHaveLength(1);
});

test("a server problem during refresh does not sign out", async () => {
  server({ "/a": [ended], "/auth/refresh": [[503, { code: "unavailable", message: "Later" }]] });
  await expect(api("GET", "/a")).rejects.toThrow("Later");
  expect(signedOut).not.toHaveBeenCalled();
});

test("a sensitive action continues after proving identity", async () => {
  server({ "/me": [[403, { code: "reauth_required", message: "Confirm" }], [204]] });
  await api("DELETE", "/me");
  expect(proveIdentity).toHaveBeenCalledOnce();
});

test("a plain 403 is an error", async () => {
  server({ "/x": [[403, { code: "forbidden", message: "No" }]] });
  await expect(api("GET", "/x")).rejects.toMatchObject({ status: 403, code: "forbidden" });
  expect(proveIdentity).not.toHaveBeenCalled();
});
