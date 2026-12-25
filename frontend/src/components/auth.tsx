import { useQueryClient } from "@tanstack/react-query";
import { createContext, use, useCallback, useEffect, useState, type ReactNode } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { api, refresh, setAccessToken, setListeners, signOutHere } from "../api/client";
import type { LoginResult, Me } from "../api/types";
import { Loading, Problem } from "./ui";

type Auth = {
  me: Me | null;
  reload: () => Promise<void>;
  finishLogin: (result: LoginResult) => Promise<void>;
  logout: () => Promise<void>;
};

const AuthContext = createContext<Auth | null>(null);

export function useAuth() {
  const auth = use(AuthContext);
  if (!auth) throw new Error("useAuth needs AuthProvider");
  return auth;
}

/** The signed-in person. Only for pages inside RequireAuth. */
export function useMe() {
  const { me } = useAuth();
  if (!me) throw new Error("useMe needs RequireAuth");
  return me;
}

const RETURN_TO = "return-to";
let lastUser: string | null = null; // who was signed in when a page was left

function readReturnTo(userId: string): string {
  const saved = JSON.parse(sessionStorage.getItem(RETURN_TO) ?? "null");
  // Someone else on the same computer must not land on the page of the person before.
  const usable = saved && (saved.user === null || saved.user === userId);
  return usable ? saved.path : "/organizations";
}

/** "/" sends people on to the page they first asked for. Every sign-in method ends here. */
export function Home() {
  const { id } = useMe();
  const [next] = useState(() => readReturnTo(id));
  useEffect(() => sessionStorage.removeItem(RETURN_TO), []);
  return <Navigate to={next} replace />;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "failed">("loading");
  const navigate = useNavigate();
  const cache = useQueryClient();

  const reload = useCallback(async () => {
    const person = await api<Me>("GET", "/me");
    lastUser = person.id;
    setMe(person);
  }, []);

  useEffect(() => {
    setListeners({
      signedOut: () => {
        setMe(null);
        cache.clear(); // the next person on this computer must not see old data
      },
    });
    // The access token is gone after a page load. The cookie may still be good.
    refresh()
      .then((ok) => (ok ? reload() : undefined))
      .then(
        () => setState("ready"),
        () => setState("failed"),
      );
  }, [cache, reload]);

  const finishLogin = useCallback(
    async (result: LoginResult) => {
      if (result.status === "mfa_required") {
        navigate(`/login/verify#token=${result.mfa_token}`);
        return;
      }
      cache.clear();
      setAccessToken(result.access_token);
      await reload(); // sets `me`, and the sign-in pages then redirect to "/"
    },
    [cache, navigate, reload],
  );

  const logout = useCallback(async () => {
    await api("POST", "/auth/logout");
    signOutHere();
    navigate("/login");
  }, [navigate]);

  if (state === "loading") return <Loading />;
  if (state === "failed")
    return (
      <main className="narrow">
        <Problem error={new Error("The server is not available. Reload the page to try again")} />
      </main>
    );
  return <AuthContext value={{ me, reload, finishLogin, logout }}>{children}</AuthContext>;
}

/** Hides pages from visitors. This is only convenience: the API checks every request itself. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { me } = useAuth();
  const { pathname, hash } = useLocation();
  if (me) return children;
  if (pathname !== "/")
    sessionStorage.setItem(RETURN_TO, JSON.stringify({ path: pathname + hash, user: lastUser }));
  return <Navigate to="/login" replace />;
}
