import { browserSupportsWebAuthn, startAuthentication } from "@simplewebauthn/browser";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Navigate, useLocation, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { LoginResult, Provider } from "../api/types";
import { useAuth } from "../components/auth";
import { Action, CodeField, Field, Form, Notice, Problem } from "../components/ui";
import { AuthPage } from "./AuthPage";

const OAUTH_ERRORS: Record<string, string> = {
  email_not_verified: "The provider has not verified your email address",
  account_suspended: "This account is suspended",
  identity_in_use: "That account is linked to another user",
};

export function Login() {
  const { me, finishLogin } = useAuth();
  const [byLink, setByLink] = useState(false);
  const [sentTo, setSentTo] = useState("");
  const [query] = useSearchParams();
  const oauthError = query.get("error");
  const providers = useQuery({
    queryKey: ["providers"],
    queryFn: () => api<Provider[]>("GET", "/auth/oauth/providers"),
  });

  if (me) return <Navigate to="/" replace />;

  async function withPasskey() {
    const { challenge_id, options } = await api<{ challenge_id: string; options: never }>(
      "POST",
      "/auth/passkey/options",
    );
    const credential = await startAuthentication({ optionsJSON: options }).catch(() => {
      throw new Error("No passkey was used");
    });
    await finishLogin(await api("POST", "/auth/passkey/verify", { challenge_id, credential }));
  }

  return (
    <AuthPage
      title="Sign in"
      footer={
        <>
          New here? <Link to="/signup">Create an account</Link>
        </>
      }
    >
      {oauthError && (
        <Problem
          error={new Error(OAUTH_ERRORS[oauthError] ?? "Sign-in with this provider did not work")}
        />
      )}
      {sentTo ? (
        <Notice>If {sentTo} has an account, a sign-in link is on its way.</Notice>
      ) : byLink ? (
        <Form
          key="link"
          submit="Email me a link"
          onSubmit={async ({ email }) => {
            await api("POST", "/auth/magic-link", { email });
            setSentTo(email);
          }}
        >
          <Field label="Email" name="email" type="email" autoComplete="email" required autoFocus />
        </Form>
      ) : (
        <Form
          key="password"
          submit="Sign in"
          onSubmit={async ({ email, password, remember }) =>
            finishLogin(
              await api<LoginResult>("POST", "/auth/login", {
                email,
                password,
                remember: remember === "on",
              }),
            )
          }
        >
          <Field label="Email" name="email" type="email" autoComplete="username" required />
          <Field
            label="Password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
          <div className="row">
            <label className="check">
              <input type="checkbox" name="remember" /> Remember me
            </label>
            <Link to="/forgot-password">Forgot password?</Link>
          </div>
        </Form>
      )}
      <div className="or">or</div>
      <div className="stack">
        {browserSupportsWebAuthn() && <Action onClick={withPasskey}>Use a passkey</Action>}
        <button
          type="button"
          onClick={() => {
            setByLink(!byLink);
            setSentTo("");
          }}
        >
          {byLink ? "Use a password" : "Email me a sign-in link"}
        </button>
        {providers.data?.map((p) => (
          <a key={p.name} className="button" href={`/api/auth/oauth/${p.name}/start`}>
            Continue with {p.label}
          </a>
        ))}
      </div>
    </AuthPage>
  );
}

export function LoginVerify() {
  const { me, finishLogin } = useAuth();
  const { hash } = useLocation();
  const [backup, setBackup] = useState(false);
  const mfa_token = new URLSearchParams(hash.slice(1)).get("token");
  if (me) return <Navigate to="/" replace />;
  if (!mfa_token) return <Navigate to="/login" replace />;
  return (
    <AuthPage
      title="Two-step verification"
      intro={backup ? "Enter one of your backup codes." : "Enter the code from your app."}
      footer={<Link to="/login">Back to sign in</Link>}
    >
      <Form
        submit="Continue"
        onSubmit={async ({ code }) =>
          finishLogin(await api<LoginResult>("POST", "/auth/mfa", { mfa_token, code }))
        }
      >
        {backup ? (
          <CodeField key="b" label="Backup code" inputMode="text" autoComplete="off" autoFocus />
        ) : (
          <CodeField key="t" autoFocus />
        )}
      </Form>
      <button type="button" className="link" onClick={() => setBackup(!backup)}>
        {backup ? "Use my authenticator app" : "Use a backup code"}
      </button>
    </AuthPage>
  );
}
