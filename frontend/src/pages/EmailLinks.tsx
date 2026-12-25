/* Pages opened from emails. Each needs a click: mail scanners open links, and a link that
   works by itself would be used up before the person sees it. */
import { useState, type ReactNode } from "react";
import { Link, Navigate, useLocation } from "react-router-dom";
import { api } from "../api/client";
import type { LoginResult } from "../api/types";
import { useAuth } from "../components/auth";
import { Field, Form, Notice, Problem } from "../components/ui";
import { AuthPage } from "./AuthPage";
import { NewPassword } from "./Signup";

function useLinkToken() {
  return new URLSearchParams(useLocation().hash.slice(1)).get("token");
}

const toLogin = <Link to="/login">Go to sign in</Link>;

function LinkPage({
  title,
  intro,
  submit,
  done,
  children,
  onSubmit,
}: {
  title: string;
  intro: string;
  submit: string;
  done?: string;
  children?: ReactNode;
  onSubmit: (token: string, values: Record<string, string>) => Promise<unknown>;
}) {
  const token = useLinkToken();
  const [finished, setFinished] = useState(false);
  return (
    <AuthPage title={title} intro={finished ? undefined : intro} footer={toLogin}>
      {!token ? (
        <Problem error={new Error("This link is not complete. Open it from the email again")} />
      ) : finished && done ? (
        <Notice>{done}</Notice>
      ) : (
        <Form
          submit={submit}
          onSubmit={async (values) => {
            await onSubmit(token, values);
            setFinished(true);
          }}
        >
          {children}
        </Form>
      )}
    </AuthPage>
  );
}

export function VerifyEmail() {
  const { me, finishLogin } = useAuth();
  if (me) return <Navigate to="/" replace />;
  return (
    <LinkPage
      title="Confirm your email"
      intro="Enter the password you chose when you signed up. This makes sure that nobody else used your address."
      submit="Confirm and sign in"
      onSubmit={async (token, { password }) =>
        finishLogin(await api<LoginResult>("POST", "/auth/verify-email", { token, password }))
      }
    >
      <Field
        label="Password"
        name="password"
        type="password"
        autoComplete="current-password"
        required
        autoFocus
      />
    </LinkPage>
  );
}

export function MagicLink() {
  const { me, finishLogin } = useAuth();
  if (me) return <Navigate to="/" replace />;
  return (
    <LinkPage
      title="Sign in"
      intro="Continue to sign in on this device."
      submit="Sign in"
      onSubmit={async (token) =>
        finishLogin(await api<LoginResult>("POST", "/auth/magic-link/verify", { token }))
      }
    />
  );
}

export function ConfirmEmailChange() {
  return (
    <LinkPage
      title="Confirm your new address"
      intro="From then on, you sign in with this address."
      submit="Use this address"
      done="Your email address was changed."
      onSubmit={(token) => api("POST", "/auth/confirm-email-change", { token })}
    />
  );
}

export function ResetPassword() {
  return (
    <LinkPage
      title="Choose a new password"
      intro="For safety, this signs out all your devices and removes your passkeys, linked accounts and API keys."
      submit="Save password"
      done="Your password was changed. Sign in with the new one."
      onSubmit={(token, { password }) => api("POST", "/auth/reset-password", { token, password })}
    >
      <NewPassword label="New password" />
    </LinkPage>
  );
}

export function ForgotPassword() {
  const [sentTo, setSentTo] = useState("");
  return (
    <AuthPage title="Reset your password" footer={toLogin}>
      {sentTo ? (
        <Notice>If {sentTo} has an account, a link to reset the password is on its way.</Notice>
      ) : (
        <Form
          submit="Send link"
          onSubmit={async ({ email }) => {
            await api("POST", "/auth/forgot-password", { email });
            setSentTo(email);
          }}
        >
          <Field label="Email" name="email" type="email" autoComplete="email" required />
        </Form>
      )}
    </AuthPage>
  );
}
