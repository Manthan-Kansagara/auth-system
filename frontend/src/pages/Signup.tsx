import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { Action, Field, Form, Notice } from "../components/ui";
import { AuthPage } from "./AuthPage";

export function Signup() {
  const [sent, setSent] = useState<Record<string, string> | null>(null);
  const [again, setAgain] = useState(false);

  if (sent)
    return (
      <AuthPage
        title="Check your email"
        intro={`We sent a link to ${sent.email}. Open it to finish creating your account.`}
        footer={<Link to="/login">Back to sign in</Link>}
      >
        {again && <Notice>Sent again. Look in your spam folder too.</Notice>}
        <Action onClick={() => api("POST", "/auth/signup", sent).then(() => setAgain(true))}>
          Send it again
        </Action>
      </AuthPage>
    );

  return (
    <AuthPage
      title="Create your account"
      footer={
        <>
          Already have one? <Link to="/login">Sign in</Link>
        </>
      }
    >
      <Form
        submit="Create account"
        onSubmit={async (values) => {
          await api("POST", "/auth/signup", values);
          setSent(values);
        }}
      >
        <Field label="Name" name="name" autoComplete="name" required maxLength={80} />
        <Field label="Email" name="email" type="email" autoComplete="username" required />
        <NewPassword />
      </Form>
    </AuthPage>
  );
}

export function NewPassword({ label = "Password" }: { label?: string }) {
  return (
    <Field
      label={label}
      name="password"
      type="password"
      autoComplete="new-password"
      required
      minLength={10}
      maxLength={128}
      hint="At least 10 characters. A few random words work well."
    />
  );
}
