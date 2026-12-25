import { useEffect, useRef, useState } from "react";
import { api, setListeners } from "../api/client";
import { useAuth } from "./auth";
import { CodeField, Field, Form } from "./ui";

/** Step-up: opens when the API answers "reauth_required", then the first request continues. */
export function ProveDialog() {
  const { me, logout } = useAuth();
  const dialog = useRef<HTMLDialogElement>(null);
  const [answer, setAnswer] = useState<((proved: boolean) => void) | null>(null);

  useEffect(() => {
    setListeners({
      proveIdentity: () =>
        new Promise<boolean>((resolve) => {
          setAnswer(() => resolve);
          dialog.current?.showModal();
        }),
    });
    return () => setListeners({ proveIdentity: async () => false });
  }, []);

  function close(proved: boolean) {
    answer?.(proved);
    setAnswer(null);
    dialog.current?.close();
  }

  return (
    <dialog ref={dialog} onCancel={() => close(false)} aria-labelledby="prove-title">
      <h2 id="prove-title">Confirm that it is you</h2>
      <p className="muted">This action is sensitive and your last sign-in was a while ago.</p>
      {answer && (me?.totp_enabled || me?.has_password) ? (
        <Form
          submit="Confirm"
          onSubmit={async ({ code, password }) => {
            await api("POST", "/me/prove", { secret: code ?? password });
            close(true);
          }}
        >
          {me.totp_enabled ? (
            <CodeField autoFocus />
          ) : (
            <Field
              label="Password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              autoFocus
            />
          )}
        </Form>
      ) : (
        <button className="primary" onClick={() => logout().then(() => close(false))}>
          Sign in again
        </button>
      )}
      <button className="link" onClick={() => close(false)}>
        Cancel
      </button>
    </dialog>
  );
}
